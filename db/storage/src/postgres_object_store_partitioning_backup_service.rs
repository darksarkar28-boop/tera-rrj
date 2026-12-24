//! Postgres/Object-Store partitioning & PITR backup catalog service for Feature `R34-F17`.

use crate::postgres_object_store_partitioning_backup_schema::{
    DEGRADED_REPLICA_READ_SLA_MS, EVENT_TYPE, FEATURE_ID, ROUTE_SHORT, StoragePartitionError,
    StoragePartitionRecord, StoragePartitionRequest, StoragePartitionResponse,
    StoragePartitionUpdateRequest, blake3_tenant_shard, compute_backup_manifest_blake3,
    validate_request,
};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError,
    OtelEvent, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    blake3_hex, compile_bounded_dag, now_ms,
};

/// Production service for tenant-hash + time-range Postgres partitioning and PITR object-store backups.
pub struct StoragePartitionService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl StoragePartitionService {
    /// Creates a new `StoragePartitionService` backed by shared `tera-rrj-kernel` primitives.
    #[must_use]
    pub fn new(
        repo: Arc<WalEntityRepository>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Self {
        Self {
            repo,
            ledger,
            resilience,
            otel,
        }
    }

    /// Creates a partitioned table and PITR backup catalog entry with idempotency deduplication.
    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: StoragePartitionRequest,
    ) -> Result<(StoragePartitionResponse, bool), StoragePartitionError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        if tenant_id.trim().is_empty() {
            return Err(KernelError::Validation(
                "tenant_id must be non-empty".into(),
            ));
        }
        if idempotency_key.trim().is_empty() {
            return Err(KernelError::Validation(
                "idempotency_key must be non-empty".into(),
            ));
        }
        validate_request(&req)?;

        let execution_plan = if !req.dag.is_empty() || !req.dag_edges.is_empty() {
            let spec = DagSpec {
                nodes: req.dag.clone(),
                edges: req.dag_edges.clone(),
            };
            compile_bounded_dag(&spec)?.execution_order
        } else {
            vec![
                "partition_validate".into(),
                "blake3_shard_assign".into(),
                "pitr_manifest_sign".into(),
                "wal_catalog_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("stg-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let tenant_shard = blake3_tenant_shard(tenant_id, req.partition_count);
        let partition_key = format!(
            "{}_p{:04}_r{}d",
            req.table_name, tenant_shard, req.time_range_days
        );

        let (status, backup_status, read_route, effective_read_sla_ms) = if degraded {
            (
                "DEGRADED_REPLICA_ROUTED".to_string(),
                if req.pitr_enabled {
                    "PITR_REPLICA_DEFERRED".to_string()
                } else {
                    "SNAPSHOT_DEFERRED".to_string()
                },
                "local_read_replica_fallback".to_string(),
                req.p95_read_sla_ms.min(DEGRADED_REPLICA_READ_SLA_MS),
            )
        } else {
            (
                "ACTIVE".to_string(),
                if req.pitr_enabled {
                    "PITR_ACTIVE".to_string()
                } else {
                    "SNAPSHOT_SCHEDULED".to_string()
                },
                "primary_partition_pool".to_string(),
                req.p95_read_sla_ms,
            )
        };

        let backup_manifest_blake3 = compute_backup_manifest_blake3(
            tenant_id,
            &req.table_name,
            req.partition_count,
            tenant_shard,
            req.time_range_days,
            req.retention_days,
            &req.object_store_prefix,
            req.pitr_enabled,
            &backup_status,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "PARTITION_VALIDATED", "schema_and_dag_verified");
        chain.push(
            "PARTITION_VALIDATED",
            &status,
            if degraded {
                "local_read_replica_fallback_routed"
            } else {
                "partition_catalog_persisted"
            },
        );

        let catalog_record = StoragePartitionRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.clone(),
            backup_status,
            table_name: req.table_name,
            partition_count: req.partition_count,
            tenant_shard,
            partition_key,
            time_range_days: req.time_range_days,
            retention_days: req.retention_days,
            object_store_prefix: req.object_store_prefix,
            pitr_enabled: req.pitr_enabled,
            p95_read_sla_ms: req.p95_read_sla_ms,
            effective_read_sla_ms,
            read_route,
            backup_manifest_blake3,
            degraded_fallback: degraded,
            execution_plan,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&catalog_record)?;
        let (stored, replay) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: request_digest,
            status,
            payload_json,
            audit_checksum: chain.head().to_string(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        })?;

        if !replay {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &stored.id, 1)?;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| stored.id.clone()),
            action: "create".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: StoragePartitionResponse = serde_json::from_str(&stored.payload_json)?;
        out.version = stored.version;
        out.status = stored.status;
        out.audit_checksum = stored.audit_checksum;
        out.updated_at_ms = stored.updated_at_ms;
        Ok((out, replay))
    }

    /// Retrieves a single active partition catalog record scoped strictly to `tenant_id`.
    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<StoragePartitionResponse, StoragePartitionError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("storage partition '{id}' not found")))?;
        let mut resp: StoragePartitionResponse = serde_json::from_str(&rec.payload_json)?;
        resp.version = rec.version;
        resp.status = rec.status;
        resp.audit_checksum = rec.audit_checksum;
        resp.updated_at_ms = rec.updated_at_ms;
        Ok(resp)
    }

    /// Lists all active (non-deleted) partition catalog records belonging to `tenant_id`.
    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<StoragePartitionResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut resp: StoragePartitionResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
                resp.version = rec.version;
                resp.status = rec.status;
                resp.audit_checksum = rec.audit_checksum;
                resp.updated_at_ms = rec.updated_at_ms;
                Some(resp)
            })
            .collect()
    }

    /// Updates retention, PITR, or backup status with optimistic locking (`expected_version -> 409`).
    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: StoragePartitionUpdateRequest,
    ) -> Result<StoragePartitionResponse, StoragePartitionError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let existing = self.get(tenant_id, id)?;
        let new_retention = req.retention_days.unwrap_or(existing.retention_days);
        if new_retention < existing.time_range_days {
            return Err(KernelError::Validation(format!(
                "retention_days ({new_retention}) must be greater than or equal to time_range_days ({})",
                existing.time_range_days
            )));
        }

        let new_pitr = req.pitr_enabled.unwrap_or(existing.pitr_enabled);
        let new_backup_status = match req.backup_status {
            Some(ref s) => {
                let trimmed = s.trim();
                if trimmed.is_empty()
                    || trimmed.contains("..")
                    || trimmed.chars().any(char::is_control)
                {
                    return Err(KernelError::Validation(
                        "backup_status must be non-empty and free of control characters".into(),
                    ));
                }
                trimmed.to_string()
            }
            None => {
                if new_pitr {
                    "PITR_ACTIVE".to_string()
                } else {
                    "SNAPSHOT_SCHEDULED".to_string()
                }
            }
        };

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let new_status = if degraded {
            "DEGRADED_REPLICA_ROUTED".to_string()
        } else {
            "ACTIVE".to_string()
        };
        let read_route = if degraded {
            "local_read_replica_fallback".to_string()
        } else {
            "primary_partition_pool".to_string()
        };
        let effective_read_sla_ms = if degraded {
            existing.p95_read_sla_ms.min(DEGRADED_REPLICA_READ_SLA_MS)
        } else {
            existing.p95_read_sla_ms
        };

        let new_manifest = compute_backup_manifest_blake3(
            tenant_id,
            &existing.table_name,
            existing.partition_count,
            existing.tenant_shard,
            existing.time_range_days,
            new_retention,
            &existing.object_store_prefix,
            new_pitr,
            &new_backup_status,
        );

        let sequence = (existing.transitions.len() as u32) + 1;
        let prev_checksum = existing.audit_checksum.clone();
        let reason = "storage_partition_policy_updated";
        let audit_checksum = blake3_hex(
            format!(
                "{prev_checksum}|{sequence}|{}|{new_status}|{reason}|{ts}",
                existing.status
            )
            .as_bytes(),
        );

        let mut transitions = existing.transitions;
        transitions.push(AuditTransition {
            sequence,
            from_status: existing.status,
            to_status: new_status.clone(),
            reason: reason.to_string(),
            timestamp_ms: ts,
            prev_checksum,
            audit_checksum: audit_checksum.clone(),
        });

        let updated = StoragePartitionRecord {
            id: existing.id,
            tenant_id: existing.tenant_id,
            version: existing.version + 1,
            status: new_status.clone(),
            backup_status: new_backup_status,
            table_name: existing.table_name,
            partition_count: existing.partition_count,
            tenant_shard: existing.tenant_shard,
            partition_key: existing.partition_key,
            time_range_days: existing.time_range_days,
            retention_days: new_retention,
            object_store_prefix: existing.object_store_prefix,
            pitr_enabled: new_pitr,
            p95_read_sla_ms: existing.p95_read_sla_ms,
            effective_read_sla_ms,
            read_route,
            backup_manifest_blake3: new_manifest,
            degraded_fallback: degraded,
            execution_plan: existing.execution_plan,
            audit_checksum: audit_checksum.clone(),
            transitions,
            created_at_ms: existing.created_at_ms,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&updated)?;
        let rec = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            new_status,
            payload_json,
            audit_checksum,
        )?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: rec.id.clone(),
            action: "update".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: StoragePartitionResponse = serde_json::from_str(&rec.payload_json)?;
        out.version = rec.version;
        out.status = rec.status;
        out.audit_checksum = rec.audit_checksum;
        out.updated_at_ms = rec.updated_at_ms;
        Ok(out)
    }

    /// Soft-deletes a partition catalog record without resurrecting or refunding immutable usage quota.
    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, StoragePartitionError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: deleted.id.clone(),
            action: "soft_delete".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded: self.resilience.is_tenant_degraded(tenant_id),
            timestamp_ms: ts,
        });
        Ok(deleted)
    }

    /// Convenience alias for [`Self::soft_delete`].
    pub fn delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, StoragePartitionError> {
        self.soft_delete(tenant_id, id)
    }

    /// Builds CloudEvents 1.0 SSE envelopes (`com.signet.r34.postgres_object_store_partitioning_backup.v1`).
    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, StoragePartitionError> {
        let resp = self.get(tenant_id, id)?;
        Ok(resp
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_SHORT,
                    &resp.id,
                    &resp.tenant_id,
                    &resp.id,
                    &resp.audit_checksum,
                    resp.degraded_fallback,
                    serde_json::json!({
                        "feature_id": FEATURE_ID,
                        "table_name": resp.table_name,
                        "partition_key": resp.partition_key,
                        "tenant_shard": resp.tenant_shard,
                        "backup_status": resp.backup_status,
                        "backup_manifest_blake3": resp.backup_manifest_blake3,
                        "read_route": resp.read_route,
                        "effective_read_sla_ms": resp.effective_read_sla_ms,
                        "from_status": t.from_status,
                        "to_status": t.to_status,
                    }),
                )
            })
            .collect())
    }
}
