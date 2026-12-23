//! Offline-first OPFS/IndexedDB sync cursor, Web Push alerts, and WAL CRUD service for `R34-F34`.

use crate::offline_first_responsive_pwa_push_alerts_schema::{
    EVENT_TYPE, FEATURE_ID, LIGHTHOUSE_PWA_SLA_MIN, MAX_PENDING_MUTATIONS, MobilePwaRequest,
    MobilePwaResponse, MobilePwaUpdateRequest, ROUTE_SHORT, validate_push_endpoint,
    validate_request, validate_storage_engine,
};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger, compile_bounded_dag,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

/// Pure monotonic sync cursor merge preventing offline cursor regressions.
#[must_use]
pub fn merge_monotonic_cursor(current: u64, incoming: u64) -> u64 {
    current.max(incoming)
}

/// Deterministic BLAKE3 digest capturing tenant, device, storage engine, cursor, mutations, and push state.
#[must_use]
pub fn compute_sync_digest_blake3(
    tenant_id: &str,
    device_id: &str,
    storage_engine: &str,
    sync_cursor: u64,
    pending_mutations: u32,
    push_endpoint: Option<&str>,
    lighthouse_pwa_score: u8,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tenant_id.as_bytes());
    hasher.update(b":");
    hasher.update(device_id.as_bytes());
    hasher.update(b":");
    hasher.update(storage_engine.as_bytes());
    hasher.update(b":");
    hasher.update(&sync_cursor.to_be_bytes());
    hasher.update(b":");
    hasher.update(&pending_mutations.to_be_bytes());
    hasher.update(b":");
    hasher.update(push_endpoint.unwrap_or("none").as_bytes());
    hasher.update(b":");
    hasher.update(&[lighthouse_pwa_score]);
    hex::encode(hasher.finalize().as_bytes())
}

pub struct MobilePwaService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl MobilePwaService {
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

    pub fn create_or_replay(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: MobilePwaRequest,
    ) -> Result<(MobilePwaResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "validate_storage_and_push_ssrf".into(),
                "merge_monotonic_sync_cursor".into(),
                "wal_sync_cursor_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f34-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let sync_cursor = merge_monotonic_cursor(0, req.sync_cursor);
        let push_enabled = req.push_endpoint.is_some() && !degraded;
        let sla_met = req.lighthouse_pwa_score >= LIGHTHOUSE_PWA_SLA_MIN;
        let status = if degraded {
            "degraded_offline_only".to_string()
        } else if req.pending_mutations > 0 {
            "sync_pending".to_string()
        } else {
            "synced".to_string()
        };

        let sync_digest_blake3 = compute_sync_digest_blake3(
            tenant_id,
            &req.device_id,
            &req.storage_engine,
            sync_cursor,
            req.pending_mutations,
            req.push_endpoint.as_deref(),
            req.lighthouse_pwa_score,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "VALIDATED", "pwa_storage_and_push_validated");
        chain.push("VALIDATED", &status, "sync_cursor_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = MobilePwaResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            device_id: req.device_id,
            storage_engine: req.storage_engine,
            sync_cursor,
            pending_mutations: req.pending_mutations,
            push_endpoint: req.push_endpoint,
            push_enabled,
            lighthouse_pwa_score: req.lighthouse_pwa_score,
            sla_met,
            sync_digest_blake3,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&response)?;
        let (record, replayed) = self.repo.create_idempotent(FeatureStateRecord {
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

        if !replayed {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, 1)?;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "create".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: MobilePwaResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<MobilePwaResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("mobile pwa state {id} not found")))?;
        let mut out: MobilePwaResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<MobilePwaResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: MobilePwaResponse = serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                out.status = rec.status;
                out.audit_checksum = rec.audit_checksum;
                out.updated_at_ms = rec.updated_at_ms;
                Some(out)
            })
            .collect()
    }

    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        req: MobilePwaUpdateRequest,
    ) -> Result<MobilePwaResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(storage_engine) = req.storage_engine {
            validate_storage_engine(&storage_engine)?;
            current.storage_engine = storage_engine;
        }
        if let Some(incoming_cursor) = req.sync_cursor {
            current.sync_cursor = merge_monotonic_cursor(current.sync_cursor, incoming_cursor);
        }
        if let Some(pending_mutations) = req.pending_mutations {
            if pending_mutations > MAX_PENDING_MUTATIONS {
                return Err(KernelError::Validation(format!(
                    "pending_mutations must be within 0..={MAX_PENDING_MUTATIONS}"
                )));
            }
            current.pending_mutations = pending_mutations;
        }
        if let Some(push_endpoint) = req.push_endpoint {
            if let Some(ref endpoint) = push_endpoint {
                validate_push_endpoint(endpoint)?;
            }
            current.push_endpoint = push_endpoint;
        }
        if let Some(score) = req.lighthouse_pwa_score {
            if score > 100 {
                return Err(KernelError::Validation(
                    "lighthouse_pwa_score must be within 0..=100".into(),
                ));
            }
            current.lighthouse_pwa_score = score;
            current.sla_met = score >= LIGHTHOUSE_PWA_SLA_MIN;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.push_enabled = current.push_endpoint.is_some() && !degraded;
        current.status = if degraded {
            "degraded_offline_only".to_string()
        } else if current.pending_mutations > 0 {
            "sync_pending".to_string()
        } else {
            "synced".to_string()
        };
        current.sync_digest_blake3 = compute_sync_digest_blake3(
            tenant_id,
            &current.device_id,
            &current.storage_engine,
            current.sync_cursor,
            current.pending_mutations,
            current.push_endpoint.as_deref(),
            current.lighthouse_pwa_score,
        );

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("PREV", &current.status, "sync_cursor_updated");
        let audit_checksum = chain.head().to_string();
        current.audit_checksum = audit_checksum.clone();
        current.updated_at_ms = ts;
        current.latency_ms = start.elapsed().as_millis() as u64;

        let payload_json = serde_json::to_string(&current)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            current.status.clone(),
            payload_json,
            audit_checksum,
        )?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| id.to_string()),
            action: "update".to_string(),
            latency_ms: current.latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        current.version = updated.version;
        current.updated_at_ms = updated.updated_at_ms;
        Ok(current)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        let ts = now_ms();
        let rec = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: id.to_string(),
            action: "delete".to_string(),
            latency_ms: 0,
            degraded: self.resilience.is_tenant_degraded(tenant_id),
            timestamp_ms: ts,
        });
        Ok(rec)
    }

    pub fn set_tenant_degraded(&self, tenant_id: &str, degraded: bool) {
        self.resilience.set_tenant_degraded(tenant_id, degraded);
    }

    #[must_use]
    pub fn usage_units(&self, tenant_id: &str) -> u64 {
        self.ledger.tenant_total_units(tenant_id)
    }

    #[must_use]
    pub fn otel_snapshot(&self) -> Vec<OtelEvent> {
        self.otel.snapshot()
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let item = self.get(tenant_id, id)?;
        Ok(vec![
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &item.id,
                tenant_id,
                &item.id,
                &item.audit_checksum,
                item.degraded_mode,
                serde_json::json!({
                    "stage": "cursor_merged",
                    "device_id": item.device_id,
                    "storage_engine": item.storage_engine,
                    "sync_cursor": item.sync_cursor,
                }),
            ),
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &item.id,
                tenant_id,
                &item.id,
                &item.audit_checksum,
                item.degraded_mode,
                serde_json::json!({
                    "stage": "push_and_sla",
                    "push_enabled": item.push_enabled,
                    "lighthouse_pwa_score": item.lighthouse_pwa_score,
                    "sla_met": item.sla_met,
                }),
            ),
        ])
    }
}
