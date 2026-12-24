//! Air-Gapped Sovereign Docker/Helm GitOps reconciliation service for `R34-F31`.

use crate::air_gapped_sovereign_docker_helm_bundle_schema::{
    COLD_BOOT_SLA_SECS, EVENT_TYPE, FEATURE_ID, ROUTE_SHORT, SovereignDeployRequest,
    SovereignDeployResponse, SovereignDeployUpdateRequest, validate_helm_chart_version,
    validate_oci_image_digests, validate_replica_count, validate_request,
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

/// Computes a deterministic BLAKE3 manifest digest over release name, chart version, and sorted OCI digests.
#[must_use]
pub fn compute_bundle_manifest_blake3(
    release_name: &str,
    helm_chart_version: &str,
    oci_image_digests: &[String],
) -> String {
    let mut sorted = oci_image_digests.to_vec();
    sorted.sort();
    let mut hasher = blake3::Hasher::new();
    hasher.update(release_name.as_bytes());
    hasher.update(b"\n");
    hasher.update(helm_chart_version.as_bytes());
    for digest in &sorted {
        hasher.update(b"\n");
        hasher.update(digest.as_bytes());
    }
    hex::encode(hasher.finalize().as_bytes())
}

pub struct SovereignDeployService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl SovereignDeployService {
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
        req: SovereignDeployRequest,
    ) -> Result<(SovereignDeployResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "verify_oci_digests_pinned".into(),
                "verify_air_gap_egress_blocked".into(),
                "compute_bundle_manifest_blake3".into(),
                "wal_release_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f31-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let cold_boot_sla_met = req.cold_boot_secs <= COLD_BOOT_SLA_SECS;
        let bundle_manifest_blake3 = compute_bundle_manifest_blake3(
            &req.release_name,
            &req.helm_chart_version,
            &req.oci_image_digests,
        );
        let status = if degraded {
            "degraded_queued_local".to_string()
        } else if cold_boot_sla_met {
            "reconciled".to_string()
        } else {
            "reconciled_sla_breach".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "PINNED", "oci_digests_and_air_gap_verified");
        chain.push("PINNED", &status, "sovereign_bundle_manifest_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = SovereignDeployResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            release_name: req.release_name,
            helm_chart_version: req.helm_chart_version,
            oci_image_digests: req.oci_image_digests,
            air_gap_egress_blocked: req.air_gap_egress_blocked,
            cold_boot_secs: req.cold_boot_secs,
            cold_boot_sla_met,
            replica_count: req.replica_count,
            bundle_manifest_blake3,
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

        let mut out: SovereignDeployResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<SovereignDeployResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("sovereign release {id} not found")))?;
        let mut out: SovereignDeployResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<SovereignDeployResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: SovereignDeployResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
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
        req: SovereignDeployUpdateRequest,
    ) -> Result<SovereignDeployResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(helm_chart_version) = req.helm_chart_version {
            validate_helm_chart_version(&helm_chart_version)?;
            current.helm_chart_version = helm_chart_version;
        }
        if let Some(oci_image_digests) = req.oci_image_digests {
            validate_oci_image_digests(&oci_image_digests)?;
            current.oci_image_digests = oci_image_digests;
        }
        if let Some(air_gap_egress_blocked) = req.air_gap_egress_blocked {
            if !air_gap_egress_blocked {
                return Err(KernelError::Validation(
                    "air_gap_egress_blocked must remain true for sovereign air-gapped deployments"
                        .into(),
                ));
            }
            current.air_gap_egress_blocked = air_gap_egress_blocked;
        }
        if let Some(cold_boot_secs) = req.cold_boot_secs {
            current.cold_boot_secs = cold_boot_secs;
            current.cold_boot_sla_met = cold_boot_secs <= COLD_BOOT_SLA_SECS;
        }
        if let Some(replica_count) = req.replica_count {
            validate_replica_count(replica_count)?;
            current.replica_count = replica_count;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.bundle_manifest_blake3 = compute_bundle_manifest_blake3(
            &current.release_name,
            &current.helm_chart_version,
            &current.oci_image_digests,
        );
        current.status = if degraded {
            "degraded_queued_local".to_string()
        } else if current.cold_boot_sla_met {
            "reconciled".to_string()
        } else {
            "reconciled_sla_breach".to_string()
        };

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("RECONCILED", &current.status, "sovereign_bundle_updated");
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
                    "stage": "manifest_pinned",
                    "release_name": item.release_name,
                    "helm_chart_version": item.helm_chart_version,
                    "bundle_manifest_blake3": item.bundle_manifest_blake3,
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
                    "stage": "reconciled",
                    "air_gap_egress_blocked": item.air_gap_egress_blocked,
                    "cold_boot_secs": item.cold_boot_secs,
                    "cold_boot_sla_met": item.cold_boot_sla_met,
                    "replica_count": item.replica_count,
                }),
            ),
        ])
    }
}
