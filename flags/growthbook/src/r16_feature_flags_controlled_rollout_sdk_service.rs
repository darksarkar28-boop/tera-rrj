//! Deterministic BLAKE3 sticky bucketing, kill-switch governance, and WAL CRUD service for `R34-F25`.

use crate::r16_feature_flags_controlled_rollout_sdk_schema::{
    EVENT_TYPE, FEATURE_ID, FeatureFlagRequest, FeatureFlagResponse, FeatureFlagUpdateRequest,
    ROUTE_SHORT, validate_request,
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

/// Deterministic BLAKE3 sticky bucketing mapped uniformly into `0..10_000` basis points.
#[must_use]
pub fn compute_sticky_bucket_bps(
    salt: &str,
    flag_key: &str,
    tenant_id: &str,
    subject_id: &str,
) -> u16 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(tenant_id.as_bytes());
    hasher.update(b":");
    hasher.update(flag_key.as_bytes());
    hasher.update(b":");
    hasher.update(subject_id.as_bytes());
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let sample = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    (sample % 10_000) as u16
}

/// Evaluates rollout precedence: kill-switch > allowlist > percentage bucket.
#[must_use]
pub fn evaluate_rollout(
    bucket_bps: u16,
    rollout_bps: u16,
    kill_switch: bool,
    allowlisted: bool,
) -> (&'static str, bool) {
    if kill_switch {
        return ("kill_switch_off", false);
    }
    if allowlisted {
        return ("allowlist_on", true);
    }
    if bucket_bps < rollout_bps {
        ("treatment", true)
    } else {
        ("control", false)
    }
}

pub struct FeatureFlagsService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl FeatureFlagsService {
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

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: FeatureFlagRequest,
    ) -> Result<(FeatureFlagResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "blake3_sticky_bucket".into(),
                "kill_switch_and_allowlist_eval".into(),
                "wal_assignment_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f25-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let bucket_bps =
            compute_sticky_bucket_bps(&req.salt, &req.flag_key, tenant_id, &req.subject_id);
        let allowlisted = req.allowlist.iter().any(|s| s == &req.subject_id);
        let (variant_str, enabled) = if degraded {
            ("degraded_safe_control", false)
        } else {
            evaluate_rollout(bucket_bps, req.rollout_bps, req.kill_switch, allowlisted)
        };
        let sla_met = req.eval_latency_us <= 2_000;
        let status = if degraded {
            "degraded_safe_default".to_string()
        } else if req.kill_switch {
            "kill_switch_active".to_string()
        } else {
            "evaluated".to_string()
        };

        let assignment_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{}:{}:{}",
                tenant_id, req.flag_key, req.subject_id, bucket_bps, variant_str, enabled
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "BUCKETED", "blake3_sticky_bucket_computed");
        chain.push("BUCKETED", &status, "assignment_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = FeatureFlagResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            flag_key: req.flag_key,
            subject_id: req.subject_id,
            rollout_bps: req.rollout_bps,
            kill_switch: req.kill_switch,
            allowlist: req.allowlist,
            salt: req.salt,
            bucket_bps,
            variant: variant_str.to_string(),
            enabled,
            eval_latency_us: req.eval_latency_us,
            sla_met,
            assignment_digest_blake3,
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

        let mut out: FeatureFlagResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<FeatureFlagResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("flag assignment {id} not found")))?;
        let mut out: FeatureFlagResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<FeatureFlagResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: FeatureFlagResponse = serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                out.status = rec.status;
                out.audit_checksum = rec.audit_checksum;
                out.updated_at_ms = rec.updated_at_ms;
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: FeatureFlagUpdateRequest,
    ) -> Result<FeatureFlagResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(rollout_bps) = req.rollout_bps {
            if rollout_bps > 10_000 {
                return Err(KernelError::Validation(
                    "rollout_bps must be within 0..=10000 basis points".into(),
                ));
            }
            current.rollout_bps = rollout_bps;
        }
        if let Some(kill_switch) = req.kill_switch {
            current.kill_switch = kill_switch;
        }
        if let Some(allowlist) = req.allowlist {
            if allowlist.len() > 500 {
                return Err(KernelError::Validation(
                    "allowlist cannot exceed 500 subjects".into(),
                ));
            }
            current.allowlist = allowlist;
        }
        if let Some(eval_latency_us) = req.eval_latency_us {
            current.eval_latency_us = eval_latency_us;
            current.sla_met = eval_latency_us <= 2_000;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let allowlisted = current.allowlist.iter().any(|s| s == &current.subject_id);
        let (variant_str, enabled) = if degraded {
            ("degraded_safe_control", false)
        } else {
            evaluate_rollout(
                current.bucket_bps,
                current.rollout_bps,
                current.kill_switch,
                allowlisted,
            )
        };
        current.variant = variant_str.to_string();
        current.enabled = enabled;
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_safe_default".to_string()
        } else if current.kill_switch {
            "kill_switch_active".to_string()
        } else {
            "evaluated".to_string()
        };
        current.assignment_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{}:{}:{}",
                tenant_id,
                current.flag_key,
                current.subject_id,
                current.bucket_bps,
                current.variant,
                current.enabled
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("EVALUATED", &current.status, "flag_rollout_updated");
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
                    "stage": "bucketed",
                    "flag_key": item.flag_key,
                    "bucket_bps": item.bucket_bps,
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
                    "stage": "evaluated",
                    "variant": item.variant,
                    "enabled": item.enabled,
                    "sla_met": item.sla_met,
                }),
            ),
        ])
    }
}
