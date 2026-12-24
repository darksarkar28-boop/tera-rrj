//! Service kernel for R34-F11 R07 Telemetry, Error & Usage Metering Hook.

use crate::r07_telemetry_error_usage_metering_hook_schema::{
    EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS, TelemetryRequest, TelemetryResponse,
    TelemetryUpdateRequest, default_telemetry_dag,
};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms,
};

const DEGRADED_HEALTHY_SAMPLE_CAP: f64 = 0.05;

/// Deterministic BLAKE3 hash bucket in `[0.0, 1.0)` for healthy-span head sampling.
#[must_use]
pub fn blake3_sample_bucket(tenant_id: &str, window_label: &str, trace_id: &str) -> f64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(window_label.as_bytes());
    hasher.update(b"|");
    hasher.update(trace_id.as_bytes());
    let hash = hasher.finalize();
    let bytes = hash.as_bytes();
    let raw = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    // Use top 53 bits for exact IEEE-754 uniform mapping into [0.0, 1.0).
    ((raw >> 11) as f64) / ((1u64 << 53) as f64)
}

pub struct TelemetryService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl TelemetryService {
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

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: TelemetryRequest,
    ) -> Result<(TelemetryResponse, bool), KernelError> {
        let started = Instant::now();
        if tenant_id.trim().is_empty() || tenant_id.len() > 128 {
            return Err(KernelError::Validation("invalid tenant_id".into()));
        }
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 128 {
            return Err(KernelError::Validation("invalid Idempotency-Key".into()));
        }
        req.validate()?;
        let ts_now = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts_now)?;

        let dag_spec = req.dag.clone().unwrap_or_else(default_telemetry_dag);
        let compiled = compile_bounded_dag(&dag_spec)?;
        let fp = req.canonical_fingerprint();

        let job_id = match req.id {
            Some(ref custom) => custom.trim().to_string(),
            None => format!(
                "f11-{}",
                &blake3_hex(format!("{tenant_id}:{idempotency_key}:{fp}").as_bytes())[..20]
            ),
        };
        let corr = req
            .correlation_id
            .clone()
            .unwrap_or_else(|| format!("corr-f11-{}", &fp[..12]));

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &job_id, idempotency_key);
        chain.push(
            "pending",
            "compiled",
            &format!(
                "compiled DAG nodes={} depth={}",
                compiled.execution_order.len(),
                compiled.max_depth
            ),
        );
        chain.push(
            "compiled",
            "sampling",
            &format!(
                "evaluating {} spans for window '{}'",
                req.spans.len(),
                req.window_label
            ),
        );

        let degraded_fallback = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts_now);
        let effective_sample_rate = if degraded_fallback {
            req.base_sample_rate.min(DEGRADED_HEALTHY_SAMPLE_CAP)
        } else {
            req.base_sample_rate
        };

        let mut error_spans_preserved = 0usize;
        let mut tail_latency_preserved = 0usize;
        let mut cost_anomalies_preserved = 0usize;
        let mut sampled_trace_ids = Vec::with_capacity(req.spans.len());

        for span in &req.spans {
            let is_err = span.is_error;
            let is_tail = span.latency_ms >= req.latency_tail_threshold_ms;
            let is_cost = span.cost_microusd >= req.cost_anomaly_microusd;

            if is_err {
                error_spans_preserved += 1;
            }
            if is_tail {
                tail_latency_preserved += 1;
            }
            if is_cost {
                cost_anomalies_preserved += 1;
            }

            let keep = is_err
                || is_tail
                || is_cost
                || blake3_sample_bucket(tenant_id, &req.window_label, &span.trace_id)
                    < effective_sample_rate;
            if keep {
                sampled_trace_ids.push(span.trace_id.clone());
            }
        }

        let total_spans = req.spans.len();
        let kept_spans = sampled_trace_ids.len();
        let status = if degraded_fallback {
            "degraded_completed".to_string()
        } else {
            "completed".to_string()
        };

        let digest_input = serde_json::json!({
            "tenant_id": tenant_id,
            "window_label": req.window_label,
            "total_spans": total_spans,
            "kept_spans": kept_spans,
            "sampled_trace_ids": sampled_trace_ids,
            "plan_hash": compiled.plan_hash,
            "degraded_fallback": degraded_fallback,
        });
        let digest_blake3 =
            hex::encode(blake3::hash(digest_input.to_string().as_bytes()).as_bytes());

        chain.push(
            "sampling",
            &status,
            &format!(
                "kept={kept_spans}/{total_spans} err={error_spans_preserved} tail={tail_latency_preserved} cost={cost_anomalies_preserved} degraded={degraded_fallback}"
            ),
        );

        let ts = now_ms();
        let response = TelemetryResponse {
            id: job_id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.clone(),
            window_label: req.window_label,
            base_sample_rate: effective_sample_rate,
            total_spans,
            kept_spans,
            error_spans_preserved,
            tail_latency_preserved,
            cost_anomalies_preserved,
            sampled_trace_ids,
            digest_blake3,
            degraded_fallback,
            execution_plan: compiled.execution_order,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let state = FeatureStateRecord {
            id: job_id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: fp,
            status,
            payload_json: serde_json::to_string(&response)?,
            audit_checksum: response.audit_checksum.clone(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let (stored, is_replay) = self.repo.create_idempotent(state)?;
        if !is_replay {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &stored.id, total_spans as u64)?;
        }

        let mut final_resp: TelemetryResponse = serde_json::from_str(&stored.payload_json)?;
        final_resp.version = stored.version;
        final_resp.created_at_ms = stored.created_at_ms;
        final_resp.updated_at_ms = stored.updated_at_ms;

        let latency_ms = started.elapsed().as_millis() as u64;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: corr,
            action: if is_replay { "replay" } else { "create" }.to_string(),
            latency_ms,
            degraded: final_resp.degraded_fallback,
            timestamp_ms: now_ms(),
        });

        Ok((final_resp, is_replay))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<TelemetryResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("telemetry window '{id}' not found")))?;
        let mut resp: TelemetryResponse = serde_json::from_str(&rec.payload_json)?;
        resp.version = rec.version;
        resp.created_at_ms = rec.created_at_ms;
        resp.updated_at_ms = rec.updated_at_ms;
        Ok(resp)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<TelemetryResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut resp: TelemetryResponse = serde_json::from_str(&rec.payload_json).ok()?;
                resp.version = rec.version;
                resp.created_at_ms = rec.created_at_ms;
                resp.updated_at_ms = rec.updated_at_ms;
                Some(resp)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: TelemetryUpdateRequest,
    ) -> Result<TelemetryResponse, KernelError> {
        let started = Instant::now();
        req.validate()?;
        let existing = self.get(tenant_id, id)?;
        let mut updated = existing.clone();

        if let Some(rate) = req.base_sample_rate {
            updated.base_sample_rate = rate;
        }
        let reason = req.status_note.unwrap_or_else(|| {
            format!("updated telemetry policy to v{}", req.expected_version + 1)
        });

        let next_seq = updated
            .transitions
            .last()
            .map(|t| t.sequence + 1)
            .unwrap_or(1);
        let prev_checksum = updated
            .transitions
            .last()
            .map(|t| t.audit_checksum.clone())
            .unwrap_or_else(|| existing.audit_checksum.clone());
        let ts = now_ms();
        let next_status = updated.status.clone();
        let next_checksum = blake3_hex(
            format!(
                "{prev_checksum}|{next_seq}|{}|{next_status}|{reason}|{ts}",
                existing.status
            )
            .as_bytes(),
        );

        updated.transitions.push(AuditTransition {
            sequence: next_seq,
            from_status: existing.status,
            to_status: next_status.clone(),
            reason,
            timestamp_ms: ts,
            prev_checksum,
            audit_checksum: next_checksum.clone(),
        });
        updated.audit_checksum = next_checksum;
        updated.version = req.expected_version + 1;
        updated.updated_at_ms = ts;

        let stored = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            next_status,
            serde_json::to_string(&updated)?,
            updated.audit_checksum.clone(),
        )?;
        updated.version = stored.version;
        updated.updated_at_ms = stored.updated_at_ms;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f11-upd-{}", updated.id),
            action: "update".to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            degraded: updated.degraded_fallback,
            timestamp_ms: now_ms(),
        });

        Ok(updated)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        let started = Instant::now();
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f11-del-{id}"),
            action: "delete".to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            degraded: false,
            timestamp_ms: now_ms(),
        });
        Ok(deleted)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let window = self.get(tenant_id, id)?;
        let corr_prefix_len = window.digest_blake3.len().min(12);
        let correlation_id = format!("corr-f11-{}", &window.digest_blake3[..corr_prefix_len]);
        let events = window
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_ALIAS,
                    &window.id,
                    &window.tenant_id,
                    &correlation_id,
                    &t.audit_checksum,
                    window.degraded_fallback,
                    serde_json::json!({
                        "sequence": t.sequence,
                        "status": t.to_status,
                        "reason": t.reason,
                        "window_label": window.window_label,
                        "total_spans": window.total_spans,
                        "kept_spans": window.kept_spans,
                        "error_spans_preserved": window.error_spans_preserved,
                        "tail_latency_preserved": window.tail_latency_preserved,
                        "cost_anomalies_preserved": window.cost_anomalies_preserved,
                        "digest_blake3": window.digest_blake3,
                    }),
                )
            })
            .collect();
        Ok(events)
    }
}
