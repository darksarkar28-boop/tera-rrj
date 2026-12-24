//! Service kernel for R34-F13 R03 CloudEvents & Durable Workflow Bridge.

use crate::r03_cloudevents_durable_workflow_bridge_schema::{
    DEFAULT_MAX_RETRIES, EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS, SCHEMA_VERSION_V2,
    WorkflowBridgeRequest, WorkflowBridgeResponse, WorkflowBridgeUpdateRequest,
    default_workflow_bridge_dag,
};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms,
};

const MAX_BACKOFF_MS: u64 = 60_000;
const BASE_BACKOFF_MS: u64 = 250;

/// Deterministic exponential backoff calculator: `min(60_000, 250 * 2^retry_count)`.
#[must_use]
pub fn compute_backoff_ms(retry_count: u32) -> u64 {
    let shift = retry_count.min(30);
    BASE_BACKOFF_MS
        .saturating_mul(1_u64 << shift)
        .min(MAX_BACKOFF_MS)
}

pub struct CloudEventsBridgeService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl CloudEventsBridgeService {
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
        req: WorkflowBridgeRequest,
    ) -> Result<(WorkflowBridgeResponse, bool), KernelError> {
        let started = Instant::now();
        if tenant_id.trim().is_empty() {
            return Err(KernelError::Validation(
                "tenant_id must not be empty".into(),
            ));
        }
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 128 {
            return Err(KernelError::Validation("invalid Idempotency-Key".into()));
        }

        req.validate()?;
        let now = now_ms();
        self.resilience.check_rate_limit(tenant_id, now)?;

        let dag_spec = req.dag.clone().unwrap_or_else(default_workflow_bridge_dag);
        let execution_plan = compile_bounded_dag(&dag_spec)?;
        let fp = req.canonical_fingerprint();

        let job_id = match req.id {
            Some(ref custom_id) => custom_id.trim().to_string(),
            None => format!(
                "f13-{}",
                &blake3_hex(format!("{tenant_id}:{idempotency_key}:{fp}").as_bytes())[..20]
            ),
        };
        let outbox_id = format!(
            "outbox-{}",
            &blake3_hex(format!("{FEATURE_ID}:{tenant_id}:{job_id}:{idempotency_key}").as_bytes())
                [..16]
        );
        let corr = req.correlation_id.clone().unwrap_or_else(|| {
            let suffix = outbox_id.strip_prefix("outbox-").unwrap_or(&outbox_id);
            format!("corr-f13-{suffix}")
        });

        let event_material = serde_json::json!({
            "schema_version": SCHEMA_VERSION_V2,
            "event_type": EVENT_TYPE,
            "workflow_id": req.workflow_id.trim(),
            "target_endpoint": req.target_endpoint.trim(),
            "event_subject": req.event_subject.trim(),
            "event_payload": req.event_payload,
        });
        let event_blake3 =
            hex::encode(blake3::hash(event_material.to_string().as_bytes()).as_bytes());

        let degraded_fallback = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, now);
        let max_retries = req.max_retries.unwrap_or(DEFAULT_MAX_RETRIES);
        let retry_count = 0_u32;
        let next_backoff_ms = compute_backoff_ms(retry_count);
        let (status, delivery_status) = if degraded_fallback {
            ("degraded_queued".to_string(), "degraded_queued".to_string())
        } else {
            ("enqueued".to_string(), "queued".to_string())
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &job_id, idempotency_key);
        chain.push(
            "pending",
            "compiled",
            &format!(
                "compiled workflow bridge DAG nodes={} depth={}",
                execution_plan.execution_order.len(),
                execution_plan.max_depth
            ),
        );
        chain.push(
            "compiled",
            "outbox_staged",
            &format!("staged outbox={outbox_id} digest={}", &event_blake3[..16]),
        );
        chain.push(
            "outbox_staged",
            &status,
            &format!(
                "delivery_status={delivery_status} backoff_ms={next_backoff_ms} degraded={degraded_fallback}"
            ),
        );

        let ts = now_ms();
        let response = WorkflowBridgeResponse {
            id: job_id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.clone(),
            workflow_id: req.workflow_id.trim().to_string(),
            target_endpoint: req.target_endpoint.trim().to_string(),
            event_subject: req.event_subject.trim().to_string(),
            outbox_id,
            event_blake3,
            delivery_status,
            retry_count,
            max_retries,
            next_backoff_ms,
            degraded_fallback,
            execution_plan,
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
                .record_usage(tenant_id, FEATURE_ID, &stored.id, 1)?;
        }

        let mut final_resp: WorkflowBridgeResponse = serde_json::from_str(&stored.payload_json)?;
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

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<WorkflowBridgeResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("outbox record '{id}' not found")))?;
        let mut resp: WorkflowBridgeResponse = serde_json::from_str(&rec.payload_json)?;
        resp.version = rec.version;
        resp.created_at_ms = rec.created_at_ms;
        resp.updated_at_ms = rec.updated_at_ms;
        Ok(resp)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<WorkflowBridgeResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut resp: WorkflowBridgeResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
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
        req: WorkflowBridgeUpdateRequest,
    ) -> Result<WorkflowBridgeResponse, KernelError> {
        let started = Instant::now();
        let existing = self.get(tenant_id, id)?;
        req.validate(existing.max_retries)?;

        let mut updated = existing.clone();
        let prev_status = existing.status.clone();

        if let Some(new_delivery_status) = req.delivery_status {
            updated.delivery_status = new_delivery_status.clone();
            updated.status = new_delivery_status;
        }
        if let Some(new_retry_count) = req.retry_count {
            updated.retry_count = new_retry_count;
            updated.next_backoff_ms = compute_backoff_ms(new_retry_count);
        }

        let seq = (updated.transitions.len() as u32) + 1;
        let ts = now_ms();
        let reason = req.status_note.unwrap_or_else(|| {
            format!(
                "updated delivery_status={} retry_count={} next_backoff_ms={}",
                updated.delivery_status, updated.retry_count, updated.next_backoff_ms
            )
        });
        let prev_checksum = existing.audit_checksum.clone();
        let new_checksum = blake3_hex(
            format!(
                "{prev_checksum}|{seq}|{prev_status}|{}|{reason}|{ts}",
                updated.status
            )
            .as_bytes(),
        );
        updated.transitions.push(AuditTransition {
            sequence: seq,
            from_status: prev_status,
            to_status: updated.status.clone(),
            reason,
            timestamp_ms: ts,
            prev_checksum,
            audit_checksum: new_checksum.clone(),
        });
        updated.audit_checksum = new_checksum;
        updated.version = req.expected_version + 1;
        updated.updated_at_ms = ts;

        let stored = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            updated.status.clone(),
            serde_json::to_string(&updated)?,
            updated.audit_checksum.clone(),
        )?;
        updated.version = stored.version;
        updated.updated_at_ms = stored.updated_at_ms;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f13-update-v{}", updated.version),
            action: "update".to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            degraded: updated.degraded_fallback,
            timestamp_ms: now_ms(),
        });

        Ok(updated)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f13-delete-{}", deleted.id),
            action: "delete".to_string(),
            latency_ms: 0,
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
        let job = self.get(tenant_id, id)?;
        let suffix = job
            .outbox_id
            .strip_prefix("outbox-")
            .unwrap_or(&job.outbox_id);
        let corr = format!("corr-f13-{suffix}");
        let events = job
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_ALIAS,
                    &job.event_subject,
                    &job.tenant_id,
                    &corr,
                    &t.audit_checksum,
                    job.degraded_fallback,
                    serde_json::json!({
                        "schema_version": SCHEMA_VERSION_V2,
                        "id": job.id,
                        "outbox_id": job.outbox_id,
                        "workflow_id": job.workflow_id,
                        "event_blake3": job.event_blake3,
                        "delivery_status": job.delivery_status,
                        "retry_count": job.retry_count,
                        "next_backoff_ms": job.next_backoff_ms,
                        "sequence": t.sequence,
                        "status": t.to_status,
                        "reason": t.reason,
                    }),
                )
            })
            .collect();
        Ok(events)
    }
}
