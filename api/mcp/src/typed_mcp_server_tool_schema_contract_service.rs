//! Service kernel for R34-F12 Typed MCP Server & Tool-Schema Contract.

use crate::typed_mcp_server_tool_schema_contract_schema::{
    EVENT_TYPE, FEATURE_ID, McpRequest, McpResponse, McpUpdateRequest, ROUTE_ALIAS,
    SCHEMA_VERSION_V2, blake3_hex_digest, default_mcp_dag, validate_approval_state,
};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag, now_ms,
};

pub struct McpService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl McpService {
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
        req: McpRequest,
    ) -> Result<(McpResponse, bool), KernelError> {
        let started = Instant::now();
        if tenant_id.trim().is_empty() {
            return Err(KernelError::Validation("invalid tenant_id".into()));
        }
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 128 {
            return Err(KernelError::Validation("invalid Idempotency-Key".into()));
        }

        req.validate()?;
        let now = now_ms();
        self.resilience.check_rate_limit(tenant_id, now)?;

        let dag_spec = req.dag.clone().unwrap_or_else(default_mcp_dag);
        let execution_plan = compile_bounded_dag(&dag_spec)?;
        let params_blake3 = req.params_blake3()?;
        let fp = req.canonical_fingerprint()?;

        let job_id = match req.id {
            Some(ref explicit) => explicit.trim().to_string(),
            None => format!(
                "f12-{}",
                &blake3_hex_digest(format!("{tenant_id}:{idempotency_key}:{fp}").as_bytes())[..20]
            ),
        };
        let corr = req.correlation_id.clone().unwrap_or_else(|| {
            format!(
                "corr-f12-{}",
                &blake3_hex_digest(format!("{tenant_id}:{job_id}").as_bytes())[..8]
            )
        });

        let degraded_fallback = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, now);

        let approval_state = if req.requires_hitl_approval {
            "pending_approval".to_string()
        } else {
            req.approval_state
                .clone()
                .unwrap_or_else(|| "auto_approved".to_string())
        };

        let status = derive_status(&approval_state, degraded_fallback);

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &job_id, idempotency_key);
        chain.push(
            "pending",
            "validated",
            &format!(
                "tool={}@{} params_blake3={}",
                req.tool_name,
                req.tool_version,
                &params_blake3[..12]
            ),
        );
        chain.push(
            "validated",
            "compiled",
            &format!(
                "compiled DAG nodes={} depth={}",
                execution_plan.execution_order.len(),
                execution_plan.max_depth
            ),
        );
        chain.push(
            "compiled",
            &status,
            &format!("approval_state={approval_state} degraded={degraded_fallback}"),
        );

        let ts = now_ms();
        let response = McpResponse {
            id: job_id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.clone(),
            tool_name: req.tool_name,
            tool_version: req.tool_version,
            approval_state,
            params_validated: true,
            params_blake3,
            capability_scopes: req.capability_scopes,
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

        let mut final_resp: McpResponse = serde_json::from_str(&stored.payload_json)?;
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

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<McpResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("invocation '{id}' not found")))?;
        let mut resp: McpResponse = serde_json::from_str(&rec.payload_json)?;
        resp.version = rec.version;
        resp.created_at_ms = rec.created_at_ms;
        resp.updated_at_ms = rec.updated_at_ms;
        Ok(resp)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<McpResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut resp: McpResponse = serde_json::from_str(&rec.payload_json).ok()?;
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
        req: McpUpdateRequest,
    ) -> Result<McpResponse, KernelError> {
        let started = Instant::now();
        if let Some(ref note) = req.status_note
            && (note.len() > 512 || note.chars().any(char::is_control))
        {
            return Err(KernelError::Validation("invalid status_note".into()));
        }

        let existing = self.get(tenant_id, id)?;
        let mut updated = existing.clone();

        if let Some(ref next_state) = req.approval_state {
            validate_approval_state(next_state)?;
            validate_hitl_transition(&existing.approval_state, next_state)?;
            updated.approval_state = next_state.clone();
            updated.status = derive_status(&updated.approval_state, updated.degraded_fallback);
        }

        let ts = now_ms();
        let sequence = (updated.transitions.len() as u32) + 1;
        let prev_checksum = existing.audit_checksum.clone();
        let reason = req.status_note.unwrap_or_else(|| {
            format!(
                "approval_state={}->{}",
                existing.approval_state, updated.approval_state
            )
        });
        let audit_checksum = blake3_hex_digest(
            format!(
                "{prev_checksum}|{sequence}|{}|{}|{reason}|{ts}",
                existing.status, updated.status
            )
            .as_bytes(),
        );
        updated.transitions.push(AuditTransition {
            sequence,
            from_status: existing.status.clone(),
            to_status: updated.status.clone(),
            reason,
            timestamp_ms: ts,
            prev_checksum,
            audit_checksum: audit_checksum.clone(),
        });
        updated.audit_checksum = audit_checksum;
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

        let latency_ms = started.elapsed().as_millis() as u64;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!(
                "corr-f12-{}",
                &blake3_hex_digest(format!("{tenant_id}:{id}").as_bytes())[..8]
            ),
            action: "update".to_string(),
            latency_ms,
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
            correlation_id: format!(
                "corr-f12-{}",
                &blake3_hex_digest(format!("{tenant_id}:{id}").as_bytes())[..8]
            ),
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
        let corr = format!(
            "corr-f12-{}",
            &blake3_hex_digest(format!("{}:{}", job.tenant_id, job.id).as_bytes())[..8]
        );
        let events = job
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_ALIAS,
                    &job.id,
                    &job.tenant_id,
                    &corr,
                    &t.audit_checksum,
                    job.degraded_fallback,
                    serde_json::json!({
                        "schema_version": SCHEMA_VERSION_V2,
                        "sequence": t.sequence,
                        "from_status": t.from_status,
                        "status": t.to_status,
                        "reason": t.reason,
                        "tool_name": job.tool_name,
                        "tool_version": job.tool_version,
                        "approval_state": job.approval_state,
                        "params_blake3": job.params_blake3,
                    }),
                )
            })
            .collect();
        Ok(events)
    }
}

fn derive_status(approval_state: &str, degraded_fallback: bool) -> String {
    match approval_state {
        "pending_approval" => {
            if degraded_fallback {
                "degraded_pending_approval".to_string()
            } else {
                "pending_approval".to_string()
            }
        }
        "rejected" => "rejected".to_string(),
        _ => {
            if degraded_fallback {
                "degraded_completed".to_string()
            } else {
                "completed".to_string()
            }
        }
    }
}

fn validate_hitl_transition(current: &str, next: &str) -> Result<(), KernelError> {
    if current == next {
        return Ok(());
    }
    match (current, next) {
        ("pending_approval", "approved" | "rejected") => Ok(()),
        ("approved" | "auto_approved", "rejected") => Ok(()),
        ("rejected", _) => Err(KernelError::Validation(format!(
            "invalid HITL state transition from 'rejected' to '{next}'"
        ))),
        _ => Err(KernelError::Validation(format!(
            "invalid HITL state transition from '{current}' to '{next}'"
        ))),
    }
}
