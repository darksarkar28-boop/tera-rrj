//! Bounded ReAct/plan-execute state graph and WAL CRUD service for `R34-F35`.

use crate::self_optimizing_autonomous_domain_agent_v2_schema::{
    AutonomousAgentRequest, AutonomousAgentResponse, AutonomousAgentUpdateRequest, EVENT_TYPE,
    FEATURE_ID, MAX_AGENT_STEPS, ROUTE_SHORT, STEP_SLA_MS, validate_request,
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

/// Computes deterministic reward delta and whether the trajectory self-improved.
#[must_use]
pub fn compute_reward_optimization(baseline: f64, observed: f64) -> (f64, bool) {
    let delta = ((observed - baseline) * 10_000.0).round() / 10_000.0;
    (delta, delta > 0.0)
}

pub struct AutonomousAgentV2Service {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl AutonomousAgentV2Service {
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
        req: AutonomousAgentRequest,
    ) -> Result<(AutonomousAgentResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "plan_decompose_bounded".into(),
                "react_tool_execute".into(),
                "reward_self_optimize_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f35-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let effective_steps = if degraded {
            req.max_steps.min(2)
        } else {
            req.max_steps
        };
        let (reward_delta, self_improved) =
            compute_reward_optimization(req.baseline_reward, req.observed_reward);
        let sla_met = req.step_latency_ms <= STEP_SLA_MS;
        let status = if degraded {
            "degraded_bounded_plan".to_string()
        } else {
            "optimized".to_string()
        };

        let trajectory_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{}:{:.4}",
                tenant_id, req.domain, req.objective, effective_steps, reward_delta
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("PLANNED", "EXECUTED", "bounded_react_graph");
        chain.push("EXECUTED", &status, "trajectory_verified");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = AutonomousAgentResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            objective: req.objective,
            domain: req.domain,
            max_steps: req.max_steps,
            effective_steps,
            token_budget: req.token_budget,
            baseline_reward: req.baseline_reward,
            observed_reward: req.observed_reward,
            reward_delta,
            self_improved,
            step_latency_ms: req.step_latency_ms,
            sla_met,
            allowed_tools: req.allowed_tools,
            trajectory_blake3,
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

        let mut out: AutonomousAgentResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<AutonomousAgentResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("agent run {id} not found")))?;
        let mut out: AutonomousAgentResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<AutonomousAgentResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: AutonomousAgentResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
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
        req: AutonomousAgentUpdateRequest,
    ) -> Result<AutonomousAgentResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(steps) = req.max_steps {
            if steps == 0 || steps > MAX_AGENT_STEPS {
                return Err(KernelError::Validation(format!(
                    "max_steps must be within 1..={MAX_AGENT_STEPS}"
                )));
            }
            current.max_steps = steps;
        }
        if let Some(obs) = req.observed_reward {
            if !obs.is_finite() || !(0.0..=1.0).contains(&obs) {
                return Err(KernelError::Validation(
                    "observed_reward must be within 0.0..=1.0".into(),
                ));
            }
            current.observed_reward = obs;
        }
        if let Some(lat) = req.step_latency_ms {
            current.step_latency_ms = lat;
            current.sla_met = lat <= STEP_SLA_MS;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.effective_steps = if degraded {
            current.max_steps.min(2)
        } else {
            current.max_steps
        };
        let (delta, improved) =
            compute_reward_optimization(current.baseline_reward, current.observed_reward);
        current.reward_delta = delta;
        current.self_improved = improved;
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_bounded_plan".to_string()
        } else {
            "optimized".to_string()
        };

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("OPTIMIZED", &current.status, "trajectory_updated");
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
                    "stage": "planned",
                    "effective_steps": item.effective_steps,
                    "trajectory_blake3": item.trajectory_blake3,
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
                    "stage": "optimized",
                    "reward_delta": item.reward_delta,
                    "self_improved": item.self_improved,
                }),
            ),
        ])
    }
}
