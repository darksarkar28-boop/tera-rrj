//! Thin adapter and unit test suite for `R34-F35` Autonomous Domain Agent v2.

use crate::self_optimizing_autonomous_domain_agent_v2_schema::{
    AutonomousAgentRequest, AutonomousAgentResponse, AutonomousAgentUpdateRequest, ENTITY_TABLE,
};
use crate::self_optimizing_autonomous_domain_agent_v2_service::AutonomousAgentV2Service;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct AutonomousAgentV2Adapter {
    pub service: AutonomousAgentV2Service,
}

impl AutonomousAgentV2Adapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let repo = Arc::new(WalEntityRepository::open(
            data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal")),
        )?);
        Ok(Self {
            service: AutonomousAgentV2Service::new(repo, ledger, resilience, otel),
        })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: AutonomousAgentRequest,
    ) -> Result<(AutonomousAgentResponse, bool), KernelError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<AutonomousAgentResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<AutonomousAgentResponse> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: AutonomousAgentUpdateRequest,
    ) -> Result<AutonomousAgentResponse, KernelError> {
        self.service.update(tenant_id, id, req)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        self.service.soft_delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        self.service.build_sse_events(tenant_id, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::self_optimizing_autonomous_domain_agent_v2_service::compute_reward_optimization;
    use tempfile::TempDir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec};

    fn setup_adapter(
        rate_capacity: f64,
    ) -> (
        TempDir,
        AutonomousAgentV2Adapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = TempDir::new().unwrap();
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(128));
        let adapter = AutonomousAgentV2Adapter::open(
            dir.path(),
            ledger.clone(),
            resilience.clone(),
            otel.clone(),
        )
        .unwrap();
        (dir, adapter, ledger, resilience, otel)
    }

    fn sample_req() -> AutonomousAgentRequest {
        AutonomousAgentRequest {
            id: None,
            objective: "Optimize invoice OCR extraction accuracy".into(),
            domain: "finance-ocr".into(),
            max_steps: 6,
            token_budget: 24_000,
            baseline_reward: 0.78,
            observed_reward: 0.91,
            step_latency_ms: 420,
            allowed_tools: vec!["ocr:parse".into(), "schema:verify".into()],
            correlation_id: Some("corr-f35-1".into()),
            dag: None,
        }
    }

    #[test]
    fn reward_optimization_computes_positive_and_negative_deltas() {
        let (d1, imp1) = compute_reward_optimization(0.75, 0.90);
        assert!((d1 - 0.15).abs() < 1e-6);
        assert!(imp1);
        let (d2, imp2) = compute_reward_optimization(0.85, 0.80);
        assert!((d2 + 0.05).abs() < 1e-6);
        assert!(!imp2);
    }

    #[test]
    fn create_idempotent_replay_and_conflict() {
        let (_dir, adapter, ledger, _res, _otel) = setup_adapter(10.0);
        let (created, replayed) = adapter.create("tenant-a", "idem-1", sample_req()).unwrap();
        assert!(!replayed);
        assert!(created.self_improved);
        assert!(created.sla_met);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let (again, replayed2) = adapter.create("tenant-a", "idem-1", sample_req()).unwrap();
        assert!(replayed2);
        assert_eq!(again.id, created.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let mut modified = sample_req();
        modified.max_steps = 10;
        let err = adapter.create("tenant-a", "idem-1", modified).unwrap_err();
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn rejects_unbounded_steps_and_privileged_tools() {
        let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
        let mut bad_steps = sample_req();
        bad_steps.max_steps = 99;
        assert!(matches!(
            adapter.create("tenant-a", "idem-s", bad_steps).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut bad_tool = sample_req();
        bad_tool.allowed_tools = vec!["exec:shell".into()];
        assert!(matches!(
            adapter.create("tenant-a", "idem-t", bad_tool).unwrap_err(),
            KernelError::Validation(_)
        ));
    }

    #[test]
    fn tenant_isolation_and_optimistic_locking() {
        let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
        let (created, _) = adapter
            .create("tenant-a", "idem-iso", sample_req())
            .unwrap();
        assert!(adapter.get("tenant-b", &created.id).is_err());

        let conflict = adapter
            .update(
                "tenant-a",
                &created.id,
                AutonomousAgentUpdateRequest {
                    expected_version: 99,
                    max_steps: Some(8),
                    observed_reward: None,
                    step_latency_ms: None,
                    correlation_id: None,
                },
            )
            .unwrap_err();
        assert!(matches!(conflict, KernelError::VersionConflict { .. }));

        let updated = adapter
            .update(
                "tenant-a",
                &created.id,
                AutonomousAgentUpdateRequest {
                    expected_version: 1,
                    max_steps: Some(8),
                    observed_reward: Some(0.95),
                    step_latency_ms: Some(380),
                    correlation_id: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert!(updated.self_improved);
    }

    #[test]
    fn soft_delete_does_not_resurrect() {
        let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
        let (created, _) = adapter
            .create("tenant-a", "idem-del", sample_req())
            .unwrap();
        adapter.soft_delete("tenant-a", &created.id).unwrap();
        assert!(adapter.get("tenant-a", &created.id).is_err());
        assert!(adapter.list("tenant-a").is_empty());
    }

    #[test]
    fn per_tenant_degraded_mode_caps_steps_and_rate_limits() {
        let (_dir, adapter, _ledger, res, _otel) = setup_adapter(1.0);
        res.set_tenant_degraded("tenant-a", true);
        let (resp, _) = adapter
            .create("tenant-a", "idem-deg", sample_req())
            .unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.effective_steps, 2);

        let err = adapter
            .create("tenant-a", "idem-deg-2", sample_req())
            .unwrap_err();
        assert!(matches!(err, KernelError::RateLimited(_)));
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
        let mut cyc = sample_req();
        cyc.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "plan".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "act".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "a".into(),
                    to: "b".into(),
                },
                DagEdge {
                    from: "b".into(),
                    to: "a".into(),
                },
            ],
        });
        assert!(matches!(
            adapter.create("tenant-a", "idem-cyc", cyc).unwrap_err(),
            KernelError::Validation(_)
        ));
    }

    #[test]
    fn wal_persistence_across_restart_and_sse_envelopes() {
        let (dir, adapter, ledger, res, otel) = setup_adapter(10.0);
        let (created, _) = adapter
            .create("tenant-a", "idem-wal", sample_req())
            .unwrap();
        let events = adapter.build_sse_events("tenant-a", &created.id).unwrap();
        assert_eq!(events.len(), 2);
        drop(adapter);

        let reopened = AutonomousAgentV2Adapter::open(dir.path(), ledger, res, otel).unwrap();
        let loaded = reopened.get("tenant-a", &created.id).unwrap();
        assert_eq!(loaded.id, created.id);
        assert_eq!(loaded.trajectory_blake3, created.trajectory_blake3);
    }
}
