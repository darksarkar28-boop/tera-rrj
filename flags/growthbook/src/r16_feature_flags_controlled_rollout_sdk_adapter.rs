//! Thin adapter and comprehensive unit test suite for `R34-F25` Feature Flags & Controlled Rollout SDK.

use crate::r16_feature_flags_controlled_rollout_sdk_schema::{
    ENTITY_TABLE, FeatureFlagRequest, FeatureFlagResponse, FeatureFlagUpdateRequest,
};
use crate::r16_feature_flags_controlled_rollout_sdk_service::FeatureFlagsService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct FeatureFlagsAdapter {
    pub service: FeatureFlagsService,
}

impl FeatureFlagsAdapter {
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
            service: FeatureFlagsService::new(repo, ledger, resilience, otel),
        })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: FeatureFlagRequest,
    ) -> Result<(FeatureFlagResponse, bool), KernelError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<FeatureFlagResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<FeatureFlagResponse> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: FeatureFlagUpdateRequest,
    ) -> Result<FeatureFlagResponse, KernelError> {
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
    use crate::r16_feature_flags_controlled_rollout_sdk_service::{
        compute_sticky_bucket_bps, evaluate_rollout,
    };
    use tempfile::TempDir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec};

    fn setup_adapter(
        rate_capacity: f64,
    ) -> (
        TempDir,
        FeatureFlagsAdapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = TempDir::new().unwrap();
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(128));
        let adapter =
            FeatureFlagsAdapter::open(dir.path(), ledger.clone(), resilience.clone(), otel.clone())
                .unwrap();
        (dir, adapter, ledger, resilience, otel)
    }

    fn sample_req() -> FeatureFlagRequest {
        FeatureFlagRequest {
            id: None,
            flag_key: "ocr_v3_fastpath".into(),
            subject_id: "user-42".into(),
            rollout_bps: 5_000,
            kill_switch: false,
            allowlist: vec!["user-vip".into()],
            salt: "prod-salt-2026".into(),
            eval_latency_us: 450,
            correlation_id: Some("corr-f25-1".into()),
            dag: None,
        }
    }

    #[test]
    fn sticky_bucketing_is_deterministic_and_bounded() {
        let b1 = compute_sticky_bucket_bps("salt-1", "flag-a", "t1", "u1");
        let b2 = compute_sticky_bucket_bps("salt-1", "flag-a", "t1", "u1");
        assert_eq!(b1, b2);
        assert!(b1 < 10_000);
        let (variant_kill, en_kill) = evaluate_rollout(10, 10_000, true, true);
        assert_eq!(variant_kill, "kill_switch_off");
        assert!(!en_kill);
        let (variant_allow, en_allow) = evaluate_rollout(9_999, 100, false, true);
        assert_eq!(variant_allow, "allowlist_on");
        assert!(en_allow);
    }

    #[test]
    fn create_idempotent_replay_and_conflict() {
        let (_dir, adapter, ledger, _res, _otel) = setup_adapter(10.0);
        let (created, replayed) = adapter.create("tenant-a", "idem-1", sample_req()).unwrap();
        assert!(!replayed);
        assert!(created.sla_met);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let (again, replayed2) = adapter.create("tenant-a", "idem-1", sample_req()).unwrap();
        assert!(replayed2);
        assert_eq!(again.id, created.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let mut modified = sample_req();
        modified.rollout_bps = 9_000;
        let err = adapter.create("tenant-a", "idem-1", modified).unwrap_err();
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn tenant_isolation_blocks_cross_tenant_read() {
        let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
        let (created, _) = adapter
            .create("tenant-a", "idem-iso", sample_req())
            .unwrap();
        assert!(adapter.get("tenant-b", &created.id).is_err());
        assert!(adapter.list("tenant-b").is_empty());
    }

    #[test]
    fn optimistic_locking_and_kill_switch_update() {
        let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
        let (created, _) = adapter
            .create("tenant-a", "idem-opt", sample_req())
            .unwrap();

        let conflict = adapter
            .update(
                "tenant-a",
                &created.id,
                FeatureFlagUpdateRequest {
                    expected_version: 99,
                    rollout_bps: Some(10_000),
                    kill_switch: None,
                    allowlist: None,
                    eval_latency_us: None,
                    correlation_id: None,
                },
            )
            .unwrap_err();
        assert!(matches!(conflict, KernelError::VersionConflict { .. }));

        let updated = adapter
            .update(
                "tenant-a",
                &created.id,
                FeatureFlagUpdateRequest {
                    expected_version: 1,
                    rollout_bps: Some(10_000),
                    kill_switch: Some(true),
                    allowlist: None,
                    eval_latency_us: Some(300),
                    correlation_id: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.variant, "kill_switch_off");
        assert!(!updated.enabled);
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
    fn per_tenant_degraded_mode_and_rate_limit() {
        let (_dir, adapter, _ledger, res, _otel) = setup_adapter(1.0);
        res.set_tenant_degraded("tenant-a", true);
        let (resp, _) = adapter
            .create("tenant-a", "idem-deg", sample_req())
            .unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.variant, "degraded_safe_control");
        assert!(!resp.enabled);

        let err = adapter
            .create("tenant-a", "idem-deg-2", sample_req())
            .unwrap_err();
        assert!(matches!(err, KernelError::RateLimited(_)));
    }

    #[test]
    fn rejects_invalid_rollout_and_cyclic_dag() {
        let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
        let mut bad = sample_req();
        bad.rollout_bps = 10_001;
        assert!(matches!(
            adapter.create("tenant-a", "idem-bad", bad).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut cyc = sample_req();
        cyc.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "s1".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "s2".into(),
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

        let reopened = FeatureFlagsAdapter::open(dir.path(), ledger, res, otel).unwrap();
        let loaded = reopened.get("tenant-a", &created.id).unwrap();
        assert_eq!(loaded.id, created.id);
        assert_eq!(loaded.bucket_bps, created.bucket_bps);
    }
}
