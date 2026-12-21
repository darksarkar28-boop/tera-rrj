//! Thin adapter and comprehensive unit test suite for `R34-F20` Stripe/Usage Metering & Self-Serve Billing.

use crate::stripe_usage_metering_self_serve_billing_schema::{
    BillingEntitlementRequest, BillingEntitlementResponse, BillingEntitlementUpdateRequest,
    ENTITY_TABLE,
};
use crate::stripe_usage_metering_self_serve_billing_service::BillingEntitlementService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository,
};

pub struct BillingAdapter {
    pub service: BillingEntitlementService,
}

impl BillingAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let repo = Arc::new(WalEntityRepository::open(
            data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal")),
        )?);
        Ok(Self {
            service: BillingEntitlementService::new(repo, resilience, otel),
        })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: BillingEntitlementRequest,
    ) -> Result<(BillingEntitlementResponse, bool), KernelError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<BillingEntitlementResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<BillingEntitlementResponse> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: BillingEntitlementUpdateRequest,
    ) -> Result<BillingEntitlementResponse, KernelError> {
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
    use crate::stripe_usage_metering_self_serve_billing_schema::BillingPlanTier;
    use crate::stripe_usage_metering_self_serve_billing_service::compute_windowed_overage_cents;
    use tempfile::TempDir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, WalUsageLedger};

    fn setup_adapter(
        rate_capacity: f64,
    ) -> (
        TempDir,
        BillingAdapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = TempDir::new().unwrap();
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(128));
        let adapter = BillingAdapter::open(dir.path(), resilience.clone(), otel.clone()).unwrap();
        (dir, adapter, ledger, resilience, otel)
    }

    fn sample_req() -> BillingEntitlementRequest {
        BillingEntitlementRequest {
            id: None,
            stripe_customer_ref: "cus_ProdTenant01".into(),
            plan_tier: BillingPlanTier::Pro,
            period_start_ms: 1_700_000_000_000,
            period_end_ms: 1_702_592_000_000,
            metered_units: 52_500,
            hard_cap_units: Some(100_000),
            allow_overage: true,
            cached_entitlement_sla_ms: 8,
            dag: None,
            correlation_id: None,
        }
    }

    #[test]
    fn computes_windowed_overage_and_persists_entitlement() {
        let (_dir, adapter, _ledger, _res, otel) = setup_adapter(20.0);
        let (over_units, over_cents) =
            compute_windowed_overage_cents(BillingPlanTier::Pro, 52_500, true);
        assert_eq!(over_units, 2_500);
        assert_eq!(over_cents, 1_200);

        let (resp, replayed) = adapter.create("tenant-a", "idem-1", sample_req()).unwrap();
        assert!(!replayed);
        assert!(resp.entitlement_active);
        assert_eq!(resp.usage_window.overage_cents, 1_200);
        assert!(!resp.authoritative);
        assert_eq!(resp.entitlement_digest_blake3.len(), 64);
        assert!(!otel.snapshot().is_empty());
    }

    #[test]
    fn rejects_invalid_stripe_ref_sla_free_overage_and_inverted_window() {
        let (_dir, adapter, _, _, _) = setup_adapter(20.0);
        let mut bad_ref = sample_req();
        bad_ref.stripe_customer_ref = "invalid_ref".into();
        assert!(matches!(
            adapter.create("tenant-a", "k1", bad_ref),
            Err(KernelError::Validation(_))
        ));

        let mut bad_free = sample_req();
        bad_free.plan_tier = BillingPlanTier::Free;
        bad_free.allow_overage = true;
        assert!(matches!(
            adapter.create("tenant-a", "k2", bad_free),
            Err(KernelError::Validation(_))
        ));

        let mut bad_sla = sample_req();
        bad_sla.cached_entitlement_sla_ms = 25;
        assert!(matches!(
            adapter.create("tenant-a", "k3", bad_sla),
            Err(KernelError::Validation(_))
        ));

        let mut bad_win = sample_req();
        bad_win.period_end_ms = bad_win.period_start_ms;
        assert!(matches!(
            adapter.create("tenant-a", "k4", bad_win),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_cyclic_dag_with_400() {
        let (_dir, adapter, _, _, _) = setup_adapter(20.0);
        let mut req = sample_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "step".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "step".into(),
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
            adapter.create("tenant-a", "k-dag", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn enforces_idempotency_replay_and_409_payload_mismatch() {
        let (_dir, adapter, _, _, _) = setup_adapter(20.0);
        let (first, r1) = adapter.create("tenant-a", "idem-x", sample_req()).unwrap();
        assert!(!r1);
        let (second, r2) = adapter.create("tenant-a", "idem-x", sample_req()).unwrap();
        assert!(r2);
        assert_eq!(first.id, second.id);

        let mut diff = sample_req();
        diff.metered_units = 60_000;
        assert!(matches!(
            adapter.create("tenant-a", "idem-x", diff),
            Err(e) if e.status_code() == 409
        ));
    }

    #[test]
    fn enforces_optimistic_lock_409_and_valid_metered_increment() {
        let (_dir, adapter, _, _, _) = setup_adapter(20.0);
        let (created, _) = adapter.create("tenant-a", "idem-u", sample_req()).unwrap();
        let stale = BillingEntitlementUpdateRequest {
            expected_version: 99,
            plan_tier: None,
            additional_metered_units: 1_000,
            allow_overage: None,
        };
        assert!(matches!(
            adapter.update("tenant-a", &created.id, stale),
            Err(e) if e.status_code() == 409
        ));

        let valid = BillingEntitlementUpdateRequest {
            expected_version: 1,
            plan_tier: Some(BillingPlanTier::Team),
            additional_metered_units: 2_500,
            allow_overage: Some(true),
        };
        let updated = adapter.update("tenant-a", &created.id, valid).unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.plan_tier, BillingPlanTier::Team);
        assert_eq!(updated.usage_window.metered_units, 55_000);
        assert_eq!(updated.usage_window.overage_cents, 0);
    }

    #[test]
    fn degraded_cached_entitlement_and_per_tenant_rate_limit_429() {
        let (_dir, adapter, _, resilience, _) = setup_adapter(1.0);
        resilience.set_tenant_degraded("tenant-deg", true);
        let (resp, _) = adapter.create("tenant-deg", "k-deg", sample_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "cached_degraded_entitlement");

        assert!(matches!(
            adapter.create("tenant-deg", "k-deg-2", sample_req()),
            Err(KernelError::RateLimited(_))
        ));
        assert!(adapter.create("tenant-ok", "k-ok", sample_req()).is_ok());
    }

    #[test]
    fn preview_lifecycle_never_writes_shared_usage() {
        let (_dir, adapter, ledger, _, _) = setup_adapter(20.0);
        ledger
            .record_usage("tenant-a", "smoke", "real-job", 2)
            .unwrap();
        let (created, _) = adapter.create("tenant-a", "k-del", sample_req()).unwrap();
        assert_eq!(ledger.tenant_total_units("tenant-a"), 2);

        adapter.soft_delete("tenant-a", &created.id).unwrap();
        assert!(matches!(
            adapter.get("tenant-a", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("tenant-a"), 2);
    }

    #[test]
    fn builds_cloudevents_1_0_sse_stream() {
        let (_dir, adapter, _, _, _) = setup_adapter(20.0);
        let (created, _) = adapter.create("tenant-a", "k-sse", sample_req()).unwrap();
        let events = adapter.build_sse_events("tenant-a", &created.id).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].specversion, "1.0");
        assert_eq!(events[0].event_type, crate::EVENT_TYPE);
    }
}
