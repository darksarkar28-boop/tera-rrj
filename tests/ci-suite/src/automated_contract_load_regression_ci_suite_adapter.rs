//! WAL-backed adapter and unit/negative test suite for Feature `R34-F15`.

use crate::automated_contract_load_regression_ci_suite_schema::{
    CiQualityRequest, CiQualityResponse, CiQualityUpdateRequest, ENTITY_TABLE,
};
use crate::automated_contract_load_regression_ci_suite_service::CiSuiteService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct CiSuiteAdapter {
    pub service: CiSuiteService,
}

impl CiSuiteAdapter {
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
            service: CiSuiteService::new(repo, ledger, resilience, otel),
        })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CiQualityRequest,
    ) -> Result<(CiQualityResponse, bool), KernelError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<CiQualityResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    pub fn list(&self, tenant_id: &str) -> Vec<CiQualityResponse> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: CiQualityUpdateRequest,
    ) -> Result<CiQualityResponse, KernelError> {
        self.service.update(tenant_id, id, req)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        self.service.delete(tenant_id, id)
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
    use crate::automated_contract_load_regression_ci_suite_schema::SchemaFieldSpec;
    use crate::automated_contract_load_regression_ci_suite_service::detect_schema_drift;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, OTEL_RING_CAPACITY};

    fn make_adapter(rate_cap: f64) -> (tempfile::TempDir, CiSuiteAdapter, Arc<WalUsageLedger>) {
        let dir = tempdir().unwrap();
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("usage.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(rate_cap, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter =
            CiSuiteAdapter::open(dir.path(), Arc::clone(&ledger), resilience, otel).unwrap();
        (dir, adapter, ledger)
    }

    #[test]
    fn detects_breaking_and_additive_schema_drift() {
        let base = vec![
            SchemaFieldSpec {
                name: "id".into(),
                field_type: "string".into(),
                required: true,
            },
            SchemaFieldSpec {
                name: "score".into(),
                field_type: "f32".into(),
                required: false,
            },
        ];
        let cand = vec![
            SchemaFieldSpec {
                name: "id".into(),
                field_type: "string".into(),
                required: true,
            },
            SchemaFieldSpec {
                name: "score".into(),
                field_type: "string".into(),
                required: true,
            },
            SchemaFieldSpec {
                name: "note".into(),
                field_type: "string".into(),
                required: false,
            },
        ];
        let findings = detect_schema_drift(&base, &cand);
        assert!(
            findings
                .iter()
                .any(|f| f.severity == "breaking" && f.field_name == "score")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.severity == "additive" && f.field_name == "note")
        );
    }

    #[test]
    fn full_crud_idempotency_optimistic_lock_and_immutable_ledger() {
        let (_dir, adapter, ledger) = make_adapter(50.0);
        let req = CiQualityRequest {
            id: Some("snap-1".into()),
            suite_name: "batch-3-contract".into(),
            baseline_fields: vec![SchemaFieldSpec {
                name: "id".into(),
                field_type: "string".into(),
                required: true,
            }],
            candidate_fields: vec![SchemaFieldSpec {
                name: "id".into(),
                field_type: "string".into(),
                required: true,
            }],
            p95_latency_ms: 42,
            sla_budget_ms: 120,
            idor_cases_tested: 10,
            idor_cases_passed: 10,
            dag: None,
            correlation_id: None,
        };
        let (created, r1) = adapter
            .create("tenant-alpha", "idem-ci-1", req.clone())
            .unwrap();
        assert!(!r1);
        assert!(created.gate_passed);

        let (_, r2) = adapter.create("tenant-alpha", "idem-ci-1", req).unwrap();
        assert!(r2);

        let upd = adapter
            .update(
                "tenant-alpha",
                "snap-1",
                CiQualityUpdateRequest {
                    expected_version: 1,
                    p95_latency_ms: Some(150),
                    candidate_fields: None,
                    status_note: Some("regression".into()),
                },
            )
            .unwrap();
        assert!(!upd.gate_passed);
        assert_eq!(upd.version, 2);

        assert_eq!(
            adapter
                .update(
                    "tenant-alpha",
                    "snap-1",
                    CiQualityUpdateRequest {
                        expected_version: 1,
                        p95_latency_ms: None,
                        candidate_fields: None,
                        status_note: None,
                    }
                )
                .unwrap_err()
                .status_code(),
            409
        );

        let events = adapter.build_sse_events("tenant-alpha", "snap-1").unwrap();
        assert!(!events.is_empty());

        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);
        adapter.delete("tenant-alpha", "snap-1").unwrap();
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);
        assert!(adapter.get("tenant-alpha", "snap-1").is_err());
    }

    #[test]
    fn rejects_invalid_inputs_cyclic_dag_and_enforces_rate_limit() {
        let (_dir, adapter, _) = make_adapter(1.0);
        let bad = CiQualityRequest {
            id: None,
            suite_name: "../escape".into(),
            baseline_fields: vec![],
            candidate_fields: vec![],
            p95_latency_ms: 10,
            sla_budget_ms: 50,
            idor_cases_tested: 5,
            idor_cases_passed: 5,
            dag: None,
            correlation_id: None,
        };
        assert_eq!(
            adapter
                .create("tenant-alpha", "bad-1", bad)
                .unwrap_err()
                .status_code(),
            400
        );

        let cyc = CiQualityRequest {
            id: None,
            suite_name: "cyc".into(),
            baseline_fields: vec![],
            candidate_fields: vec![],
            p95_latency_ms: 10,
            sla_budget_ms: 50,
            idor_cases_tested: 5,
            idor_cases_passed: 5,
            dag: Some(DagSpec {
                nodes: vec![
                    DagNode {
                        id: "a".into(),
                        stage: "s".into(),
                    },
                    DagNode {
                        id: "b".into(),
                        stage: "s".into(),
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
            }),
            correlation_id: None,
        };
        assert_eq!(
            adapter
                .create("tenant-beta", "cyc-1", cyc)
                .unwrap_err()
                .status_code(),
            400
        );

        let ok = CiQualityRequest {
            id: None,
            suite_name: "rl".into(),
            baseline_fields: vec![],
            candidate_fields: vec![],
            p95_latency_ms: 10,
            sla_budget_ms: 50,
            idor_cases_tested: 1,
            idor_cases_passed: 1,
            dag: None,
            correlation_id: None,
        };
        assert_eq!(
            adapter
                .create("tenant-alpha", "rl-1", ok)
                .unwrap_err()
                .status_code(),
            429
        );
    }
}
