//! WAL-backed adapter and unit/negative test suite for Feature `R34-F16`
//! (Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs).

use crate::frozen_v1_0_openapi_grpc_typed_client_sdks_schema::{
    ENTITY_TABLE, SdkV1Request, SdkV1Response, SdkV1UpdateRequest,
};
use crate::frozen_v1_0_openapi_grpc_typed_client_sdks_service::{SdkV1Error, SdkV1Service};
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, OtelRingBuffer, TenantResilienceController,
    WalEntityRepository, WalUsageLedger,
};

/// Durable adapter wrapping [`SdkV1Service`] over `tera_rrj_api_key_grants_f16.wal`.
pub struct SdkV1Adapter {
    pub service: SdkV1Service,
}

impl SdkV1Adapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, SdkV1Error> {
        let repo = Arc::new(WalEntityRepository::open(
            data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal")),
        )?);
        Ok(Self {
            service: SdkV1Service::new(repo, ledger, resilience, otel),
        })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: SdkV1Request,
    ) -> Result<(SdkV1Response, bool), SdkV1Error> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<SdkV1Response, SdkV1Error> {
        self.service.get(tenant_id, id)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<SdkV1Response> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: SdkV1UpdateRequest,
    ) -> Result<SdkV1Response, SdkV1Error> {
        self.service.update(tenant_id, id, req)
    }

    pub fn soft_delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, SdkV1Error> {
        self.service.soft_delete(tenant_id, id)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, SdkV1Error> {
        self.service.delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, SdkV1Error> {
        self.service.build_sse_events(tenant_id, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frozen_v1_0_openapi_grpc_typed_client_sdks_schema::{
        EVENT_TYPE, FROZEN_API_VERSION, compute_contract_fingerprint,
        compute_schema_freeze_checksum,
    };
    use std::time::Instant;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY, verify_audit_chain};

    fn make_adapter(
        rate_cap: f64,
    ) -> (
        tempfile::TempDir,
        SdkV1Adapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = tempdir().expect("tempdir");
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage.wal"), 100).expect("ledger"));
        let resilience = Arc::new(TenantResilienceController::new(rate_cap, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter = SdkV1Adapter::open(
            dir.path(),
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        )
        .expect("adapter");
        (dir, adapter, ledger, resilience, otel)
    }

    fn sample_request(id: Option<&str>) -> SdkV1Request {
        SdkV1Request {
            id: id.map(String::from),
            contract_name: "payments-gateway".into(),
            api_version: FROZEN_API_VERSION.into(),
            target_languages: vec!["typescript".into(), "rust".into(), "python".into()],
            openapi_paths: vec!["/v1/payments".into(), "/v1/refunds".into()],
            grpc_methods: vec!["tera.rrj.v1.Payments/Authorize".into()],
            grant_scopes: vec!["payments:read".into(), "payments:write".into()],
            sla_auth_budget_ms: 12,
            dag: vec![],
            dag_edges: vec![],
            correlation_id: Some("corr-f16-001".into()),
        }
    }

    #[test]
    fn valid_frozen_v1_contract_and_deterministic_blake3_fingerprint() {
        let (_dir, adapter, _, _, _) = make_adapter(50.0);
        let req = sample_request(Some("grant-v1-001"));
        let (created, replay) = adapter
            .create("tenant-alpha", "idem-001", req.clone())
            .expect("create");
        assert!(!replay);
        assert_eq!(created.api_version, "v1.0");
        assert_eq!(created.status, "FROZEN_ACTIVE");
        assert_eq!(created.contract_fingerprint.len(), 64);
        assert_eq!(created.schema_freeze_checksum.len(), 64);
        assert_eq!(created.generated_sdks.len(), 3);

        // Order-independent deterministic BLAKE3 fingerprint verification
        let expected_fp = compute_contract_fingerprint(
            "payments-gateway",
            "v1.0",
            &["python".into(), "typescript".into(), "rust".into()],
            &["/v1/refunds".into(), "/v1/payments".into()],
            &["tera.rrj.v1.Payments/Authorize".into()],
            &["payments:write".into(), "payments:read".into()],
            12,
        );
        assert_eq!(created.contract_fingerprint, expected_fp);

        let expected_freeze = compute_schema_freeze_checksum(
            "v1.0",
            &["/v1/refunds".into(), "/v1/payments".into()],
            &["tera.rrj.v1.Payments/Authorize".into()],
        );
        assert_eq!(created.schema_freeze_checksum, expected_freeze);

        // Tenant isolation on get and list
        assert_eq!(adapter.list("tenant-alpha").len(), 1);
        assert!(adapter.list("tenant-beta").is_empty());
        assert_eq!(
            adapter
                .get("tenant-beta", "grant-v1-001")
                .unwrap_err()
                .status_code(),
            404
        );
    }

    #[test]
    fn rejects_non_v1_version_unknown_language_and_wildcard_or_root_scopes_with_400() {
        let (_dir, adapter, _, _, _) = make_adapter(50.0);

        let mut bad_ver = sample_request(None);
        bad_ver.api_version = "v2.0".into();
        assert_eq!(
            adapter
                .create("tenant-alpha", "bad-ver", bad_ver)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_lang = sample_request(None);
        bad_lang.target_languages = vec!["rust".into(), "cobol".into()];
        assert_eq!(
            adapter
                .create("tenant-alpha", "bad-lang", bad_lang)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut wildcard_scope = sample_request(None);
        wildcard_scope.grant_scopes = vec!["payments:*".into()];
        assert_eq!(
            adapter
                .create("tenant-alpha", "bad-wild", wildcard_scope)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut root_scope = sample_request(None);
        root_scope.grant_scopes = vec!["root".into()];
        assert_eq!(
            adapter
                .create("tenant-alpha", "bad-root", root_scope)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut admin_all_scope = sample_request(None);
        admin_all_scope.grant_scopes = vec!["admin:all".into()];
        assert_eq!(
            adapter
                .create("tenant-alpha", "bad-admin", admin_all_scope)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut zero_sla = sample_request(None);
        zero_sla.sla_auth_budget_ms = 0;
        assert_eq!(
            adapter
                .create("tenant-alpha", "bad-sla", zero_sla)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn rejects_cyclic_dag_with_400_and_compiles_valid_dag() {
        let (_dir, adapter, _, _, _) = make_adapter(50.0);

        let mut cyclic = sample_request(None);
        cyclic.dag = vec![
            DagNode {
                id: "freeze".into(),
                stage: "schema".into(),
            },
            DagNode {
                id: "codegen".into(),
                stage: "sdk".into(),
            },
        ];
        cyclic.dag_edges = vec![
            DagEdge {
                from: "freeze".into(),
                to: "codegen".into(),
            },
            DagEdge {
                from: "codegen".into(),
                to: "freeze".into(),
            },
        ];
        assert_eq!(
            adapter
                .create("tenant-alpha", "cyc-1", cyclic)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut valid_dag = sample_request(Some("dag-ok-1"));
        valid_dag.dag = vec![
            DagNode {
                id: "b_codegen".into(),
                stage: "sdk".into(),
            },
            DagNode {
                id: "a_freeze".into(),
                stage: "schema".into(),
            },
        ];
        valid_dag.dag_edges = vec![DagEdge {
            from: "a_freeze".into(),
            to: "b_codegen".into(),
        }];
        let (created, _) = adapter
            .create("tenant-alpha", "dag-ok", valid_dag)
            .expect("valid dag");
        assert_eq!(created.execution_plan, vec!["a_freeze", "b_codegen"]);
    }

    #[test]
    fn idempotency_replay_returns_same_record_and_payload_mismatch_returns_409() {
        let (_dir, adapter, ledger, _, _) = make_adapter(50.0);
        let req = sample_request(Some("idem-grant-1"));

        let (first, replay1) = adapter
            .create("tenant-alpha", "idem-key-1", req.clone())
            .expect("first create");
        assert!(!replay1);
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);

        let (second, replay2) = adapter
            .create("tenant-alpha", "idem-key-1", req.clone())
            .expect("replay create");
        assert!(replay2);
        assert_eq!(first.id, second.id);
        assert_eq!(first.contract_fingerprint, second.contract_fingerprint);
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);

        let mut mutated = req;
        mutated.sla_auth_budget_ms = 25;
        assert_eq!(
            adapter
                .create("tenant-alpha", "idem-key-1", mutated)
                .unwrap_err()
                .status_code(),
            409
        );
    }

    #[test]
    fn optimistic_lock_mismatch_returns_409_and_valid_update_increments_version() {
        let (_dir, adapter, _, _, _) = make_adapter(50.0);
        let req = sample_request(Some("opt-grant-1"));
        adapter
            .create("tenant-alpha", "opt-idem-1", req)
            .expect("create");

        // Stale expected_version -> 409
        assert_eq!(
            adapter
                .update(
                    "tenant-alpha",
                    "opt-grant-1",
                    SdkV1UpdateRequest {
                        expected_version: 99,
                        target_languages: None,
                        grant_scopes: None,
                        deprecate_grant: Some(true),
                    }
                )
                .unwrap_err()
                .status_code(),
            409
        );

        // Invalid scope on update -> 400
        assert_eq!(
            adapter
                .update(
                    "tenant-alpha",
                    "opt-grant-1",
                    SdkV1UpdateRequest {
                        expected_version: 1,
                        target_languages: None,
                        grant_scopes: Some(vec!["*".into()]),
                        deprecate_grant: None,
                    }
                )
                .unwrap_err()
                .status_code(),
            400
        );

        // Valid update -> version 2 & DEPRECATED
        let updated = adapter
            .update(
                "tenant-alpha",
                "opt-grant-1",
                SdkV1UpdateRequest {
                    expected_version: 1,
                    target_languages: Some(vec!["go".into(), "java".into()]),
                    grant_scopes: Some(vec!["payments:read".into()]),
                    deprecate_grant: Some(true),
                },
            )
            .expect("valid update");
        assert_eq!(updated.version, 2);
        assert!(updated.deprecated);
        assert_eq!(updated.status, "DEPRECATED");
        assert_eq!(updated.target_languages, vec!["go", "java"]);
        assert_eq!(updated.grant_scopes, vec!["payments:read"]);
    }

    #[test]
    fn per_tenant_degraded_fallback_generates_cached_manifest_under_15ms() {
        let (_dir, adapter, _, resilience, _) = make_adapter(50.0);
        resilience.set_tenant_degraded("tenant-degraded", true);

        let start = Instant::now();
        let (degraded_resp, _) = adapter
            .create(
                "tenant-degraded",
                "deg-1",
                sample_request(Some("deg-grant")),
            )
            .expect("degraded create");
        let elapsed_ms = start.elapsed().as_millis();

        assert!(degraded_resp.degraded_fallback);
        assert_eq!(degraded_resp.status, "DEGRADED_CACHED_MANIFEST");
        assert!(
            degraded_resp
                .cached_manifest
                .contains("degraded_cached_v1_0_manifest")
        );
        assert!(
            elapsed_ms < 15,
            "degraded cached manifest generation took {elapsed_ms}ms (>= 15ms)"
        );

        // Other tenants remain healthy
        let (healthy_resp, _) = adapter
            .create(
                "tenant-healthy",
                "hlth-1",
                sample_request(Some("hlth-grant")),
            )
            .expect("healthy create");
        assert!(!healthy_resp.degraded_fallback);
        assert_eq!(healthy_resp.status, "FROZEN_ACTIVE");
    }

    #[test]
    fn per_tenant_token_bucket_rate_limit_returns_429() {
        let (_dir, adapter, _, _, _) = make_adapter(1.0);
        adapter
            .create("tenant-alpha", "rl-1", sample_request(Some("rl-grant-1")))
            .expect("first request within capacity");

        assert_eq!(
            adapter
                .create("tenant-alpha", "rl-2", sample_request(Some("rl-grant-2")))
                .unwrap_err()
                .status_code(),
            429
        );

        // Separate tenant has its own token bucket
        assert!(
            adapter
                .create("tenant-beta", "rl-3", sample_request(Some("rl-grant-3")))
                .is_ok()
        );
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_keeps_usage_ledger_immutable() {
        let (_dir, adapter, ledger, _, _) = make_adapter(50.0);
        let req = sample_request(Some("del-grant-1"));
        adapter
            .create("tenant-alpha", "del-idem-1", req.clone())
            .expect("create");
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);

        let deleted = adapter
            .soft_delete("tenant-alpha", "del-grant-1")
            .expect("soft delete");
        assert_eq!(deleted.status, "deleted");
        assert!(deleted.deleted_at_ms.is_some());

        // Usage ledger is immutable on DELETE
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);
        assert_eq!(
            adapter
                .get("tenant-alpha", "del-grant-1")
                .unwrap_err()
                .status_code(),
            404
        );
        assert!(adapter.list("tenant-alpha").is_empty());

        // Resurrection with same idempotency key or same ID is rejected
        let res_err = adapter
            .create("tenant-alpha", "del-idem-2", req)
            .unwrap_err();
        assert_eq!(res_err.status_code(), 409);
    }

    #[test]
    fn cloudevents_sse_and_otel_audit_chain_integrity() {
        let (_dir, adapter, _, _, otel) = make_adapter(50.0);
        let (created, _) = adapter
            .create(
                "tenant-alpha",
                "sse-idem-1",
                sample_request(Some("sse-grant-1")),
            )
            .expect("create");

        assert!(verify_audit_chain(&created.transitions));

        let events = adapter
            .build_sse_events("tenant-alpha", "sse-grant-1")
            .expect("sse events");
        assert_eq!(events.len(), 2);
        for evt in &events {
            assert_eq!(evt.specversion, "1.0");
            assert_eq!(evt.event_type, EVENT_TYPE);
            assert_eq!(evt.tenant_id, "tenant-alpha");
            assert_eq!(evt.subject, "sse-grant-1");
            assert_eq!(evt.audit_checksum, created.audit_checksum);
        }

        let telemetry = otel.snapshot();
        assert_eq!(telemetry.len(), 1);
        assert_eq!(telemetry[0].feature_id, "R34-F16");
        assert_eq!(telemetry[0].action, "create");
        assert_eq!(telemetry[0].correlation_id, "corr-f16-001");
    }
}
