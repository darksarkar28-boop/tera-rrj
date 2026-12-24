//! WAL-backed adapter and comprehensive unit/negative test suite for Feature `R34-F19`.

use crate::zero_friction_importer_interactive_templates_schema::{
    ENTITY_TABLE, OnboardingError, OnboardingRequest, OnboardingResponse, OnboardingUpdateRequest,
};
use crate::zero_friction_importer_interactive_templates_service::OnboardingService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, OtelRingBuffer, TenantResilienceController,
    WalEntityRepository, WalUsageLedger,
};

pub struct OnboardingAdapter {
    pub service: OnboardingService,
}

impl OnboardingAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, OnboardingError> {
        let repo = Arc::new(WalEntityRepository::open(
            data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal")),
        )?);
        Ok(Self {
            service: OnboardingService::new(repo, ledger, resilience, otel),
        })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: OnboardingRequest,
    ) -> Result<(OnboardingResponse, bool), OnboardingError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<OnboardingResponse, OnboardingError> {
        self.service.get(tenant_id, id)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<OnboardingResponse> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: OnboardingUpdateRequest,
    ) -> Result<OnboardingResponse, OnboardingError> {
        self.service.update(tenant_id, id, req)
    }

    pub fn import_starter(
        &self,
        tenant_id: &str,
        id: &str,
        expected_version: u64,
    ) -> Result<OnboardingResponse, OnboardingError> {
        self.service.import_starter(tenant_id, id, expected_version)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, OnboardingError> {
        self.service.soft_delete(tenant_id, id)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, OnboardingError> {
        self.service.delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, OnboardingError> {
        self.service.build_sse_events(tenant_id, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zero_friction_importer_interactive_templates_schema::{
        EVENT_TYPE, FEATURE_ID, OFFLINE_STARTER_TEMPLATE_PACK, OnboardingStage,
        compute_template_checksum,
    };
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, OTEL_RING_CAPACITY, verify_audit_chain};

    struct TestHarness {
        dir: tempfile::TempDir,
        adapter: OnboardingAdapter,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    }

    fn make_harness(rate_cap: f64) -> TestHarness {
        let dir = tempdir().unwrap();
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("usage.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(rate_cap, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter = OnboardingAdapter::open(
            dir.path(),
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        )
        .unwrap();
        TestHarness {
            dir,
            adapter,
            ledger,
            resilience,
            otel,
        }
    }

    fn sample_request(id: Option<&str>) -> OnboardingRequest {
        OnboardingRequest {
            id: id.map(str::to_string),
            workspace_name: "acme-finance".into(),
            import_source: "pdf_upload".into(),
            template_id: "invoice_ap".into(),
            sample_doc_count: 25,
            lcp_target_ms: 850,
            dag: None,
            correlation_id: Some("corr-onb-1".into()),
        }
    }

    #[test]
    fn valid_onboarding_flow_and_progressive_stage_advancement() {
        let h = make_harness(50.0);
        let mut demo = sample_request(Some("onb-1"));
        demo.import_source = "starter_demo".into();
        demo.sample_doc_count = 1;
        let (created, replay) = h
            .adapter
            .create("tenant-alpha", "idem-flow-1", demo)
            .unwrap();
        assert!(!replay);
        assert_eq!(created.stage, OnboardingStage::Welcome);
        assert_eq!(created.version, 1);
        assert_eq!(
            created.template_checksum,
            compute_template_checksum("acme-finance", "starter_demo", "invoice_ap", 1, 850, None)
        );
        assert!(verify_audit_chain(&created.transitions));

        let s2 = h
            .adapter
            .update(
                "tenant-alpha",
                "onb-1",
                OnboardingUpdateRequest {
                    expected_version: 1,
                    next_stage: OnboardingStage::SourceConnected,
                    completed_steps: vec!["oauth_connector_verified".into()],
                },
            )
            .unwrap();
        assert_eq!(s2.stage, OnboardingStage::SourceConnected);
        assert_eq!(s2.version, 2);

        let s3 = h
            .adapter
            .update(
                "tenant-alpha",
                "onb-1",
                OnboardingUpdateRequest {
                    expected_version: 2,
                    next_stage: OnboardingStage::TemplateSelected,
                    completed_steps: vec!["invoice_ap_schema_bound".into()],
                },
            )
            .unwrap();
        assert_eq!(s3.stage, OnboardingStage::TemplateSelected);

        assert_eq!(
            s2.completed_steps,
            ["workspace_initialized", "source_selected"]
        );
        let fake = h
            .adapter
            .update(
                "tenant-alpha",
                "onb-1",
                OnboardingUpdateRequest {
                    expected_version: 3,
                    next_stage: OnboardingStage::FirstImportVerified,
                    completed_steps: vec!["sample_batch_verified".into()],
                },
            )
            .unwrap_err();
        assert_eq!(fake.status_code(), 400);
        assert_eq!(
            h.adapter
                .import_starter("tenant-beta", "onb-1", 3)
                .unwrap_err()
                .status_code(),
            404
        );
        h.resilience.set_tenant_degraded("tenant-alpha", true);
        let s4 = h
            .adapter
            .import_starter("tenant-alpha", "onb-1", 3)
            .unwrap();
        assert_eq!(s4.stage, OnboardingStage::FirstImportVerified);
        let receipt = s4.starter_import.unwrap();
        assert_eq!(receipt.document_count, 1);
        assert_eq!(receipt.preview.fields["invoice_number"], "DEMO-1042");
        assert_eq!(
            h.adapter
                .import_starter("tenant-alpha", "onb-1", 3)
                .unwrap_err()
                .status_code(),
            409
        );

        let s5 = h
            .adapter
            .update(
                "tenant-alpha",
                "onb-1",
                OnboardingUpdateRequest {
                    expected_version: 4,
                    next_stage: OnboardingStage::Completed,
                    completed_steps: vec!["workspace_launched".into()],
                },
            )
            .unwrap();
        assert_eq!(s5.stage, OnboardingStage::Completed);
        assert_eq!(s5.version, 5);
        let reopened = OnboardingAdapter::open(
            h.dir.path(),
            Arc::clone(&h.ledger),
            Arc::clone(&h.resilience),
            Arc::clone(&h.otel),
        )
        .unwrap();
        assert_eq!(
            reopened
                .get("tenant-alpha", "onb-1")
                .unwrap()
                .starter_import,
            Some(receipt)
        );
        assert_eq!(h.ledger.tenant_total_units("tenant-alpha"), 1);

        assert!(verify_audit_chain(&s5.transitions));
        assert_eq!(h.adapter.list("tenant-alpha").len(), 1);
        assert!(h.adapter.list("tenant-beta").is_empty());
    }

    #[test]
    fn rejects_invalid_import_source_template_id_sample_count_and_lcp_with_400() {
        let h = make_harness(50.0);

        let mut bad_source = sample_request(None);
        bad_source.import_source = "ftp_server".into();
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "bad-src", bad_source)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_template = sample_request(None);
        bad_template.template_id = "unknown_template".into();
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "bad-tpl", bad_template)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_lcp = sample_request(None);
        bad_lcp.lcp_target_ms = 1201;
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "bad-lcp", bad_lcp)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_docs = sample_request(None);
        bad_docs.sample_doc_count = 501;
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "bad-docs", bad_docs)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_ws = sample_request(None);
        bad_ws.workspace_name = "../escape".into();
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "bad-ws", bad_ws)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn rejects_invalid_backward_and_same_stage_transitions_with_400() {
        let h = make_harness(50.0);
        h.adapter
            .create("tenant-alpha", "idem-stage", sample_request(Some("onb-s")))
            .unwrap();

        assert_eq!(
            h.adapter
                .update(
                    "tenant-alpha",
                    "onb-s",
                    OnboardingUpdateRequest {
                        expected_version: 1,
                        next_stage: OnboardingStage::Completed,
                        completed_steps: vec![],
                    }
                )
                .unwrap_err()
                .status_code(),
            400
        );
        h.adapter
            .update(
                "tenant-alpha",
                "onb-s",
                OnboardingUpdateRequest {
                    expected_version: 1,
                    next_stage: OnboardingStage::SourceConnected,
                    completed_steps: vec![],
                },
            )
            .unwrap();

        let backward = h
            .adapter
            .update(
                "tenant-alpha",
                "onb-s",
                OnboardingUpdateRequest {
                    expected_version: 2,
                    next_stage: OnboardingStage::Welcome,
                    completed_steps: vec![],
                },
            )
            .unwrap_err();
        assert_eq!(backward.status_code(), 400);

        let same_stage = h
            .adapter
            .update(
                "tenant-alpha",
                "onb-s",
                OnboardingUpdateRequest {
                    expected_version: 2,
                    next_stage: OnboardingStage::SourceConnected,
                    completed_steps: vec![],
                },
            )
            .unwrap_err();
        assert_eq!(same_stage.status_code(), 400);
    }

    #[test]
    fn bundled_import_cannot_certify_external_pdf_upload() {
        let h = make_harness(50.0);
        h.adapter
            .create(
                "tenant-alpha",
                "idem-private-pdf",
                sample_request(Some("private-pdf")),
            )
            .unwrap();
        for (expected_version, next_stage) in [
            (1, OnboardingStage::SourceConnected),
            (2, OnboardingStage::TemplateSelected),
        ] {
            h.adapter
                .update(
                    "tenant-alpha",
                    "private-pdf",
                    OnboardingUpdateRequest {
                        expected_version,
                        next_stage,
                        completed_steps: vec![],
                    },
                )
                .unwrap();
        }
        assert_eq!(
            h.adapter
                .import_starter("tenant-alpha", "private-pdf", 3)
                .unwrap_err()
                .status_code(),
            400
        );
        assert!(
            h.adapter
                .get("tenant-alpha", "private-pdf")
                .unwrap()
                .starter_import
                .is_none()
        );
    }

    #[test]
    fn all_allowed_templates_have_nonempty_synthetic_previews() {
        use crate::zero_friction_importer_interactive_templates_schema::{
            TEMPLATE_ID_ALLOWLIST, starter_template,
        };
        for id in TEMPLATE_ID_ALLOWLIST {
            let preview = starter_template(id).unwrap();
            assert_eq!(preview.template_id, *id);
            assert!(!preview.title.is_empty() && !preview.fields.is_empty());
        }
        assert!(starter_template("unknown").is_err());
    }

    #[test]
    fn rejects_cyclic_dag_with_400() {
        let h = make_harness(50.0);
        let mut req = sample_request(Some("onb-cyc"));
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "connect".into(),
                    stage: "import".into(),
                },
                DagNode {
                    id: "template".into(),
                    stage: "render".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "connect".into(),
                    to: "template".into(),
                },
                DagEdge {
                    from: "template".into(),
                    to: "connect".into(),
                },
            ],
        });
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "idem-cyc", req)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn idempotency_replay_and_409_payload_mismatch() {
        let h = make_harness(50.0);
        let req = sample_request(Some("onb-idem"));
        let (first, r1) = h
            .adapter
            .create("tenant-alpha", "idem-dup", req.clone())
            .unwrap();
        assert!(!r1);
        assert_eq!(h.ledger.tenant_total_units("tenant-alpha"), 1);

        let (second, r2) = h.adapter.create("tenant-alpha", "idem-dup", req).unwrap();
        assert!(r2);
        assert_eq!(first.id, second.id);
        assert_eq!(h.ledger.tenant_total_units("tenant-alpha"), 1);

        let mut modified = sample_request(Some("onb-idem"));
        modified.template_id = "kyc_onboarding".into();
        assert_eq!(
            h.adapter
                .create("tenant-alpha", "idem-dup", modified)
                .unwrap_err()
                .status_code(),
            409
        );
    }

    #[test]
    fn optimistic_lock_409_and_valid_versioned_update() {
        let h = make_harness(50.0);
        h.adapter
            .create(
                "tenant-alpha",
                "idem-lock",
                sample_request(Some("onb-lock")),
            )
            .unwrap();

        let updated = h
            .adapter
            .update(
                "tenant-alpha",
                "onb-lock",
                OnboardingUpdateRequest {
                    expected_version: 1,
                    next_stage: OnboardingStage::SourceConnected,
                    completed_steps: vec!["drive_linked".into()],
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);

        let stale = h
            .adapter
            .update(
                "tenant-alpha",
                "onb-lock",
                OnboardingUpdateRequest {
                    expected_version: 1,
                    next_stage: OnboardingStage::TemplateSelected,
                    completed_steps: vec![],
                },
            )
            .unwrap_err();
        assert_eq!(stale.status_code(), 409);
    }

    #[test]
    fn degraded_offline_template_fallback_isolated_per_tenant_and_rate_limit_429() {
        let h = make_harness(1.0);
        h.resilience.set_tenant_degraded("tenant-degraded", true);

        let (deg_resp, _) = h
            .adapter
            .create(
                "tenant-degraded",
                "idem-deg-1",
                sample_request(Some("onb-deg")),
            )
            .unwrap();
        assert!(deg_resp.degraded_fallback);
        assert_eq!(
            deg_resp.offline_template_pack.as_deref(),
            Some(OFFLINE_STARTER_TEMPLATE_PACK)
        );
        assert_eq!(deg_resp.status, "DEGRADED_OFFLINE_TEMPLATE");

        // Second request for tenant-degraded hits per-tenant token bucket -> 429
        assert_eq!(
            h.adapter
                .create(
                    "tenant-degraded",
                    "idem-deg-2",
                    sample_request(Some("onb-deg-2"))
                )
                .unwrap_err()
                .status_code(),
            429
        );

        // Unrelated tenant remains healthy and non-degraded
        let (healthy_resp, _) = h
            .adapter
            .create(
                "tenant-healthy",
                "idem-healthy-1",
                sample_request(Some("onb-ok")),
            )
            .unwrap();
        assert!(!healthy_resp.degraded_fallback);
        assert!(healthy_resp.offline_template_pack.is_none());
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_preserves_immutable_ledger() {
        let h = make_harness(50.0);
        let req = sample_request(Some("onb-del"));
        h.adapter
            .create("tenant-alpha", "idem-del", req.clone())
            .unwrap();
        assert_eq!(h.ledger.tenant_total_units("tenant-alpha"), 1);

        h.adapter.soft_delete("tenant-alpha", "onb-del").unwrap();
        assert_eq!(h.ledger.tenant_total_units("tenant-alpha"), 1);
        assert_eq!(
            h.adapter
                .get("tenant-alpha", "onb-del")
                .unwrap_err()
                .status_code(),
            404
        );

        // Re-creating after soft-delete must fail and never resurrect
        let res_err = h
            .adapter
            .create("tenant-alpha", "idem-del-new", req)
            .unwrap_err();
        assert!(res_err.status_code() == 404 || res_err.status_code() == 409);

        // Reloading from WAL disk confirms tombstone persistence
        let reloaded = OnboardingAdapter::open(
            h.dir.path(),
            Arc::clone(&h.ledger),
            Arc::clone(&h.resilience),
            Arc::clone(&h.otel),
        )
        .unwrap();
        assert_eq!(
            reloaded
                .get("tenant-alpha", "onb-del")
                .unwrap_err()
                .status_code(),
            404
        );
    }

    #[test]
    fn emits_cloudevents_1_0_sse_and_otel_audit_trail() {
        let h = make_harness(50.0);
        h.adapter
            .create("tenant-alpha", "idem-sse", sample_request(Some("onb-sse")))
            .unwrap();
        h.adapter
            .update(
                "tenant-alpha",
                "onb-sse",
                OnboardingUpdateRequest {
                    expected_version: 1,
                    next_stage: OnboardingStage::SourceConnected,
                    completed_steps: vec!["s3_bucket_verified".into()],
                },
            )
            .unwrap();

        let events = h
            .adapter
            .build_sse_events("tenant-alpha", "onb-sse")
            .unwrap();
        assert_eq!(events.len(), 3);
        for ev in &events {
            assert_eq!(ev.specversion, "1.0");
            assert_eq!(ev.event_type, EVENT_TYPE);
            assert_eq!(ev.tenant_id, "tenant-alpha");
            assert_eq!(ev.subject, "onb-sse");
            assert!(!ev.audit_checksum.is_empty());
        }

        let telemetry = h.otel.snapshot();
        assert!(telemetry.len() >= 2);
        assert!(
            telemetry
                .iter()
                .any(|e| e.feature_id == FEATURE_ID && e.action == "create")
        );
        assert!(
            telemetry
                .iter()
                .any(|e| e.feature_id == FEATURE_ID && e.action == "update")
        );
    }
}
