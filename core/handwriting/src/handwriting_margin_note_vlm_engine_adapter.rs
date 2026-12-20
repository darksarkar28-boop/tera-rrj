//! Persistence and runtime adapter for Feature R34-F04
//! (Handwriting & Margin-Note VLM Engine).

use crate::handwriting_margin_note_vlm_engine_schema::{
    ENTITY_TABLE, HandwritingRequest, HandwritingResponse, HandwritingUpdateRequest,
};
use crate::handwriting_margin_note_vlm_engine_service::HandwritingService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OTEL_RING_CAPACITY, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub const DEFAULT_MAX_UNITS_PER_TENANT: u64 = 10_000;
pub const DEFAULT_RATE_CAPACITY: f64 = 60.0;
pub const DEFAULT_REFILL_PER_SEC: f64 = 10.0;

/// File-backed adapter opening `tera_rrj_core_f04_state_f04.wal` and wiring `HandwritingService`.
pub struct HandwritingAdapter {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
    service: HandwritingService,
}

impl HandwritingAdapter {
    /// Opens the R34-F04 WAL files inside `data_dir` using default quota and rate limits.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, KernelError> {
        Self::open_with_limits(
            data_dir,
            DEFAULT_MAX_UNITS_PER_TENANT,
            DEFAULT_RATE_CAPACITY,
            DEFAULT_REFILL_PER_SEC,
        )
    }

    /// Opens the R34-F04 WAL files inside `data_dir` with explicit per-tenant limits.
    pub fn open_with_limits(
        data_dir: impl AsRef<Path>,
        max_units_per_tenant: u64,
        rate_capacity: f64,
        refill_per_sec: f64,
    ) -> Result<Self, KernelError> {
        let dir = data_dir.as_ref();
        let state_wal = dir.join(format!("{ENTITY_TABLE}.wal"));
        let usage_wal = dir.join(format!("{ENTITY_TABLE}_usage.wal"));

        let repo = Arc::new(WalEntityRepository::open(state_wal)?);
        let ledger = Arc::new(WalUsageLedger::open(usage_wal, max_units_per_tenant)?);
        let resilience = Arc::new(TenantResilienceController::new(
            rate_capacity,
            refill_per_sec,
        ));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let service = HandwritingService::new(
            Arc::clone(&repo),
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        );

        Ok(Self {
            repo,
            ledger,
            resilience,
            otel,
            service,
        })
    }

    #[must_use]
    pub fn service(&self) -> &HandwritingService {
        &self.service
    }

    #[must_use]
    pub fn repo(&self) -> &Arc<WalEntityRepository> {
        &self.repo
    }

    #[must_use]
    pub fn ledger(&self) -> &Arc<WalUsageLedger> {
        &self.ledger
    }

    #[must_use]
    pub fn resilience(&self) -> &Arc<TenantResilienceController> {
        &self.resilience
    }

    #[must_use]
    pub fn otel(&self) -> &Arc<OtelRingBuffer> {
        &self.otel
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: &HandwritingRequest,
    ) -> Result<HandwritingResponse, KernelError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<HandwritingResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<HandwritingResponse>, KernelError> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: &HandwritingUpdateRequest,
    ) -> Result<HandwritingResponse, KernelError> {
        self.service.update(tenant_id, id, req)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        self.service.delete(tenant_id, id)
    }

    #[must_use]
    pub fn build_sse_events(&self, response: &HandwritingResponse) -> Vec<CloudEventEnvelope> {
        self.service.build_sse_events(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handwriting_margin_note_vlm_engine_schema::{
        BoundingBox, CLASSIFICATION_INLINE_HANDWRITING, CLASSIFICATION_MARGIN_NOTE,
        ENGINE_HEURISTIC_FALLBACK, ENGINE_VLM_PRIMARY, EVENT_TYPE, InkRegionInput, MAX_REGIONS,
        ROUTE_SHORT, SCHEMA_VERSION_V2,
    };
    use crate::handwriting_margin_note_vlm_engine_service::{
        calibrate_confidence, compute_span_digest, verify_span_digest,
    };
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, verify_audit_chain};

    fn sample_region(id: &str, is_margin_note: bool) -> InkRegionInput {
        InkRegionInput {
            region_id: id.to_string(),
            bbox: BoundingBox {
                page: 1,
                x: 0.08,
                y: 0.12,
                w: 0.35,
                h: 0.18,
            },
            raw_text_hint: "  Check   derivative   bounds  ".to_string(),
            stroke_density: 0.65,
            is_margin_note,
        }
    }

    fn sample_request(simulate_pool_degraded: Option<bool>) -> HandwritingRequest {
        HandwritingRequest {
            schema_version: SCHEMA_VERSION_V2.to_string(),
            document_id: "doc-calculus-04".to_string(),
            regions: vec![
                sample_region("reg-margin-1", true),
                sample_region("reg-inline-1", false),
            ],
            confidence_threshold: 0.70,
            dag: None,
            simulate_pool_degraded,
            correlation_id: Some("corr-f04-test".to_string()),
        }
    }

    #[test]
    fn bbox_and_request_validation_rejects_invalid_inputs() {
        let dir = tempdir().expect("tempdir");
        let adapter = HandwritingAdapter::open(dir.path()).expect("open");

        // Out-of-range bbox x coordinate
        let mut bad_bbox = sample_request(None);
        bad_bbox.regions[0].bbox.x = 1.25;
        assert_eq!(
            adapter
                .create("tenant-a", "k1", &bad_bbox)
                .unwrap_err()
                .status_code(),
            400
        );

        // Non-positive width
        let mut zero_w = sample_request(None);
        zero_w.regions[0].bbox.w = 0.0;
        assert_eq!(
            adapter
                .create("tenant-a", "k2", &zero_w)
                .unwrap_err()
                .status_code(),
            400
        );

        // Non-finite stroke density
        let mut nan_density = sample_request(None);
        nan_density.regions[0].stroke_density = f64::NAN;
        assert_eq!(
            adapter
                .create("tenant-a", "k3", &nan_density)
                .unwrap_err()
                .status_code(),
            400
        );

        // Empty regions
        let mut empty_regions = sample_request(None);
        empty_regions.regions.clear();
        assert_eq!(
            adapter
                .create("tenant-a", "k4", &empty_regions)
                .unwrap_err()
                .status_code(),
            400
        );

        // Too many regions (> 256)
        let mut too_many = sample_request(None);
        too_many.regions = (0..=MAX_REGIONS)
            .map(|i| sample_region(&format!("r-{i}"), false))
            .collect();
        assert_eq!(
            adapter
                .create("tenant-a", "k5", &too_many)
                .unwrap_err()
                .status_code(),
            400
        );

        // Invalid schema version
        let mut bad_schema = sample_request(None);
        bad_schema.schema_version = "v1".to_string();
        assert_eq!(
            adapter
                .create("tenant-a", "k6", &bad_schema)
                .unwrap_err()
                .status_code(),
            400
        );

        // Cyclic DAG rejected with 400
        let mut cyclic_dag = sample_request(None);
        cyclic_dag.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "detect".into(),
                    stage: "ink".into(),
                },
                DagNode {
                    id: "ground".into(),
                    stage: "vlm".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "detect".into(),
                    to: "ground".into(),
                },
                DagEdge {
                    from: "ground".into(),
                    to: "detect".into(),
                },
            ],
        });
        assert_eq!(
            adapter
                .create("tenant-a", "k7", &cyclic_dag)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn span_grounding_digest_is_verifiable_and_tamper_evident() {
        let dir = tempdir().expect("tempdir");
        let adapter = HandwritingAdapter::open(dir.path()).expect("open");
        let resp = adapter
            .create("tenant-a", "idem-ground-1", &sample_request(None))
            .expect("create");

        assert_eq!(resp.spans.len(), 2);
        assert_eq!(resp.spans[0].classification, CLASSIFICATION_MARGIN_NOTE);
        assert_eq!(
            resp.spans[1].classification,
            CLASSIFICATION_INLINE_HANDWRITING
        );
        assert_eq!(resp.spans[0].extracted_text, "Check derivative bounds");

        for span in &resp.spans {
            assert_eq!(span.span_digest.len(), 64);
            assert!(verify_span_digest(span));
            assert_eq!(
                span.span_digest,
                compute_span_digest(&span.region_id, &span.bbox, &span.extracted_text)
            );
        }

        let mut tampered = resp.spans[0].clone();
        tampered.extracted_text = "Altered text".to_string();
        assert!(!verify_span_digest(&tampered));
    }

    #[test]
    fn confidence_calibration_reflects_density_margin_and_degraded_state() {
        let sparse = calibrate_confidence(0.05, false, false);
        let dense = calibrate_confidence(0.85, false, false);
        let margin = calibrate_confidence(0.85, true, false);
        let degraded = calibrate_confidence(0.85, false, true);

        assert!(dense > sparse);
        assert!(dense > margin);
        assert!(dense > degraded);
        assert!((0.05..=0.99).contains(&sparse));
        assert!((0.05..=0.99).contains(&degraded));
    }

    #[test]
    fn degraded_pool_uses_heuristic_fallback_under_35ms_with_tenant_isolation() {
        let dir = tempdir().expect("tempdir");
        let adapter = HandwritingAdapter::open(dir.path()).expect("open");

        let degraded_resp = adapter
            .create("tenant-a", "idem-deg-1", &sample_request(Some(true)))
            .expect("degraded create");
        assert_eq!(degraded_resp.engine_used, ENGINE_HEURISTIC_FALLBACK);
        assert!(degraded_resp.degraded_fallback_used);
        assert_eq!(degraded_resp.status, "completed_degraded");
        assert!(degraded_resp.latency_ms < 35);
        assert!(verify_audit_chain(&degraded_resp.transitions));

        // Another tenant must remain unaffected on the primary VLM engine
        let healthy_resp = adapter
            .create("tenant-b", "idem-ok-1", &sample_request(Some(false)))
            .expect("healthy create");
        assert_eq!(healthy_resp.engine_used, ENGINE_VLM_PRIMARY);
        assert!(!healthy_resp.degraded_fallback_used);
        assert_eq!(healthy_resp.status, "completed");
    }

    #[test]
    fn optimistic_lock_returns_409_on_stale_version_and_extends_audit_chain() {
        let dir = tempdir().expect("tempdir");
        let adapter = HandwritingAdapter::open(dir.path()).expect("open");

        let created = adapter
            .create("tenant-a", "idem-lock-1", &sample_request(None))
            .expect("create");
        assert_eq!(created.version, 1);

        let stale_update = HandwritingUpdateRequest {
            expected_version: 99,
            regions: vec![sample_region("reg-updated", true)],
            confidence_threshold: 0.65,
        };
        assert_eq!(
            adapter
                .update("tenant-a", &created.id, &stale_update)
                .unwrap_err()
                .status_code(),
            409
        );

        let valid_update = HandwritingUpdateRequest {
            expected_version: 1,
            regions: vec![sample_region("reg-updated", true)],
            confidence_threshold: 0.65,
        };
        let updated = adapter
            .update("tenant-a", &created.id, &valid_update)
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.spans.len(), 1);
        assert!(verify_audit_chain(&updated.transitions));
        assert_eq!(updated.transitions.len(), created.transitions.len() + 1);
    }

    #[test]
    fn idempotency_replays_identical_payload_and_rejects_mismatch_with_409() {
        let dir = tempdir().expect("tempdir");
        let adapter = HandwritingAdapter::open(dir.path()).expect("open");
        let req = sample_request(None);

        let first = adapter
            .create("tenant-a", "idem-dup-1", &req)
            .expect("first");
        assert!(!first.idempotent_replay);
        let units_after_first = adapter.ledger().tenant_total_units("tenant-a");
        assert_eq!(units_after_first, 2);

        let replay = adapter
            .create("tenant-a", "idem-dup-1", &req)
            .expect("replay");
        assert!(replay.idempotent_replay);
        assert_eq!(replay.id, first.id);
        assert_eq!(
            adapter.ledger().tenant_total_units("tenant-a"),
            units_after_first
        );

        let mut different = req;
        different.document_id = "doc-other-99".to_string();
        assert_eq!(
            adapter
                .create("tenant-a", "idem-dup-1", &different)
                .unwrap_err()
                .status_code(),
            409
        );
    }

    #[test]
    fn soft_delete_prevents_resurrection_across_restart_without_ledger_refund() {
        let dir = tempdir().expect("tempdir");
        let req = sample_request(None);
        let record_id: String;
        let units_before_delete: u64;

        {
            let adapter = HandwritingAdapter::open(dir.path()).expect("open");
            let created = adapter
                .create("tenant-a", "idem-del-1", &req)
                .expect("create");
            record_id = created.id;
            units_before_delete = adapter.ledger().tenant_total_units("tenant-a");
            assert_eq!(units_before_delete, 2);

            let deleted = adapter.delete("tenant-a", &record_id).expect("delete");
            assert!(deleted.deleted_at_ms.is_some());
            assert_eq!(
                adapter
                    .get("tenant-a", &record_id)
                    .unwrap_err()
                    .status_code(),
                404
            );
            assert_eq!(
                adapter.ledger().tenant_total_units("tenant-a"),
                units_before_delete
            );
        }

        // Reopen from tera_rrj_core_f04_state_f04.wal on disk
        let wal_file = dir.path().join(format!("{ENTITY_TABLE}.wal"));
        assert!(wal_file.exists());

        let reopened = HandwritingAdapter::open(dir.path()).expect("reopen");
        assert_eq!(
            reopened
                .get("tenant-a", &record_id)
                .unwrap_err()
                .status_code(),
            404
        );
        assert!(reopened.list("tenant-a").expect("list").is_empty());
        assert_eq!(
            reopened.ledger().tenant_total_units("tenant-a"),
            units_before_delete
        );

        let resurrect_err = reopened.create("tenant-a", "idem-del-1", &req).unwrap_err();
        assert!(resurrect_err.status_code() == 404 || resurrect_err.status_code() == 409);
    }

    #[test]
    fn rate_limit_returns_429_and_sse_events_conform_to_cloudevents() {
        let dir = tempdir().expect("tempdir");
        let adapter =
            HandwritingAdapter::open_with_limits(dir.path(), 100, 1.0, 0.0).expect("open");

        let resp = adapter
            .create("tenant-rl", "idem-rl-1", &sample_request(None))
            .expect("first passes");
        let err = adapter
            .create("tenant-rl", "idem-rl-2", &sample_request(None))
            .unwrap_err();
        assert_eq!(err.status_code(), 429);

        let events = adapter.build_sse_events(&resp);
        assert_eq!(events.len(), resp.spans.len() + 1);
        for evt in &events {
            assert_eq!(evt.specversion, "1.0");
            assert_eq!(evt.event_type, EVENT_TYPE);
            assert_eq!(evt.source, ROUTE_SHORT);
            assert_eq!(evt.subject, resp.id);
            assert_eq!(evt.audit_checksum, resp.audit_checksum);
        }
        assert!(!adapter.otel().is_empty());
    }
}
