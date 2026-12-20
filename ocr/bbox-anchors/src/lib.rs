//! Feature `R34-F43`: Pixel-Exact Bounding-Box & Citation Anchor JSON (`ocr/bbox-anchors`).
//!
//! Validates normalized bounding boxes (`[x0, y0, x1, y1]`), page numbers, skew angles,
//! and IoU error bounds; computes SHA-256 span digests and BLAKE3 provenance hashes;
//! enforces `<2.0px` IoU error SLA; and persists records with WAL idempotency, optimistic
//! locking, audit chaining, OpenTelemetry telemetry, and CloudEvents envelopes.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F43";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/bbox-anchors";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/pixel-exact-bounding-box-citation-anchor-json";
pub const EVENT_TYPE: &str = "com.signet.r34.pixel_exact_bounding_box_citation_anchor_json.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_bbox_citation_anchors_f43";
pub const IOU_ERROR_SLA_PX: f64 = 2.0;
pub const DESKEW_THRESHOLD_DEGREES: f64 = 0.1;
pub const MAX_SKEW_DEGREES: f64 = 45.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BboxAnchorRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub page_number: u32,
    pub bbox: [f64; 4],
    pub span_text: String,
    pub skew_degrees: f64,
    pub iou_error_px: f64,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BboxAnchorUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub bbox: Option<[f64; 4]>,
    #[serde(default)]
    pub iou_error_px: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BboxAnchorResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub page_number: u32,
    pub bbox: [f64; 4],
    pub deskew_applied: bool,
    pub skew_degrees: f64,
    pub iou_error_px: f64,
    pub sla_met: bool,
    pub span_sha256: String,
    pub provenance_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn compute_span_sha256(
    document_id: &str,
    page_number: u32,
    bbox: [f64; 4],
    span_text: &str,
) -> String {
    let payload = format!(
        "{document_id}:{page_number}:{},{},{},{}:{span_text}",
        bbox[0], bbox[1], bbox[2], bbox[3]
    );
    sha256_hex(payload.as_bytes())
}

fn compute_provenance_blake3(
    tenant_id: &str,
    document_id: &str,
    page_number: u32,
    span_sha256: &str,
    deskew_applied: bool,
    skew_degrees: f64,
) -> String {
    let payload = format!(
        "{tenant_id}:{document_id}:{page_number}:{span_sha256}:{deskew_applied}:{skew_degrees}"
    );
    blake3_hex(payload.as_bytes())
}

pub fn validate_bbox(bbox: [f64; 4]) -> Result<(), KernelError> {
    if !bbox.iter().all(|v| v.is_finite()) {
        return Err(KernelError::Validation(
            "bbox coordinates must be finite".into(),
        ));
    }
    let [x0, y0, x1, y1] = bbox;
    if !(0.0..=1.0).contains(&x0)
        || !(0.0..=1.0).contains(&y0)
        || !(0.0..=1.0).contains(&x1)
        || !(0.0..=1.0).contains(&y1)
        || x0 >= x1
        || y0 >= y1
    {
        return Err(KernelError::Validation(
            "bbox must satisfy 0.0 <= x0 < x1 <= 1.0 and 0.0 <= y0 < y1 <= 1.0".into(),
        ));
    }
    Ok(())
}

pub fn validate_iou_error_px(iou_error_px: f64) -> Result<(), KernelError> {
    if !iou_error_px.is_finite() || iou_error_px < 0.0 {
        return Err(KernelError::Validation(
            "iou_error_px must be a finite non-negative number".into(),
        ));
    }
    Ok(())
}

pub fn validate_request(req: &BboxAnchorRequest) -> Result<(), KernelError> {
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation(
            "document_id must be non-empty".into(),
        ));
    }
    if req.span_text.trim().is_empty() {
        return Err(KernelError::Validation(
            "span_text must be non-empty".into(),
        ));
    }
    if req.page_number == 0 {
        return Err(KernelError::Validation(
            "page_number must be greater than 0".into(),
        ));
    }
    validate_bbox(req.bbox)?;
    if !req.skew_degrees.is_finite()
        || !(-MAX_SKEW_DEGREES..=MAX_SKEW_DEGREES).contains(&req.skew_degrees)
    {
        return Err(KernelError::Validation(
            "skew_degrees must be finite and within -45.0..=45.0".into(),
        ));
    }
    validate_iou_error_px(req.iou_error_px)?;
    Ok(())
}

pub struct BboxAnchorService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl BboxAnchorService {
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
        req: BboxAnchorRequest,
    ) -> Result<(BboxAnchorResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "bbox_normalize_and_validate".into(),
                "deskew_compensation_eval".into(),
                "span_sha256_and_provenance_blake3".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f43-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = if degraded {
            "degraded_local".to_string()
        } else {
            "anchored".to_string()
        };

        let deskew_applied = req.skew_degrees.abs() > DESKEW_THRESHOLD_DEGREES;
        let sla_met = req.iou_error_px < IOU_ERROR_SLA_PX;
        let span_sha256 =
            compute_span_sha256(&req.document_id, req.page_number, req.bbox, &req.span_text);
        let provenance_blake3 = compute_provenance_blake3(
            tenant_id,
            &req.document_id,
            req.page_number,
            &span_sha256,
            deskew_applied,
            req.skew_degrees,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("RECEIVED", "VALIDATED", "bbox_geometry_check");
        chain.push("VALIDATED", &status, "citation_anchor_hashed");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = BboxAnchorResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            page_number: req.page_number,
            bbox: req.bbox,
            deskew_applied,
            skew_degrees: req.skew_degrees,
            iou_error_px: req.iou_error_px,
            sla_met,
            span_sha256,
            provenance_blake3,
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

        let mut out: BboxAnchorResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<BboxAnchorResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("bbox anchor {id} not found")))?;
        let mut out: BboxAnchorResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<BboxAnchorResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: BboxAnchorResponse = serde_json::from_str(&rec.payload_json).ok()?;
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
        req: BboxAnchorUpdateRequest,
    ) -> Result<BboxAnchorResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(bbox) = req.bbox {
            validate_bbox(bbox)?;
            current.bbox = bbox;
            current.span_sha256 =
                compute_span_sha256(&current.document_id, current.page_number, current.bbox, id);
            current.provenance_blake3 = compute_provenance_blake3(
                tenant_id,
                &current.document_id,
                current.page_number,
                &current.span_sha256,
                current.deskew_applied,
                current.skew_degrees,
            );
        }
        if let Some(iou_error_px) = req.iou_error_px {
            validate_iou_error_px(iou_error_px)?;
            current.iou_error_px = iou_error_px;
            current.sla_met = iou_error_px < IOU_ERROR_SLA_PX;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_local".to_string()
        } else {
            "anchored".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "bbox_anchor_updated");
        current.audit_checksum = chain.head().to_string();
        current.latency_ms = start.elapsed().as_millis() as u64;
        current.updated_at_ms = ts;

        let payload_json = serde_json::to_string(&current)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            current.status.clone(),
            payload_json,
            current.audit_checksum.clone(),
        )?;
        current.version = updated.version;
        Ok(current)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<bool, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        self.repo.soft_delete(tenant_id, id)?;
        Ok(true)
    }

    #[must_use]
    pub fn build_cloudevent(&self, resp: &BboxAnchorResponse) -> CloudEventEnvelope {
        CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            serde_json::to_value(resp).unwrap_or_default(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service() -> (
        tempfile::TempDir,
        BboxAnchorService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f43.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = BboxAnchorService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> BboxAnchorRequest {
        BboxAnchorRequest {
            id: None,
            document_id: "doc-2026-001".into(),
            page_number: 3,
            bbox: [0.1, 0.2, 0.8, 0.5],
            span_text: "Total amount due: $1,250.00".into(),
            skew_degrees: 0.75,
            iou_error_px: 0.8,
            dag: None,
            correlation_id: Some("corr-f43".into()),
        }
    }

    #[test]
    fn creates_anchor_with_sha256_blake3_and_sla() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.status, "anchored");
        assert!(resp.deskew_applied);
        assert!(resp.sla_met);
        assert_eq!(resp.span_sha256.len(), 64);
        assert_eq!(resp.provenance_blake3.len(), 64);
        let expected_sha = compute_span_sha256(
            "doc-2026-001",
            3,
            [0.1, 0.2, 0.8, 0.5],
            "Total amount due: $1,250.00",
        );
        assert_eq!(resp.span_sha256, expected_sha);
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn deskew_threshold_boundary_logic() {
        let (_dir, svc, _, _) = make_service();

        let mut at_boundary = valid_req();
        at_boundary.skew_degrees = 0.1;
        let (r1, _) = svc.create("t1", "idem-skew-1", at_boundary).unwrap();
        assert!(!r1.deskew_applied);

        let mut negative_over = valid_req();
        negative_over.skew_degrees = -0.15;
        let (r2, _) = svc.create("t1", "idem-skew-2", negative_over).unwrap();
        assert!(r2.deskew_applied);
    }

    #[test]
    fn sla_threshold_boundary_logic() {
        let (_dir, svc, _, _) = make_service();

        let mut at_limit = valid_req();
        at_limit.iou_error_px = 2.0;
        let (r1, _) = svc.create("t1", "idem-sla-1", at_limit).unwrap();
        assert!(!r1.sla_met);

        let mut below_limit = valid_req();
        below_limit.iou_error_px = 1.99;
        let (r2, _) = svc.create("t1", "idem-sla-2", below_limit).unwrap();
        assert!(r2.sla_met);
    }

    #[test]
    fn idempotency_replay_and_mismatch_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (first, r1) = svc.create("t1", "idem-same", valid_req()).unwrap();
        let (second, r2) = svc.create("t1", "idem-same", valid_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(first.id, second.id);
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let mut modified = valid_req();
        modified.iou_error_px = 1.2;
        let err = svc.create("t1", "idem-same", modified).unwrap_err();
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn rejects_empty_document_id_span_text_and_zero_page() {
        let (_dir, svc, _, _) = make_service();

        let mut empty_doc = valid_req();
        empty_doc.document_id = "   ".into();
        assert!(matches!(
            svc.create("t1", "i1", empty_doc),
            Err(KernelError::Validation(_))
        ));

        let mut empty_span = valid_req();
        empty_span.span_text = "".into();
        assert!(matches!(
            svc.create("t1", "i2", empty_span),
            Err(KernelError::Validation(_))
        ));

        let mut zero_page = valid_req();
        zero_page.page_number = 0;
        assert!(matches!(
            svc.create("t1", "i3", zero_page),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_invalid_bbox_bounds_inverted_and_non_finite() {
        let (_dir, svc, _, _) = make_service();

        for (idx, bad_bbox) in [
            [-0.01, 0.2, 0.8, 0.5],
            [0.1, 0.2, 1.01, 0.5],
            [0.5, 0.2, 0.5, 0.5],
            [0.1, 0.7, 0.8, 0.5],
            [f64::NAN, 0.2, 0.8, 0.5],
            [0.1, 0.2, f64::INFINITY, 0.5],
        ]
        .into_iter()
        .enumerate()
        {
            let mut req = valid_req();
            req.bbox = bad_bbox;
            assert!(matches!(
                svc.create("t1", &format!("i-bbox-{idx}"), req),
                Err(KernelError::Validation(_))
            ));
        }
    }

    #[test]
    fn rejects_invalid_skew_and_iou_error() {
        let (_dir, svc, _, _) = make_service();

        for (idx, bad_skew) in [-45.1, 45.1, f64::NAN, f64::NEG_INFINITY]
            .into_iter()
            .enumerate()
        {
            let mut req = valid_req();
            req.skew_degrees = bad_skew;
            assert!(matches!(
                svc.create("t1", &format!("i-skew-{idx}"), req),
                Err(KernelError::Validation(_))
            ));
        }

        for (idx, bad_iou) in [-0.1, f64::NAN, f64::INFINITY].into_iter().enumerate() {
            let mut req = valid_req();
            req.iou_error_px = bad_iou;
            assert!(matches!(
                svc.create("t1", &format!("i-iou-{idx}"), req),
                Err(KernelError::Validation(_))
            ));
        }
    }

    #[test]
    fn optimistic_locking_updates_and_enforces_tenant_isolation() {
        let (_dir, svc, _, resilience) = make_service();
        let (created, _) = svc.create("t1", "i-lock", valid_req()).unwrap();
        assert!(matches!(
            svc.get("t2", &created.id),
            Err(KernelError::NotFound(_))
        ));

        let updated = svc
            .update(
                "t1",
                &created.id,
                BboxAnchorUpdateRequest {
                    expected_version: 1,
                    bbox: Some([0.12, 0.22, 0.82, 0.52]),
                    iou_error_px: Some(2.5),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.bbox, [0.12, 0.22, 0.82, 0.52]);
        assert!(!updated.sla_met);
        assert_ne!(updated.span_sha256, created.span_sha256);

        let stale = svc.update(
            "t1",
            &created.id,
            BboxAnchorUpdateRequest {
                expected_version: 1,
                bbox: None,
                iou_error_px: Some(0.5),
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));

        resilience.set_tenant_degraded("t2", true);
        let (deg, _) = svc.create("t2", "i-deg", valid_req()).unwrap();
        assert!(deg.degraded_mode);
        assert_eq!(deg.status, "degraded_local");
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "normalize".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "hash".into(),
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
            svc.create("t1", "i-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn soft_delete_preserves_ledger_and_builds_cloudevent() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", valid_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);
        assert_eq!(ev.source, ROUTE_SHORT);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("t1").is_empty());
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}
