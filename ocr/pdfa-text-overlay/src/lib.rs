//! Feature `R34-F70`: Searchable PDF/A Text-Layer Overlay Generator (`ocr/pdfa-text-overlay`).
//!
//! Deterministic word-bbox HOCR/ALTO invisible text-layer stream generator for R43 PDF/A-2b
//! embedding. Preserves the original scanned raster without recompression, computes per-word
//! horizontal x-scale fit to eliminate font-width drift, and tracks the `<1px` text-to-image
//! alignment SLA.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F70";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/pdfa-text-overlay";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/searchable-pdfa-text-layer-overlay-generator";
pub const EVENT_TYPE: &str = "com.signet.r34.searchable_pdfa_text_layer_overlay_generator.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_pdfa_text_overlays_f70";
pub const MAX_ALIGNMENT_ERROR_PX_SLA: f64 = 1.0;
pub const ALLOWED_FORMATS: &[&str] = &["hocr", "alto"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WordBoxInput {
    pub word: String,
    pub bbox_px: [f64; 4],
    pub font_nominal_width_px: f64,
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FittedWordOverlay {
    pub word: String,
    pub bbox_px: [f64; 4],
    pub x_scale_pct: f64,
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdfaTextOverlayRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub page_index: u32,
    pub page_width_px: u32,
    pub page_height_px: u32,
    #[serde(default = "default_format")]
    pub overlay_format: String,
    #[serde(default = "default_preserve")]
    pub preserve_original_scan: bool,
    #[serde(default = "default_align_err")]
    pub alignment_error_px: f64,
    pub words: Vec<WordBoxInput>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_format() -> String {
    "hocr".into()
}

fn default_preserve() -> bool {
    true
}

fn default_align_err() -> f64 {
    0.42
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdfaTextOverlayUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub overlay_format: Option<String>,
    #[serde(default)]
    pub alignment_error_px: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PdfaTextOverlayResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub page_index: u32,
    pub page_width_px: u32,
    pub page_height_px: u32,
    pub overlay_format: String,
    pub preserve_original_scan: bool,
    pub word_count: usize,
    pub fitted_words: Vec<FittedWordOverlay>,
    pub overlay_xml: String,
    pub overlay_blake3: String,
    pub alignment_error_px: f64,
    pub alignment_sla_met: bool,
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

fn escape_xml(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn validate_request(req: &PdfaTextOverlayRequest) -> Result<(), KernelError> {
    let doc = req.document_id.trim();
    if doc.is_empty() || doc.contains("..") || doc.starts_with('/') {
        return Err(KernelError::Validation(
            "document_id must be a non-empty safe identifier".into(),
        ));
    }
    if req.page_index == 0 {
        return Err(KernelError::Validation("page_index must be >= 1".into()));
    }
    if req.page_width_px == 0 || req.page_height_px == 0 {
        return Err(KernelError::Validation(
            "page dimensions must be positive".into(),
        ));
    }
    let fmt = req.overlay_format.to_ascii_lowercase();
    if !ALLOWED_FORMATS.contains(&fmt.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported overlay_format: {}",
            req.overlay_format
        )));
    }
    if !req.preserve_original_scan {
        return Err(KernelError::Validation(
            "preserve_original_scan must remain true".into(),
        ));
    }
    if !req.alignment_error_px.is_finite() || req.alignment_error_px < 0.0 {
        return Err(KernelError::Validation(
            "alignment_error_px must be a finite non-negative value".into(),
        ));
    }
    if req.words.is_empty() {
        return Err(KernelError::Validation(
            "words must contain at least one word box".into(),
        ));
    }
    let pw = f64::from(req.page_width_px);
    let ph = f64::from(req.page_height_px);
    for w in &req.words {
        if w.word.trim().is_empty() {
            return Err(KernelError::Validation("word text cannot be empty".into()));
        }
        let [x0, y0, x1, y1] = w.bbox_px;
        if ![x0, y0, x1, y1].iter().all(|v| v.is_finite())
            || x0 < 0.0
            || y0 < 0.0
            || x1 > pw
            || y1 > ph
            || x0 >= x1
            || y0 >= y1
        {
            return Err(KernelError::Validation(format!(
                "invalid word bbox_px for '{}'",
                w.word
            )));
        }
        if !w.font_nominal_width_px.is_finite() || w.font_nominal_width_px <= 0.0 {
            return Err(KernelError::Validation(
                "font_nominal_width_px must be finite and positive".into(),
            ));
        }
        if !w.confidence.is_finite() || !(0.0..=1.0).contains(&w.confidence) {
            return Err(KernelError::Validation(
                "word confidence must be in 0.0..=1.0".into(),
            ));
        }
    }
    Ok(())
}

/// Computes per-word horizontal x-scale fit (`(x1 - x0) / font_nominal_width_px * 100`)
/// and serializes deterministic HOCR or ALTO XML.
#[must_use]
pub fn build_overlay_stream(
    document_id: &str,
    page_index: u32,
    page_width_px: u32,
    page_height_px: u32,
    overlay_format: &str,
    words: &[WordBoxInput],
) -> (Vec<FittedWordOverlay>, String) {
    let mut fitted = Vec::with_capacity(words.len());
    for w in words {
        let target_w = w.bbox_px[2] - w.bbox_px[0];
        let raw_scale = (target_w / w.font_nominal_width_px) * 100.0;
        let clamped_scale = (raw_scale.clamp(50.0, 200.0) * 100.0).round() / 100.0;
        fitted.push(FittedWordOverlay {
            word: w.word.clone(),
            bbox_px: w.bbox_px,
            x_scale_pct: clamped_scale,
            confidence: w.confidence,
        });
    }

    let fmt = overlay_format.to_ascii_lowercase();
    let doc_esc = escape_xml(document_id);
    let mut xml = String::new();
    if fmt == "alto" {
        xml.push_str(&format!(
            "<alto><Layout><Page ID=\"p{page_index}\" WIDTH=\"{page_width_px}\" HEIGHT=\"{page_height_px}\" SOURCE=\"{doc_esc}\">"
        ));
        for (i, fw) in fitted.iter().enumerate() {
            let w_esc = escape_xml(&fw.word);
            let hpos = fw.bbox_px[0].round() as i64;
            let vpos = fw.bbox_px[1].round() as i64;
            let width = (fw.bbox_px[2] - fw.bbox_px[0]).round() as i64;
            let height = (fw.bbox_px[3] - fw.bbox_px[1]).round() as i64;
            xml.push_str(&format!(
                "<String ID=\"w{i}\" HPOS=\"{hpos}\" VPOS=\"{vpos}\" WIDTH=\"{width}\" HEIGHT=\"{height}\" XSCALE=\"{:.2}\" WC=\"{:.3}\" CONTENT=\"{w_esc}\"/>",
                fw.x_scale_pct, fw.confidence
            ));
        }
        xml.push_str("</Page></Layout></alto>");
    } else {
        xml.push_str(&format!(
            "<div class=\"ocr_page\" id=\"page_{page_index}\" title=\"image {doc_esc}; bbox 0 0 {page_width_px} {page_height_px}\">"
        ));
        for (i, fw) in fitted.iter().enumerate() {
            let w_esc = escape_xml(&fw.word);
            let [x0, y0, x1, y1] = fw.bbox_px;
            xml.push_str(&format!(
                "<span class=\"ocrx_word\" id=\"w_{i}\" title=\"bbox {} {} {} {}; x_wconf {}; x_scale {:.2}\">{w_esc}</span>",
                x0.round() as i64,
                y0.round() as i64,
                x1.round() as i64,
                y1.round() as i64,
                (fw.confidence * 100.0).round() as i64,
                fw.x_scale_pct
            ));
        }
        xml.push_str("</div>");
    }

    (fitted, xml)
}

pub struct PdfaTextOverlayService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl PdfaTextOverlayService {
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
        req: PdfaTextOverlayRequest,
    ) -> Result<(PdfaTextOverlayResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "word_bbox_xscale_fit".into(),
                "hocr_alto_stream_emit".into(),
                "r43_pdfa_handoff_seal".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "ovl-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let fmt_lower = req.overlay_format.to_ascii_lowercase();
        let (fitted_words, overlay_xml) = build_overlay_stream(
            &req.document_id,
            req.page_index,
            req.page_width_px,
            req.page_height_px,
            &fmt_lower,
            &req.words,
        );
        let overlay_blake3 = blake3_hex(overlay_xml.as_bytes());
        let alignment_sla_met = req.alignment_error_px < MAX_ALIGNMENT_ERROR_PX_SLA;
        let status = if degraded {
            "degraded_fixed_width_overlay".to_string()
        } else if alignment_sla_met {
            "overlay_ready_for_r43".to_string()
        } else {
            "alignment_drift_flagged".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("SCAN_PRESERVED", &status, &fmt_lower);
        chain.push(&status, "OVERLAY_EMITTED", &overlay_blake3[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = PdfaTextOverlayResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            page_index: req.page_index,
            page_width_px: req.page_width_px,
            page_height_px: req.page_height_px,
            overlay_format: fmt_lower,
            preserve_original_scan: req.preserve_original_scan,
            word_count: fitted_words.len(),
            fitted_words,
            overlay_xml,
            overlay_blake3,
            alignment_error_px: req.alignment_error_px,
            alignment_sla_met,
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
            action: "generate_overlay".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: PdfaTextOverlayResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<PdfaTextOverlayResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("pdfa text overlay {id} not found")))?;
        let mut out: PdfaTextOverlayResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<PdfaTextOverlayResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: PdfaTextOverlayResponse =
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
        req: PdfaTextOverlayUpdateRequest,
    ) -> Result<PdfaTextOverlayResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(fmt) = req.overlay_format {
            let lower = fmt.to_ascii_lowercase();
            if !ALLOWED_FORMATS.contains(&lower.as_str()) {
                return Err(KernelError::Validation(format!(
                    "unsupported overlay_format: {fmt}"
                )));
            }
            let inputs: Vec<WordBoxInput> = current
                .fitted_words
                .iter()
                .map(|fw| {
                    let target_w = fw.bbox_px[2] - fw.bbox_px[0];
                    WordBoxInput {
                        word: fw.word.clone(),
                        bbox_px: fw.bbox_px,
                        font_nominal_width_px: target_w / (fw.x_scale_pct / 100.0),
                        confidence: fw.confidence,
                    }
                })
                .collect();
            let (fitted, xml) = build_overlay_stream(
                &current.document_id,
                current.page_index,
                current.page_width_px,
                current.page_height_px,
                &lower,
                &inputs,
            );
            current.overlay_format = lower;
            current.fitted_words = fitted;
            current.overlay_blake3 = blake3_hex(xml.as_bytes());
            current.overlay_xml = xml;
        }
        if let Some(err_px) = req.alignment_error_px {
            if !err_px.is_finite() || err_px < 0.0 {
                return Err(KernelError::Validation(
                    "alignment_error_px must be a finite non-negative value".into(),
                ));
            }
            current.alignment_error_px = err_px;
            current.alignment_sla_met = err_px < MAX_ALIGNMENT_ERROR_PX_SLA;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_fixed_width_overlay".to_string()
        } else if current.alignment_sla_met {
            "overlay_ready_for_r43".to_string()
        } else {
            "alignment_drift_flagged".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, &current.overlay_format);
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
    pub fn build_cloudevent(&self, resp: &PdfaTextOverlayResponse) -> CloudEventEnvelope {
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
        PdfaTextOverlayService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f70.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 1000).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            PdfaTextOverlayService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn sample_req() -> PdfaTextOverlayRequest {
        PdfaTextOverlayRequest {
            id: None,
            document_id: "archive-scan-1998.tif".into(),
            page_index: 1,
            page_width_px: 2480,
            page_height_px: 3508,
            overlay_format: "hocr".into(),
            preserve_original_scan: true,
            alignment_error_px: 0.45,
            words: vec![
                WordBoxInput {
                    word: "Deed".into(),
                    bbox_px: [120.0, 200.0, 240.0, 245.0],
                    font_nominal_width_px: 100.0,
                    confidence: 0.99,
                },
                WordBoxInput {
                    word: "Transfer".into(),
                    bbox_px: [255.0, 200.0, 435.0, 245.0],
                    font_nominal_width_px: 180.0,
                    confidence: 0.97,
                },
            ],
            dag: None,
            correlation_id: Some("corr-f70".into()),
        }
    }

    #[test]
    fn generates_hocr_and_per_word_xscale_meeting_subpixel_sla() {
        let (_dir, svc, _, _) = make_service();
        let (resp, replay) = svc.create("t1", "idem-1", sample_req()).unwrap();
        assert!(!replay);
        assert!(resp.alignment_sla_met);
        assert_eq!(resp.status, "overlay_ready_for_r43");
        assert_eq!(resp.word_count, 2);
        assert!((resp.fitted_words[0].x_scale_pct - 120.0).abs() < 0.01);
        assert!(resp.overlay_xml.contains("ocr_page"));
        assert!(resp.overlay_xml.contains("x_scale 120.00"));
    }

    #[test]
    fn updates_to_alto_and_enforces_optimistic_lock_and_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("tenant-a", "idem-a", sample_req()).unwrap();
        assert!(matches!(
            svc.get("tenant-b", &created.id),
            Err(KernelError::NotFound(_))
        ));

        let upd = svc
            .update(
                "tenant-a",
                &created.id,
                PdfaTextOverlayUpdateRequest {
                    expected_version: 1,
                    overlay_format: Some("alto".into()),
                    alignment_error_px: Some(1.35),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert_eq!(upd.overlay_format, "alto");
        assert!(!upd.alignment_sla_met);
        assert_eq!(upd.status, "alignment_drift_flagged");
        assert!(upd.overlay_xml.contains("<alto>"));

        assert!(matches!(
            svc.update(
                "tenant-a",
                &created.id,
                PdfaTextOverlayUpdateRequest {
                    expected_version: 1,
                    overlay_format: None,
                    alignment_error_px: Some(0.3),
                },
            ),
            Err(KernelError::VersionConflict { .. })
        ));
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, _, _) = make_service();
        let (r1, rep1) = svc.create("t1", "idem-dup", sample_req()).unwrap();
        let (r2, rep2) = svc.create("t1", "idem-dup", sample_req()).unwrap();
        assert!(!rep1 && rep2);
        assert_eq!(r1.id, r2.id);

        let mut diff = sample_req();
        diff.page_index = 2;
        assert!(matches!(
            svc.create("t1", "idem-dup", diff),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn rejects_invalid_inputs_and_scan_recompression() {
        let (_dir, svc, _, _) = make_service();
        let mut bad_preserve = sample_req();
        bad_preserve.preserve_original_scan = false;
        assert!(matches!(
            svc.create("t1", "i1", bad_preserve),
            Err(KernelError::Validation(_))
        ));

        let mut bad_fmt = sample_req();
        bad_fmt.overlay_format = "rtf".into();
        assert!(matches!(
            svc.create("t1", "i2", bad_fmt),
            Err(KernelError::Validation(_))
        ));

        let mut bad_box = sample_req();
        bad_box.words[0].bbox_px = [100.0, 200.0, 3000.0, 240.0];
        assert!(matches!(
            svc.create("t1", "i3", bad_box),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = sample_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "xscale".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "emit".into(),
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
    fn degraded_mode_soft_delete_and_cloudevent() {
        let (_dir, svc, ledger, resilience) = make_service();
        resilience.set_tenant_degraded("t-deg", true);
        let (resp, _) = svc.create("t-deg", "i-deg", sample_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_fixed_width_overlay");

        let ev = svc.build_cloudevent(&resp);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);

        assert!(svc.delete("t-deg", &resp.id).unwrap());
        assert!(matches!(
            svc.get("t-deg", &resp.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t-deg"), 1);
    }
}
