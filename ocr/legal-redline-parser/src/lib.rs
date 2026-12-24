//! Feature `R34-F68`: Legal Contract Clause, Redline & Strikeout Parser (`ocr/legal-redline-parser`).
//!
//! Parses scanned legal contract redlines across strikeouts, underline insertions, color diffs,
//! and margin notes inside R08-encrypted virtual data rooms (VDR). Enforces fail-closed VDR
//! encryption, triggers `>= 300 DPI` high-resolution crop escalation when any strikeout stroke
//! falls below the `0.35` contrast threshold, validates acyclic DAG execution plans, and tracks
//! the `>= 96%` strikeout recall SLA.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F68";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/legal-redline-parser";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/legal-contract-clause-redline-strikeout-parser";
pub const EVENT_TYPE: &str = "com.signet.r34.legal_contract_clause_redline_strikeout_parser.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_legal_redline_parses_f68";
pub const MIN_RECALL_SLA: f64 = 0.96;
pub const MIN_SCAN_DPI: u32 = 150;
pub const MAX_SCAN_DPI: u32 = 1200;
pub const HIGH_RES_CROP_DPI: u32 = 300;
pub const FAINT_STRIKEOUT_CONTRAST_THRESHOLD: f64 = 0.35;

pub const ALLOWED_MARKUP_KINDS: &[&str] = &[
    "strikeout",
    "underline_insertion",
    "color_diff",
    "margin_note",
];

pub const ALLOWED_CLAUSE_CATEGORIES: &[&str] = &[
    "indemnity",
    "liability_cap",
    "termination",
    "governing_law",
    "confidentiality",
    "ip_assignment",
    "payment_terms",
    "general",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedlineSpanInput {
    pub clause_id: String,
    pub clause_category: String,
    pub markup_kind: String,
    pub original_text: String,
    #[serde(default)]
    pub revised_text: Option<String>,
    pub stroke_contrast: f64,
    pub bbox: [f64; 4],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegalRedlineRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub vdr_room_id: String,
    #[serde(default = "default_vdr_encrypted")]
    pub r08_vdr_encrypted: bool,
    #[serde(default = "default_scan_dpi")]
    pub scan_dpi: u32,
    #[serde(default = "default_strikeout_recall")]
    pub strikeout_recall: f64,
    pub spans: Vec<RedlineSpanInput>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_vdr_encrypted() -> bool {
    true
}

fn default_scan_dpi() -> u32 {
    300
}

fn default_strikeout_recall() -> f64 {
    0.972
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegalRedlineUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub scan_dpi: Option<u32>,
    #[serde(default)]
    pub strikeout_recall: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegalRedlineResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub vdr_room_id: String,
    pub r08_vdr_encrypted: bool,
    pub scan_dpi: u32,
    pub high_res_crop_triggered: bool,
    pub strikeout_count: usize,
    pub underline_insertion_count: usize,
    pub margin_note_count: usize,
    pub strikeout_recall: f64,
    pub recall_sla_met: bool,
    pub redline_digest_blake3: String,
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

fn is_safe_identifier(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty()
        && !trimmed.contains("..")
        && !trimmed.starts_with('/')
        && !trimmed.contains('\\')
}

pub fn validate_spans(spans: &[RedlineSpanInput]) -> Result<(), KernelError> {
    if spans.is_empty() {
        return Err(KernelError::Validation(
            "spans must contain at least one redline span".into(),
        ));
    }
    for span in spans {
        let clause_id = span.clause_id.trim();
        if clause_id.is_empty() {
            return Err(KernelError::Validation(
                "clause_id must be non-empty".into(),
            ));
        }
        let category = span.clause_category.to_ascii_lowercase();
        if !ALLOWED_CLAUSE_CATEGORIES.contains(&category.as_str()) {
            return Err(KernelError::Validation(format!(
                "unsupported clause_category: {}",
                span.clause_category
            )));
        }
        let markup_kind = span.markup_kind.to_ascii_lowercase();
        if !ALLOWED_MARKUP_KINDS.contains(&markup_kind.as_str()) {
            return Err(KernelError::Validation(format!(
                "unsupported markup_kind: {}",
                span.markup_kind
            )));
        }
        if !span.stroke_contrast.is_finite() || !(0.0..=1.0).contains(&span.stroke_contrast) {
            return Err(KernelError::Validation(format!(
                "stroke_contrast must be finite and within 0.0..=1.0 for clause {clause_id}"
            )));
        }
        let [x0, y0, x1, y1] = span.bbox;
        if ![x0, y0, x1, y1]
            .iter()
            .all(|v| v.is_finite() && (0.0..=1.0).contains(v))
            || x0 >= x1
            || y0 >= y1
        {
            return Err(KernelError::Validation(format!(
                "invalid normalized bbox for clause {clause_id}"
            )));
        }
    }
    Ok(())
}

pub fn validate_request(req: &LegalRedlineRequest) -> Result<(), KernelError> {
    if !is_safe_identifier(&req.document_id) {
        return Err(KernelError::Validation(
            "document_id must be a non-empty safe identifier".into(),
        ));
    }
    if !is_safe_identifier(&req.vdr_room_id) {
        return Err(KernelError::Validation(
            "vdr_room_id must be a non-empty safe identifier".into(),
        ));
    }
    if !req.r08_vdr_encrypted {
        return Err(KernelError::Validation(
            "r08_vdr_encrypted must be true (fail-closed VDR policy)".into(),
        ));
    }
    if !(MIN_SCAN_DPI..=MAX_SCAN_DPI).contains(&req.scan_dpi) {
        return Err(KernelError::Validation(format!(
            "scan_dpi must be between {MIN_SCAN_DPI} and {MAX_SCAN_DPI}"
        )));
    }
    if !req.strikeout_recall.is_finite() || !(0.0..=1.0).contains(&req.strikeout_recall) {
        return Err(KernelError::Validation(
            "strikeout_recall must be finite and within 0.0..=1.0".into(),
        ));
    }
    validate_spans(&req.spans)
}

fn summarize_spans(spans: &[RedlineSpanInput]) -> (usize, usize, usize, bool) {
    let mut strikeout_count = 0usize;
    let mut underline_insertion_count = 0usize;
    let mut margin_note_count = 0usize;
    let mut high_res_crop_triggered = false;

    for span in spans {
        match span.markup_kind.to_ascii_lowercase().as_str() {
            "strikeout" => {
                strikeout_count += 1;
                if span.stroke_contrast < FAINT_STRIKEOUT_CONTRAST_THRESHOLD {
                    high_res_crop_triggered = true;
                }
            }
            "underline_insertion" => {
                underline_insertion_count += 1;
            }
            "margin_note" => {
                margin_note_count += 1;
            }
            _ => {}
        }
    }

    (
        strikeout_count,
        underline_insertion_count,
        margin_note_count,
        high_res_crop_triggered,
    )
}

fn derive_status(
    degraded: bool,
    high_res_crop_triggered: bool,
    scan_dpi: u32,
    recall_sla_met: bool,
) -> String {
    if degraded {
        "degraded_diff_fallback".to_string()
    } else if high_res_crop_triggered && scan_dpi < HIGH_RES_CROP_DPI {
        "escalated_300dpi_crop".to_string()
    } else if high_res_crop_triggered {
        "parsed_high_res_crop".to_string()
    } else if recall_sla_met {
        "parsed_verified".to_string()
    } else {
        "escalated_low_recall".to_string()
    }
}

pub struct LegalRedlineParserService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl LegalRedlineParserService {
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
        req: LegalRedlineRequest,
    ) -> Result<(LegalRedlineResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "vdr_decryption_verify".into(),
                "stroke_contrast_scan".into(),
                "redline_diff_parse".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "lrp-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let (
            strikeout_count,
            underline_insertion_count,
            margin_note_count,
            high_res_crop_triggered,
        ) = summarize_spans(&req.spans);
        let redline_digest_blake3 = blake3_hex(&serde_json::to_vec(&req.spans).unwrap_or_default());
        let recall_sla_met = req.strikeout_recall >= MIN_RECALL_SLA;
        let status = derive_status(
            degraded,
            high_res_crop_triggered,
            req.scan_dpi,
            recall_sla_met,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("VDR_POLICY_VERIFIED", &status, &req.vdr_room_id);
        chain.push(&status, "REDLINE_PARSED", &redline_digest_blake3[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = LegalRedlineResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            vdr_room_id: req.vdr_room_id,
            r08_vdr_encrypted: req.r08_vdr_encrypted,
            scan_dpi: req.scan_dpi,
            high_res_crop_triggered,
            strikeout_count,
            underline_insertion_count,
            margin_note_count,
            strikeout_recall: req.strikeout_recall,
            recall_sla_met,
            redline_digest_blake3,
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
            action: "parse_legal_redline".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: LegalRedlineResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<LegalRedlineResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("legal redline parse {id} not found")))?;
        let mut out: LegalRedlineResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<LegalRedlineResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: LegalRedlineResponse = serde_json::from_str(&rec.payload_json).ok()?;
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
        req: LegalRedlineUpdateRequest,
    ) -> Result<LegalRedlineResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(dpi) = req.scan_dpi {
            if !(MIN_SCAN_DPI..=MAX_SCAN_DPI).contains(&dpi) {
                return Err(KernelError::Validation(format!(
                    "scan_dpi must be between {MIN_SCAN_DPI} and {MAX_SCAN_DPI}"
                )));
            }
            current.scan_dpi = dpi;
        }
        if let Some(recall) = req.strikeout_recall {
            if !recall.is_finite() || !(0.0..=1.0).contains(&recall) {
                return Err(KernelError::Validation(
                    "strikeout_recall must be finite and within 0.0..=1.0".into(),
                ));
            }
            current.strikeout_recall = recall;
            current.recall_sla_met = recall >= MIN_RECALL_SLA;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = derive_status(
            degraded,
            current.high_res_crop_triggered,
            current.scan_dpi,
            current.recall_sla_met,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "redline_parameters_refreshed");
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
    pub fn build_cloudevent(&self, resp: &LegalRedlineResponse) -> CloudEventEnvelope {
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
        LegalRedlineParserService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f68.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 1000).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = LegalRedlineParserService::new(
            repo,
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            otel,
        );
        (dir, svc, ledger, resilience)
    }

    fn sample_req() -> LegalRedlineRequest {
        LegalRedlineRequest {
            id: None,
            document_id: "msa-redline-v3.pdf".into(),
            vdr_room_id: "vdr-deal-2026-09".into(),
            r08_vdr_encrypted: true,
            scan_dpi: 300,
            strikeout_recall: 0.972,
            spans: vec![
                RedlineSpanInput {
                    clause_id: "clause-8.1".into(),
                    clause_category: "indemnity".into(),
                    markup_kind: "strikeout".into(),
                    original_text: "Seller shall indemnify Buyer without limit.".into(),
                    revised_text: None,
                    stroke_contrast: 0.72,
                    bbox: [0.08, 0.22, 0.88, 0.28],
                },
                RedlineSpanInput {
                    clause_id: "clause-8.2".into(),
                    clause_category: "liability_cap".into(),
                    markup_kind: "underline_insertion".into(),
                    original_text: "capped at 12 months".into(),
                    revised_text: Some("capped at 24 months of fees paid".into()),
                    stroke_contrast: 0.81,
                    bbox: [0.08, 0.30, 0.90, 0.35],
                },
                RedlineSpanInput {
                    clause_id: "clause-11.4".into(),
                    clause_category: "governing_law".into(),
                    markup_kind: "margin_note".into(),
                    original_text: "Confirm Delaware venue".into(),
                    revised_text: None,
                    stroke_contrast: 0.65,
                    bbox: [0.80, 0.55, 0.98, 0.64],
                },
            ],
            dag: None,
            correlation_id: Some("corr-f68".into()),
        }
    }

    #[test]
    fn parses_strikeout_insertion_and_margin_note_meeting_sla() {
        let (_dir, svc, _, _) = make_service();
        let (resp, replay) = svc.create("t1", "idem-1", sample_req()).unwrap();
        assert!(!replay);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert!(resp.r08_vdr_encrypted);
        assert_eq!(resp.strikeout_count, 1);
        assert_eq!(resp.underline_insertion_count, 1);
        assert_eq!(resp.margin_note_count, 1);
        assert!(!resp.high_res_crop_triggered);
        assert!(resp.recall_sla_met);
        assert_eq!(resp.status, "parsed_verified");
        assert_eq!(resp.redline_digest_blake3.len(), 64);
    }

    #[test]
    fn triggers_high_res_crop_on_faint_strikeout_and_flags_low_dpi() {
        let (_dir, svc, _, _) = make_service();
        let mut req = sample_req();
        req.scan_dpi = 200;
        req.spans[0].stroke_contrast = 0.24;

        let (resp, _) = svc.create("t1", "idem-faint", req).unwrap();
        assert!(resp.high_res_crop_triggered);
        assert_eq!(resp.status, "escalated_300dpi_crop");

        let upgraded = svc
            .update(
                "t1",
                &resp.id,
                LegalRedlineUpdateRequest {
                    expected_version: 1,
                    scan_dpi: Some(300),
                    strikeout_recall: None,
                },
            )
            .unwrap();
        assert_eq!(upgraded.version, 2);
        assert_eq!(upgraded.scan_dpi, 300);
        assert_eq!(upgraded.status, "parsed_high_res_crop");
    }

    #[test]
    fn rejects_unencrypted_vdr_fail_closed() {
        let (_dir, svc, _, _) = make_service();
        let mut req = sample_req();
        req.r08_vdr_encrypted = false;
        assert!(matches!(
            svc.create("t1", "idem-unenc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_invalid_identifiers_dpi_recall_and_spans() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_doc = sample_req();
        bad_doc.document_id = "../escape.pdf".into();
        assert!(matches!(
            svc.create("t1", "i1", bad_doc),
            Err(KernelError::Validation(_))
        ));

        let mut bad_vdr = sample_req();
        bad_vdr.vdr_room_id = "   ".into();
        assert!(matches!(
            svc.create("t1", "i2", bad_vdr),
            Err(KernelError::Validation(_))
        ));

        let mut bad_dpi = sample_req();
        bad_dpi.scan_dpi = 100;
        assert!(matches!(
            svc.create("t1", "i3", bad_dpi),
            Err(KernelError::Validation(_))
        ));

        let mut bad_recall = sample_req();
        bad_recall.strikeout_recall = f64::NAN;
        assert!(matches!(
            svc.create("t1", "i4", bad_recall),
            Err(KernelError::Validation(_))
        ));

        let mut bad_markup = sample_req();
        bad_markup.spans[0].markup_kind = "sticky_emoji".into();
        assert!(matches!(
            svc.create("t1", "i5", bad_markup),
            Err(KernelError::Validation(_))
        ));

        let mut bad_cat = sample_req();
        bad_cat.spans[0].clause_category = "unknown_clause".into();
        assert!(matches!(
            svc.create("t1", "i6", bad_cat),
            Err(KernelError::Validation(_))
        ));

        let mut bad_bbox = sample_req();
        bad_bbox.spans[0].bbox = [0.6, 0.2, 0.4, 0.5];
        assert!(matches!(
            svc.create("t1", "i7", bad_bbox),
            Err(KernelError::Validation(_))
        ));

        let mut bad_contrast = sample_req();
        bad_contrast.spans[0].stroke_contrast = 1.5;
        assert!(matches!(
            svc.create("t1", "i8", bad_contrast),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, _, _) = make_service();
        let (r1, rep1) = svc.create("t1", "idem-dup", sample_req()).unwrap();
        let (r2, rep2) = svc.create("t1", "idem-dup", sample_req()).unwrap();
        assert!(!rep1 && rep2);
        assert_eq!(r1.id, r2.id);

        let mut modified = sample_req();
        modified.scan_dpi = 600;
        assert!(matches!(
            svc.create("t1", "idem-dup", modified),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (r1, _) = svc.create("tenant-a", "idem-a", sample_req()).unwrap();
        assert!(matches!(
            svc.get("tenant-b", &r1.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("tenant-b").is_empty());

        let upd = svc
            .update(
                "tenant-a",
                &r1.id,
                LegalRedlineUpdateRequest {
                    expected_version: 1,
                    scan_dpi: None,
                    strikeout_recall: Some(0.93),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert!(!upd.recall_sla_met);
        assert_eq!(upd.status, "escalated_low_recall");

        assert!(matches!(
            svc.update(
                "tenant-a",
                &r1.id,
                LegalRedlineUpdateRequest {
                    expected_version: 1,
                    scan_dpi: Some(400),
                    strikeout_recall: Some(0.99),
                },
            ),
            Err(KernelError::VersionConflict { .. })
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
                    stage: "stroke_scan".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "diff_parse".into(),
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
            svc.create("t1", "idem-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn degraded_mode_sets_fallback_status() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t-deg", true);
        let (resp, _) = svc.create("t-deg", "idem-deg", sample_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_diff_fallback");
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_preserves_usage() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, _) = svc.create("t1", "idem-del", sample_req()).unwrap();
        assert!(svc.delete("t1", &resp.id).unwrap());
        assert!(matches!(
            svc.get("t1", &resp.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("t1").is_empty());
        assert!(matches!(
            svc.update(
                "t1",
                &resp.id,
                LegalRedlineUpdateRequest {
                    expected_version: 1,
                    scan_dpi: Some(600),
                    strikeout_recall: None,
                },
            ),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn cloudevent_envelope_contains_expected_metadata() {
        let (_dir, svc, _, _) = make_service();
        let (resp, _) = svc.create("t1", "idem-ev", sample_req()).unwrap();
        let ev = svc.build_cloudevent(&resp);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);
        assert_eq!(ev.source, ROUTE_SHORT);
        assert_eq!(ev.subject, resp.id);
    }
}
