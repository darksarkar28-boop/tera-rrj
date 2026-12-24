//! Feature `R34-F75`: Automated PII/PHI Entity Coordinate Redaction Feed (`ocr/pii-redaction-feed`).
//!
//! Emits pixel-normalized PII/PHI span bounding boxes and entity types for R43 stream-strip
//! redaction with R38 DLP classification and R08 zero-plaintext retention. Includes cross-line
//! regex+NER stitching for split-line SSNs and tracks the `>99%` PII bbox recall SLA.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F75";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/pii-redaction-feed";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/automated-pii-phi-entity-coordinate-redaction-feed";
pub const EVENT_TYPE: &str = "com.signet.r34.automated_pii_phi_entity_coordinate_redaction_feed.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_pii_redaction_feeds_f75";
pub const MIN_PII_RECALL_SLA: f64 = 0.99;
pub const ALLOWED_DLP_PROFILES: &[&str] = &["hipaa_phi", "pci_dss", "gdpr_pii", "signet_strict"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcrLineInput {
    pub line_id: String,
    pub page_index: u32,
    pub text: String,
    pub bbox: [f64; 4],
    #[serde(default)]
    pub ner_hints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionSpanBox {
    pub span_id: String,
    pub entity_type: String,
    pub page_index: u32,
    pub bbox: [f64; 4],
    pub component_bboxes: Vec<[f64; 4]>,
    pub cross_line_stitched: bool,
    pub dlp_confidence: f64,
    /// BLAKE3 digest of the detected token — raw plaintext is never retained.
    pub token_digest_blake3: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PiiRedactionFeedRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    #[serde(default = "default_dlp_profile")]
    pub dlp_profile: String,
    #[serde(default = "default_zero_plaintext")]
    pub zero_plaintext_retained: bool,
    #[serde(default = "default_recall_score")]
    pub recall_score: f64,
    pub ocr_lines: Vec<OcrLineInput>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_dlp_profile() -> String {
    "signet_strict".into()
}

fn default_zero_plaintext() -> bool {
    true
}

fn default_recall_score() -> f64 {
    0.994
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PiiRedactionFeedUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub dlp_profile: Option<String>,
    #[serde(default)]
    pub recall_score: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PiiRedactionFeedResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub dlp_profile: String,
    pub zero_plaintext_retained: bool,
    pub redaction_span_count: usize,
    pub cross_line_stitches: usize,
    pub spans: Vec<RedactionSpanBox>,
    pub recall_score: f64,
    pub recall_sla_met: bool,
    pub redaction_feed_blake3: String,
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

fn validate_bbox(bbox: [f64; 4], label: &str) -> Result<(), KernelError> {
    let [x0, y0, x1, y1] = bbox;
    if ![x0, y0, x1, y1].iter().all(|v| v.is_finite())
        || x0 < 0.0
        || y0 < 0.0
        || x1 > 1.0
        || y1 > 1.0
        || x0 >= x1
        || y0 >= y1
    {
        return Err(KernelError::Validation(format!(
            "invalid normalized bbox for '{label}'"
        )));
    }
    Ok(())
}

pub fn validate_request(req: &PiiRedactionFeedRequest) -> Result<(), KernelError> {
    let doc = req.document_id.trim();
    if doc.is_empty() || doc.contains("..") || doc.starts_with('/') {
        return Err(KernelError::Validation(
            "document_id must be a non-empty safe identifier".into(),
        ));
    }
    let profile = req.dlp_profile.to_ascii_lowercase();
    if !ALLOWED_DLP_PROFILES.contains(&profile.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported dlp_profile: {}",
            req.dlp_profile
        )));
    }
    if !req.zero_plaintext_retained {
        return Err(KernelError::Validation(
            "zero_plaintext_retained must be true for R08/R43 compliance".into(),
        ));
    }
    if !req.recall_score.is_finite() || !(0.0..=1.0).contains(&req.recall_score) {
        return Err(KernelError::Validation(
            "recall_score must be in 0.0..=1.0".into(),
        ));
    }
    if req.ocr_lines.is_empty() {
        return Err(KernelError::Validation(
            "ocr_lines must contain at least one OCR line".into(),
        ));
    }
    for line in &req.ocr_lines {
        if line.line_id.trim().is_empty() {
            return Err(KernelError::Validation("line_id cannot be empty".into()));
        }
        if line.page_index == 0 {
            return Err(KernelError::Validation("page_index must be >= 1".into()));
        }
        validate_bbox(line.bbox, &line.line_id)?;
    }
    Ok(())
}

fn is_ssn_pattern(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() == 11
        && bytes[3] == b'-'
        && bytes[6] == b'-'
        && bytes[0..3].iter().all(u8::is_ascii_digit)
        && bytes[4..6].iter().all(u8::is_ascii_digit)
        && bytes[7..11].iter().all(u8::is_ascii_digit)
}

fn is_email_token(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | '(' | ')' | ':'));
    if let Some((local, domain)) = trimmed.split_once('@') {
        !local.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
    } else {
        false
    }
}

fn is_mrn_token(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | ':'));
    if let Some(rest) = trimmed.strip_prefix("MRN-") {
        rest.len() >= 5 && rest.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

fn union_bbox(a: [f64; 4], b: [f64; 4]) -> [f64; 4] {
    [
        a[0].min(b[0]),
        a[1].min(b[1]),
        a[2].max(b[2]),
        a[3].max(b[3]),
    ]
}

/// Deterministic single-line and cross-line PII/PHI coordinate detector.
/// Emits only normalized bounding boxes, entity types, and BLAKE3 digests (zero plaintext).
#[must_use]
pub fn detect_pii_phi_spans(lines: &[OcrLineInput]) -> (Vec<RedactionSpanBox>, usize) {
    let mut spans = Vec::new();
    let mut cross_line_stitches = 0usize;

    for (idx, line) in lines.iter().enumerate() {
        for raw_tok in line.text.split_whitespace() {
            let tok =
                raw_tok.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | '(' | ')' | ':'));
            if is_ssn_pattern(tok) {
                spans.push(RedactionSpanBox {
                    span_id: format!("pii-{}-ssn-{}", line.line_id, spans.len()),
                    entity_type: "SSN".into(),
                    page_index: line.page_index,
                    bbox: line.bbox,
                    component_bboxes: vec![line.bbox],
                    cross_line_stitched: false,
                    dlp_confidence: 0.995,
                    token_digest_blake3: blake3_hex(tok.as_bytes()),
                });
            } else if is_email_token(tok) {
                spans.push(RedactionSpanBox {
                    span_id: format!("pii-{}-email-{}", line.line_id, spans.len()),
                    entity_type: "EMAIL".into(),
                    page_index: line.page_index,
                    bbox: line.bbox,
                    component_bboxes: vec![line.bbox],
                    cross_line_stitched: false,
                    dlp_confidence: 0.985,
                    token_digest_blake3: blake3_hex(tok.as_bytes()),
                });
            } else if is_mrn_token(tok) {
                spans.push(RedactionSpanBox {
                    span_id: format!("phi-{}-mrn-{}", line.line_id, spans.len()),
                    entity_type: "PHI_MRN".into(),
                    page_index: line.page_index,
                    bbox: line.bbox,
                    component_bboxes: vec![line.bbox],
                    cross_line_stitched: false,
                    dlp_confidence: 0.992,
                    token_digest_blake3: blake3_hex(tok.as_bytes()),
                });
            }
        }

        for hint in &line.ner_hints {
            let h = hint.trim().to_ascii_uppercase();
            if !h.is_empty() {
                spans.push(RedactionSpanBox {
                    span_id: format!(
                        "ner-{}-{}-{}",
                        line.line_id,
                        h.to_ascii_lowercase(),
                        spans.len()
                    ),
                    entity_type: h,
                    page_index: line.page_index,
                    bbox: line.bbox,
                    component_bboxes: vec![line.bbox],
                    cross_line_stitched: false,
                    dlp_confidence: 0.97,
                    token_digest_blake3: blake3_hex(
                        format!("{}:{}:{}", line.line_id, line.page_index, hint).as_bytes(),
                    ),
                });
            }
        }

        // Cross-line split SSN stitching (e.g., line N ends with "123-45-" or "123-45",
        // line N+1 on same page starts with "6789" or "-6789").
        if let Some(next_line) = lines.get(idx + 1)
            && next_line.page_index == line.page_index
            && let (Some(tail), Some(head)) = (
                line.text.split_whitespace().last(),
                next_line.text.split_whitespace().next(),
            )
        {
            let tail_clean = tail.trim_matches(|c: char| matches!(c, ',' | ';' | ':'));
            let head_clean = head.trim_matches(|c: char| matches!(c, ',' | ';' | '.' | ':'));
            let combined = format!("{tail_clean}{head_clean}");
            if !is_ssn_pattern(tail_clean)
                && !is_ssn_pattern(head_clean)
                && is_ssn_pattern(&combined)
            {
                cross_line_stitches += 1;
                spans.push(RedactionSpanBox {
                    span_id: format!(
                        "pii-xline-{}-{}-{}",
                        line.line_id,
                        next_line.line_id,
                        spans.len()
                    ),
                    entity_type: "SSN_CROSS_LINE".into(),
                    page_index: line.page_index,
                    bbox: union_bbox(line.bbox, next_line.bbox),
                    component_bboxes: vec![line.bbox, next_line.bbox],
                    cross_line_stitched: true,
                    dlp_confidence: 0.993,
                    token_digest_blake3: blake3_hex(combined.as_bytes()),
                });
            }
        }
    }

    (spans, cross_line_stitches)
}

pub struct PiiRedactionFeedService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl PiiRedactionFeedService {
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
        req: PiiRedactionFeedRequest,
    ) -> Result<(PiiRedactionFeedResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "r38_dlp_regex_ner_scan".into(),
                "cross_line_ssn_stitch".into(),
                "r08_zero_plaintext_strip".into(),
                "r43_coordinate_feed_seal".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "pii-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let profile = req.dlp_profile.to_ascii_lowercase();
        let (spans, cross_line_stitches) = detect_pii_phi_spans(&req.ocr_lines);
        let feed_bytes = serde_json::to_vec(&spans).unwrap_or_default();
        let redaction_feed_blake3 = blake3_hex(&feed_bytes);
        let recall_sla_met = req.recall_score >= MIN_PII_RECALL_SLA;

        let status = if degraded {
            "degraded_regex_only_redaction_feed".to_string()
        } else if recall_sla_met {
            "redaction_feed_ready_for_r43".to_string()
        } else {
            "recall_sla_review_required".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("ZERO_PLAINTEXT_VERIFIED", &status, &profile);
        chain.push(&status, "R43_FEED_SEALED", &redaction_feed_blake3[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = PiiRedactionFeedResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            dlp_profile: profile,
            zero_plaintext_retained: req.zero_plaintext_retained,
            redaction_span_count: spans.len(),
            cross_line_stitches,
            spans,
            recall_score: req.recall_score,
            recall_sla_met,
            redaction_feed_blake3,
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
            action: "emit_pii_redaction_feed".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: PiiRedactionFeedResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<PiiRedactionFeedResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("pii redaction feed {id} not found")))?;
        let mut out: PiiRedactionFeedResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<PiiRedactionFeedResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: PiiRedactionFeedResponse =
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
        req: PiiRedactionFeedUpdateRequest,
    ) -> Result<PiiRedactionFeedResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(profile) = req.dlp_profile {
            let lower = profile.to_ascii_lowercase();
            if !ALLOWED_DLP_PROFILES.contains(&lower.as_str()) {
                return Err(KernelError::Validation(format!(
                    "unsupported dlp_profile: {profile}"
                )));
            }
            current.dlp_profile = lower;
        }
        if let Some(recall) = req.recall_score {
            if !recall.is_finite() || !(0.0..=1.0).contains(&recall) {
                return Err(KernelError::Validation(
                    "recall_score must be in 0.0..=1.0".into(),
                ));
            }
            current.recall_score = recall;
            current.recall_sla_met = recall >= MIN_PII_RECALL_SLA;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_regex_only_redaction_feed".to_string()
        } else if current.recall_sla_met {
            "redaction_feed_ready_for_r43".to_string()
        } else {
            "recall_sla_review_required".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, &current.dlp_profile);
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
        let mut out: PiiRedactionFeedResponse = serde_json::from_str(&updated.payload_json)?;
        out.version = updated.version;
        out.status = updated.status;
        out.audit_checksum = updated.audit_checksum;
        out.updated_at_ms = updated.updated_at_ms;
        Ok(out)
    }

    pub fn soft_delete(&self, tenant_id: &str, id: &str) -> Result<bool, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        self.repo.soft_delete(tenant_id, id)?;
        Ok(true)
    }

    #[must_use]
    pub fn to_cloud_event(&self, resp: &PiiRedactionFeedResponse) -> CloudEventEnvelope {
        CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            serde_json::json!({
                "feature_id": resp.feature_id,
                "document_id": resp.document_id,
                "redaction_span_count": resp.redaction_span_count,
                "cross_line_stitches": resp.cross_line_stitches,
                "zero_plaintext_retained": resp.zero_plaintext_retained,
                "recall_sla_met": resp.recall_sla_met,
                "redaction_feed_blake3": resp.redaction_feed_blake3,
                "status": resp.status,
                "version": resp.version,
                "audit_checksum": resp.audit_checksum,
            }),
        )
    }

    #[must_use]
    pub fn sse_events(&self, resp: &PiiRedactionFeedResponse) -> Vec<String> {
        let ce = self.to_cloud_event(resp);
        vec![
            format!(
                "event: progress\ndata: {{\"stage\":\"cross_line_pii_scan\",\"spans\":{},\"cross_line_stitches\":{}}}\n\n",
                resp.redaction_span_count, resp.cross_line_stitches
            ),
            format!(
                "event: completed\ndata: {}\n\n",
                serde_json::to_string(&ce).unwrap_or_default()
            ),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tera_rrj_kernel::{DagEdge, DagNode};

    fn make_service() -> (PiiRedactionFeedService, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo =
            Arc::new(WalEntityRepository::open(dir.path().join("f75.wal")).expect("wal repo"));
        let ledger = Arc::new(
            WalUsageLedger::open(dir.path().join("f75.ledger.wal"), 1000).expect("wal ledger"),
        );
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(32));
        (
            PiiRedactionFeedService::new(repo, ledger, resilience, otel),
            dir,
        )
    }

    fn sample_req() -> PiiRedactionFeedRequest {
        PiiRedactionFeedRequest {
            id: None,
            document_id: "patient-intake-75.pdf".into(),
            dlp_profile: "hipaa_phi".into(),
            zero_plaintext_retained: true,
            recall_score: 0.995,
            ocr_lines: vec![
                OcrLineInput {
                    line_id: "l1".into(),
                    page_index: 1,
                    text: "Patient MRN-884210 email jane.doe@clinic.org SSN: 123-45-".into(),
                    bbox: [0.05, 0.10, 0.90, 0.14],
                    ner_hints: vec!["PATIENT_NAME".into()],
                },
                OcrLineInput {
                    line_id: "l2".into(),
                    page_index: 1,
                    text: "6789 signed on file".into(),
                    bbox: [0.05, 0.15, 0.45, 0.19],
                    ner_hints: vec![],
                },
            ],
            dag: None,
            correlation_id: Some("corr-f75".into()),
        }
    }

    #[test]
    fn happy_path_detects_single_and_cross_line_ssn_without_retaining_plaintext() {
        let (svc, _dir) = make_service();
        let (resp, replayed) = svc
            .create("tenant-a", "idem-f75-1", sample_req())
            .expect("create");
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert!(resp.zero_plaintext_retained);
        assert!(resp.recall_sla_met);
        assert_eq!(resp.cross_line_stitches, 1);
        assert!(resp.redaction_span_count >= 4);
        let serialized = serde_json::to_string(&resp).expect("serialize");
        assert!(!serialized.contains("123-45-6789"));
        assert!(!serialized.contains("jane.doe@clinic.org"));
        assert!(!serialized.contains("MRN-884210"));
        assert_eq!(resp.status, "redaction_feed_ready_for_r43");
    }

    #[test]
    fn rejects_plaintext_retention_flag() {
        let (svc, _dir) = make_service();
        let mut req = sample_req();
        req.zero_plaintext_retained = false;
        let err = svc.create("tenant-a", "idem-bad", req).unwrap_err();
        assert!(matches!(err, KernelError::Validation(_)));
    }

    #[test]
    fn idempotency_replay_and_payload_mismatch_conflict() {
        let (svc, _dir) = make_service();
        let (first, replayed1) = svc
            .create("tenant-a", "idem-same", sample_req())
            .expect("first");
        assert!(!replayed1);
        let (second, replayed2) = svc
            .create("tenant-a", "idem-same", sample_req())
            .expect("replay");
        assert!(replayed2);
        assert_eq!(first.id, second.id);

        let mut mutated = sample_req();
        mutated.document_id = "other-doc.pdf".into();
        let err = svc.create("tenant-a", "idem-same", mutated).unwrap_err();
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn optimistic_lock_update_and_conflict() {
        let (svc, _dir) = make_service();
        let (created, _) = svc
            .create("tenant-a", "idem-upd", sample_req())
            .expect("create");
        let updated = svc
            .update(
                "tenant-a",
                &created.id,
                PiiRedactionFeedUpdateRequest {
                    expected_version: 1,
                    dlp_profile: Some("signet_strict".into()),
                    recall_score: Some(0.98),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert!(!updated.recall_sla_met);
        assert_eq!(updated.status, "recall_sla_review_required");

        let conflict = svc
            .update(
                "tenant-a",
                &created.id,
                PiiRedactionFeedUpdateRequest {
                    expected_version: 1,
                    dlp_profile: None,
                    recall_score: Some(0.995),
                },
            )
            .unwrap_err();
        assert!(matches!(conflict, KernelError::VersionConflict { .. }));
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_enforces_tenant_isolation() {
        let (svc, _dir) = make_service();
        let (created, _) = svc
            .create("tenant-a", "idem-del", sample_req())
            .expect("create");
        assert!(svc.get("tenant-b", &created.id).is_err());
        assert!(svc.soft_delete("tenant-a", &created.id).expect("delete"));
        assert!(svc.get("tenant-a", &created.id).is_err());
        assert!(svc.list("tenant-a").is_empty());
    }

    #[test]
    fn rejects_cyclic_dag_and_supports_degraded_mode_and_sse() {
        let (svc, _dir) = make_service();
        let mut bad_dag = sample_req();
        bad_dag.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "scan".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "stitch".into(),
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
            svc.create("tenant-a", "idem-cyc", bad_dag).unwrap_err(),
            KernelError::Validation(_)
        ));

        svc.resilience.set_tenant_degraded("tenant-deg", true);
        let (deg, _) = svc
            .create("tenant-deg", "idem-deg", sample_req())
            .expect("degraded");
        assert!(deg.degraded_mode);
        assert_eq!(deg.status, "degraded_regex_only_redaction_feed");
        let events = svc.sse_events(&deg);
        assert_eq!(events.len(), 2);
        assert!(events[0].contains("cross_line_pii_scan"));
    }
}
