//! Feature `R34-F56`: Multi-Document Packet Boundary & Doc-Type Classifier (`ocr/packet-splitter`).
//!
//! Metadata-only grouping over supplied page embeddings, emitting deterministic `split_indices`
//! (`start_page..=end_page` ranges) and zero-PII doc-type tags, with a 2-page context window
//! for single-page exhibit handling and review proposals when supplied confidence is low.
//! No model execution, real R38 dispatch or independent F1 evidence occurs here.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F56";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/packet-splitter";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/multi-document-packet-boundary-doc-type-classifier";
pub const EVENT_TYPE: &str = "com.signet.r34.multi_document_packet_boundary_doc_type_classifier.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_packet_splits_f56";
pub const TARGET_BOUNDARY_SPLIT_F1: f64 = 0.97;
pub const DEFAULT_ESCALATION_THRESHOLD: f64 = 0.85;
pub const DEFAULT_SIMILARITY_THRESHOLD: f64 = 0.45;
pub const ALLOWED_DOC_TYPES: &[&str] = &[
    "mortgage_note",
    "w2_tax",
    "bank_statement",
    "medical_claim",
    "lab_report",
    "id_card",
    "exhibit",
    "closing_disclosure",
    "insurance_eob",
    "paystub",
    "title_deed",
    "power_of_attorney",
    "unknown",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketPageInput {
    pub page_index: u32,
    pub embedding: Vec<f32>,
    #[serde(default)]
    pub doc_type_hint: Option<String>,
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PacketSplitSegment {
    pub segment_index: usize,
    pub start_page: u32,
    pub end_page: u32,
    pub doc_type_tag: String,
    pub min_confidence: f64,
    pub context_window_used: bool,
    pub escalated_to_r38: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketSplitterRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub packet_id: String,
    #[serde(default = "default_model_id")]
    pub model_id: String,
    pub pages: Vec<PacketPageInput>,
    #[serde(default = "default_two_page_window")]
    pub two_page_context_window: bool,
    #[serde(default = "default_escalation_threshold")]
    pub escalation_threshold: f64,
    #[serde(default = "default_similarity_threshold")]
    pub boundary_similarity_threshold: f64,
    #[serde(default)]
    pub boundary_split_f1: f64,
    #[serde(default)]
    pub zero_pii_tags: Vec<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_model_id() -> String {
    "external-embedding-metadata-v1".to_string()
}

fn default_two_page_window() -> bool {
    true
}

fn default_escalation_threshold() -> f64 {
    DEFAULT_ESCALATION_THRESHOLD
}

fn default_similarity_threshold() -> f64 {
    DEFAULT_SIMILARITY_THRESHOLD
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketSplitterUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub two_page_context_window: Option<bool>,
    #[serde(default)]
    pub escalation_threshold: Option<f64>,
    #[serde(default)]
    pub boundary_similarity_threshold: Option<f64>,
    #[serde(default)]
    pub boundary_split_f1: Option<f64>,
    #[serde(default)]
    pub zero_pii_tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketSplitterResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub packet_id: String,
    pub model_id: String,
    pub page_count: u32,
    pub split_indices: Vec<PacketSplitSegment>,
    pub zero_pii_tags: Vec<String>,
    pub two_page_context_window: bool,
    pub escalation_threshold: f64,
    pub boundary_similarity_threshold: f64,
    pub edge_case_escalations: Vec<u32>,
    pub boundary_split_f1: f64,
    pub boundary_split_f1_sla_met: bool,
    pub zero_pii_verified: bool,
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

fn contains_ssn_pattern(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 11 {
        return false;
    }
    for win in bytes.windows(11) {
        if win[3] == b'-'
            && win[6] == b'-'
            && win[0..3].iter().all(|b| b.is_ascii_digit())
            && win[4..6].iter().all(|b| b.is_ascii_digit())
            && win[7..11].iter().all(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn contains_long_digit_run(s: &str, min_len: usize) -> bool {
    let mut run = 0usize;
    for b in s.bytes() {
        if b.is_ascii_digit() {
            run += 1;
            if run >= min_len {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// Enforces zero-PII doc-type tag policy: rejects empty tags, email addresses, SSN patterns,
/// long numeric identifiers (>=9 digits), and tags outside the allowed taxonomy.
pub fn validate_zero_pii_tag(tag: &str) -> Result<String, KernelError> {
    let trimmed = tag.trim();
    if trimmed.is_empty() {
        return Err(KernelError::Validation(
            "zero-PII doc-type tag cannot be empty".into(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains('@')
        || contains_ssn_pattern(&lower)
        || contains_long_digit_run(&lower, 9)
        || lower.starts_with("ssn:")
        || lower.starts_with("email:")
        || lower.starts_with("phone:")
    {
        return Err(KernelError::Validation(
            "tag rejected by zero-PII policy".into(),
        ));
    }
    if !ALLOWED_DOC_TYPES.contains(&lower.as_str()) {
        return Err(KernelError::Validation("unsupported doc-type tag".into()));
    }
    Ok(lower)
}

#[must_use]
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0_f64;
    let mut norm_a = 0.0_f64;
    let mut norm_b = 0.0_f64;
    for (x, y) in a.iter().zip(b.iter()) {
        let xf = f64::from(*x);
        let yf = f64::from(*y);
        dot += xf * yf;
        norm_a += xf * xf;
        norm_b += yf * yf;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

pub fn validate_request(req: &PacketSplitterRequest) -> Result<(), KernelError> {
    if req.packet_id.trim().is_empty() {
        return Err(KernelError::Validation("packet_id is required".into()));
    }
    if req.model_id.trim().is_empty() {
        return Err(KernelError::Validation("model_id is required".into()));
    }
    if req.pages.is_empty() || req.pages.len() > 300 {
        return Err(KernelError::Validation(
            "pages must contain 1 to 300 pages".into(),
        ));
    }
    if !req.escalation_threshold.is_finite() || !(0.0..=1.0).contains(&req.escalation_threshold) {
        return Err(KernelError::Validation(
            "escalation_threshold must be within 0.0..=1.0".into(),
        ));
    }
    if !req.boundary_similarity_threshold.is_finite()
        || !(-1.0..=1.0).contains(&req.boundary_similarity_threshold)
    {
        return Err(KernelError::Validation(
            "boundary_similarity_threshold must be within -1.0..=1.0".into(),
        ));
    }
    if !req.boundary_split_f1.is_finite() || !(0.0..=1.0).contains(&req.boundary_split_f1) {
        return Err(KernelError::Validation(
            "boundary_split_f1 must be within 0.0..=1.0".into(),
        ));
    }
    let expected_dim = req.pages[0].embedding.len();
    if expected_dim == 0 || expected_dim > 4096 {
        return Err(KernelError::Validation(
            "page embeddings must contain 1 to 4096 elements".into(),
        ));
    }
    for (index, page) in req.pages.iter().enumerate() {
        if page.page_index as usize != index + 1 {
            return Err(KernelError::Validation(
                "page indices must be contiguous and start at one".into(),
            ));
        }
        if page.embedding.iter().all(|v| *v == 0.0) {
            return Err(KernelError::Validation("zero-norm page embedding".into()));
        }
        if page.embedding.len() != expected_dim {
            return Err(KernelError::Validation(
                "all page embeddings must share the same dimension".into(),
            ));
        }
        if page.embedding.iter().any(|v| !v.is_finite()) {
            return Err(KernelError::Validation(
                "page embeddings must contain only finite floats".into(),
            ));
        }
        if !page.confidence.is_finite() || !(0.0..=1.0).contains(&page.confidence) {
            return Err(KernelError::Validation(
                "page confidence must be within 0.0..=1.0".into(),
            ));
        }
        if let Some(hint) = &page.doc_type_hint {
            validate_zero_pii_tag(hint)?;
        }
    }
    for tag in &req.zero_pii_tags {
        validate_zero_pii_tag(tag)?;
    }
    Ok(())
}

/// Deterministic grouping over supplied page embeddings with optional 2-page context window
/// to classify single-page exhibits without introducing spurious parent-document splits.
#[must_use]
pub fn classify_and_split(
    pages: &[PacketPageInput],
    two_page_context_window: bool,
    escalation_threshold: f64,
    boundary_similarity_threshold: f64,
    degraded_mode: bool,
) -> (Vec<PacketSplitSegment>, Vec<u32>, Vec<String>) {
    if pages.is_empty() {
        return (Vec::new(), Vec::new(), Vec::new());
    }
    let mut escalations = Vec::new();
    let mut tag_set = BTreeSet::new();

    for page in pages {
        if page.confidence < escalation_threshold {
            escalations.push(page.page_index);
        }
    }

    let first_tag = pages[0]
        .doc_type_hint
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "unknown".to_string());
    tag_set.insert(first_tag.clone());

    let mut segments = vec![PacketSplitSegment {
        segment_index: 0,
        start_page: pages[0].page_index,
        end_page: pages[0].page_index,
        doc_type_tag: first_tag,
        min_confidence: pages[0].confidence,
        context_window_used: false,
        escalated_to_r38: pages[0].confidence < escalation_threshold,
    }];

    let mut last_anchor_idx = 0usize;
    for i in 1..pages.len() {
        let prev = &pages[last_anchor_idx];
        let curr = &pages[i];
        let curr_tag = curr
            .doc_type_hint
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_else(|| "unknown".to_string());
        let curr_escalated = curr.confidence < escalation_threshold;
        let sim_prev = cosine_similarity(&prev.embedding, &curr.embedding);

        let mut split_here = false;
        let mut used_window = false;

        let active_tag = segments
            .last()
            .map(|s| s.doc_type_tag.as_str())
            .unwrap_or("unknown");

        if degraded_mode {
            split_here = curr_tag != active_tag && curr_tag != "unknown";
        } else if two_page_context_window && let Some(next) = pages.get(i + 1) {
            let next_tag = next
                .doc_type_hint
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "unknown".to_string());
            let prev_next_sim = cosine_similarity(&prev.embedding, &next.embedding);
            let neighbors_match = (active_tag != "unknown" && active_tag == next_tag)
                || prev_next_sim >= boundary_similarity_threshold;

            if curr_tag == "exhibit" {
                // Single-page exhibit: isolate accurately with 2-page context window flag.
                split_here = true;
                used_window = true;
            } else if neighbors_match && curr.confidence < escalation_threshold {
                // Noisy low-confidence interior page sandwiched by matching neighbors: absorb.
                split_here = false;
                used_window = true;
            } else if (curr_tag != "unknown" && curr_tag != active_tag)
                || sim_prev < boundary_similarity_threshold
            {
                split_here = true;
            }
        } else if (curr_tag != "unknown" && curr_tag != active_tag)
            || sim_prev < boundary_similarity_threshold
        {
            split_here = true;
        }

        if split_here {
            let seg_idx = segments.len();
            let chosen_tag = if curr_tag == "unknown" {
                "unknown".to_string()
            } else {
                curr_tag.clone()
            };
            tag_set.insert(chosen_tag.clone());
            segments.push(PacketSplitSegment {
                segment_index: seg_idx,
                start_page: curr.page_index,
                end_page: curr.page_index,
                doc_type_tag: chosen_tag,
                min_confidence: curr.confidence,
                context_window_used: used_window,
                escalated_to_r38: curr_escalated,
            });
            last_anchor_idx = i;
        } else if let Some(last) = segments.last_mut() {
            last.end_page = curr.page_index;
            last.min_confidence = last.min_confidence.min(curr.confidence);
            last.context_window_used |= used_window;
            last.escalated_to_r38 |= curr_escalated;
            if !used_window {
                last_anchor_idx = i;
            }
        }
    }

    (segments, escalations, tag_set.into_iter().collect())
}

fn metadata_status(status: &str) -> &str {
    match status {
        "classified_split_ready" => "metadata_only_split_proposal",
        "escalated_r38_review" => "metadata_only_review_requested",
        "degraded_rule_fallback" => "metadata_only_degraded_fallback",
        other => other,
    }
}

pub struct PacketSplitterService {
    repo: Arc<WalEntityRepository>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl PacketSplitterService {
    pub fn new(
        repo: Arc<WalEntityRepository>,
        _ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Self {
        Self {
            repo,
            resilience,
            otel,
        }
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: PacketSplitterRequest,
    ) -> Result<(PacketSplitterResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "external_embedding_metadata_only".into(),
                "two_page_context_boundary_score".into(),
                "zero_pii_tag_verify_and_emit".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let key = req
            .id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&request_digest);
        let id = format!(
            "f56-{}",
            blake3_hex(&serde_json::to_vec(&(tenant_id, key))?)
        );

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        let (split_indices, edge_case_escalations, derived_tags) = classify_and_split(
            &req.pages,
            req.two_page_context_window,
            req.escalation_threshold,
            req.boundary_similarity_threshold,
            degraded,
        );

        let mut merged_tags: BTreeSet<String> = derived_tags.into_iter().collect();
        for tag in req.zero_pii_tags {
            merged_tags.insert(tag.trim().to_ascii_lowercase());
        }
        let zero_pii_tags: Vec<String> = merged_tags.into_iter().collect();

        let status = if degraded {
            "metadata_only_degraded_fallback".to_string()
        } else if !edge_case_escalations.is_empty() {
            "metadata_only_review_requested".to_string()
        } else {
            "metadata_only_split_proposal".to_string()
        };

        let boundary_split_f1_sla_met = false;
        let page_count = req.pages.len() as u32;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("METADATA_RECEIVED", &status, &format!("pages={page_count}"));
        chain.push(
            &status,
            if edge_case_escalations.is_empty() {
                "PROPOSAL_EMITTED"
            } else {
                "REVIEW_REQUESTED_NOT_DISPATCHED"
            },
            "closed_taxonomy_only",
        );

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = PacketSplitterResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            packet_id: req.packet_id,
            model_id: req.model_id,
            page_count,
            split_indices,
            zero_pii_tags,
            two_page_context_window: req.two_page_context_window,
            escalation_threshold: req.escalation_threshold,
            boundary_similarity_threshold: req.boundary_similarity_threshold,
            edge_case_escalations,
            boundary_split_f1: 0.0,
            boundary_split_f1_sla_met,
            zero_pii_verified: false,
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

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: if degraded {
                "packet_split_degraded".to_string()
            } else {
                "packet_split_metadata_only".to_string()
            },
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: PacketSplitterResponse = serde_json::from_str(&record.payload_json)?;
        out.boundary_split_f1 = 0.0;
        out.boundary_split_f1_sla_met = false;
        out.zero_pii_verified = false;
        out.version = record.version;
        out.status = metadata_status(&record.status).into();
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<PacketSplitterResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("packet split {id} not found")))?;
        let mut out: PacketSplitterResponse = serde_json::from_str(&record.payload_json)?;
        out.boundary_split_f1 = 0.0;
        out.boundary_split_f1_sla_met = false;
        out.zero_pii_verified = false;
        out.version = record.version;
        out.status = metadata_status(&record.status).into();
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<PacketSplitterResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: PacketSplitterResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
                out.boundary_split_f1 = 0.0;
                out.boundary_split_f1_sla_met = false;
                out.zero_pii_verified = false;
                out.version = rec.version;
                out.status = metadata_status(&rec.status).into();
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
        req: PacketSplitterUpdateRequest,
    ) -> Result<PacketSplitterResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;

        if let Some(window) = req.two_page_context_window {
            current.two_page_context_window = window;
        }
        if let Some(thr) = req.escalation_threshold {
            if !thr.is_finite() || !(0.0..=1.0).contains(&thr) {
                return Err(KernelError::Validation(
                    "escalation_threshold must be within 0.0..=1.0".into(),
                ));
            }
            current.escalation_threshold = thr;
        }
        if let Some(sim_thr) = req.boundary_similarity_threshold {
            if !sim_thr.is_finite() || !(-1.0..=1.0).contains(&sim_thr) {
                return Err(KernelError::Validation(
                    "boundary_similarity_threshold must be within -1.0..=1.0".into(),
                ));
            }
            current.boundary_similarity_threshold = sim_thr;
        }
        if let Some(f1) = req.boundary_split_f1 {
            if !f1.is_finite() || !(0.0..=1.0).contains(&f1) {
                return Err(KernelError::Validation(
                    "boundary_split_f1 must be within 0.0..=1.0".into(),
                ));
            }
            current.boundary_split_f1 = 0.0;
            current.boundary_split_f1_sla_met = false;
        }
        if let Some(tags) = req.zero_pii_tags {
            let mut validated = BTreeSet::new();
            for tag in tags {
                validated.insert(validate_zero_pii_tag(&tag)?);
            }
            current.zero_pii_tags = validated.into_iter().collect();
            current.zero_pii_verified = false;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        if degraded {
            current.status = "metadata_only_degraded_fallback".to_string();
        } else if !current.edge_case_escalations.is_empty() {
            current.status = "metadata_only_review_requested".to_string();
        } else {
            current.status = "metadata_only_split_proposal".to_string();
        }

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "thresholds_or_tags_updated");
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
    pub fn build_cloudevent(&self, resp: &PacketSplitterResponse) -> CloudEventEnvelope {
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
        PacketSplitterService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f56.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 500).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            PacketSplitterService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> PacketSplitterRequest {
        PacketSplitterRequest {
            id: None,
            packet_id: "loan-packet-2026-001.pdf".into(),
            model_id: "onnx-page-embed-boundary-v1".into(),
            pages: vec![
                PacketPageInput {
                    page_index: 1,
                    embedding: vec![1.0, 0.0, 0.0],
                    doc_type_hint: Some("mortgage_note".into()),
                    confidence: 0.96,
                },
                PacketPageInput {
                    page_index: 2,
                    embedding: vec![0.98, 0.1, 0.0],
                    doc_type_hint: Some("mortgage_note".into()),
                    confidence: 0.95,
                },
                PacketPageInput {
                    page_index: 3,
                    embedding: vec![0.0, 1.0, 0.0],
                    doc_type_hint: Some("w2_tax".into()),
                    confidence: 0.94,
                },
                PacketPageInput {
                    page_index: 4,
                    embedding: vec![0.0, 0.0, 1.0],
                    doc_type_hint: Some("bank_statement".into()),
                    confidence: 0.92,
                },
            ],
            two_page_context_window: true,
            escalation_threshold: 0.85,
            boundary_similarity_threshold: 0.45,
            boundary_split_f1: 0.982,
            zero_pii_tags: vec!["closing_disclosure".into()],
            dag: None,
            correlation_id: Some("corr-f56".into()),
        }
    }

    #[test]
    fn splits_multi_doc_packet_into_deterministic_ranges_and_zero_pii_tags() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.page_count, 4);
        assert_eq!(resp.split_indices.len(), 3);
        assert_eq!(resp.split_indices[0].start_page, 1);
        assert_eq!(resp.split_indices[0].end_page, 2);
        assert_eq!(resp.split_indices[0].doc_type_tag, "mortgage_note");
        assert_eq!(resp.split_indices[1].start_page, 3);
        assert_eq!(resp.split_indices[1].end_page, 3);
        assert_eq!(resp.split_indices[1].doc_type_tag, "w2_tax");
        assert_eq!(resp.split_indices[2].start_page, 4);
        assert_eq!(resp.split_indices[2].end_page, 4);
        assert_eq!(resp.split_indices[2].doc_type_tag, "bank_statement");
        assert!(!resp.zero_pii_verified);
        assert!(!resp.boundary_split_f1_sla_met);
        assert!(resp.edge_case_escalations.is_empty());
        assert_eq!(resp.status, "metadata_only_split_proposal");
        assert_eq!(ledger.tenant_total_units("t1"), 0);
    }

    #[test]
    fn two_page_context_window_isolates_single_page_exhibit() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.pages = vec![
            PacketPageInput {
                page_index: 1,
                embedding: vec![1.0, 0.0, 0.0],
                doc_type_hint: Some("title_deed".into()),
                confidence: 0.96,
            },
            PacketPageInput {
                page_index: 2,
                embedding: vec![0.0, 1.0, 0.0],
                doc_type_hint: Some("exhibit".into()),
                confidence: 0.93,
            },
            PacketPageInput {
                page_index: 3,
                embedding: vec![0.99, 0.05, 0.0],
                doc_type_hint: Some("title_deed".into()),
                confidence: 0.95,
            },
        ];
        let (resp, _) = svc.create("t1", "idem-exhibit", req).unwrap();
        assert_eq!(resp.split_indices.len(), 3);
        assert_eq!(resp.split_indices[1].doc_type_tag, "exhibit");
        assert_eq!(resp.split_indices[1].start_page, 2);
        assert_eq!(resp.split_indices[1].end_page, 2);
        assert!(resp.split_indices[1].context_window_used);
    }

    #[test]
    fn two_page_context_window_absorbs_low_confidence_interior_page() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.pages = vec![
            PacketPageInput {
                page_index: 1,
                embedding: vec![1.0, 0.0, 0.0],
                doc_type_hint: Some("medical_claim".into()),
                confidence: 0.95,
            },
            PacketPageInput {
                page_index: 2,
                embedding: vec![0.2, 0.9, 0.0],
                doc_type_hint: Some("unknown".into()),
                confidence: 0.62,
            },
            PacketPageInput {
                page_index: 3,
                embedding: vec![0.98, 0.1, 0.0],
                doc_type_hint: Some("medical_claim".into()),
                confidence: 0.94,
            },
        ];
        let (resp, _) = svc.create("t1", "idem-absorb", req).unwrap();
        assert_eq!(resp.split_indices.len(), 1);
        assert_eq!(resp.split_indices[0].start_page, 1);
        assert_eq!(resp.split_indices[0].end_page, 3);
        assert!(resp.split_indices[0].context_window_used);
        assert!(resp.split_indices[0].escalated_to_r38);
        assert_eq!(resp.edge_case_escalations, vec![2]);
        assert_eq!(resp.status, "metadata_only_review_requested");
    }

    #[test]
    fn escalates_edge_case_pages_below_confidence_threshold() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.pages[2].confidence = 0.71;
        req.pages[3].confidence = 0.55;
        let (resp, _) = svc.create("t1", "idem-esc", req).unwrap();
        assert_eq!(resp.edge_case_escalations, vec![3, 4]);
        assert_eq!(resp.status, "metadata_only_review_requested");
        assert!(resp.split_indices[1].escalated_to_r38);
        assert!(resp.split_indices[2].escalated_to_r38);
    }

    #[test]
    fn rejects_pii_patterns_and_unknown_doc_type_tags() {
        let (_dir, svc, _, _) = make_service();

        let mut email_tag = valid_req();
        email_tag.zero_pii_tags = vec!["alice@example.com".into()];
        assert!(matches!(
            svc.create("t1", "i-email", email_tag),
            Err(KernelError::Validation(_))
        ));

        let mut ssn_tag = valid_req();
        ssn_tag.pages[0].doc_type_hint = Some("123-45-6789".into());
        assert!(matches!(
            svc.create("t1", "i-ssn", ssn_tag),
            Err(KernelError::Validation(_))
        ));

        let mut digits_tag = valid_req();
        digits_tag.zero_pii_tags = vec!["acct123456789".into()];
        assert!(matches!(
            svc.create("t1", "i-digits", digits_tag),
            Err(KernelError::Validation(_))
        ));

        let mut bad_type = valid_req();
        bad_type.zero_pii_tags = vec!["arbitrary_freeform_tag".into()];
        assert!(matches!(
            svc.create("t1", "i-bad", bad_type),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn caller_scores_cannot_certify_boundary_f1() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.boundary_split_f1 = 0.94;
        let (resp, _) = svc.create("t1", "idem-f1", req).unwrap();
        assert!(!resp.boundary_split_f1_sla_met);

        let updated = svc
            .update(
                "t1",
                &resp.id,
                PacketSplitterUpdateRequest {
                    expected_version: 1,
                    two_page_context_window: None,
                    escalation_threshold: None,
                    boundary_similarity_threshold: None,
                    boundary_split_f1: Some(0.975),
                    zero_pii_tags: Some(vec!["lab_report".into(), "insurance_eob".into()]),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert!(!updated.boundary_split_f1_sla_met);
        assert_eq!(updated.boundary_split_f1, 0.0);
        assert_eq!(updated.zero_pii_tags, vec!["insurance_eob", "lab_report"]);
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (a, r1) = svc.create("t1", "idem-x", valid_req()).unwrap();
        let (b, r2) = svc.create("t1", "idem-x", valid_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(a.id, b.id);
        assert_eq!(ledger.tenant_total_units("t1"), 0);

        let mut mod_req = valid_req();
        mod_req.packet_id = "different-packet.pdf".into();
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_rejects_stale_version() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "idem-lock", valid_req()).unwrap();
        let _ = svc
            .update(
                "t1",
                &created.id,
                PacketSplitterUpdateRequest {
                    expected_version: 1,
                    two_page_context_window: Some(false),
                    escalation_threshold: Some(0.9),
                    boundary_similarity_threshold: None,
                    boundary_split_f1: None,
                    zero_pii_tags: None,
                },
            )
            .unwrap();

        let stale = svc.update(
            "t1",
            &created.id,
            PacketSplitterUpdateRequest {
                expected_version: 1,
                two_page_context_window: Some(true),
                escalation_threshold: None,
                boundary_similarity_threshold: None,
                boundary_split_f1: None,
                zero_pii_tags: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn tenant_isolation_blocks_cross_tenant_read_and_list() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.id = Some("same-id".into());
        let (t1_rec, _) = svc.create("t1", "idem-t1", req.clone()).unwrap();
        let (t2_rec, _) = svc.create("t2", "idem-t2", req).unwrap();
        assert_ne!(t1_rec.id, t2_rec.id);
        assert!(matches!(
            svc.get("t2", &t1_rec.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(svc.list("t1").len(), 1);
        assert_eq!(svc.list("t2").len(), 1);
    }

    #[test]
    fn degraded_mode_uses_rule_fallback() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "metadata_only_degraded_fallback");
    }

    #[test]
    fn rejects_duplicate_missing_and_zero_norm_pages() {
        let mut req = valid_req();
        req.pages[1].page_index = 1;
        assert!(validate_request(&req).is_err());
        req.pages[1].page_index = 3;
        assert!(validate_request(&req).is_err());
        req.pages[1].page_index = 2;
        req.pages[1].embedding = vec![0.0; 3];
        assert!(validate_request(&req).is_err());
        req.pages = vec![valid_req().pages[0].clone(); 301];
        assert!(validate_request(&req).is_err());
        assert_eq!(classify_and_split(&[], true, 0.85, 0.45, false).0.len(), 0);
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "embed".into(),
                    stage: "onnx".into(),
                },
                DagNode {
                    id: "split".into(),
                    stage: "boundary".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "embed".into(),
                    to: "split".into(),
                },
                DagEdge {
                    from: "split".into(),
                    to: "embed".into(),
                },
            ],
        });
        assert!(matches!(
            svc.create("t1", "i-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn soft_delete_non_resurrection_and_cloudevent() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", valid_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 0);
    }
}
