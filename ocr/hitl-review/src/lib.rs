//! Feature `R34-F54`: Human-in-the-Loop (HITL) Low-Confidence Review UI (`ocr/hitl-review`).
//!
//! Service-only crate providing the side-by-side R01 bounding-box crop + keyboard-verify queue
//! backend, automatic lowest-confidence-first sorting (`auto_sort_lowest_conf`), R38 active-learning
//! correction logs, R22 reviewer audit trail (`<= 3000ms`/field QA speed target), and ERP/invoice
//! posting readiness gate. HTTP/SSE routing and `tera-rrj-auth` enforcement are mounted centrally
//! in `core/platform/src/lib.rs`.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F54";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/hitl-review";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/human-in-the-loop-hitl-low-confidence-review-ui";
pub const EVENT_TYPE: &str = "com.signet.r34.human_in_the_loop_hitl_low_confidence_review_ui.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_hitl_reviews_f54";
pub const TARGET_QA_LATENCY_MS: u64 = 3_000;
pub const DEFAULT_CONFIDENCE_THRESHOLD: f64 = 0.85;
pub const MAX_FIELDS_PER_QUEUE: usize = 2_000;

fn default_true() -> bool {
    true
}

fn default_threshold() -> f64 {
    DEFAULT_CONFIDENCE_THRESHOLD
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

/// Keyboard shortcut review decision recorded in HITL review sessions.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewAction {
    Approve,
    Edit,
    Reject,
    Escalate,
}

impl ReviewAction {
    /// Canonical keyboard shortcut key shown in the side-by-side verification UI.
    #[must_use]
    pub fn shortcut_key(self) -> &'static str {
        match self {
            ReviewAction::Approve => "a",
            ReviewAction::Edit => "e",
            ReviewAction::Reject => "r",
            ReviewAction::Escalate => "s",
        }
    }

    /// Canonical action label string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            ReviewAction::Approve => "approve",
            ReviewAction::Edit => "edit",
            ReviewAction::Reject => "reject",
            ReviewAction::Escalate => "escalate",
        }
    }
}

/// Normalized R01 bounding-box anchor pointing to a source crop region (`[x, y, width, height]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlFieldInput {
    pub field_id: String,
    pub field_name: String,
    pub page_index: u32,
    pub bbox_xywh: [f64; 4],
    pub crop_ref: String,
    pub extracted_value: String,
    pub confidence: f64,
    #[serde(default)]
    pub ocr_engine: Option<String>,
}

/// Persisted field state inside a HITL review queue.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlFieldState {
    pub field_id: String,
    pub field_name: String,
    pub page_index: u32,
    pub bbox_xywh: [f64; 4],
    pub crop_ref: String,
    pub original_value: String,
    pub current_value: String,
    pub confidence: f64,
    pub requires_review: bool,
    pub ocr_engine: String,
    pub review_action: Option<ReviewAction>,
    pub shortcut_key: Option<String>,
    pub reviewer_actor_id: Option<String>,
    pub review_latency_ms: Option<u64>,
    pub reviewed_at_ms: Option<u64>,
    pub notes: Option<String>,
}

/// R38 active-learning feedback log entry capturing original vs. corrected values and delta checksum.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveLearningLogEntry {
    pub log_id: String,
    pub field_id: String,
    pub field_name: String,
    pub action: ReviewAction,
    pub original_value: String,
    pub corrected_value: String,
    pub original_confidence: f64,
    pub delta_checksum_blake3: String,
    pub reviewer_actor_id: String,
    pub review_latency_ms: u64,
    pub timestamp_ms: u64,
}

/// R22 reviewer audit trail record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewerAuditRecord {
    pub field_id: String,
    pub action: ReviewAction,
    pub reviewer_actor_id: String,
    pub review_latency_ms: u64,
    pub qa_speed_target_met: bool,
    pub audit_checksum: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlReviewRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    #[serde(default)]
    pub document_type: Option<String>,
    #[serde(default = "default_threshold")]
    pub confidence_threshold: f64,
    #[serde(default = "default_true")]
    pub auto_sort_lowest_conf: bool,
    pub fields: Vec<HitlFieldInput>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldDecisionInput {
    pub field_id: String,
    pub action: ReviewAction,
    #[serde(default)]
    pub corrected_value: Option<String>,
    #[serde(default)]
    pub review_latency_ms: u64,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlReviewUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub reviewer_actor_id: Option<String>,
    #[serde(default)]
    pub decisions: Vec<FieldDecisionInput>,
    #[serde(default)]
    pub confidence_threshold: Option<f64>,
    #[serde(default)]
    pub auto_sort_lowest_conf: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlReviewResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub queue_mode: String,
    pub document_id: String,
    pub document_type: String,
    pub confidence_threshold: f64,
    pub auto_sort_lowest_conf: bool,
    pub fields: Vec<HitlFieldState>,
    pub active_learning_logs: Vec<ActiveLearningLogEntry>,
    pub reviewer_audit_trail: Vec<ReviewerAuditRecord>,
    pub total_fields: usize,
    pub low_conf_fields_count: usize,
    pub pending_low_conf_count: usize,
    pub rejected_or_escalated_count: usize,
    pub erp_posting_ready: bool,
    pub erp_gate_status: String,
    pub avg_review_latency_ms: u64,
    pub qa_speed_sla_met: bool,
    pub queue_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn validate_request(req: &HitlReviewRequest) -> Result<(), KernelError> {
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation("document_id is required".into()));
    }
    if !req.confidence_threshold.is_finite()
        || req.confidence_threshold <= 0.0
        || req.confidence_threshold > 1.0
    {
        return Err(KernelError::Validation(
            "confidence_threshold must be within (0.0, 1.0]".into(),
        ));
    }
    if req.fields.is_empty() || req.fields.len() > MAX_FIELDS_PER_QUEUE {
        return Err(KernelError::Validation(format!(
            "fields length must be within 1..={MAX_FIELDS_PER_QUEUE}"
        )));
    }
    let mut seen = std::collections::BTreeSet::new();
    for field in &req.fields {
        if field.field_id.trim().is_empty() || field.field_name.trim().is_empty() {
            return Err(KernelError::Validation(
                "each field must have non-empty field_id and field_name".into(),
            ));
        }
        if !seen.insert(field.field_id.as_str()) {
            return Err(KernelError::Validation(format!(
                "duplicate field_id '{}'",
                field.field_id
            )));
        }
        if !field.confidence.is_finite() || !(0.0..=1.0).contains(&field.confidence) {
            return Err(KernelError::Validation(format!(
                "field '{}' confidence must be within [0.0, 1.0]",
                field.field_id
            )));
        }
        let [x, y, w, h] = field.bbox_xywh;
        if !x.is_finite()
            || !y.is_finite()
            || !w.is_finite()
            || !h.is_finite()
            || x < 0.0
            || y < 0.0
            || w <= 0.0
            || h <= 0.0
        {
            return Err(KernelError::Validation(format!(
                "field '{}' has invalid bbox_xywh",
                field.field_id
            )));
        }
        if field.crop_ref.trim().is_empty() {
            return Err(KernelError::Validation(format!(
                "field '{}' requires non-empty crop_ref",
                field.field_id
            )));
        }
    }
    Ok(())
}

fn sort_fields_if_enabled(fields: &mut [HitlFieldState], auto_sort_lowest_conf: bool) {
    if auto_sort_lowest_conf {
        fields.sort_by(|a, b| {
            a.confidence
                .partial_cmp(&b.confidence)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.field_id.cmp(&b.field_id))
        });
    }
}

fn recompute_gate_metrics(resp: &mut HitlReviewResponse) {
    resp.total_fields = resp.fields.len();
    let mut low_conf_total = 0usize;
    let mut pending_low_conf = 0usize;
    let mut rejected_or_escalated = 0usize;
    for f in &mut resp.fields {
        f.requires_review = f.confidence < resp.confidence_threshold;
        if f.requires_review {
            low_conf_total += 1;
            match f.review_action {
                None => pending_low_conf += 1,
                Some(ReviewAction::Reject) | Some(ReviewAction::Escalate) => {
                    rejected_or_escalated += 1;
                }
                Some(ReviewAction::Approve) | Some(ReviewAction::Edit) => {}
            }
        }
    }
    resp.low_conf_fields_count = low_conf_total;
    resp.pending_low_conf_count = pending_low_conf;
    resp.rejected_or_escalated_count = rejected_or_escalated;
    resp.erp_posting_ready = pending_low_conf == 0 && rejected_or_escalated == 0;
    resp.erp_gate_status = if rejected_or_escalated > 0 {
        "blocked_rejected_or_escalated".to_string()
    } else if pending_low_conf > 0 {
        "blocked_pending_review".to_string()
    } else {
        "ready_for_erp_posting".to_string()
    };

    if resp.reviewer_audit_trail.is_empty() {
        resp.avg_review_latency_ms = 0;
        resp.qa_speed_sla_met = true;
    } else {
        let sum: u64 = resp
            .reviewer_audit_trail
            .iter()
            .map(|r| r.review_latency_ms)
            .sum();
        let avg = sum / (resp.reviewer_audit_trail.len() as u64);
        resp.avg_review_latency_ms = avg;
        resp.qa_speed_sla_met = avg <= TARGET_QA_LATENCY_MS;
    }
}

pub struct HitlReviewService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl HitlReviewService {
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
        req: HitlReviewRequest,
    ) -> Result<(HitlReviewResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "r01_bbox_crop_fetch".into(),
                "lowest_confidence_auto_sort".into(),
                "keyboard_verify_hitl_queue".into(),
                "r38_active_learning_log_emit".into(),
                "erp_posting_readiness_gate".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f54-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let queue_mode = if degraded {
            "local_wal_review_spool".to_string()
        } else {
            "side_by_side_r01_bbox_hitl".to_string()
        };
        let status = if degraded {
            "degraded_local_spool".to_string()
        } else {
            "in_review".to_string()
        };

        let mut fields: Vec<HitlFieldState> = req
            .fields
            .into_iter()
            .map(|f| HitlFieldState {
                field_id: f.field_id,
                field_name: f.field_name,
                page_index: f.page_index,
                bbox_xywh: f.bbox_xywh,
                crop_ref: f.crop_ref,
                original_value: f.extracted_value.clone(),
                current_value: f.extracted_value,
                confidence: f.confidence,
                requires_review: f.confidence < req.confidence_threshold,
                ocr_engine: f.ocr_engine.unwrap_or_else(|| "r01_ensemble_ocr".into()),
                review_action: None,
                shortcut_key: None,
                reviewer_actor_id: None,
                review_latency_ms: None,
                reviewed_at_ms: None,
                notes: None,
            })
            .collect();
        sort_fields_if_enabled(&mut fields, req.auto_sort_lowest_conf);

        let queue_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{}",
                tenant_id,
                req.document_id,
                req.confidence_threshold,
                fields.len()
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INGESTED", "SORTED", &queue_mode);
        chain.push("SORTED", &status, "erp_gate_evaluated");

        let latency_ms = start.elapsed().as_millis() as u64;
        let mut response = HitlReviewResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status,
            queue_mode,
            document_id: req.document_id,
            document_type: req.document_type.unwrap_or_else(|| "invoice".into()),
            confidence_threshold: req.confidence_threshold,
            auto_sort_lowest_conf: req.auto_sort_lowest_conf,
            fields,
            active_learning_logs: Vec::new(),
            reviewer_audit_trail: Vec::new(),
            total_fields: 0,
            low_conf_fields_count: 0,
            pending_low_conf_count: 0,
            rejected_or_escalated_count: 0,
            erp_posting_ready: false,
            erp_gate_status: "blocked_pending_review".to_string(),
            avg_review_latency_ms: 0,
            qa_speed_sla_met: true,
            queue_digest_blake3,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };
        recompute_gate_metrics(&mut response);
        if !degraded && response.erp_posting_ready {
            response.status = "ready_for_erp_posting".to_string();
        }

        let payload_json = serde_json::to_string(&response)?;
        let (record, replayed) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: request_digest,
            status: response.status.clone(),
            payload_json,
            audit_checksum: response.audit_checksum.clone(),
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

        let mut out: HitlReviewResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<HitlReviewResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("hitl review queue {id} not found")))?;
        let mut out: HitlReviewResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<HitlReviewResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: HitlReviewResponse = serde_json::from_str(&rec.payload_json).ok()?;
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
        req: HitlReviewUpdateRequest,
    ) -> Result<HitlReviewResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(threshold) = req.confidence_threshold {
            if !threshold.is_finite() || threshold <= 0.0 || threshold > 1.0 {
                return Err(KernelError::Validation(
                    "confidence_threshold must be within (0.0, 1.0]".into(),
                ));
            }
            current.confidence_threshold = threshold;
        }
        if let Some(auto_sort) = req.auto_sort_lowest_conf {
            current.auto_sort_lowest_conf = auto_sort;
        }

        let reviewer_actor_id = req
            .reviewer_actor_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("hitl-reviewer")
            .to_string();

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        for decision in req.decisions {
            let field = current
                .fields
                .iter_mut()
                .find(|f| f.field_id == decision.field_id)
                .ok_or_else(|| {
                    KernelError::Validation(format!("unknown field_id '{}'", decision.field_id))
                })?;

            let corrected_value = match decision.action {
                ReviewAction::Edit => {
                    let val = decision.corrected_value.unwrap_or_default();
                    if val.trim().is_empty() {
                        return Err(KernelError::Validation(format!(
                            "edit action for field '{}' requires non-empty corrected_value",
                            field.field_id
                        )));
                    }
                    val
                }
                _ => decision
                    .corrected_value
                    .unwrap_or_else(|| field.current_value.clone()),
            };

            let delta_checksum_blake3 = blake3_hex(
                format!(
                    "{}:{}:{}:{}:{}:{}:{}",
                    tenant_id,
                    id,
                    field.field_id,
                    decision.action.as_str(),
                    field.original_value,
                    corrected_value,
                    reviewer_actor_id
                )
                .as_bytes(),
            );

            field.current_value = corrected_value.clone();
            field.review_action = Some(decision.action);
            field.shortcut_key = Some(decision.action.shortcut_key().to_string());
            field.reviewer_actor_id = Some(reviewer_actor_id.clone());
            field.review_latency_ms = Some(decision.review_latency_ms);
            field.reviewed_at_ms = Some(ts);
            field.notes = decision.notes;

            let action_reason = format!(
                "field:{}:action:{}:shortcut:{}",
                field.field_id,
                decision.action.as_str(),
                decision.action.shortcut_key()
            );
            chain.push("IN_REVIEW", decision.action.as_str(), &action_reason);

            let log_id = format!("r38-{}", &delta_checksum_blake3[..12]);
            current.active_learning_logs.push(ActiveLearningLogEntry {
                log_id,
                field_id: field.field_id.clone(),
                field_name: field.field_name.clone(),
                action: decision.action,
                original_value: field.original_value.clone(),
                corrected_value,
                original_confidence: field.confidence,
                delta_checksum_blake3,
                reviewer_actor_id: reviewer_actor_id.clone(),
                review_latency_ms: decision.review_latency_ms,
                timestamp_ms: ts,
            });

            current.reviewer_audit_trail.push(ReviewerAuditRecord {
                field_id: field.field_id.clone(),
                action: decision.action,
                reviewer_actor_id: reviewer_actor_id.clone(),
                review_latency_ms: decision.review_latency_ms,
                qa_speed_target_met: decision.review_latency_ms <= TARGET_QA_LATENCY_MS,
                audit_checksum: chain.head().to_string(),
                timestamp_ms: ts,
            });
        }

        sort_fields_if_enabled(&mut current.fields, current.auto_sort_lowest_conf);
        recompute_gate_metrics(&mut current);

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.queue_mode = if degraded {
            "local_wal_review_spool".to_string()
        } else {
            "side_by_side_r01_bbox_hitl".to_string()
        };
        current.status = if degraded {
            "degraded_local_spool".to_string()
        } else {
            current.erp_gate_status.clone()
        };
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
    pub fn build_cloudevent(&self, resp: &HitlReviewResponse) -> CloudEventEnvelope {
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
        HitlReviewService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f54.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = HitlReviewService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> HitlReviewRequest {
        HitlReviewRequest {
            id: None,
            document_id: "inv-2026-0042".into(),
            document_type: Some("invoice".into()),
            confidence_threshold: 0.85,
            auto_sort_lowest_conf: true,
            fields: vec![
                HitlFieldInput {
                    field_id: "f-high".into(),
                    field_name: "vendor_name".into(),
                    page_index: 0,
                    bbox_xywh: [10.0, 20.0, 120.0, 24.0],
                    crop_ref: "r01://inv-2026-0042/p0/crop-high".into(),
                    extracted_value: "Acme Industrial".into(),
                    confidence: 0.98,
                    ocr_engine: Some("r01_paddle".into()),
                },
                HitlFieldInput {
                    field_id: "f-mid".into(),
                    field_name: "invoice_date".into(),
                    page_index: 0,
                    bbox_xywh: [150.0, 20.0, 80.0, 24.0],
                    crop_ref: "r01://inv-2026-0042/p0/crop-mid".into(),
                    extracted_value: "2026-12-18".into(),
                    confidence: 0.72,
                    ocr_engine: Some("r01_vlm".into()),
                },
                HitlFieldInput {
                    field_id: "f-low".into(),
                    field_name: "total_amount".into(),
                    page_index: 1,
                    bbox_xywh: [200.0, 410.0, 95.0, 28.0],
                    crop_ref: "r01://inv-2026-0042/p1/crop-low".into(),
                    extracted_value: "1045.00".into(),
                    confidence: 0.41,
                    ocr_engine: None,
                },
            ],
            dag: None,
            correlation_id: Some("corr-f54".into()),
        }
    }

    #[test]
    fn auto_sorts_fields_lowest_confidence_first() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.fields[0].field_id, "f-low");
        assert_eq!(resp.fields[1].field_id, "f-mid");
        assert_eq!(resp.fields[2].field_id, "f-high");
        assert_eq!(resp.low_conf_fields_count, 2);
        assert_eq!(resp.pending_low_conf_count, 2);
        assert!(!resp.erp_posting_ready);
        assert_eq!(resp.erp_gate_status, "blocked_pending_review");
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn keyboard_verify_workflow_and_r38_active_learning_log() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "idem-kv", valid_req()).unwrap();

        let updated = svc
            .update(
                "t1",
                &created.id,
                HitlReviewUpdateRequest {
                    expected_version: 1,
                    reviewer_actor_id: Some("reviewer-alice".into()),
                    decisions: vec![
                        FieldDecisionInput {
                            field_id: "f-low".into(),
                            action: ReviewAction::Edit,
                            corrected_value: Some("1054.00".into()),
                            review_latency_ms: 1_850,
                            notes: Some("Transposed digits".into()),
                        },
                        FieldDecisionInput {
                            field_id: "f-mid".into(),
                            action: ReviewAction::Approve,
                            corrected_value: None,
                            review_latency_ms: 950,
                            notes: None,
                        },
                    ],
                    confidence_threshold: None,
                    auto_sort_lowest_conf: None,
                },
            )
            .unwrap();

        assert_eq!(updated.version, 2);
        assert!(updated.erp_posting_ready);
        assert_eq!(updated.erp_gate_status, "ready_for_erp_posting");
        assert_eq!(updated.active_learning_logs.len(), 2);
        assert_eq!(updated.active_learning_logs[0].original_value, "1045.00");
        assert_eq!(updated.active_learning_logs[0].corrected_value, "1054.00");
        assert_eq!(
            updated.active_learning_logs[0].delta_checksum_blake3.len(),
            64
        );
        assert_eq!(updated.fields[0].shortcut_key.as_deref(), Some("e"));
        assert!(updated.qa_speed_sla_met);
    }

    #[test]
    fn erp_gate_blocks_rejected_or_escalated_fields() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "idem-gate", valid_req()).unwrap();
        let updated = svc
            .update(
                "t1",
                &created.id,
                HitlReviewUpdateRequest {
                    expected_version: 1,
                    reviewer_actor_id: Some("reviewer-bob".into()),
                    decisions: vec![
                        FieldDecisionInput {
                            field_id: "f-low".into(),
                            action: ReviewAction::Escalate,
                            corrected_value: None,
                            review_latency_ms: 2_100,
                            notes: Some("Unreadable stamp".into()),
                        },
                        FieldDecisionInput {
                            field_id: "f-mid".into(),
                            action: ReviewAction::Approve,
                            corrected_value: None,
                            review_latency_ms: 800,
                            notes: None,
                        },
                    ],
                    confidence_threshold: None,
                    auto_sort_lowest_conf: None,
                },
            )
            .unwrap();
        assert!(!updated.erp_posting_ready);
        assert_eq!(updated.rejected_or_escalated_count, 1);
        assert_eq!(updated.erp_gate_status, "blocked_rejected_or_escalated");
    }

    #[test]
    fn r22_audit_trail_flags_slow_review_over_3000ms() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "idem-r22", valid_req()).unwrap();
        let slow = svc
            .update(
                "t1",
                &created.id,
                HitlReviewUpdateRequest {
                    expected_version: 1,
                    reviewer_actor_id: Some("reviewer-carol".into()),
                    decisions: vec![FieldDecisionInput {
                        field_id: "f-low".into(),
                        action: ReviewAction::Approve,
                        corrected_value: None,
                        review_latency_ms: 4_200,
                        notes: None,
                    }],
                    confidence_threshold: None,
                    auto_sort_lowest_conf: None,
                },
            )
            .unwrap();
        assert_eq!(slow.avg_review_latency_ms, 4_200);
        assert!(!slow.qa_speed_sla_met);
        assert!(!slow.reviewer_audit_trail[0].qa_speed_target_met);
    }

    #[test]
    fn rejects_invalid_threshold_empty_fields_and_bad_bbox() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_thr = valid_req();
        bad_thr.confidence_threshold = 1.5;
        assert!(matches!(
            svc.create("t1", "i-thr", bad_thr),
            Err(KernelError::Validation(_))
        ));

        let mut empty = valid_req();
        empty.fields.clear();
        assert!(matches!(
            svc.create("t1", "i-emp", empty),
            Err(KernelError::Validation(_))
        ));

        let mut bad_bbox = valid_req();
        bad_bbox.fields[0].bbox_xywh = [0.0, 0.0, -5.0, 10.0];
        assert!(matches!(
            svc.create("t1", "i-bbox", bad_bbox),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (a, r1) = svc.create("t1", "idem-x", valid_req()).unwrap();
        let (b, r2) = svc.create("t1", "idem-x", valid_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(a.id, b.id);
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let mut mod_req = valid_req();
        mod_req.document_id = "inv-2026-9999".into();
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "i-lock", valid_req()).unwrap();
        assert!(matches!(
            svc.get("t2", &created.id),
            Err(KernelError::NotFound(_))
        ));

        let upd = svc
            .update(
                "t1",
                &created.id,
                HitlReviewUpdateRequest {
                    expected_version: 1,
                    reviewer_actor_id: None,
                    decisions: vec![],
                    confidence_threshold: Some(0.90),
                    auto_sort_lowest_conf: None,
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);

        let stale = svc.update(
            "t1",
            &created.id,
            HitlReviewUpdateRequest {
                expected_version: 1,
                reviewer_actor_id: None,
                decisions: vec![],
                confidence_threshold: Some(0.80),
                auto_sort_lowest_conf: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn degraded_mode_falls_back_to_local_wal_spool() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.queue_mode, "local_wal_review_spool");
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "crop".into(),
                    stage: "fetch".into(),
                },
                DagNode {
                    id: "verify".into(),
                    stage: "hitl".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "crop".into(),
                    to: "verify".into(),
                },
                DagEdge {
                    from: "verify".into(),
                    to: "crop".into(),
                },
            ],
        });
        assert!(matches!(
            svc.create("t1", "i-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn soft_delete_and_cloudevent() {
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
        assert!(matches!(
            svc.create("t1", "i-del", valid_req()),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn rate_limit_429_and_circuit_breaker_open() {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f54.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(2.0, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = HitlReviewService::new(repo, ledger, Arc::clone(&resilience), otel);

        let ts = now_ms();
        for _ in 0..5 {
            resilience.record_pool_failure("t-cb", ts);
        }
        assert!(resilience.is_circuit_open("t-cb", ts));
        let (deg, _) = svc.create("t-cb", "i-cb", valid_req()).unwrap();
        assert!(deg.degraded_mode);

        assert!(svc.create("t-rl", "i-1", valid_req()).is_ok());
        assert!(svc.create("t-rl", "i-2", valid_req()).is_ok());
        assert!(matches!(
            svc.create("t-rl", "i-3", valid_req()),
            Err(KernelError::RateLimited(_))
        ));
    }
}
