//! Feature `R34-F54`: Human-in-the-Loop (HITL) Low-Confidence Review UI (`ocr/hitl-review`).
//!
//! Versioned review queues and conservative readiness gate. The optional
//! loopback review server uses the central auth guard and immutable page crops.
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_auth::{AuthenticatedPrincipal, RequiredRole};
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
const MAX_HISTORY: usize = 4_000;
const MAX_VALUE: usize = 4096;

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
    #[serde(default)]
    pub reviewer_verified: bool,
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
    #[serde(default)]
    pub reviewer_verified: bool,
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
        || req.confidence_threshold < DEFAULT_CONFIDENCE_THRESHOLD
        || req.confidence_threshold > 1.0
    {
        return Err(KernelError::Validation(
            "confidence_threshold must be within [0.85, 1.0]".into(),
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
        if !seen.insert(field.field_id.trim()) {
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
            || x + w > 1.0
            || y + h > 1.0
        {
            return Err(KernelError::Validation(format!(
                "field '{}' has invalid bbox_xywh",
                field.field_id
            )));
        }
        if field.crop_ref.trim().is_empty()
            || field.crop_ref.len() > 512
            || field.extracted_value.len() > MAX_VALUE
            || field.field_id.len() > 128
            || field.field_name.len() > 256
        {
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

fn internal_id(tenant: &str, id: &str) -> String {
    format!(
        "f54-{}",
        blake3_hex(&serde_json::to_vec(&(tenant, id)).expect("string tuple"))
    )
}

fn recompute_gate_metrics(resp: &mut HitlReviewResponse) {
    resp.total_fields = resp.fields.len();
    let mut low_conf_total = 0usize;
    let mut pending_low_conf = 0usize;
    let mut rejected_or_escalated = 0usize;
    // Never lower the historical floor and never trust a caller assertion as
    // reviewer verification. Any reject/escalate blocks, at every confidence.
    resp.confidence_threshold = resp.confidence_threshold.max(DEFAULT_CONFIDENCE_THRESHOLD);
    for f in &mut resp.fields {
        f.requires_review = f.confidence < resp.confidence_threshold;
        if f.requires_review {
            low_conf_total += 1;
            if !f.reviewer_verified || f.review_action.is_none() {
                pending_low_conf += 1;
            }
        }
        if matches!(
            f.review_action,
            Some(ReviewAction::Reject | ReviewAction::Escalate)
        ) {
            rejected_or_escalated += 1;
        }
    }
    resp.low_conf_fields_count = low_conf_total;
    resp.pending_low_conf_count = pending_low_conf;
    resp.rejected_or_escalated_count = rejected_or_escalated;
    let invalid_source = resp.fields.iter().any(|f| {
        let [x, y, w, h] = f.bbox_xywh;
        ![x, y, w, h].iter().all(|v| v.is_finite())
            || x < 0.0
            || y < 0.0
            || w <= 0.0
            || h <= 0.0
            || x + w > 1.0
            || y + h > 1.0
    });
    resp.erp_posting_ready = !resp.degraded_mode
        && !resp.fields.is_empty()
        && !invalid_source
        && pending_low_conf == 0
        && rejected_or_escalated == 0;
    resp.erp_gate_status = if rejected_or_escalated > 0 {
        "blocked_rejected_or_escalated"
    } else if invalid_source {
        "blocked_invalid_source"
    } else if resp.degraded_mode {
        "blocked_degraded"
    } else if pending_low_conf > 0 || resp.fields.is_empty() {
        "blocked_pending_review"
    } else {
        "review_complete"
    }
    .into();
    // Timing input is client-supplied; never attest a speed SLA from it.
    resp.avg_review_latency_ms = 0;
    resp.qa_speed_sla_met = false;
    for audit in &mut resp.reviewer_audit_trail {
        audit.qa_speed_target_met = false;
    }
    resp.queue_digest_blake3 = blake3_hex(
        &serde_json::to_vec(&(
            &resp.tenant_id,
            &resp.id,
            &resp.document_id,
            resp.confidence_threshold,
            &resp.fields,
        ))
        .expect("validated review fields"),
    );
}

pub struct HitlReviewService {
    repo: Arc<WalEntityRepository>,
    create_lock: Mutex<()>,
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
            create_lock: Mutex::new(()),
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
                "lowest_confidence_auto_sort".into(),
                "local_review_queue".into(),
                "review_readiness_gate".into(),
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
            "local_review_queue".to_string()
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
                reviewer_verified: false,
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
            qa_speed_sla_met: false,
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
            response.status = "review_complete".to_string();
        }

        let payload_json = serde_json::to_string(&response)?;
        let storage_id = internal_id(tenant_id, &id);
        // The legacy WAL indexes by ID globally. Tenant-bound internal IDs
        // and a single-process creation lock prevent cross-tenant overwrite.
        let _guard = self
            .create_lock
            .lock()
            .map_err(|_| KernelError::Validation("review creation lock unavailable".into()))?;
        if let Some(existing) = self.repo.get_for_tenant(tenant_id, &storage_id)
            && (existing.idempotency_key != idempotency_key
                || existing.request_fingerprint != request_digest)
        {
            return Err(KernelError::IdempotencyConflict(
                "queue ID already exists".into(),
            ));
        }
        let (record, replayed) = self.repo.create_idempotent(FeatureStateRecord {
            id: storage_id,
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
        out.degraded_mode = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, now_ms());
        recompute_gate_metrics(&mut out);
        out.status = out.erp_gate_status.clone();
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<HitlReviewResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, &internal_id(tenant_id, id))
            .ok_or_else(|| KernelError::NotFound(format!("hitl review queue {id} not found")))?;
        let mut out: HitlReviewResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        out.degraded_mode = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, now_ms());
        recompute_gate_metrics(&mut out);
        out.status = out.erp_gate_status.clone();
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
                out.degraded_mode = self.resilience.is_tenant_degraded(tenant_id)
                    || self.resilience.is_circuit_open(tenant_id, now_ms());
                recompute_gate_metrics(&mut out);
                out.status = out.erp_gate_status.clone();
                Some(out)
            })
            .collect()
    }

    /// Only a transport that has validated a principal with AuthGuard may call
    /// this trusted service entry point. Never deserialize an actor from a client body.
    pub fn update_as(
        &self,
        principal: &AuthenticatedPrincipal,
        id: &str,
        req: HitlReviewUpdateRequest,
    ) -> Result<HitlReviewResponse, KernelError> {
        if !RequiredRole::Write.is_satisfied_by(&principal.roles)
            || principal.actor_id.trim().is_empty()
            || principal.actor_id.len() > 128
            || req.reviewer_actor_id.is_some()
        {
            return Err(KernelError::Validation(
                "verified reviewer required; client actor forbidden".into(),
            ));
        }
        let tenant_id = principal.tenant_id.as_str();
        let reviewer_actor_id = principal.actor_id.clone();
        let admin = RequiredRole::Admin.is_satisfied_by(&principal.roles);
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let mut current = self.get(tenant_id, id)?;
        if current.version != req.expected_version {
            return Err(KernelError::VersionConflict {
                expected: req.expected_version,
                actual: current.version,
            });
        }
        if let Some(threshold) = req.confidence_threshold {
            if !admin
                || !threshold.is_finite()
                || threshold < current.confidence_threshold
                || threshold > 1.0
            {
                return Err(KernelError::Validation(
                    "only admin may raise threshold".into(),
                ));
            }
            current.confidence_threshold = threshold;
        }
        if let Some(auto_sort) = req.auto_sort_lowest_conf {
            current.auto_sort_lowest_conf = auto_sort;
        }
        if req.decisions.len() > MAX_FIELDS_PER_QUEUE
            || current
                .reviewer_audit_trail
                .len()
                .saturating_add(req.decisions.len())
                > MAX_HISTORY
        {
            return Err(KernelError::Validation(
                "review history budget exceeded".into(),
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for decision in &req.decisions {
            if !seen.insert(&decision.field_id)
                || decision.notes.as_ref().is_some_and(|n| n.len() > MAX_VALUE)
            {
                return Err(KernelError::Validation(
                    "duplicate decision or excessive notes".into(),
                ));
            }
        }

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        for decision in req.decisions {
            let field = current
                .fields
                .iter_mut()
                .find(|f| f.field_id == decision.field_id)
                .ok_or_else(|| {
                    KernelError::Validation(format!("unknown field_id '{}'", decision.field_id))
                })?;

            if matches!(
                field.review_action,
                Some(ReviewAction::Reject | ReviewAction::Escalate)
            ) && matches!(decision.action, ReviewAction::Approve | ReviewAction::Edit)
                && (!admin || decision.notes.as_ref().is_none_or(|s| s.trim().is_empty()))
            {
                return Err(KernelError::Validation(
                    "admin resolution with reason required".into(),
                ));
            }
            let corrected_value = match decision.action {
                ReviewAction::Edit => {
                    let val = decision.corrected_value.unwrap_or_default();
                    if val.trim().is_empty() || val.len() > MAX_VALUE {
                        return Err(KernelError::Validation(format!(
                            "edit action for field '{}' requires non-empty corrected_value",
                            field.field_id
                        )));
                    }
                    val
                }
                _ => {
                    if decision.corrected_value.is_some() {
                        return Err(KernelError::Validation(
                            "only edit can change the value".into(),
                        ));
                    }
                    field.current_value.clone()
                }
            };

            let delta_checksum_blake3 = blake3_hex(&serde_json::to_vec(&(
                tenant_id,
                id,
                req.expected_version,
                &field.field_id,
                decision.action,
                &field.original_value,
                &corrected_value,
                &reviewer_actor_id,
            ))?);

            field.current_value = corrected_value.clone();
            field.review_action = Some(decision.action);
            field.shortcut_key = Some(decision.action.shortcut_key().to_string());
            field.reviewer_actor_id = Some(reviewer_actor_id.clone());
            field.reviewer_verified = true;
            field.review_latency_ms = None;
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
                review_latency_ms: 0,
                timestamp_ms: ts,
            });

            current.reviewer_audit_trail.push(ReviewerAuditRecord {
                field_id: field.field_id.clone(),
                action: decision.action,
                reviewer_actor_id: reviewer_actor_id.clone(),
                review_latency_ms: 0,
                qa_speed_target_met: false,
                reviewer_verified: true,
                audit_checksum: chain.head().to_string(),
                timestamp_ms: ts,
            });
        }

        sort_fields_if_enabled(&mut current.fields, current.auto_sort_lowest_conf);
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        recompute_gate_metrics(&mut current);
        current.queue_mode = if degraded {
            "local_wal_review_spool".to_string()
        } else {
            "local_review_queue".to_string()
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
            &internal_id(tenant_id, id),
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
        self.repo
            .soft_delete(tenant_id, &internal_id(tenant_id, id))?;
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
            serde_json::json!({"queue_id":resp.id,"version":resp.version,"review_status":resp.erp_gate_status,"feedback_dispatch":"not_dispatched"}),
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

    fn reviewer(tenant: &str) -> AuthenticatedPrincipal {
        AuthenticatedPrincipal {
            tenant_id: tenant.into(),
            actor_id: "verified-reviewer".into(),
            roles: vec!["admin".into()],
            auth_method: "test".into(),
        }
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
                    bbox_xywh: [0.02, 0.04, 0.24, 0.05],
                    crop_ref: "r01://inv-2026-0042/p0/crop-high".into(),
                    extracted_value: "Acme Industrial".into(),
                    confidence: 0.98,
                    ocr_engine: Some("r01_paddle".into()),
                },
                HitlFieldInput {
                    field_id: "f-mid".into(),
                    field_name: "invoice_date".into(),
                    page_index: 0,
                    bbox_xywh: [0.30, 0.04, 0.16, 0.05],
                    crop_ref: "r01://inv-2026-0042/p0/crop-mid".into(),
                    extracted_value: "2026-12-18".into(),
                    confidence: 0.72,
                    ocr_engine: Some("r01_vlm".into()),
                },
                HitlFieldInput {
                    field_id: "f-low".into(),
                    field_name: "total_amount".into(),
                    page_index: 1,
                    bbox_xywh: [0.40, 0.82, 0.19, 0.06],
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
            .update_as(
                &reviewer("t1"),
                &created.id,
                HitlReviewUpdateRequest {
                    expected_version: 1,
                    reviewer_actor_id: None,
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
        assert_eq!(updated.erp_gate_status, "review_complete");
        assert_eq!(updated.active_learning_logs.len(), 2);
        assert_eq!(updated.active_learning_logs[0].original_value, "1045.00");
        assert_eq!(updated.active_learning_logs[0].corrected_value, "1054.00");
        assert_eq!(
            updated.active_learning_logs[0].delta_checksum_blake3.len(),
            64
        );
        assert_eq!(updated.fields[0].shortcut_key.as_deref(), Some("e"));
        assert!(!updated.qa_speed_sla_met);
        assert_eq!(
            updated.fields[0].reviewer_actor_id.as_deref(),
            Some("verified-reviewer")
        );
    }

    #[test]
    fn erp_gate_blocks_rejected_or_escalated_fields() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "idem-gate", valid_req()).unwrap();
        let updated = svc
            .update_as(
                &reviewer("t1"),
                &created.id,
                HitlReviewUpdateRequest {
                    expected_version: 1,
                    reviewer_actor_id: None,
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
            .update_as(
                &reviewer("t1"),
                &created.id,
                HitlReviewUpdateRequest {
                    expected_version: 1,
                    reviewer_actor_id: None,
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
        assert_eq!(slow.avg_review_latency_ms, 0);
        assert!(!slow.qa_speed_sla_met);
        assert!(!slow.reviewer_audit_trail[0].qa_speed_target_met);
    }

    #[test]
    fn high_confidence_rejection_and_policy_cannot_be_bypassed() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "gate-hardening", valid_req()).unwrap();
        let reject = FieldDecisionInput {
            field_id: "f-high".into(),
            action: ReviewAction::Reject,
            corrected_value: None,
            review_latency_ms: u64::MAX,
            notes: None,
        };
        let updated = svc
            .update_as(
                &reviewer("t1"),
                &created.id,
                HitlReviewUpdateRequest {
                    expected_version: 1,
                    reviewer_actor_id: None,
                    decisions: vec![reject.clone()],
                    confidence_threshold: None,
                    auto_sort_lowest_conf: None,
                },
            )
            .unwrap();
        assert_eq!(updated.rejected_or_escalated_count, 1);
        assert_eq!(updated.erp_gate_status, "blocked_rejected_or_escalated");
        let mut operator = reviewer("t1");
        operator.roles = vec!["operator".into()];
        let approve = FieldDecisionInput {
            action: ReviewAction::Approve,
            ..reject
        };
        for principal in [&operator, &reviewer("t1")] {
            assert!(
                svc.update_as(
                    principal,
                    &created.id,
                    HitlReviewUpdateRequest {
                        expected_version: 2,
                        reviewer_actor_id: None,
                        decisions: vec![approve.clone()],
                        confidence_threshold: None,
                        auto_sort_lowest_conf: None
                    }
                )
                .is_err()
            );
        }
        assert!(
            svc.update_as(
                &reviewer("t1"),
                &created.id,
                HitlReviewUpdateRequest {
                    expected_version: 2,
                    reviewer_actor_id: None,
                    decisions: vec![],
                    confidence_threshold: Some(0.5),
                    auto_sort_lowest_conf: None
                }
            )
            .is_err()
        );
        assert_eq!(svc.get("t1", &created.id).unwrap().version, 2);
    }

    #[test]
    fn tenant_bound_queue_ids_and_atomic_duplicate_decisions() {
        let (_dir, svc, _, _) = make_service();
        let mut a = valid_req();
        a.id = Some("shared".into());
        let mut b = a.clone();
        b.fields[0].extracted_value = "tenant two".into();
        svc.create("t1", "same-id", a.clone()).unwrap();
        svc.create("t2", "same-id", b).unwrap();
        assert!(svc.create("t1", "different-idem", a).is_err());
        assert_eq!(
            svc.get("t1", "shared").unwrap().fields[2].current_value,
            "Acme Industrial"
        );
        assert_eq!(
            svc.get("t2", "shared").unwrap().fields[2].current_value,
            "tenant two"
        );
        let decision = FieldDecisionInput {
            field_id: "f-low".into(),
            action: ReviewAction::Approve,
            corrected_value: None,
            review_latency_ms: 0,
            notes: None,
        };
        assert!(
            svc.update_as(
                &reviewer("t1"),
                "shared",
                HitlReviewUpdateRequest {
                    expected_version: 1,
                    reviewer_actor_id: None,
                    decisions: vec![decision.clone(), decision],
                    confidence_threshold: None,
                    auto_sort_lowest_conf: None
                }
            )
            .is_err()
        );
        assert_eq!(svc.get("t1", "shared").unwrap().version, 1);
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
            .update_as(
                &reviewer("t1"),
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

        let stale = svc.update_as(
            &reviewer("t1"),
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
        let mut second = valid_req();
        second.id = Some("second-queue".into());
        assert!(svc.create("t-rl", "i-2", second).is_ok());
        assert!(matches!(
            svc.create("t-rl", "i-3", valid_req()),
            Err(KernelError::RateLimited(_))
        ));
    }
}
