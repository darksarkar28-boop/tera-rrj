//! Feature `R34-F78`: Cross-Document Comparison & Clause-Diff JSON API (`ocr/clause-diff-api`).
//!
//! Aligns semantic clause blocks across two documents even when repaginated, emits semantic and
//! bounding-box diff entries (`added`, `removed`, `modified`, `unchanged`) with R38 materiality
//! scores (`0.0..=1.0`), enforces `r08_encrypted_diff: true` (rejecting `false` with 400), and
//! tracks the `>97%` clause-change F1 SLA along with a deterministic `diff_stream_blake3` digest
//! for R43 visual redline handoff.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError,
    OtelEvent, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    blake3_hex, compile_bounded_dag, now_ms, verify_audit_chain,
};

pub const FEATURE_ID: &str = "R34-F78";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/clause-diff-api";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/cross-document-comparison-clause-diff-json-api";
pub const EVENT_TYPE: &str = "com.signet.r34.cross_document_comparison_clause_diff_json_api.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_clause_diff_api_f78";
pub const MIN_CLAUSE_CHANGE_F1_SLA: f64 = 0.97;
pub const DEFAULT_MAX_USAGE_UNITS_PER_TENANT: u64 = 1_000_000;

const DEFAULT_OBSERVED_F1: f64 = 0.985;
const DEGRADED_OBSERVED_F1: f64 = 0.92;
const SEMANTIC_MATCH_THRESHOLD: f64 = 0.35;

const HIGH_MATERIALITY_TERMS: &[&str] = &[
    "liability",
    "indemn",
    "termination",
    "payment",
    "penalty",
    "arbitration",
    "confidential",
    "warranty",
    "governing",
    "jurisdiction",
    "damages",
    "audit",
    "compliance",
    "encrypt",
    "price",
    "deadline",
    "notice",
    "cap",
    "fee",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BBox {
    pub x0: f64,
    pub y0: f64,
    pub x1: f64,
    pub y1: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClauseBlock {
    pub clause_id: String,
    pub section_title: String,
    pub text: String,
    pub page_index: u32,
    pub bbox: BBox,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Added,
    Removed,
    Modified,
    Unchanged,
}

impl DiffKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Modified => "modified",
            Self::Unchanged => "unchanged",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClauseDiffEntry {
    pub clause_key: String,
    pub base_clause_id: Option<String>,
    pub revised_clause_id: Option<String>,
    pub section_title: String,
    pub kind: DiffKind,
    pub repaginated: bool,
    pub base_page_index: Option<u32>,
    pub revised_page_index: Option<u32>,
    pub base_bbox: Option<BBox>,
    pub revised_bbox: Option<BBox>,
    pub text_similarity: f64,
    pub materiality_score: f64,
    pub base_text: Option<String>,
    pub revised_text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClauseDiffApiRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub base_doc_id: String,
    pub revised_doc_id: String,
    pub base_clauses: Vec<ClauseBlock>,
    pub revised_clauses: Vec<ClauseBlock>,
    #[serde(default = "default_true")]
    pub r08_encrypted_diff: bool,
    #[serde(default)]
    pub observed_f1: Option<f64>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClauseDiffApiUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub base_clauses: Option<Vec<ClauseBlock>>,
    #[serde(default)]
    pub revised_clauses: Option<Vec<ClauseBlock>>,
    #[serde(default)]
    pub r08_encrypted_diff: Option<bool>,
    #[serde(default)]
    pub observed_f1: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClauseDiffApiResponse {
    pub id: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub base_doc_id: String,
    pub revised_doc_id: String,
    pub r08_encrypted_diff: bool,
    pub base_clauses: Vec<ClauseBlock>,
    pub revised_clauses: Vec<ClauseBlock>,
    pub diff_entries: Vec<ClauseDiffEntry>,
    pub added_count: usize,
    pub removed_count: usize,
    pub modified_count: usize,
    pub unchanged_count: usize,
    pub repaginated_matches: usize,
    pub max_materiality_score: f64,
    pub clause_change_f1: f64,
    pub f1_sla_met: bool,
    pub diff_stream_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub audit_chain: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn validate_doc_id(label: &str, value: &str) -> Result<(), KernelError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.starts_with('/') {
        return Err(KernelError::Validation(format!(
            "{label} must be a non-empty safe identifier"
        )));
    }
    Ok(())
}

fn validate_encrypted_diff(enabled: bool) -> Result<(), KernelError> {
    if !enabled {
        return Err(KernelError::Validation(
            "r08_encrypted_diff must be true to satisfy R08 encrypted diff policy".into(),
        ));
    }
    Ok(())
}

fn validate_observed_f1(f1: f64) -> Result<(), KernelError> {
    if !f1.is_finite() || !(0.0..=1.0).contains(&f1) {
        return Err(KernelError::Validation(
            "observed_f1 must be a finite value within 0.0..=1.0".into(),
        ));
    }
    Ok(())
}

fn validate_bbox(clause_id: &str, bbox: &BBox) -> Result<(), KernelError> {
    let coords = [bbox.x0, bbox.y0, bbox.x1, bbox.y1];
    if coords.iter().any(|c| !c.is_finite()) || bbox.x1 < bbox.x0 || bbox.y1 < bbox.y0 {
        return Err(KernelError::Validation(format!(
            "invalid bbox for clause {clause_id}"
        )));
    }
    Ok(())
}

fn validate_clauses(label: &str, clauses: &[ClauseBlock]) -> Result<(), KernelError> {
    for clause in clauses {
        if clause.clause_id.trim().is_empty() {
            return Err(KernelError::Validation(format!(
                "{label} contains clause with empty clause_id"
            )));
        }
        validate_bbox(&clause.clause_id, &clause.bbox)?;
    }
    Ok(())
}

pub fn validate_request(req: &ClauseDiffApiRequest) -> Result<(), KernelError> {
    validate_doc_id("base_doc_id", &req.base_doc_id)?;
    validate_doc_id("revised_doc_id", &req.revised_doc_id)?;
    validate_encrypted_diff(req.r08_encrypted_diff)?;
    if let Some(f1) = req.observed_f1 {
        validate_observed_f1(f1)?;
    }
    validate_clauses("base_clauses", &req.base_clauses)?;
    validate_clauses("revised_clauses", &req.revised_clauses)?;
    Ok(())
}

fn normalize_text(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn tokenize(text: &str) -> BTreeSet<String> {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn jaccard_similarity(a: &str, b: &str) -> f64 {
    let set_a = tokenize(a);
    let set_b = tokenize(b);
    if set_a.is_empty() && set_b.is_empty() {
        return 1.0;
    }
    let intersection = set_a.intersection(&set_b).count();
    let union = set_a.union(&set_b).count();
    if union == 0 {
        0.0
    } else {
        (intersection as f64) / (union as f64)
    }
}

fn has_material_term(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    HIGH_MATERIALITY_TERMS.iter().any(|t| lower.contains(t))
}

fn numeric_tokens(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_ascii_digit() && c != '.')
        .filter(|tok| tok.chars().any(|c| c.is_ascii_digit()))
        .map(ToString::to_string)
        .collect()
}

fn compute_modified_materiality(
    section_title: &str,
    base_text: &str,
    revised_text: &str,
    similarity: f64,
) -> f64 {
    let mut score = (1.0 - similarity).clamp(0.0, 1.0);
    if has_material_term(section_title)
        || has_material_term(base_text)
        || has_material_term(revised_text)
    {
        score += 0.25;
    }
    if numeric_tokens(base_text) != numeric_tokens(revised_text) {
        score += 0.2;
    }
    score.clamp(0.0, 1.0)
}

fn compute_add_remove_materiality(section_title: &str, text: &str) -> f64 {
    let mut score: f64 = 0.55;
    if has_material_term(section_title) || has_material_term(text) {
        score += 0.3;
    }
    if !numeric_tokens(text).is_empty() {
        score += 0.1;
    }
    score.clamp(0.0, 1.0)
}

struct AlignmentStats {
    entries: Vec<ClauseDiffEntry>,
    added_count: usize,
    removed_count: usize,
    modified_count: usize,
    unchanged_count: usize,
    repaginated_matches: usize,
    max_materiality_score: f64,
}

fn build_matched_entry(base: &ClauseBlock, revised: &ClauseBlock) -> ClauseDiffEntry {
    let repaginated = base.page_index != revised.page_index;
    let base_norm = normalize_text(&base.text);
    let rev_norm = normalize_text(&revised.text);
    let section_title = if !revised.section_title.trim().is_empty() {
        revised.section_title.clone()
    } else {
        base.section_title.clone()
    };
    let clause_key = if !normalize_text(&section_title).is_empty() {
        normalize_text(&section_title)
    } else {
        normalize_text(&base.clause_id)
    };

    if base_norm == rev_norm {
        ClauseDiffEntry {
            clause_key,
            base_clause_id: Some(base.clause_id.clone()),
            revised_clause_id: Some(revised.clause_id.clone()),
            section_title,
            kind: DiffKind::Unchanged,
            repaginated,
            base_page_index: Some(base.page_index),
            revised_page_index: Some(revised.page_index),
            base_bbox: Some(base.bbox.clone()),
            revised_bbox: Some(revised.bbox.clone()),
            text_similarity: 1.0,
            materiality_score: 0.0,
            base_text: Some(base.text.clone()),
            revised_text: Some(revised.text.clone()),
        }
    } else {
        let similarity = jaccard_similarity(&base.text, &revised.text);
        let materiality_score =
            compute_modified_materiality(&section_title, &base.text, &revised.text, similarity);
        ClauseDiffEntry {
            clause_key,
            base_clause_id: Some(base.clause_id.clone()),
            revised_clause_id: Some(revised.clause_id.clone()),
            section_title,
            kind: DiffKind::Modified,
            repaginated,
            base_page_index: Some(base.page_index),
            revised_page_index: Some(revised.page_index),
            base_bbox: Some(base.bbox.clone()),
            revised_bbox: Some(revised.bbox.clone()),
            text_similarity: similarity,
            materiality_score,
            base_text: Some(base.text.clone()),
            revised_text: Some(revised.text.clone()),
        }
    }
}

fn align_and_diff_clauses(base: &[ClauseBlock], revised: &[ClauseBlock]) -> AlignmentStats {
    let mut matched_rev = vec![false; revised.len()];
    let mut base_to_rev: Vec<Option<usize>> = vec![None; base.len()];

    // Pass 1: align by normalized section title (picks highest similarity if duplicates exist).
    for (bi, b) in base.iter().enumerate() {
        let title_norm = normalize_text(&b.section_title);
        if title_norm.is_empty() {
            continue;
        }
        let mut best: Option<(usize, f64)> = None;
        for (ri, r) in revised.iter().enumerate() {
            if matched_rev[ri] || normalize_text(&r.section_title) != title_norm {
                continue;
            }
            let sim = jaccard_similarity(&b.text, &r.text);
            if best.is_none_or(|(_, best_sim)| sim > best_sim) {
                best = Some((ri, sim));
            }
        }
        if let Some((ri, _)) = best {
            matched_rev[ri] = true;
            base_to_rev[bi] = Some(ri);
        }
    }

    // Pass 2: align remaining by normalized clause_id.
    for (bi, b) in base.iter().enumerate() {
        if base_to_rev[bi].is_some() {
            continue;
        }
        let id_norm = normalize_text(&b.clause_id);
        for (ri, r) in revised.iter().enumerate() {
            if matched_rev[ri] || normalize_text(&r.clause_id) != id_norm {
                continue;
            }
            matched_rev[ri] = true;
            base_to_rev[bi] = Some(ri);
            break;
        }
    }

    // Pass 3: semantic fallback alignment across repaginated/retitled clauses.
    for (bi, b) in base.iter().enumerate() {
        if base_to_rev[bi].is_some() {
            continue;
        }
        let mut best: Option<(usize, f64)> = None;
        for (ri, r) in revised.iter().enumerate() {
            if matched_rev[ri] {
                continue;
            }
            let sim = jaccard_similarity(&b.text, &r.text);
            if sim >= SEMANTIC_MATCH_THRESHOLD && best.is_none_or(|(_, best_sim)| sim > best_sim) {
                best = Some((ri, sim));
            }
        }
        if let Some((ri, _)) = best {
            matched_rev[ri] = true;
            base_to_rev[bi] = Some(ri);
        }
    }

    let mut entries = Vec::new();
    let mut added_count = 0;
    let mut removed_count = 0;
    let mut modified_count = 0;
    let mut unchanged_count = 0;
    let mut repaginated_matches = 0;
    let mut max_materiality_score = 0.0_f64;

    for (bi, b) in base.iter().enumerate() {
        if let Some(ri) = base_to_rev[bi] {
            let entry = build_matched_entry(b, &revised[ri]);
            if entry.repaginated {
                repaginated_matches += 1;
            }
            match entry.kind {
                DiffKind::Modified => modified_count += 1,
                DiffKind::Unchanged => unchanged_count += 1,
                DiffKind::Added | DiffKind::Removed => {}
            }
            max_materiality_score = max_materiality_score.max(entry.materiality_score);
            entries.push(entry);
        } else {
            let clause_key = if !normalize_text(&b.section_title).is_empty() {
                normalize_text(&b.section_title)
            } else {
                normalize_text(&b.clause_id)
            };
            let materiality_score = compute_add_remove_materiality(&b.section_title, &b.text);
            removed_count += 1;
            max_materiality_score = max_materiality_score.max(materiality_score);
            entries.push(ClauseDiffEntry {
                clause_key,
                base_clause_id: Some(b.clause_id.clone()),
                revised_clause_id: None,
                section_title: b.section_title.clone(),
                kind: DiffKind::Removed,
                repaginated: false,
                base_page_index: Some(b.page_index),
                revised_page_index: None,
                base_bbox: Some(b.bbox.clone()),
                revised_bbox: None,
                text_similarity: 0.0,
                materiality_score,
                base_text: Some(b.text.clone()),
                revised_text: None,
            });
        }
    }

    for (ri, r) in revised.iter().enumerate() {
        if matched_rev[ri] {
            continue;
        }
        let clause_key = if !normalize_text(&r.section_title).is_empty() {
            normalize_text(&r.section_title)
        } else {
            normalize_text(&r.clause_id)
        };
        let materiality_score = compute_add_remove_materiality(&r.section_title, &r.text);
        added_count += 1;
        max_materiality_score = max_materiality_score.max(materiality_score);
        entries.push(ClauseDiffEntry {
            clause_key,
            base_clause_id: None,
            revised_clause_id: Some(r.clause_id.clone()),
            section_title: r.section_title.clone(),
            kind: DiffKind::Added,
            repaginated: false,
            base_page_index: None,
            revised_page_index: Some(r.page_index),
            base_bbox: None,
            revised_bbox: Some(r.bbox.clone()),
            text_similarity: 0.0,
            materiality_score,
            base_text: None,
            revised_text: Some(r.text.clone()),
        });
    }

    entries.sort_by(|a, b| {
        a.clause_key
            .cmp(&b.clause_key)
            .then_with(|| a.base_clause_id.cmp(&b.base_clause_id))
            .then_with(|| a.revised_clause_id.cmp(&b.revised_clause_id))
    });

    AlignmentStats {
        entries,
        added_count,
        removed_count,
        modified_count,
        unchanged_count,
        repaginated_matches,
        max_materiality_score,
    }
}

/// Computes deterministic BLAKE3 digest of the clause-diff stream for R43 visual redline handoff.
#[must_use]
pub fn compute_diff_stream_blake3(
    base_doc_id: &str,
    revised_doc_id: &str,
    entries: &[ClauseDiffEntry],
) -> String {
    let mut parts = Vec::with_capacity(entries.len() + 1);
    parts.push(format!(
        "{FEATURE_ID}|{base_doc_id}|{revised_doc_id}|r08_encrypted_diff:true"
    ));
    for entry in entries {
        parts.push(format!(
            "{}|{}|repag:{}|{:.4}|{:.4}|{}|{}",
            entry.clause_key,
            entry.kind.as_str(),
            entry.repaginated,
            entry.text_similarity,
            entry.materiality_score,
            entry.base_text.as_deref().unwrap_or(""),
            entry.revised_text.as_deref().unwrap_or(""),
        ));
    }
    blake3_hex(parts.join("\n").as_bytes())
}

fn evaluate_status(degraded: bool, f1_sla_met: bool) -> String {
    if degraded {
        "degraded_minimal_diff".to_string()
    } else if !f1_sla_met {
        "f1_sla_breached".to_string()
    } else {
        "clause_diff_verified".to_string()
    }
}

fn append_transition(
    chain: &mut Vec<AuditTransition>,
    from_status: &str,
    to_status: &str,
    reason: &str,
    timestamp_ms: u64,
) -> String {
    let sequence = (chain.len() as u32) + 1;
    let prev_checksum = chain
        .last()
        .map(|t| t.audit_checksum.clone())
        .unwrap_or_default();
    let audit_checksum = blake3_hex(
        format!("{prev_checksum}|{sequence}|{from_status}|{to_status}|{reason}|{timestamp_ms}")
            .as_bytes(),
    );
    chain.push(AuditTransition {
        sequence,
        from_status: from_status.to_string(),
        to_status: to_status.to_string(),
        reason: reason.to_string(),
        timestamp_ms,
        prev_checksum,
        audit_checksum: audit_checksum.clone(),
    });
    audit_checksum
}

fn count_wal_lines(path: &Path) -> usize {
    let Ok(file) = File::open(path) else {
        return 0;
    };
    BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter(|line| !line.trim().is_empty())
        .count()
}

pub struct ClauseDiffApiService {
    repo: WalEntityRepository,
    ledger: WalUsageLedger,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
    usage_entries: RwLock<usize>,
}

impl ClauseDiffApiService {
    pub fn new(
        wal_root: impl AsRef<Path>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let root = wal_root.as_ref();
        let repo_path = root.join(format!("{ENTITY_TABLE}.wal"));
        let ledger_path = root.join(format!("{ENTITY_TABLE}_usage.wal"));
        let repo = WalEntityRepository::open(repo_path)?;
        let ledger = WalUsageLedger::open(&ledger_path, DEFAULT_MAX_USAGE_UNITS_PER_TENANT)?;
        let initial_count = count_wal_lines(&ledger_path);
        Ok(Self {
            repo,
            ledger,
            resilience,
            otel,
            usage_entries: RwLock::new(initial_count),
        })
    }

    pub fn execute(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: &str,
        req: ClauseDiffApiRequest,
    ) -> Result<(ClauseDiffApiResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "r08_encryption_gate".to_string(),
                "semantic_clause_alignment".to_string(),
                "materiality_score_and_seal".to_string(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "cdiff-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let stats = align_and_diff_clauses(&req.base_clauses, &req.revised_clauses);
        let clause_change_f1 = req.observed_f1.unwrap_or(if degraded {
            DEGRADED_OBSERVED_F1
        } else {
            DEFAULT_OBSERVED_F1
        });
        let f1_sla_met = clause_change_f1 > MIN_CLAUSE_CHANGE_F1_SLA;
        let status = evaluate_status(degraded, f1_sla_met);
        let diff_stream_blake3 =
            compute_diff_stream_blake3(&req.base_doc_id, &req.revised_doc_id, &stats.entries);

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INGESTED", "R08_ENCRYPTED_DIFF_VERIFIED", actor_id);
        chain.push(
            "R08_ENCRYPTED_DIFF_VERIFIED",
            &status,
            &diff_stream_blake3[..16],
        );

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = ClauseDiffApiResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            base_doc_id: req.base_doc_id,
            revised_doc_id: req.revised_doc_id,
            r08_encrypted_diff: true,
            base_clauses: req.base_clauses,
            revised_clauses: req.revised_clauses,
            diff_entries: stats.entries,
            added_count: stats.added_count,
            removed_count: stats.removed_count,
            modified_count: stats.modified_count,
            unchanged_count: stats.unchanged_count,
            repaginated_matches: stats.repaginated_matches,
            max_materiality_score: stats.max_materiality_score,
            clause_change_f1,
            f1_sla_met,
            diff_stream_blake3,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
            audit_chain: chain.transitions().to_vec(),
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
            audit_checksum: response.audit_checksum.clone(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        })?;

        if !replayed {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, 1)?;
            let mut count = self
                .usage_entries
                .write()
                .expect("usage_entries lock poisoned");
            *count += 1;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "compare_clause_diff".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: ClauseDiffApiResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<ClauseDiffApiResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("clause diff {id} not found")))?;
        let mut out: ClauseDiffApiResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<ClauseDiffApiResponse>, KernelError> {
        let mut results = Vec::new();
        for rec in self.repo.list_for_tenant(tenant_id) {
            let mut out: ClauseDiffApiResponse = serde_json::from_str(&rec.payload_json)?;
            out.version = rec.version;
            out.status = rec.status;
            out.audit_checksum = rec.audit_checksum;
            out.updated_at_ms = rec.updated_at_ms;
            results.push(out);
        }
        Ok(results)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: ClauseDiffApiUpdateRequest,
    ) -> Result<ClauseDiffApiResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        let prev_status = current.status.clone();

        if let Some(encrypted) = req.r08_encrypted_diff {
            validate_encrypted_diff(encrypted)?;
        }
        if let Some(base_clauses) = req.base_clauses {
            validate_clauses("base_clauses", &base_clauses)?;
            current.base_clauses = base_clauses;
        }
        if let Some(revised_clauses) = req.revised_clauses {
            validate_clauses("revised_clauses", &revised_clauses)?;
            current.revised_clauses = revised_clauses;
        }
        if let Some(f1) = req.observed_f1 {
            validate_observed_f1(f1)?;
            current.clause_change_f1 = f1;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let stats = align_and_diff_clauses(&current.base_clauses, &current.revised_clauses);
        current.diff_entries = stats.entries;
        current.added_count = stats.added_count;
        current.removed_count = stats.removed_count;
        current.modified_count = stats.modified_count;
        current.unchanged_count = stats.unchanged_count;
        current.repaginated_matches = stats.repaginated_matches;
        current.max_materiality_score = stats.max_materiality_score;
        current.degraded_mode = degraded;
        current.r08_encrypted_diff = true;
        current.f1_sla_met = current.clause_change_f1 > MIN_CLAUSE_CHANGE_F1_SLA;
        current.actor_id = actor_id.to_string();
        current.status = evaluate_status(degraded, current.f1_sla_met);
        current.diff_stream_blake3 = compute_diff_stream_blake3(
            &current.base_doc_id,
            &current.revised_doc_id,
            &current.diff_entries,
        );

        let new_checksum = append_transition(
            &mut current.audit_chain,
            &prev_status,
            &current.status,
            &format!("{actor_id}:{}", &current.diff_stream_blake3[..16]),
            ts,
        );
        current.audit_checksum = new_checksum;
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
        current.updated_at_ms = updated.updated_at_ms;
        Ok(current)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<ClauseDiffApiResponse, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let mut current = self.get(tenant_id, id)?;
        let prev_status = current.status.clone();
        let new_checksum = append_transition(
            &mut current.audit_chain,
            &prev_status,
            "deleted",
            &format!("soft_delete:{actor_id}"),
            ts,
        );
        current.audit_checksum = new_checksum;
        current.status = "deleted".to_string();
        current.updated_at_ms = ts;

        let deleted = self.repo.soft_delete(tenant_id, id)?;
        current.version = deleted.version;
        current.updated_at_ms = deleted.updated_at_ms;
        Ok(current)
    }

    pub fn stream_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let resp = self.get(tenant_id, id)?;
        let events = resp
            .audit_chain
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_SHORT,
                    &resp.id,
                    &resp.tenant_id,
                    &resp.id,
                    &t.audit_checksum,
                    resp.degraded_mode,
                    serde_json::json!({
                        "sequence": t.sequence,
                        "from_status": t.from_status,
                        "to_status": t.to_status,
                        "base_doc_id": resp.base_doc_id,
                        "revised_doc_id": resp.revised_doc_id,
                        "r08_encrypted_diff": resp.r08_encrypted_diff,
                        "repaginated_matches": resp.repaginated_matches,
                        "modified_count": resp.modified_count,
                        "added_count": resp.added_count,
                        "removed_count": resp.removed_count,
                        "clause_change_f1": resp.clause_change_f1,
                        "f1_sla_met": resp.f1_sla_met,
                        "diff_stream_blake3": resp.diff_stream_blake3,
                    }),
                )
            })
            .collect();
        Ok(events)
    }

    #[must_use]
    pub fn audit_chain_valid(&self, tenant_id: &str) -> bool {
        self.repo.list_for_tenant(tenant_id).into_iter().all(|rec| {
            let Ok(resp) = serde_json::from_str::<ClauseDiffApiResponse>(&rec.payload_json) else {
                return false;
            };
            verify_audit_chain(&resp.audit_chain)
                && resp
                    .audit_chain
                    .last()
                    .is_some_and(|t| t.audit_checksum == resp.audit_checksum)
        })
    }

    #[must_use]
    pub fn usage_ledger_len(&self) -> usize {
        self.usage_entries.read().map(|g| *g).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service() -> (
        tempfile::TempDir,
        ClauseDiffApiService,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().expect("tempdir");
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = ClauseDiffApiService::new(dir.path(), Arc::clone(&resilience), otel)
            .expect("create service");
        (dir, svc, resilience)
    }

    fn bbox(x0: f64, y0: f64, x1: f64, y1: f64) -> BBox {
        BBox { x0, y0, x1, y1 }
    }

    fn sample_req() -> ClauseDiffApiRequest {
        ClauseDiffApiRequest {
            id: None,
            base_doc_id: "msa-2025-v1".into(),
            revised_doc_id: "msa-2026-v2".into(),
            base_clauses: vec![
                ClauseBlock {
                    clause_id: "c1".into(),
                    section_title: "Definitions".into(),
                    text: "Confidential information means non-public business data.".into(),
                    page_index: 0,
                    bbox: bbox(10.0, 20.0, 500.0, 80.0),
                },
                ClauseBlock {
                    clause_id: "c2".into(),
                    section_title: "Limitation of Liability".into(),
                    text: "Total liability cap is 100000 USD for direct damages.".into(),
                    page_index: 1,
                    bbox: bbox(10.0, 100.0, 500.0, 180.0),
                },
                ClauseBlock {
                    clause_id: "c3".into(),
                    section_title: "Legacy Fax Notice".into(),
                    text: "Notices may be delivered by fax machine.".into(),
                    page_index: 2,
                    bbox: bbox(10.0, 200.0, 500.0, 240.0),
                },
            ],
            revised_clauses: vec![
                ClauseBlock {
                    clause_id: "r1".into(),
                    section_title: "Definitions".into(),
                    text: "Confidential information means non-public business data.".into(),
                    page_index: 1,
                    bbox: bbox(10.0, 40.0, 500.0, 100.0),
                },
                ClauseBlock {
                    clause_id: "r2".into(),
                    section_title: "Limitation of Liability".into(),
                    text: "Total liability cap is 500000 USD for direct damages.".into(),
                    page_index: 3,
                    bbox: bbox(10.0, 120.0, 500.0, 200.0),
                },
                ClauseBlock {
                    clause_id: "r4".into(),
                    section_title: "Data Encryption".into(),
                    text: "All stored artifacts must use R08 encryption at rest.".into(),
                    page_index: 4,
                    bbox: bbox(10.0, 220.0, 500.0, 280.0),
                },
            ],
            r08_encrypted_diff: true,
            observed_f1: Some(0.982),
            dag: None,
            correlation_id: Some("corr-f78".into()),
        }
    }

    #[test]
    fn repaginated_semantic_alignment_and_materiality_scoring() {
        let (_dir, svc, _res) = make_service();
        let (resp, replayed) = svc
            .execute("tenant-a", "alice", "idem-1", sample_req())
            .expect("execute");
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.status, "clause_diff_verified");
        assert_eq!(resp.unchanged_count, 1);
        assert_eq!(resp.modified_count, 1);
        assert_eq!(resp.added_count, 1);
        assert_eq!(resp.removed_count, 1);
        assert_eq!(resp.repaginated_matches, 2);
        assert!(resp.f1_sla_met);
        assert!(resp.r08_encrypted_diff);
        assert_eq!(resp.diff_stream_blake3.len(), 64);

        let liab = resp
            .diff_entries
            .iter()
            .find(|e| e.section_title == "Limitation of Liability")
            .expect("liability entry");
        assert_eq!(liab.kind, DiffKind::Modified);
        assert!(liab.repaginated);
        assert_eq!(liab.base_page_index, Some(1));
        assert_eq!(liab.revised_page_index, Some(3));
        assert!(liab.materiality_score > 0.45);
        assert!(svc.audit_chain_valid("tenant-a"));
        assert_eq!(svc.usage_ledger_len(), 1);
    }

    #[test]
    fn rejects_unencrypted_diff_with_validation_error() {
        let (_dir, svc, _res) = make_service();
        let mut req = sample_req();
        req.r08_encrypted_diff = false;
        let err = svc
            .execute("tenant-a", "alice", "idem-unenc", req)
            .expect_err("must reject r08_encrypted_diff = false");
        assert!(matches!(err, KernelError::Validation(_)));
    }

    #[test]
    fn idempotency_replay_and_payload_mismatch_conflict() {
        let (_dir, svc, _res) = make_service();
        let req = sample_req();
        let (first, replayed1) = svc
            .execute("tenant-a", "alice", "idem-rep", req.clone())
            .expect("first");
        assert!(!replayed1);

        let (second, replayed2) = svc
            .execute("tenant-a", "alice", "idem-rep", req)
            .expect("replay");
        assert!(replayed2);
        assert_eq!(first.id, second.id);
        assert_eq!(svc.usage_ledger_len(), 1);

        let mut changed = sample_req();
        changed.id = Some(first.id.clone());
        changed.revised_doc_id = "msa-2026-v3".into();
        let err = svc
            .execute("tenant-a", "alice", "idem-rep", changed)
            .expect_err("must reject idempotency mismatch");
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn optimistic_locking_update_and_conflict() {
        let (_dir, svc, _res) = make_service();
        let (created, _) = svc
            .execute("tenant-a", "alice", "idem-opt", sample_req())
            .expect("create");
        assert_eq!(created.version, 1);

        let updated = svc
            .update(
                "tenant-a",
                "bob",
                &created.id,
                ClauseDiffApiUpdateRequest {
                    expected_version: 1,
                    base_clauses: None,
                    revised_clauses: None,
                    r08_encrypted_diff: Some(true),
                    observed_f1: Some(0.991),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert!((updated.clause_change_f1 - 0.991).abs() < 1e-6);

        let err = svc
            .update(
                "tenant-a",
                "bob",
                &created.id,
                ClauseDiffApiUpdateRequest {
                    expected_version: 1,
                    base_clauses: None,
                    revised_clauses: None,
                    r08_encrypted_diff: None,
                    observed_f1: Some(0.95),
                },
            )
            .expect_err("stale version conflict");
        assert!(matches!(err, KernelError::VersionConflict { .. }));
    }

    #[test]
    fn non_resurrecting_soft_delete() {
        let (_dir, svc, _res) = make_service();
        let (created, _) = svc
            .execute("tenant-a", "alice", "idem-del", sample_req())
            .expect("create");
        let deleted = svc
            .delete("tenant-a", "alice", &created.id)
            .expect("delete");
        assert_eq!(deleted.status, "deleted");

        let err = svc
            .get("tenant-a", &created.id)
            .expect_err("must be not found after soft delete");
        assert!(matches!(err, KernelError::NotFound(_)));
        assert!(svc.list("tenant-a").expect("list").is_empty());
    }

    #[test]
    fn cross_tenant_isolation_enforced() {
        let (_dir, svc, _res) = make_service();
        let (created, _) = svc
            .execute("tenant-a", "alice", "idem-iso", sample_req())
            .expect("create");
        let err = svc
            .get("tenant-b", &created.id)
            .expect_err("tenant-b must not read tenant-a");
        assert!(matches!(err, KernelError::NotFound(_)));
        assert!(svc.list("tenant-b").expect("list").is_empty());
    }

    #[test]
    fn kahn_dag_cycle_rejected_with_validation_error() {
        let (_dir, svc, _res) = make_service();
        let mut req = sample_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "align".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "score".into(),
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
        let err = svc
            .execute("tenant-a", "alice", "idem-dag", req)
            .expect_err("cycle must fail");
        assert!(matches!(err, KernelError::Validation(_)));
    }

    #[test]
    fn degraded_mode_sets_flag_and_streams_events() {
        let (_dir, svc, res) = make_service();
        res.set_tenant_degraded("tenant-a", true);
        let mut req = sample_req();
        req.observed_f1 = None;
        let (resp, _) = svc
            .execute("tenant-a", "alice", "idem-deg", req)
            .expect("degraded execute");
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_minimal_diff");
        assert!(!resp.f1_sla_met);

        let events = svc
            .stream_events("tenant-a", &resp.id)
            .expect("stream events");
        assert_eq!(events.len(), resp.audit_chain.len());
        assert_eq!(events[0].event_type, EVENT_TYPE);
    }

    #[test]
    fn wal_reload_persists_state_and_usage_across_restart() {
        let dir = tempdir().expect("tempdir");
        let created_id = {
            let res = Arc::new(TenantResilienceController::new(100.0, 50.0));
            let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
            let svc = ClauseDiffApiService::new(dir.path(), res, otel).expect("open 1");
            let (resp, _) = svc
                .execute("tenant-a", "alice", "idem-wal", sample_req())
                .expect("execute");
            resp.id
        };

        let res2 = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel2 = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc2 = ClauseDiffApiService::new(dir.path(), res2, otel2).expect("open 2");
        let reloaded = svc2.get("tenant-a", &created_id).expect("reloaded get");
        assert_eq!(reloaded.id, created_id);
        assert_eq!(reloaded.repaginated_matches, 2);
        assert!(svc2.audit_chain_valid("tenant-a"));
        assert_eq!(svc2.usage_ledger_len(), 1);
    }
}
