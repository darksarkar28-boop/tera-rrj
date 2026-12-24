//! Feature `R34-F72`: Automated Regression Benchmark & Golden Eval CI (`ocr/golden-eval-ci`).
//!
//! Runs OmniDocBench and tenant golden-set accuracy diffs comparing a candidate model/runtime
//! (`candidate_model_tag`) against a baseline (`baseline_model_tag`) inside an isolated harness.
//! Supports deterministic stratified subset sampling by document type, computes R38 diff-judge
//! regression metrics (`cer_delta`, `teds_delta`), emits an `r16_rollout_decision` (`"allow"` |
//! `"block"`), and seals an `r07_telemetry_digest` BLAKE3 hash with WAL durability.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError,
    OtelEvent, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag, verify_audit_chain,
};

pub const FEATURE_ID: &str = "R34-F72";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/golden-eval-ci";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/automated-regression-benchmark-golden-eval-ci";
pub const EVENT_TYPE: &str = "com.signet.r34.automated_regression_benchmark_golden_eval_ci.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_golden_eval_ci_f72";
pub const DEFAULT_SUITE_NAME: &str = "omnidocbench-golden";
pub const DEFAULT_MAX_ALLOWED_REGRESSION_PCT: f64 = 0.5;
pub const DEFAULT_USAGE_QUOTA_UNITS: u64 = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalSamplePair {
    pub doc_id: String,
    pub doc_type: String,
    pub baseline_cer_pct: f64,
    pub candidate_cer_pct: f64,
    pub baseline_teds_pct: f64,
    pub candidate_teds_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StratumSummary {
    pub doc_type: String,
    pub total_samples: usize,
    pub selected_samples: usize,
    pub baseline_cer_pct: f64,
    pub candidate_cer_pct: f64,
    pub baseline_teds_pct: f64,
    pub candidate_teds_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenEvalCiRequest {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default = "default_suite_name")]
    pub suite_name: String,
    pub baseline_model_tag: String,
    pub candidate_model_tag: String,
    #[serde(default = "default_sample_ratio")]
    pub stratified_sample_ratio: f64,
    #[serde(default = "default_max_regression_pct")]
    pub max_allowed_regression_pct: f64,
    pub samples: Vec<EvalSamplePair>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_suite_name() -> String {
    DEFAULT_SUITE_NAME.to_string()
}

fn default_sample_ratio() -> f64 {
    1.0
}

fn default_max_regression_pct() -> f64 {
    DEFAULT_MAX_ALLOWED_REGRESSION_PCT
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenEvalCiUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub max_allowed_regression_pct: Option<f64>,
    #[serde(default)]
    pub stratified_sample_ratio: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoldenEvalCiResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub actor_id: String,
    pub suite_name: String,
    pub baseline_model_tag: String,
    pub candidate_model_tag: String,
    pub stratified_sample_ratio: f64,
    pub max_allowed_regression_pct: f64,
    pub total_sample_count: usize,
    pub selected_sample_count: usize,
    pub strata_summaries: Vec<StratumSummary>,
    pub selected_samples: Vec<EvalSamplePair>,
    pub baseline_cer_pct: f64,
    pub candidate_cer_pct: f64,
    pub cer_delta: f64,
    pub baseline_teds_pct: f64,
    pub candidate_teds_pct: f64,
    pub teds_delta: f64,
    pub regression_detected: bool,
    pub release_gate_passed: bool,
    pub r16_rollout_decision: String,
    pub r07_telemetry_digest: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub audit_transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone)]
struct EvalMetrics {
    selected_sample_count: usize,
    strata_summaries: Vec<StratumSummary>,
    selected_samples: Vec<EvalSamplePair>,
    baseline_cer_pct: f64,
    candidate_cer_pct: f64,
    cer_delta: f64,
    baseline_teds_pct: f64,
    candidate_teds_pct: f64,
    teds_delta: f64,
    regression_detected: bool,
    release_gate_passed: bool,
    r16_rollout_decision: String,
    r07_telemetry_digest: String,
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

fn round_4dp(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

fn count_non_empty_lines(path: &Path) -> usize {
    let Ok(file) = OpenOptions::new().read(true).open(path) else {
        return 0;
    };
    BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter(|line| !line.trim().is_empty())
        .count()
}

pub fn validate_request(req: &GoldenEvalCiRequest) -> Result<(), KernelError> {
    if req.suite_name.trim().is_empty() {
        return Err(KernelError::Validation(
            "suite_name must be non-empty".into(),
        ));
    }
    if req.baseline_model_tag.trim().is_empty() || req.candidate_model_tag.trim().is_empty() {
        return Err(KernelError::Validation(
            "baseline_model_tag and candidate_model_tag must be non-empty".into(),
        ));
    }
    if !req.stratified_sample_ratio.is_finite()
        || req.stratified_sample_ratio <= 0.0
        || req.stratified_sample_ratio > 1.0
    {
        return Err(KernelError::Validation(
            "stratified_sample_ratio must be in (0.0, 1.0]".into(),
        ));
    }
    if !req.max_allowed_regression_pct.is_finite() || req.max_allowed_regression_pct < 0.0 {
        return Err(KernelError::Validation(
            "max_allowed_regression_pct must be finite and non-negative".into(),
        ));
    }
    if req.samples.is_empty() {
        return Err(KernelError::Validation(
            "samples must contain at least one eval pair".into(),
        ));
    }
    for s in &req.samples {
        if s.doc_id.trim().is_empty() || s.doc_type.trim().is_empty() {
            return Err(KernelError::Validation(
                "each sample must have non-empty doc_id and doc_type".into(),
            ));
        }
        let metrics = [
            s.baseline_cer_pct,
            s.candidate_cer_pct,
            s.baseline_teds_pct,
            s.candidate_teds_pct,
        ];
        if !metrics
            .iter()
            .all(|v| v.is_finite() && (0.0..=100.0).contains(v))
        {
            return Err(KernelError::Validation(format!(
                "sample '{}' metrics must be finite percentages in 0.0..=100.0",
                s.doc_id
            )));
        }
    }
    Ok(())
}

/// Evaluates OmniDocBench + tenant golden-set diffs using deterministic stratified subset sampling.
fn evaluate_samples(
    suite_name: &str,
    baseline_model_tag: &str,
    candidate_model_tag: &str,
    ratio: f64,
    max_allowed_regression_pct: f64,
    samples: &[EvalSamplePair],
) -> EvalMetrics {
    let mut strata: BTreeMap<String, Vec<EvalSamplePair>> = BTreeMap::new();
    for sample in samples {
        strata
            .entry(sample.doc_type.to_ascii_lowercase())
            .or_default()
            .push(sample.clone());
    }

    let mut strata_summaries = Vec::with_capacity(strata.len());
    let mut selected_samples = Vec::new();
    let mut base_cer_sum = 0.0;
    let mut cand_cer_sum = 0.0;
    let mut base_teds_sum = 0.0;
    let mut cand_teds_sum = 0.0;

    for (doc_type, mut group) in strata {
        group.sort_by(|a, b| a.doc_id.cmp(&b.doc_id));
        let total = group.len();
        let take_n = ((total as f64) * ratio).ceil() as usize;
        let selected_count = take_n.clamp(1, total);

        let mut g_base_cer = 0.0;
        let mut g_cand_cer = 0.0;
        let mut g_base_teds = 0.0;
        let mut g_cand_teds = 0.0;

        for s in group.iter().take(selected_count) {
            g_base_cer += s.baseline_cer_pct;
            g_cand_cer += s.candidate_cer_pct;
            g_base_teds += s.baseline_teds_pct;
            g_cand_teds += s.candidate_teds_pct;
            selected_samples.push(s.clone());
        }

        let denom = selected_count as f64;
        base_cer_sum += g_base_cer;
        cand_cer_sum += g_cand_cer;
        base_teds_sum += g_base_teds;
        cand_teds_sum += g_cand_teds;

        strata_summaries.push(StratumSummary {
            doc_type,
            total_samples: total,
            selected_samples: selected_count,
            baseline_cer_pct: round_4dp(g_base_cer / denom),
            candidate_cer_pct: round_4dp(g_cand_cer / denom),
            baseline_teds_pct: round_4dp(g_base_teds / denom),
            candidate_teds_pct: round_4dp(g_cand_teds / denom),
        });
    }

    let n = selected_samples.len() as f64;
    let baseline_cer_pct = round_4dp(base_cer_sum / n);
    let candidate_cer_pct = round_4dp(cand_cer_sum / n);
    let cer_delta = round_4dp(candidate_cer_pct - baseline_cer_pct);

    let baseline_teds_pct = round_4dp(base_teds_sum / n);
    let candidate_teds_pct = round_4dp(cand_teds_sum / n);
    let teds_delta = round_4dp(candidate_teds_pct - baseline_teds_pct);

    let cer_regression = cer_delta.max(0.0);
    let teds_regression = (-teds_delta).max(0.0);
    let regression_detected =
        cer_regression > max_allowed_regression_pct || teds_regression > max_allowed_regression_pct;
    let release_gate_passed = !regression_detected;
    let r16_rollout_decision = if release_gate_passed {
        "allow".to_string()
    } else {
        "block".to_string()
    };

    let digest_input = format!(
        "{FEATURE_ID}|{suite_name}|{baseline_model_tag}|{candidate_model_tag}|{ratio:.4}|{max_allowed_regression_pct:.4}|{}|{cer_delta:.4}|{teds_delta:.4}|{r16_rollout_decision}",
        selected_samples.len()
    );
    let r07_telemetry_digest = blake3_hex(digest_input.as_bytes());

    EvalMetrics {
        selected_sample_count: selected_samples.len(),
        strata_summaries,
        selected_samples,
        baseline_cer_pct,
        candidate_cer_pct,
        cer_delta,
        baseline_teds_pct,
        candidate_teds_pct,
        teds_delta,
        regression_detected,
        release_gate_passed,
        r16_rollout_decision,
        r07_telemetry_digest,
    }
}

pub struct GoldenEvalCiService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    ledger_len: AtomicUsize,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl GoldenEvalCiService {
    pub fn new(
        wal_root: impl AsRef<Path>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let root = wal_root.as_ref();
        let repo_path = root.join(format!("{ENTITY_TABLE}.wal"));
        let ledger_path = root.join(format!("{ENTITY_TABLE}.usage.wal"));
        let repo = Arc::new(WalEntityRepository::open(&repo_path)?);
        let existing_ledger_entries = count_non_empty_lines(&ledger_path);
        let ledger = Arc::new(WalUsageLedger::open(
            &ledger_path,
            DEFAULT_USAGE_QUOTA_UNITS,
        )?);
        Ok(Self {
            repo,
            ledger,
            ledger_len: AtomicUsize::new(existing_ledger_entries),
            resilience,
            otel,
        })
    }

    pub fn execute(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: &str,
        req: GoldenEvalCiRequest,
    ) -> Result<(GoldenEvalCiResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "stratified_subset_sample".into(),
                "isolated_harness_diff".into(),
                "r38_judge_gate".into(),
                "r16_rollout_signal_seal".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "gec-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        let eval = evaluate_samples(
            &req.suite_name,
            &req.baseline_model_tag,
            &req.candidate_model_tag,
            req.stratified_sample_ratio,
            req.max_allowed_regression_pct,
            &req.samples,
        );

        let status = if degraded {
            "degraded_shadow_eval".to_string()
        } else if eval.release_gate_passed {
            "gate_passed".to_string()
        } else {
            "gate_blocked".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "HARNESS_EVALUATED", &req.suite_name);
        chain.push("HARNESS_EVALUATED", &status, &eval.r16_rollout_decision);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = GoldenEvalCiResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            actor_id: actor_id.to_string(),
            suite_name: req.suite_name,
            baseline_model_tag: req.baseline_model_tag,
            candidate_model_tag: req.candidate_model_tag,
            stratified_sample_ratio: req.stratified_sample_ratio,
            max_allowed_regression_pct: req.max_allowed_regression_pct,
            total_sample_count: req.samples.len(),
            selected_sample_count: eval.selected_sample_count,
            strata_summaries: eval.strata_summaries,
            selected_samples: eval.selected_samples,
            baseline_cer_pct: eval.baseline_cer_pct,
            candidate_cer_pct: eval.candidate_cer_pct,
            cer_delta: eval.cer_delta,
            baseline_teds_pct: eval.baseline_teds_pct,
            candidate_teds_pct: eval.candidate_teds_pct,
            teds_delta: eval.teds_delta,
            regression_detected: eval.regression_detected,
            release_gate_passed: eval.release_gate_passed,
            r16_rollout_decision: eval.r16_rollout_decision,
            r07_telemetry_digest: eval.r07_telemetry_digest,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
            audit_transitions: chain.transitions().to_vec(),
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
            self.ledger_len.fetch_add(1, Ordering::Relaxed);
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "execute_golden_eval_ci".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: GoldenEvalCiResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<GoldenEvalCiResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("golden eval ci {id} not found")))?;
        let mut out: GoldenEvalCiResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<GoldenEvalCiResponse>, KernelError> {
        let mut out = Vec::new();
        for rec in self.repo.list_for_tenant(tenant_id) {
            let mut item: GoldenEvalCiResponse = serde_json::from_str(&rec.payload_json)?;
            item.version = rec.version;
            item.status = rec.status;
            item.audit_checksum = rec.audit_checksum;
            item.updated_at_ms = rec.updated_at_ms;
            out.push(item);
        }
        Ok(out)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: GoldenEvalCiUpdateRequest,
    ) -> Result<GoldenEvalCiResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        let new_max_reg = match req.max_allowed_regression_pct {
            Some(v) => {
                if !v.is_finite() || v < 0.0 {
                    return Err(KernelError::Validation(
                        "max_allowed_regression_pct must be finite and non-negative".into(),
                    ));
                }
                v
            }
            None => current.max_allowed_regression_pct,
        };
        let new_ratio = match req.stratified_sample_ratio {
            Some(r) => {
                if !r.is_finite() || r <= 0.0 || r > 1.0 {
                    return Err(KernelError::Validation(
                        "stratified_sample_ratio must be in (0.0, 1.0]".into(),
                    ));
                }
                r
            }
            None => current.stratified_sample_ratio,
        };

        let eval = evaluate_samples(
            &current.suite_name,
            &current.baseline_model_tag,
            &current.candidate_model_tag,
            new_ratio,
            new_max_reg,
            &current.selected_samples,
        );

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        current.actor_id = actor_id.to_string();
        current.max_allowed_regression_pct = new_max_reg;
        current.stratified_sample_ratio = new_ratio;
        current.selected_sample_count = eval.selected_sample_count;
        current.strata_summaries = eval.strata_summaries;
        current.selected_samples = eval.selected_samples;
        current.baseline_cer_pct = eval.baseline_cer_pct;
        current.candidate_cer_pct = eval.candidate_cer_pct;
        current.cer_delta = eval.cer_delta;
        current.baseline_teds_pct = eval.baseline_teds_pct;
        current.candidate_teds_pct = eval.candidate_teds_pct;
        current.teds_delta = eval.teds_delta;
        current.regression_detected = eval.regression_detected;
        current.release_gate_passed = eval.release_gate_passed;
        current.r16_rollout_decision = eval.r16_rollout_decision.clone();
        current.r07_telemetry_digest = eval.r07_telemetry_digest;
        current.degraded_mode = degraded;

        let new_status = if degraded {
            "degraded_shadow_eval".to_string()
        } else if current.release_gate_passed {
            "gate_passed".to_string()
        } else {
            "gate_blocked".to_string()
        };

        let mut next_chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        next_chain.push(&current.status, &new_status, "threshold_updated");
        if let Some(last) = current.audit_transitions.last() {
            let seq = last.sequence + 1;
            let prev = last.audit_checksum.clone();
            let reason = format!("updated:{}:{new_max_reg:.4}", eval.r16_rollout_decision);
            let checksum = blake3_hex(
                format!("{prev}|{seq}|{}|{new_status}|{reason}|{ts}", current.status).as_bytes(),
            );
            current.audit_transitions.push(AuditTransition {
                sequence: seq,
                from_status: current.status.clone(),
                to_status: new_status.clone(),
                reason,
                timestamp_ms: ts,
                prev_checksum: prev,
                audit_checksum: checksum.clone(),
            });
            current.audit_checksum = checksum;
        } else {
            current.audit_checksum = next_chain.head().to_string();
            current.audit_transitions = next_chain.transitions().to_vec();
        }

        current.status = new_status;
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
    ) -> Result<GoldenEvalCiResponse, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let mut current = self.get(tenant_id, id)?;
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        current.actor_id = actor_id.to_string();
        current.status = deleted.status;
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
        let env = CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            serde_json::to_value(&resp).unwrap_or_default(),
        );
        Ok(vec![env])
    }

    #[must_use]
    pub fn audit_chain_valid(&self, tenant_id: &str) -> bool {
        let records = self.repo.list_for_tenant(tenant_id);
        for rec in records {
            let Ok(item) = serde_json::from_str::<GoldenEvalCiResponse>(&rec.payload_json) else {
                return false;
            };
            if !verify_audit_chain(&item.audit_transitions) {
                return false;
            }
        }
        true
    }

    #[must_use]
    pub fn usage_ledger_len(&self) -> usize {
        self.ledger_len.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service(wal_root: &Path) -> (GoldenEvalCiService, Arc<TenantResilienceController>) {
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = GoldenEvalCiService::new(wal_root, Arc::clone(&resilience), otel).unwrap();
        (svc, resilience)
    }

    fn sample_passing_req() -> GoldenEvalCiRequest {
        GoldenEvalCiRequest {
            id: None,
            suite_name: "omnidocbench-v1.5".into(),
            baseline_model_tag: "ocr-v3.1.0".into(),
            candidate_model_tag: "ocr-v3.2.0-rc1".into(),
            stratified_sample_ratio: 1.0,
            max_allowed_regression_pct: 0.5,
            samples: vec![
                EvalSamplePair {
                    doc_id: "inv-001".into(),
                    doc_type: "invoice".into(),
                    baseline_cer_pct: 1.2,
                    candidate_cer_pct: 1.0,
                    baseline_teds_pct: 94.0,
                    candidate_teds_pct: 94.8,
                },
                EvalSamplePair {
                    doc_id: "tbl-001".into(),
                    doc_type: "table".into(),
                    baseline_cer_pct: 2.0,
                    candidate_cer_pct: 2.1,
                    baseline_teds_pct: 91.0,
                    candidate_teds_pct: 90.8,
                },
            ],
            dag: None,
            correlation_id: Some("corr-f72-pass".into()),
        }
    }

    fn sample_regressing_req() -> GoldenEvalCiRequest {
        let mut req = sample_passing_req();
        req.candidate_model_tag = "ocr-v3.2.0-bad".into();
        req.samples[0].candidate_cer_pct = 3.5;
        req.samples[1].candidate_teds_pct = 85.0;
        req
    }

    #[test]
    fn passing_omnidocbench_and_golden_set_allows_release_gate() {
        let dir = tempdir().unwrap();
        let (svc, _) = make_service(dir.path());
        let (resp, replay) = svc
            .execute("t1", "ci-bot", "idem-pass", sample_passing_req())
            .unwrap();
        assert!(!replay);
        assert!(!resp.regression_detected);
        assert!(resp.release_gate_passed);
        assert_eq!(resp.r16_rollout_decision, "allow");
        assert_eq!(resp.status, "gate_passed");
        assert_eq!(resp.r07_telemetry_digest.len(), 64);
        assert!(svc.audit_chain_valid("t1"));
        assert_eq!(svc.usage_ledger_len(), 1);

        let events = svc.stream_events("t1", &resp.id).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, EVENT_TYPE);
    }

    #[test]
    fn regression_detection_blocks_release_gate() {
        let dir = tempdir().unwrap();
        let (svc, _) = make_service(dir.path());
        let (resp, _) = svc
            .execute("t1", "ci-bot", "idem-reg", sample_regressing_req())
            .unwrap();
        assert!(resp.regression_detected);
        assert!(!resp.release_gate_passed);
        assert_eq!(resp.r16_rollout_decision, "block");
        assert_eq!(resp.status, "gate_blocked");
        assert!(resp.cer_delta > 0.5);
        assert!(resp.teds_delta < -0.5);
    }

    #[test]
    fn stratified_subset_sampling_preserves_every_doc_type_stratum() {
        let dir = tempdir().unwrap();
        let (svc, _) = make_service(dir.path());
        let mut req = sample_passing_req();
        req.stratified_sample_ratio = 0.5;
        req.samples = vec![
            EvalSamplePair {
                doc_id: "inv-1".into(),
                doc_type: "invoice".into(),
                baseline_cer_pct: 1.0,
                candidate_cer_pct: 1.0,
                baseline_teds_pct: 95.0,
                candidate_teds_pct: 95.0,
            },
            EvalSamplePair {
                doc_id: "inv-2".into(),
                doc_type: "invoice".into(),
                baseline_cer_pct: 1.2,
                candidate_cer_pct: 1.2,
                baseline_teds_pct: 94.0,
                candidate_teds_pct: 94.0,
            },
            EvalSamplePair {
                doc_id: "inv-3".into(),
                doc_type: "invoice".into(),
                baseline_cer_pct: 1.1,
                candidate_cer_pct: 1.1,
                baseline_teds_pct: 94.5,
                candidate_teds_pct: 94.5,
            },
            EvalSamplePair {
                doc_id: "tbl-1".into(),
                doc_type: "table".into(),
                baseline_cer_pct: 2.0,
                candidate_cer_pct: 2.0,
                baseline_teds_pct: 90.0,
                candidate_teds_pct: 90.0,
            },
        ];
        let (resp, _) = svc.execute("t1", "ci-bot", "idem-strat", req).unwrap();
        assert_eq!(resp.total_sample_count, 4);
        // ceil(3 * 0.5) = 2 invoices, ceil(1 * 0.5) = 1 table
        assert_eq!(resp.selected_sample_count, 3);
        assert_eq!(resp.strata_summaries.len(), 2);
        assert_eq!(resp.strata_summaries[0].doc_type, "invoice");
        assert_eq!(resp.strata_summaries[0].selected_samples, 2);
        assert_eq!(resp.strata_summaries[1].doc_type, "table");
        assert_eq!(resp.strata_summaries[1].selected_samples, 1);
    }

    #[test]
    fn idempotency_replay_and_payload_mismatch_return_409() {
        let dir = tempdir().unwrap();
        let (svc, _) = make_service(dir.path());
        let (r1, rep1) = svc
            .execute("t1", "ci-bot", "idem-dup", sample_passing_req())
            .unwrap();
        let (r2, rep2) = svc
            .execute("t1", "ci-bot", "idem-dup", sample_passing_req())
            .unwrap();
        assert!(!rep1 && rep2);
        assert_eq!(r1.id, r2.id);
        assert_eq!(svc.usage_ledger_len(), 1);

        let mut diff = sample_passing_req();
        diff.max_allowed_regression_pct = 2.0;
        let err = svc.execute("t1", "ci-bot", "idem-dup", diff).unwrap_err();
        assert_eq!(err.status_code(), 409);
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn optimistic_locking_conflict_returns_409() {
        let dir = tempdir().unwrap();
        let (svc, _) = make_service(dir.path());
        let (created, _) = svc
            .execute("t1", "ci-bot", "idem-lock", sample_regressing_req())
            .unwrap();
        assert_eq!(created.version, 1);
        assert!(!created.release_gate_passed);

        let upd = svc
            .update(
                "t1",
                "release-mgr",
                &created.id,
                GoldenEvalCiUpdateRequest {
                    expected_version: 1,
                    max_allowed_regression_pct: Some(5.0),
                    stratified_sample_ratio: None,
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert!(upd.release_gate_passed);
        assert_eq!(upd.r16_rollout_decision, "allow");
        assert!(svc.audit_chain_valid("t1"));

        let err = svc
            .update(
                "t1",
                "release-mgr",
                &created.id,
                GoldenEvalCiUpdateRequest {
                    expected_version: 1,
                    max_allowed_regression_pct: Some(0.1),
                    stratified_sample_ratio: None,
                },
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
        assert!(matches!(err, KernelError::VersionConflict { .. }));
    }

    #[test]
    fn non_resurrecting_soft_delete_returns_404() {
        let dir = tempdir().unwrap();
        let (svc, _) = make_service(dir.path());
        let (created, _) = svc
            .execute("t1", "ci-bot", "idem-del", sample_passing_req())
            .unwrap();
        let deleted = svc.delete("t1", "ci-bot", &created.id).unwrap();
        assert_eq!(deleted.status, "deleted");
        assert_eq!(deleted.version, 2);

        let get_err = svc.get("t1", &created.id).unwrap_err();
        assert_eq!(get_err.status_code(), 404);
        assert!(svc.list("t1").unwrap().is_empty());

        let res_err = svc
            .execute("t1", "ci-bot", "idem-del", sample_passing_req())
            .unwrap_err();
        assert_eq!(res_err.status_code(), 404);
        assert_eq!(svc.usage_ledger_len(), 1);
    }

    #[test]
    fn enforces_cross_tenant_isolation() {
        let dir = tempdir().unwrap();
        let (svc, _) = make_service(dir.path());
        let (created, _) = svc
            .execute("tenant-a", "ci-a", "idem-a", sample_passing_req())
            .unwrap();
        assert_eq!(
            svc.get("tenant-b", &created.id).unwrap_err().status_code(),
            404
        );
        assert!(svc.list("tenant-b").unwrap().is_empty());
        assert_eq!(svc.list("tenant-a").unwrap().len(), 1);
        assert_eq!(
            svc.delete("tenant-b", "ci-b", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );
    }

    #[test]
    fn rejects_cyclic_dag_with_400() {
        let dir = tempdir().unwrap();
        let (svc, _) = make_service(dir.path());
        let mut req = sample_passing_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "sample".into(),
                    stage: "stratify".into(),
                },
                DagNode {
                    id: "judge".into(),
                    stage: "r38".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "sample".into(),
                    to: "judge".into(),
                },
                DagEdge {
                    from: "judge".into(),
                    to: "sample".into(),
                },
            ],
        });
        let err = svc.execute("t1", "ci-bot", "idem-cyc", req).unwrap_err();
        assert_eq!(err.status_code(), 400);
        assert!(matches!(err, KernelError::Validation(_)));
    }

    #[test]
    fn degraded_mode_marks_shadow_eval_and_keeps_block_on_regression() {
        let dir = tempdir().unwrap();
        let (svc, resilience) = make_service(dir.path());
        resilience.set_tenant_degraded("t-deg", true);
        let (resp, _) = svc
            .execute("t-deg", "ci-bot", "idem-deg", sample_regressing_req())
            .unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_shadow_eval");
        assert!(resp.regression_detected);
        assert!(!resp.release_gate_passed);
        assert_eq!(resp.r16_rollout_decision, "block");
    }

    #[test]
    fn wal_reloads_records_and_ledger_across_restart() {
        let dir = tempdir().unwrap();
        let id = {
            let (svc, _) = make_service(dir.path());
            let (created, _) = svc
                .execute("t1", "ci-bot", "idem-wal", sample_passing_req())
                .unwrap();
            assert_eq!(svc.usage_ledger_len(), 1);
            created.id
        };

        let (reloaded, _) = make_service(dir.path());
        let fetched = reloaded.get("t1", &id).unwrap();
        assert_eq!(fetched.id, id);
        assert!(fetched.release_gate_passed);
        assert_eq!(reloaded.usage_ledger_len(), 1);
        assert!(reloaded.audit_chain_valid("t1"));
    }
}
