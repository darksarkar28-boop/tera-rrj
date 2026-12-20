//! Feature `R34-F64`: Fine-Tuning & Custom Extraction Skill Studio (`ocr/skill-studio`).
//!
//! Manages tenant-private extraction skill adapters (`lora`, `qlora`, `grpo`) with strict
//! anti-overfitting held-out evaluation gating (`20.0%..=50.0%`), minimum verified sample
//! enforcement, F1 lift computation, and SLA target tracking.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F64";
pub const ENTITY_TABLE: &str = "tera_rrj_skill_studio_adapters_f64";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/skill-studio";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/fine-tuning-custom-extraction-skill-studio";
pub const EVENT_TYPE: &str = "com.signet.r34.fine_tuning_custom_extraction_skill_studio.v1";

pub const MIN_HELD_OUT_EVAL_PCT: f64 = 20.0;
pub const MAX_HELD_OUT_EVAL_PCT: f64 = 50.0;
pub const MIN_VERIFIED_SAMPLES: u32 = 10;
pub const SLA_TARGET_SAMPLES: u32 = 50;
pub const SLA_MIN_F1_GAIN_PCT: f64 = 12.0;
pub const ALLOWED_TRAINER_METHODS: &[&str] = &["lora", "qlora", "grpo"];

fn default_held_out_eval_pct() -> f64 {
    MIN_HELD_OUT_EVAL_PCT
}

fn default_trainer_method() -> String {
    "lora".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillStudioRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub skill_name: String,
    pub base_model: String,
    pub verified_sample_count: u32,
    pub baseline_f1: f64,
    pub candidate_f1: f64,
    #[serde(default = "default_held_out_eval_pct")]
    pub held_out_eval_pct: f64,
    #[serde(default = "default_trainer_method")]
    pub trainer_method: String,
    #[serde(default = "default_true")]
    pub tenant_private: bool,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillStudioUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub verified_sample_count: Option<u32>,
    #[serde(default)]
    pub baseline_f1: Option<f64>,
    #[serde(default)]
    pub candidate_f1: Option<f64>,
    #[serde(default)]
    pub held_out_eval_pct: Option<f64>,
    #[serde(default)]
    pub trainer_method: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillStudioResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub skill_name: String,
    pub base_model: String,
    pub trainer_method: String,
    pub tenant_private: bool,
    pub verified_sample_count: u32,
    pub held_out_eval_pct: f64,
    pub baseline_f1: f64,
    pub candidate_f1: f64,
    pub f1_gain_pct: f64,
    pub promotion_gate_passed: bool,
    pub sla_target_met: bool,
    pub adapter_digest_sha256: String,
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

fn validate_f1(label: &str, value: f64) -> Result<(), KernelError> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(KernelError::Validation(format!(
            "{label} must be finite and within 0.0..=1.0"
        )));
    }
    Ok(())
}

fn validate_trainer_method(method: &str) -> Result<String, KernelError> {
    let normalized = method.trim().to_ascii_lowercase();
    if !ALLOWED_TRAINER_METHODS.contains(&normalized.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported trainer_method: {method} (allowed: lora, qlora, grpo)"
        )));
    }
    Ok(normalized)
}

fn validate_eval_pct(pct: f64) -> Result<(), KernelError> {
    if !pct.is_finite() || !(MIN_HELD_OUT_EVAL_PCT..=MAX_HELD_OUT_EVAL_PCT).contains(&pct) {
        return Err(KernelError::Validation(format!(
            "held_out_eval_pct must be finite and within {MIN_HELD_OUT_EVAL_PCT}..={MAX_HELD_OUT_EVAL_PCT}"
        )));
    }
    Ok(())
}

fn validate_sample_count(count: u32) -> Result<(), KernelError> {
    if count < MIN_VERIFIED_SAMPLES {
        return Err(KernelError::Validation(format!(
            "verified_sample_count must be >= {MIN_VERIFIED_SAMPLES}"
        )));
    }
    Ok(())
}

pub fn validate_request(req: &SkillStudioRequest) -> Result<String, KernelError> {
    if req.skill_name.trim().is_empty() {
        return Err(KernelError::Validation(
            "skill_name must be non-empty".into(),
        ));
    }
    if req.base_model.trim().is_empty() {
        return Err(KernelError::Validation(
            "base_model must be non-empty".into(),
        ));
    }
    if !req.tenant_private {
        return Err(KernelError::Validation(
            "tenant_private must be true for strict tenant-private adapter isolation".into(),
        ));
    }
    validate_eval_pct(req.held_out_eval_pct)?;
    validate_sample_count(req.verified_sample_count)?;
    validate_f1("baseline_f1", req.baseline_f1)?;
    validate_f1("candidate_f1", req.candidate_f1)?;
    validate_trainer_method(&req.trainer_method)
}

fn compute_metrics(
    baseline_f1: f64,
    candidate_f1: f64,
    held_out_eval_pct: f64,
    verified_sample_count: u32,
) -> (f64, bool, bool) {
    let f1_gain_pct = ((candidate_f1 - baseline_f1) * 100.0 * 100.0).round() / 100.0;
    let promotion_gate_passed =
        candidate_f1 >= baseline_f1 && held_out_eval_pct >= MIN_HELD_OUT_EVAL_PCT;
    let sla_target_met =
        f1_gain_pct >= SLA_MIN_F1_GAIN_PCT && verified_sample_count >= SLA_TARGET_SAMPLES;
    (f1_gain_pct, promotion_gate_passed, sla_target_met)
}

fn compute_adapter_digest(
    tenant_id: &str,
    skill_name: &str,
    base_model: &str,
    trainer_method: &str,
    verified_sample_count: u32,
    baseline_f1: f64,
    candidate_f1: f64,
) -> String {
    let material = format!(
        "{tenant_id}:{skill_name}:{base_model}:{trainer_method}:{verified_sample_count}:{baseline_f1:.6}:{candidate_f1:.6}"
    );
    blake3_hex(material.as_bytes())
}

pub struct SkillStudioService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl SkillStudioService {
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
        req: SkillStudioRequest,
    ) -> Result<(SkillStudioResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let trainer_method = validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "tenant_private_isolation_guard".into(),
                "held_out_eval_gate_check".into(),
                "adapter_fine_tune_and_f1_eval".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "f64-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let (f1_gain_pct, promotion_gate_passed, sla_target_met) = compute_metrics(
            req.baseline_f1,
            req.candidate_f1,
            req.held_out_eval_pct,
            req.verified_sample_count,
        );
        let adapter_digest_sha256 = compute_adapter_digest(
            tenant_id,
            req.skill_name.trim(),
            req.base_model.trim(),
            &trainer_method,
            req.verified_sample_count,
            req.baseline_f1,
            req.candidate_f1,
        );

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = if degraded {
            "degraded_baseline_fallback".to_string()
        } else if promotion_gate_passed {
            "promoted_adapter".to_string()
        } else {
            "gate_rejected_candidate".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("EVAL_GATE_VERIFIED", &status, &trainer_method);
        chain.push(&status, "ADAPTER_DIGESTED", &adapter_digest_sha256[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = SkillStudioResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            skill_name: req.skill_name.trim().to_string(),
            base_model: req.base_model.trim().to_string(),
            trainer_method,
            tenant_private: req.tenant_private,
            verified_sample_count: req.verified_sample_count,
            held_out_eval_pct: req.held_out_eval_pct,
            baseline_f1: req.baseline_f1,
            candidate_f1: req.candidate_f1,
            f1_gain_pct,
            promotion_gate_passed,
            sla_target_met,
            adapter_digest_sha256,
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
            action: "train_adapter".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: SkillStudioResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<SkillStudioResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("skill adapter {id} not found")))?;
        let mut out: SkillStudioResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<SkillStudioResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: SkillStudioResponse = serde_json::from_str(&rec.payload_json).ok()?;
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
        req: SkillStudioUpdateRequest,
    ) -> Result<SkillStudioResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;

        if let Some(count) = req.verified_sample_count {
            validate_sample_count(count)?;
            current.verified_sample_count = count;
        }
        if let Some(base) = req.baseline_f1 {
            validate_f1("baseline_f1", base)?;
            current.baseline_f1 = base;
        }
        if let Some(cand) = req.candidate_f1 {
            validate_f1("candidate_f1", cand)?;
            current.candidate_f1 = cand;
        }
        if let Some(pct) = req.held_out_eval_pct {
            validate_eval_pct(pct)?;
            current.held_out_eval_pct = pct;
        }
        if let Some(method) = req.trainer_method {
            current.trainer_method = validate_trainer_method(&method)?;
        }

        let (f1_gain_pct, promotion_gate_passed, sla_target_met) = compute_metrics(
            current.baseline_f1,
            current.candidate_f1,
            current.held_out_eval_pct,
            current.verified_sample_count,
        );
        current.f1_gain_pct = f1_gain_pct;
        current.promotion_gate_passed = promotion_gate_passed;
        current.sla_target_met = sla_target_met;
        current.adapter_digest_sha256 = compute_adapter_digest(
            tenant_id,
            &current.skill_name,
            &current.base_model,
            &current.trainer_method,
            current.verified_sample_count,
            current.baseline_f1,
            current.candidate_f1,
        );

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_baseline_fallback".to_string()
        } else if current.promotion_gate_passed {
            "promoted_adapter".to_string()
        } else {
            "gate_rejected_candidate".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "adapter_reevaluated");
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
    pub fn build_cloudevent(&self, resp: &SkillStudioResponse) -> CloudEventEnvelope {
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
        SkillStudioService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f64.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = SkillStudioService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> SkillStudioRequest {
        SkillStudioRequest {
            id: None,
            skill_name: "invoice_line_item_extractor".into(),
            base_model: "qwen2.5-vl-7b".into(),
            verified_sample_count: 120,
            baseline_f1: 0.72,
            candidate_f1: 0.88,
            held_out_eval_pct: 25.0,
            trainer_method: "qlora".into(),
            tenant_private: true,
            dag: None,
            correlation_id: Some("corr-f64".into()),
        }
    }

    #[test]
    fn creates_adapter_and_computes_f1_lift_and_sla() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.status, "promoted_adapter");
        assert!((resp.f1_gain_pct - 16.0).abs() < 1e-6);
        assert!(resp.promotion_gate_passed);
        assert!(resp.sla_target_met);
        assert!(resp.tenant_private);
        assert_eq!(resp.trainer_method, "qlora");
        assert_eq!(resp.adapter_digest_sha256.len(), 64);
        assert!(resp.id.starts_with("f64-"));
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let fetched = svc.get("t1", &resp.id).unwrap();
        assert_eq!(fetched.id, resp.id);
        assert_eq!(svc.list("t1").len(), 1);
    }

    #[test]
    fn candidate_below_baseline_fails_promotion_gate_and_sla() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.baseline_f1 = 0.85;
        req.candidate_f1 = 0.80;
        let (resp, _) = svc.create("t1", "idem-reg", req).unwrap();
        assert!((resp.f1_gain_pct - (-5.0)).abs() < 1e-6);
        assert!(!resp.promotion_gate_passed);
        assert!(!resp.sla_target_met);
        assert_eq!(resp.status, "gate_rejected_candidate");
    }

    #[test]
    fn rejects_held_out_eval_gate_violations() {
        let (_dir, svc, _, _) = make_service();

        let mut too_low = valid_req();
        too_low.held_out_eval_pct = 19.9;
        assert!(matches!(
            svc.create("t1", "i-low", too_low),
            Err(KernelError::Validation(_))
        ));

        let mut too_high = valid_req();
        too_high.held_out_eval_pct = 50.1;
        assert!(matches!(
            svc.create("t1", "i-high", too_high),
            Err(KernelError::Validation(_))
        ));

        let mut nan_eval = valid_req();
        nan_eval.held_out_eval_pct = f64::NAN;
        assert!(matches!(
            svc.create("t1", "i-nan", nan_eval),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_non_private_adapter_low_samples_bad_method_and_invalid_f1() {
        let (_dir, svc, _, _) = make_service();

        let mut shared = valid_req();
        shared.tenant_private = false;
        assert!(matches!(
            svc.create("t1", "i-priv", shared),
            Err(KernelError::Validation(_))
        ));

        let mut few_samples = valid_req();
        few_samples.verified_sample_count = 9;
        assert!(matches!(
            svc.create("t1", "i-cnt", few_samples),
            Err(KernelError::Validation(_))
        ));

        let mut bad_method = valid_req();
        bad_method.trainer_method = "full_ft".into();
        assert!(matches!(
            svc.create("t1", "i-mth", bad_method),
            Err(KernelError::Validation(_))
        ));

        let mut bad_f1 = valid_req();
        bad_f1.candidate_f1 = 1.05;
        assert!(matches!(
            svc.create("t1", "i-f1", bad_f1),
            Err(KernelError::Validation(_))
        ));

        let mut inf_f1 = valid_req();
        inf_f1.baseline_f1 = f64::INFINITY;
        assert!(matches!(
            svc.create("t1", "i-inf", inf_f1),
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
        mod_req.candidate_f1 = 0.91;
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_locking_updates_and_rejects_stale_version() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "i-opt", valid_req()).unwrap();
        assert_eq!(created.version, 1);

        let updated = svc
            .update(
                "t1",
                &created.id,
                SkillStudioUpdateRequest {
                    expected_version: 1,
                    verified_sample_count: Some(200),
                    baseline_f1: None,
                    candidate_f1: Some(0.92),
                    held_out_eval_pct: Some(30.0),
                    trainer_method: Some("grpo".into()),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.trainer_method, "grpo");
        assert!((updated.f1_gain_pct - 20.0).abs() < 1e-6);
        assert_ne!(updated.adapter_digest_sha256, created.adapter_digest_sha256);

        let stale = svc.update(
            "t1",
            &created.id,
            SkillStudioUpdateRequest {
                expected_version: 1,
                verified_sample_count: None,
                baseline_f1: None,
                candidate_f1: Some(0.95),
                held_out_eval_pct: None,
                trainer_method: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn enforces_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (t1_rec, _) = svc.create("t1", "i-t1", valid_req()).unwrap();
        let (t2_rec, _) = svc.create("t2", "i-t2", valid_req()).unwrap();
        assert_ne!(t1_rec.id, t2_rec.id);
        assert!(matches!(
            svc.get("t2", &t1_rec.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(svc.list("t1").len(), 1);
        assert_eq!(svc.list("t2").len(), 1);
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "eval".into(),
                    stage: "eval".into(),
                },
                DagNode {
                    id: "train".into(),
                    stage: "train".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "eval".into(),
                    to: "train".into(),
                },
                DagEdge {
                    from: "train".into(),
                    to: "eval".into(),
                },
            ],
        });
        assert!(matches!(
            svc.create("t1", "i-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn degraded_mode_falls_back_to_baseline() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_baseline_fallback");
    }

    #[test]
    fn soft_delete_does_not_resurrect_and_cloudevent_matches_schema() {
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
        assert!(svc.list("t1").is_empty());
        assert!(matches!(
            svc.update(
                "t1",
                &created.id,
                SkillStudioUpdateRequest {
                    expected_version: 1,
                    verified_sample_count: Some(150),
                    baseline_f1: None,
                    candidate_f1: None,
                    held_out_eval_pct: None,
                    trainer_method: None,
                },
            ),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}
