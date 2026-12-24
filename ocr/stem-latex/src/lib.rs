//! Feature `R34-F49`: STEM LaTeX Equation & Chemical Diagram Parser (`ocr/stem-latex`).
//!
//! Legacy WAL metadata adapter only. Actual opt-in formula recognition and
//! exact symbolic polynomial validation are provided by separate CPU CLIs.
//! This service does not run a model, group blocks, verify SMILES or measure BLEU.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F49";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/stem-latex";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/stem-latex-equation-chemical-diagram-parser";
pub const EVENT_TYPE: &str = "com.signet.r34.stem_latex_equation_chemical_diagram_parser.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_stem_latex_blocks_f49";
pub const BLEU_SLA_THRESHOLD: f64 = 0.96;
pub const ALLOWED_MODELS: &[&str] = &["unimernet", "dots_ocr"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StemLatexRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub onnx_model: String,
    pub latex_expression: String,
    #[serde(default)]
    pub smiles_notation: Option<String>,
    #[serde(default = "default_true")]
    pub equation_block_grouped: bool,
    pub bleu_score: f64,
    #[serde(default = "default_true")]
    pub zero_egress_onnx: bool,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StemLatexUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub latex_expression: Option<String>,
    #[serde(default)]
    pub bleu_score: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StemLatexResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub onnx_model: String,
    pub latex_expression: String,
    pub smiles_notation: Option<String>,
    pub braces_balanced: bool,
    pub equation_block_grouped: bool,
    pub bleu_score: f64,
    pub sla_met: bool,
    pub zero_egress_onnx: bool,
    pub formula_digest_blake3: String,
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

#[must_use]
pub fn has_balanced_braces(expr: &str) -> bool {
    let mut depth: usize = 0;
    let mut escaped = false;
    for ch in expr.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '{' => depth += 1,
            '}' => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    depth == 0 && !escaped
}

fn compute_formula_digest(
    tenant_id: &str,
    document_id: &str,
    onnx_model: &str,
    latex_expression: &str,
    smiles_notation: Option<&str>,
    bleu_score: f64,
) -> String {
    blake3_hex(
        &serde_json::to_vec(&(
            tenant_id,
            document_id,
            onnx_model,
            latex_expression,
            smiles_notation,
            bleu_score,
        ))
        .unwrap_or_default(),
    )
}

fn metadata_only(response: &mut StemLatexResponse) {
    response.status = if response.degraded_mode {
        "metadata_only_degraded".into()
    } else {
        "metadata_only".into()
    };
    response.equation_block_grouped = false;
    response.sla_met = false;
    response.zero_egress_onnx = false;
}

pub fn validate_request(req: &StemLatexRequest) -> Result<(), KernelError> {
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation("document_id is required".into()));
    }
    if req.latex_expression.trim().is_empty() || req.latex_expression.len() > 4096 {
        return Err(KernelError::Validation(
            "latex_expression must contain 1 to 4096 bytes".into(),
        ));
    }
    if !req.zero_egress_onnx {
        return Err(KernelError::Validation(
            "zero_egress_onnx must request local-only processing".into(),
        ));
    }
    let model_lower = req.onnx_model.trim().to_ascii_lowercase();
    if !ALLOWED_MODELS.contains(&model_lower.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported onnx_model: {}",
            req.onnx_model
        )));
    }
    if !req.bleu_score.is_finite() || !(0.0..=1.0).contains(&req.bleu_score) {
        return Err(KernelError::Validation(
            "bleu_score must be within 0.0..=1.0".into(),
        ));
    }
    if !has_balanced_braces(&req.latex_expression) {
        return Err(KernelError::Validation(
            "latex_expression contains unbalanced braces".into(),
        ));
    }
    Ok(())
}

pub struct StemLatexService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl StemLatexService {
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
        req: StemLatexRequest,
    ) -> Result<(StemLatexResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec!["validate_metadata".into(), "record_metadata".into()]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f49-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = if degraded {
            "metadata_only_degraded".to_string()
        } else {
            "metadata_only".to_string()
        };

        let normalized_model = req.onnx_model.trim().to_ascii_lowercase();
        let braces_balanced = has_balanced_braces(&req.latex_expression);
        let formula_digest_blake3 = compute_formula_digest(
            tenant_id,
            &req.document_id,
            &normalized_model,
            &req.latex_expression,
            req.smiles_notation.as_deref(),
            req.bleu_score,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("REQUESTED", "METADATA_RECORDED", &normalized_model);
        chain.push("METADATA_RECORDED", &status, "not_inferred");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = StemLatexResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            onnx_model: normalized_model,
            latex_expression: req.latex_expression,
            smiles_notation: req.smiles_notation,
            braces_balanced,
            equation_block_grouped: false,
            bleu_score: req.bleu_score,
            sla_met: false,
            zero_egress_onnx: false,
            formula_digest_blake3,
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

        let mut out: StemLatexResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        metadata_only(&mut out);
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<StemLatexResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("stem-latex block {id} not found")))?;
        let mut out: StemLatexResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        metadata_only(&mut out);
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<StemLatexResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: StemLatexResponse = serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                out.status = rec.status;
                out.audit_checksum = rec.audit_checksum;
                out.updated_at_ms = rec.updated_at_ms;
                metadata_only(&mut out);
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: StemLatexUpdateRequest,
    ) -> Result<StemLatexResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(expr) = req.latex_expression {
            if expr.trim().is_empty() || expr.len() > 4096 {
                return Err(KernelError::Validation(
                    "latex_expression must contain 1 to 4096 bytes".into(),
                ));
            }
            if !has_balanced_braces(&expr) {
                return Err(KernelError::Validation(
                    "latex_expression contains unbalanced braces".into(),
                ));
            }
            current.latex_expression = expr;
            current.braces_balanced = true;
        }
        if let Some(bleu) = req.bleu_score {
            if !bleu.is_finite() || !(0.0..=1.0).contains(&bleu) {
                return Err(KernelError::Validation(
                    "bleu_score must be within 0.0..=1.0".into(),
                ));
            }
            current.bleu_score = bleu;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        metadata_only(&mut current);
        current.formula_digest_blake3 = compute_formula_digest(
            tenant_id,
            &current.document_id,
            &current.onnx_model,
            &current.latex_expression,
            current.smiles_notation.as_deref(),
            current.bleu_score,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "latex_formula_update");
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
    pub fn build_cloudevent(&self, resp: &StemLatexResponse) -> CloudEventEnvelope {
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
        StemLatexService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f49.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = StemLatexService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> StemLatexRequest {
        StemLatexRequest {
            id: None,
            document_id: "doc-stem-paper-01".into(),
            onnx_model: "unimernet".into(),
            latex_expression: r"\frac{-b \pm \sqrt{b^{2} - 4ac}}{2a}".into(),
            smiles_notation: Some("CC(=O)OC1=CC=CC=C1C(=O)O".into()),
            equation_block_grouped: true,
            bleu_score: 0.975,
            zero_egress_onnx: true,
            dag: None,
            correlation_id: Some("corr-f49".into()),
        }
    }

    #[test]
    fn metadata_does_not_claim_model_execution_or_bleu() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.onnx_model, "unimernet");
        assert!(resp.braces_balanced);
        assert!(!resp.equation_block_grouped);
        assert!(!resp.sla_met);
        assert!(!resp.zero_egress_onnx);
        assert_eq!(resp.status, "metadata_only");
        assert_eq!(resp.formula_digest_blake3.len(), 64);
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn accepts_dots_ocr_metadata_without_measured_bleu() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.onnx_model = "DOTS_OCR".into();
        req.bleu_score = 0.96;
        req.smiles_notation = None;
        let (resp, _) = svc.create("t1", "idem-dots", req).unwrap();
        assert_eq!(resp.onnx_model, "dots_ocr");
        assert!(!resp.sla_met);
        assert!(resp.smiles_notation.is_none());
    }

    #[test]
    fn rejects_disallowed_onnx_model() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.onnx_model = "gpt4o_vision_cloud".into();
        assert!(matches!(
            svc.create("t1", "i-model", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_empty_document_id_and_latex_expression() {
        let (_dir, svc, _, _) = make_service();
        let mut empty_doc = valid_req();
        empty_doc.document_id = "   ".into();
        assert!(matches!(
            svc.create("t1", "i-doc", empty_doc),
            Err(KernelError::Validation(_))
        ));

        let mut empty_latex = valid_req();
        empty_latex.latex_expression = String::new();
        assert!(matches!(
            svc.create("t1", "i-tex", empty_latex),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_zero_egress_false() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.zero_egress_onnx = false;
        assert!(matches!(
            svc.create("t1", "i-egress", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_out_of_range_and_non_finite_bleu_score() {
        let (_dir, svc, _, _) = make_service();
        for bad in [-0.01, 1.01, f64::NAN, f64::INFINITY] {
            let mut req = valid_req();
            req.bleu_score = bad;
            assert!(matches!(
                svc.create("t1", &format!("i-bleu-{bad}"), req),
                Err(KernelError::Validation(_))
            ));
        }
    }

    #[test]
    fn rejects_unbalanced_braces_and_allows_escaped_braces() {
        let (_dir, svc, _, _) = make_service();
        let mut missing_close = valid_req();
        missing_close.latex_expression = r"\frac{a+b}{c".into();
        assert!(matches!(
            svc.create("t1", "i-brace-1", missing_close),
            Err(KernelError::Validation(_))
        ));

        let mut extra_close = valid_req();
        extra_close.latex_expression = r"x^{2}}".into();
        assert!(matches!(
            svc.create("t1", "i-brace-2", extra_close),
            Err(KernelError::Validation(_))
        ));

        let mut escaped = valid_req();
        escaped.latex_expression = r"\{ x \mid x > 0 \}".into();
        let (resp, _) = svc.create("t1", "i-brace-ok", escaped).unwrap();
        assert!(resp.braces_balanced);
        assert!(!has_balanced_braces("x+\\"));
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (a, r1) = svc.create("t1", "idem-x", valid_req()).unwrap();
        let (b, r2) = svc.create("t1", "idem-x", valid_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(a.id, b.id);
        assert!(!b.sla_met);
        assert!(!b.zero_egress_onnx);
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let mut mod_req = valid_req();
        mod_req.bleu_score = 0.85;
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_update_validation_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "i-lock", valid_req()).unwrap();
        assert!(matches!(
            svc.get("t2", &created.id),
            Err(KernelError::NotFound(_))
        ));

        let bad_brace_upd = svc.update(
            "t1",
            &created.id,
            StemLatexUpdateRequest {
                expected_version: 1,
                latex_expression: Some(r"\sqrt{x".into()),
                bleu_score: None,
            },
        );
        assert!(matches!(bad_brace_upd, Err(KernelError::Validation(_))));

        let upd = svc
            .update(
                "t1",
                &created.id,
                StemLatexUpdateRequest {
                    expected_version: 1,
                    latex_expression: Some(r"\int_{0}^{\infty} e^{-x^2} dx".into()),
                    bleu_score: Some(0.95),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert!(!upd.sla_met);
        assert_ne!(upd.formula_digest_blake3, created.formula_digest_blake3);

        let stale = svc.update(
            "t1",
            &created.id,
            StemLatexUpdateRequest {
                expected_version: 1,
                latex_expression: None,
                bleu_score: Some(0.99),
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn degraded_mode_sets_flag_and_status() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "metadata_only_degraded");
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "group".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "parse".into(),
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
    fn soft_delete_list_and_cloudevent() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", valid_req()).unwrap();
        assert_eq!(svc.list("t1").len(), 1);
        assert!(svc.list("t2").is_empty());

        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}
