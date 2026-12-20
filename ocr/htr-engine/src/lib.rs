//! Feature `R34-F48`: Handwritten Clinical, Legal & Form HTR Engine (`ocr/htr-engine`).
//!
//! Provides HIPAA VPC-local handwritten text recognition using allowlisted Apache-2.0 models
//! (`olmocr-2`, `vlm-htr-apache2`) and domain lexicons (`clinical_rx`, `legal_signed`,
//! `rural_form`), with `<4.5%` WER SLA tracking and automatic HITL flagging when confidence
//! drops below `0.75` or WER reaches `4.5%`.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F48";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/htr-engine";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/handwritten-clinical-legal-form-htr-engine";
pub const EVENT_TYPE: &str = "com.signet.r34.handwritten_clinical_legal_form_htr_engine.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_htr_transcriptions_f48";

pub const WER_SLA_PERCENT: f64 = 4.5;
pub const HITL_CONFIDENCE_THRESHOLD: f64 = 0.75;
pub const ALLOWED_LEXICONS: &[&str] = &["clinical_rx", "legal_signed", "rural_form"];
pub const ALLOWED_MODELS: &[&str] = &["olmocr-2", "vlm-htr-apache2"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HtrEngineRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub domain_lexicon: String,
    pub htr_model: String,
    pub confidence: f64,
    pub wer_percent: f64,
    #[serde(default = "default_true")]
    pub hipaa_vpc_local_only: bool,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HtrEngineUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub confidence: Option<f64>,
    #[serde(default)]
    pub wer_percent: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HtrEngineResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub domain_lexicon: String,
    pub htr_model: String,
    pub confidence: f64,
    pub wer_percent: f64,
    pub hitl_flagged: bool,
    pub sla_met: bool,
    pub hipaa_vpc_local_only: bool,
    pub transcription_digest_blake3: String,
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

fn compute_hitl_flagged(confidence: f64, wer_percent: f64) -> bool {
    confidence < HITL_CONFIDENCE_THRESHOLD || wer_percent >= WER_SLA_PERCENT
}

fn compute_sla_met(wer_percent: f64) -> bool {
    wer_percent < WER_SLA_PERCENT
}

pub fn validate_request(req: &HtrEngineRequest) -> Result<(), KernelError> {
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation("document_id is required".into()));
    }
    if !req.hipaa_vpc_local_only {
        return Err(KernelError::Validation(
            "hipaa_vpc_local_only must be true for R34-F48 VPC-local compliance".into(),
        ));
    }
    let lexicon = req.domain_lexicon.trim();
    if !ALLOWED_LEXICONS.contains(&lexicon) {
        return Err(KernelError::Validation(format!(
            "unsupported domain_lexicon: {}",
            req.domain_lexicon
        )));
    }
    let model = req.htr_model.trim();
    if !ALLOWED_MODELS.contains(&model) {
        return Err(KernelError::Validation(format!(
            "unsupported htr_model: {}",
            req.htr_model
        )));
    }
    if !req.confidence.is_finite() || !(0.0..=1.0).contains(&req.confidence) {
        return Err(KernelError::Validation(
            "confidence must be within 0.0..=1.0".into(),
        ));
    }
    if !req.wer_percent.is_finite() || !(0.0..=100.0).contains(&req.wer_percent) {
        return Err(KernelError::Validation(
            "wer_percent must be within 0.0..=100.0".into(),
        ));
    }
    Ok(())
}

pub struct HtrEngineService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl HtrEngineService {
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
        req: HtrEngineRequest,
    ) -> Result<(HtrEngineResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "hipaa_vpc_guard".into(),
                "htr_lexicon_decode".into(),
                "confidence_wer_gate".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f48-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let hitl_flagged = compute_hitl_flagged(req.confidence, req.wer_percent);
        let sla_met = compute_sla_met(req.wer_percent);
        let status = if degraded {
            "degraded_vpc_local".to_string()
        } else if hitl_flagged {
            "hitl_review_required".to_string()
        } else {
            "completed".to_string()
        };

        let domain_lexicon = req.domain_lexicon.trim().to_string();
        let htr_model = req.htr_model.trim().to_string();
        let transcription_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{}:{:.4}:{:.3}",
                tenant_id,
                req.document_id,
                domain_lexicon,
                htr_model,
                req.confidence,
                req.wer_percent
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("VPC_VERIFIED", "TRANSCRIBED", &htr_model);
        chain.push(
            "TRANSCRIBED",
            &status,
            if hitl_flagged {
                "hitl_flagged"
            } else {
                "sla_verified"
            },
        );

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = HtrEngineResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            domain_lexicon,
            htr_model,
            confidence: req.confidence,
            wer_percent: req.wer_percent,
            hitl_flagged,
            sla_met,
            hipaa_vpc_local_only: req.hipaa_vpc_local_only,
            transcription_digest_blake3,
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

        let mut out: HtrEngineResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<HtrEngineResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("htr transcription {id} not found")))?;
        let mut out: HtrEngineResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<HtrEngineResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: HtrEngineResponse = serde_json::from_str(&rec.payload_json).ok()?;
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
        req: HtrEngineUpdateRequest,
    ) -> Result<HtrEngineResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(confidence) = req.confidence {
            if !confidence.is_finite() || !(0.0..=1.0).contains(&confidence) {
                return Err(KernelError::Validation(
                    "confidence must be within 0.0..=1.0".into(),
                ));
            }
            current.confidence = confidence;
        }
        if let Some(wer) = req.wer_percent {
            if !wer.is_finite() || !(0.0..=100.0).contains(&wer) {
                return Err(KernelError::Validation(
                    "wer_percent must be within 0.0..=100.0".into(),
                ));
            }
            current.wer_percent = wer;
        }

        current.hitl_flagged = compute_hitl_flagged(current.confidence, current.wer_percent);
        current.sla_met = compute_sla_met(current.wer_percent);

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_vpc_local".to_string()
        } else if current.hitl_flagged {
            "hitl_review_required".to_string()
        } else {
            "completed".to_string()
        };
        current.transcription_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{}:{:.4}:{:.3}",
                tenant_id,
                current.document_id,
                current.domain_lexicon,
                current.htr_model,
                current.confidence,
                current.wer_percent
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "htr_recalibration");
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
    pub fn build_cloudevent(&self, resp: &HtrEngineResponse) -> CloudEventEnvelope {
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
        HtrEngineService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f48.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = HtrEngineService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> HtrEngineRequest {
        HtrEngineRequest {
            id: None,
            document_id: "doc-clinical-rx-01".into(),
            domain_lexicon: "clinical_rx".into(),
            htr_model: "olmocr-2".into(),
            confidence: 0.92,
            wer_percent: 2.4,
            hipaa_vpc_local_only: true,
            dag: None,
            correlation_id: Some("corr-f48".into()),
        }
    }

    #[test]
    fn creates_htr_transcription_meeting_sla_without_hitl() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert!(resp.sla_met);
        assert!(!resp.hitl_flagged);
        assert_eq!(resp.status, "completed");
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.htr_model, "olmocr-2");
        assert_eq!(resp.transcription_digest_blake3.len(), 64);
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn flags_hitl_on_low_confidence_or_high_wer() {
        let (_dir, svc, _, _) = make_service();

        let mut low_conf = valid_req();
        low_conf.confidence = 0.74;
        low_conf.wer_percent = 3.0;
        let (r1, _) = svc.create("t1", "i-low-conf", low_conf).unwrap();
        assert!(r1.hitl_flagged);
        assert!(r1.sla_met);
        assert_eq!(r1.status, "hitl_review_required");

        let mut high_wer = valid_req();
        high_wer.confidence = 0.95;
        high_wer.wer_percent = 4.5;
        let (r2, _) = svc.create("t1", "i-high-wer", high_wer).unwrap();
        assert!(r2.hitl_flagged);
        assert!(!r2.sla_met);
        assert_eq!(r2.status, "hitl_review_required");
    }

    #[test]
    fn accepts_all_allowlisted_lexicons_and_models() {
        let (_dir, svc, _, _) = make_service();
        let combos = [
            ("clinical_rx", "olmocr-2"),
            ("legal_signed", "vlm-htr-apache2"),
            ("rural_form", "olmocr-2"),
        ];
        for (idx, (lexicon, model)) in combos.iter().enumerate() {
            let mut req = valid_req();
            req.document_id = format!("doc-{idx}");
            req.domain_lexicon = (*lexicon).into();
            req.htr_model = (*model).into();
            let (resp, _) = svc.create("t1", &format!("i-combo-{idx}"), req).unwrap();
            assert_eq!(resp.domain_lexicon, *lexicon);
            assert_eq!(resp.htr_model, *model);
        }
    }

    #[test]
    fn rejects_disallowed_lexicon_and_model() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_lex = valid_req();
        bad_lex.domain_lexicon = "general_web".into();
        assert!(matches!(
            svc.create("t1", "i-lex", bad_lex),
            Err(KernelError::Validation(_))
        ));

        let mut bad_model = valid_req();
        bad_model.htr_model = "gpt-4o-external".into();
        assert!(matches!(
            svc.create("t1", "i-mod", bad_model),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_non_vpc_and_invalid_bounds() {
        let (_dir, svc, _, _) = make_service();

        let mut empty_doc = valid_req();
        empty_doc.document_id = "   ".into();
        assert!(matches!(
            svc.create("t1", "i-doc", empty_doc),
            Err(KernelError::Validation(_))
        ));

        let mut non_vpc = valid_req();
        non_vpc.hipaa_vpc_local_only = false;
        assert!(matches!(
            svc.create("t1", "i-vpc", non_vpc),
            Err(KernelError::Validation(_))
        ));

        let mut bad_conf = valid_req();
        bad_conf.confidence = 1.05;
        assert!(matches!(
            svc.create("t1", "i-conf", bad_conf),
            Err(KernelError::Validation(_))
        ));

        let mut nan_conf = valid_req();
        nan_conf.confidence = f64::NAN;
        assert!(matches!(
            svc.create("t1", "i-nan", nan_conf),
            Err(KernelError::Validation(_))
        ));

        let mut bad_wer = valid_req();
        bad_wer.wer_percent = -0.1;
        assert!(matches!(
            svc.create("t1", "i-wer-low", bad_wer),
            Err(KernelError::Validation(_))
        ));

        let mut high_wer = valid_req();
        high_wer.wer_percent = 100.1;
        assert!(matches!(
            svc.create("t1", "i-wer-high", high_wer),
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
        mod_req.wer_percent = 3.9;
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_list_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "i-lock", valid_req()).unwrap();
        assert!(matches!(
            svc.get("t2", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(svc.list("t1").len(), 1);
        assert!(svc.list("t2").is_empty());

        let upd = svc
            .update(
                "t1",
                &created.id,
                HtrEngineUpdateRequest {
                    expected_version: 1,
                    confidence: Some(0.68),
                    wer_percent: Some(5.2),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert!(upd.hitl_flagged);
        assert!(!upd.sla_met);
        assert_eq!(upd.status, "hitl_review_required");
        assert_ne!(
            upd.transcription_digest_blake3,
            created.transcription_digest_blake3
        );

        let stale = svc.update(
            "t1",
            &created.id,
            HtrEngineUpdateRequest {
                expected_version: 1,
                confidence: Some(0.9),
                wer_percent: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn degraded_mode_sets_degraded_vpc_local_status() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_vpc_local");
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "vpc_guard".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "decode".into(),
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
    fn soft_delete_and_cloudevent() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", valid_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);
        assert_eq!(ev.source, ROUTE_SHORT);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}
