//! Feature `R34-F47`: Constrained JSON Schema Structured Extractor (`ocr/constrained-extract`).
//!
//! The legacy WAL service records requested configuration only; it cannot
//! claim decoding or validation. The opt-in local extractor is in extract_schema.py.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F47";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/constrained-extract";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/constrained-json-schema-structured-extractor";
pub const EVENT_TYPE: &str = "com.signet.r34.constrained_json_schema_structured_extractor.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_constrained_extractions_f47";
pub const ALLOWED_GRAMMAR_ENGINES: &[&str] = &["outlines", "gbnf"];
pub const NULLABLE_CONFIDENCE_THRESHOLD: f64 = 0.7;
pub const FIELD_F1_SLA_THRESHOLD: f64 = 0.96;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstrainedExtractRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub schema_name: String,
    pub grammar_engine: String,
    pub min_field_confidence: f64,
    pub field_f1: f64,
    #[serde(default = "default_true")]
    pub schema_valid: bool,
    #[serde(default = "default_true")]
    pub pii_schema_mask_enabled: bool,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstrainedExtractUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub min_field_confidence: Option<f64>,
    #[serde(default)]
    pub field_f1: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstrainedExtractResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub schema_name: String,
    pub grammar_engine: String,
    pub min_field_confidence: f64,
    pub nullable_review_flagged: bool,
    pub field_f1: f64,
    pub schema_valid: bool,
    pub pii_schema_mask_enabled: bool,
    pub sla_met: bool,
    pub extraction_digest_blake3: String,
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

fn validate_unit_score(value: f64, field_name: &str) -> Result<(), KernelError> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(KernelError::Validation(format!(
            "{field_name} must be within 0.0..=1.0"
        )));
    }
    Ok(())
}

pub fn validate_request(req: &ConstrainedExtractRequest) -> Result<(), KernelError> {
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation("document_id is required".into()));
    }
    if req.schema_name.trim().is_empty() {
        return Err(KernelError::Validation("schema_name is required".into()));
    }
    let engine_lower = req.grammar_engine.trim().to_ascii_lowercase();
    if !ALLOWED_GRAMMAR_ENGINES.contains(&engine_lower.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported grammar_engine: {}",
            req.grammar_engine
        )));
    }
    if !req.pii_schema_mask_enabled {
        return Err(KernelError::Validation(
            "pii_schema_mask_enabled must be true for R34-F47 compliance".into(),
        ));
    }
    if !req.schema_valid {
        return Err(KernelError::Validation(
            "schema_valid must be true for guaranteed valid JSON extraction".into(),
        ));
    }
    validate_unit_score(req.min_field_confidence, "min_field_confidence")?;
    validate_unit_score(req.field_f1, "field_f1")?;
    Ok(())
}

fn compute_extraction_digest(
    tenant_id: &str,
    document_id: &str,
    schema_name: &str,
    grammar_engine: &str,
    min_field_confidence: f64,
    field_f1: f64,
    schema_valid: bool,
) -> String {
    blake3_hex(
        &serde_json::to_vec(&(
            "f47-metadata-v1",
            tenant_id,
            document_id,
            schema_name,
            grammar_engine,
            min_field_confidence,
            field_f1,
            schema_valid,
        ))
        .unwrap_or_default(),
    )
}

pub struct ConstrainedExtractService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl ConstrainedExtractService {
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
        req: ConstrainedExtractRequest,
    ) -> Result<(ConstrainedExtractResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "compile_json_schema_grammar".into(),
                "apply_pii_schema_mask".into(),
                "constrained_decode_and_validate".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "f47-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = if degraded {
            "metadata_only_degraded".to_string()
        } else {
            "metadata_only".to_string()
        };

        let grammar_engine = req.grammar_engine.trim().to_ascii_lowercase();
        let nullable_review_flagged = true;
        let sla_met = false;
        let extraction_digest_blake3 = compute_extraction_digest(
            tenant_id,
            &req.document_id,
            &req.schema_name,
            &grammar_engine,
            req.min_field_confidence,
            req.field_f1,
            false,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("CONFIG_VALIDATED", &status, &grammar_engine);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = ConstrainedExtractResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            schema_name: req.schema_name,
            grammar_engine,
            min_field_confidence: req.min_field_confidence,
            nullable_review_flagged,
            field_f1: req.field_f1,
            schema_valid: false,
            pii_schema_mask_enabled: false,
            sla_met,
            extraction_digest_blake3,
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

        let mut out: ConstrainedExtractResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<ConstrainedExtractResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("constrained extract {id} not found")))?;
        let mut out: ConstrainedExtractResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<ConstrainedExtractResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: ConstrainedExtractResponse =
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
        req: ConstrainedExtractUpdateRequest,
    ) -> Result<ConstrainedExtractResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(conf) = req.min_field_confidence {
            validate_unit_score(conf, "min_field_confidence")?;
            current.min_field_confidence = conf;
            current.nullable_review_flagged = true;
        }
        if let Some(f1) = req.field_f1 {
            validate_unit_score(f1, "field_f1")?;
            current.field_f1 = f1;
            current.sla_met = false;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.schema_valid = false;
        current.pii_schema_mask_enabled = false;
        current.sla_met = false;
        current.nullable_review_flagged = true;
        current.status = if degraded {
            "metadata_only_degraded".to_string()
        } else {
            "metadata_only".to_string()
        };
        current.extraction_digest_blake3 = compute_extraction_digest(
            tenant_id,
            &current.document_id,
            &current.schema_name,
            &current.grammar_engine,
            current.min_field_confidence,
            current.field_f1,
            current.schema_valid,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "metadata_scores_refreshed");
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
    pub fn build_cloudevent(&self, resp: &ConstrainedExtractResponse) -> CloudEventEnvelope {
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
        ConstrainedExtractService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f47.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = ConstrainedExtractService::new(
            repo,
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            otel,
        );
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> ConstrainedExtractRequest {
        ConstrainedExtractRequest {
            id: None,
            document_id: "doc-invoice-047".into(),
            schema_name: "invoice_v2".into(),
            grammar_engine: "outlines".into(),
            min_field_confidence: 0.88,
            field_f1: 0.975,
            schema_valid: true,
            pii_schema_mask_enabled: true,
            dag: None,
            correlation_id: Some("corr-f47".into()),
        }
    }

    #[test]
    fn metadata_only_cannot_claim_extraction_or_sla() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.grammar_engine, "outlines");
        assert!(!resp.sla_met);
        assert!(resp.nullable_review_flagged);
        assert!(!resp.schema_valid);
        assert!(!resp.pii_schema_mask_enabled);
        assert_eq!(resp.status, "metadata_only");
        assert_eq!(resp.extraction_digest_blake3.len(), 64);
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn flags_nullable_review_and_tracks_sla_miss_with_gbnf() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.grammar_engine = "GBNF".into();
        req.min_field_confidence = 0.65;
        req.field_f1 = 0.96;
        let (resp, _) = svc.create("t1", "idem-gbnf", req).unwrap();
        assert_eq!(resp.grammar_engine, "gbnf");
        assert!(resp.nullable_review_flagged);
        assert!(!resp.sla_met);
    }

    #[test]
    fn rejects_empty_document_id_and_schema_name() {
        let (_dir, svc, _, _) = make_service();
        let mut bad_doc = valid_req();
        bad_doc.document_id = "   ".into();
        assert!(matches!(
            svc.create("t1", "i-doc", bad_doc),
            Err(KernelError::Validation(_))
        ));

        let mut bad_schema = valid_req();
        bad_schema.schema_name = "".into();
        assert!(matches!(
            svc.create("t1", "i-schema", bad_schema),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_unsupported_grammar_engine() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.grammar_engine = "regex_only".into();
        assert!(matches!(
            svc.create("t1", "i-eng", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_disabled_pii_mask_and_invalid_schema() {
        let (_dir, svc, _, _) = make_service();
        let mut no_pii = valid_req();
        no_pii.pii_schema_mask_enabled = false;
        assert!(matches!(
            svc.create("t1", "i-pii", no_pii),
            Err(KernelError::Validation(_))
        ));

        let mut invalid_json = valid_req();
        invalid_json.schema_valid = false;
        assert!(matches!(
            svc.create("t1", "i-json", invalid_json),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_out_of_range_and_non_finite_scores() {
        let (_dir, svc, _, _) = make_service();
        for bad in [-0.01, 1.01, f64::NAN, f64::INFINITY] {
            let mut r_conf = valid_req();
            r_conf.min_field_confidence = bad;
            assert!(matches!(
                svc.create("t1", "i-conf", r_conf),
                Err(KernelError::Validation(_))
            ));

            let mut r_f1 = valid_req();
            r_f1.field_f1 = bad;
            assert!(matches!(
                svc.create("t1", "i-f1", r_f1),
                Err(KernelError::Validation(_))
            ));
        }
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
        mod_req.field_f1 = 0.85;
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_cross_tenant_isolation_and_list() {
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
                ConstrainedExtractUpdateRequest {
                    expected_version: 1,
                    min_field_confidence: Some(0.55),
                    field_f1: Some(0.92),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert!(upd.nullable_review_flagged);
        assert!(!upd.sla_met);
        assert_ne!(
            upd.extraction_digest_blake3,
            created.extraction_digest_blake3
        );

        let stale = svc.update(
            "t1",
            &created.id,
            ConstrainedExtractUpdateRequest {
                expected_version: 1,
                min_field_confidence: Some(0.9),
                field_f1: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn degraded_mode_sets_degraded_status() {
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
                    stage: "compile".into(),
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

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}
