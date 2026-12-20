//! Feature `R34-F41`: Smart Born-Digital vs Scanned Page Router (`ocr/page-router`).
//!
//! Performs zero-egress local PDF text-layer entropy, printable-glyph ratio, and
//! Unicode replacement-character (`U+FFFD`) probing to route born-digital pages onto
//! the fast path while escalating scanned or garbled `ToUnicode` pages to OCR, and
//! falling back to `local_pdfium_fallback` under degraded/circuit-open resilience states.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F41";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/page-router";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/smart-born-digital-vs-scanned-page-router";
pub const EVENT_TYPE: &str = "com.signet.r34.smart_born_digital_vs_scanned_page_router.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_page_router_probes_f41";
pub const MAX_PAGE_COUNT: u32 = 100_000;
pub const PROBE_SLA_MS: u64 = 50;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageRouterRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub page_count: u32,
    pub text_layer_entropy: f64,
    pub printable_glyph_ratio: f64,
    pub replacement_char_ratio: f64,
    #[serde(default = "default_true")]
    pub zero_egress_local: bool,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageRouterUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub text_layer_entropy: Option<f64>,
    #[serde(default)]
    pub printable_glyph_ratio: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageRouterResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub page_count: u32,
    pub route_decision: String,
    pub estimated_cost_savings_pct: f64,
    pub digital_skip_accuracy_pct: f64,
    pub sla_met: bool,
    pub zero_egress_local: bool,
    pub probe_digest_blake3: String,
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

fn validate_ratio(value: f64, name: &str) -> Result<(), KernelError> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(KernelError::Validation(format!(
            "{name} must be finite and within 0.0..=1.0"
        )));
    }
    Ok(())
}

fn validate_entropy(value: f64) -> Result<(), KernelError> {
    if !value.is_finite() || !(0.0..=8.0).contains(&value) {
        return Err(KernelError::Validation(
            "text_layer_entropy must be finite and within 0.0..=8.0".into(),
        ));
    }
    Ok(())
}

pub fn validate_request(req: &PageRouterRequest) -> Result<(), KernelError> {
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation(
            "document_id must be non-empty".into(),
        ));
    }
    if req.page_count == 0 || req.page_count > MAX_PAGE_COUNT {
        return Err(KernelError::Validation(format!(
            "page_count must be within 1..={MAX_PAGE_COUNT}"
        )));
    }
    if !req.zero_egress_local {
        return Err(KernelError::Validation(
            "zero_egress_local must be true for fail-closed local page probing".into(),
        ));
    }
    validate_entropy(req.text_layer_entropy)?;
    validate_ratio(req.printable_glyph_ratio, "printable_glyph_ratio")?;
    validate_ratio(req.replacement_char_ratio, "replacement_char_ratio")?;
    Ok(())
}

fn classify_route(
    text_layer_entropy: f64,
    printable_glyph_ratio: f64,
    replacement_char_ratio: f64,
    degraded: bool,
) -> (&'static str, f64, f64) {
    if degraded {
        ("local_pdfium_fallback", 0.0, 0.0)
    } else if replacement_char_ratio > 0.05 || printable_glyph_ratio < 0.80 {
        ("garbled_tounicode_escalate", 0.0, 0.0)
    } else if text_layer_entropy >= 2.5 && printable_glyph_ratio >= 0.92 {
        ("born_digital_fast_path", 65.0, 99.4)
    } else {
        ("scanned_ocr_escalate", 0.0, 0.0)
    }
}

pub struct PageRouterService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl PageRouterService {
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
        req: PageRouterRequest,
    ) -> Result<(PageRouterResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "local_text_layer_probe".into(),
                "tounicode_garble_detector".into(),
                "page_route_classifier".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f41-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let (route_decision, estimated_cost_savings_pct, digital_skip_accuracy_pct) =
            classify_route(
                req.text_layer_entropy,
                req.printable_glyph_ratio,
                req.replacement_char_ratio,
                degraded,
            );
        let status = if degraded {
            "degraded_fallback".to_string()
        } else {
            "routed".to_string()
        };

        let probe_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{:.6}:{:.6}:{:.6}:{}",
                tenant_id,
                req.document_id.trim(),
                req.page_count,
                req.text_layer_entropy,
                req.printable_glyph_ratio,
                req.replacement_char_ratio,
                route_decision
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("PROBED", "CLASSIFIED", route_decision);
        chain.push("CLASSIFIED", &status, &probe_digest_blake3[..12]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = PageRouterResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            page_count: req.page_count,
            route_decision: route_decision.to_string(),
            estimated_cost_savings_pct,
            digital_skip_accuracy_pct,
            sla_met: latency_ms < PROBE_SLA_MS,
            zero_egress_local: req.zero_egress_local,
            probe_digest_blake3,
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

        let mut out: PageRouterResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<PageRouterResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("page router probe {id} not found")))?;
        let mut out: PageRouterResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<PageRouterResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: PageRouterResponse = serde_json::from_str(&rec.payload_json).ok()?;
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
        req: PageRouterUpdateRequest,
    ) -> Result<PageRouterResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(entropy) = req.text_layer_entropy {
            validate_entropy(entropy)?;
        }
        if let Some(ratio) = req.printable_glyph_ratio {
            validate_ratio(ratio, "printable_glyph_ratio")?;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;

        let effective_entropy = req.text_layer_entropy.unwrap_or(2.5);
        let effective_printable = req.printable_glyph_ratio.unwrap_or(0.95);
        let (route_decision, savings_pct, accuracy_pct) = if degraded {
            classify_route(effective_entropy, effective_printable, 0.0, true)
        } else if current.route_decision == "garbled_tounicode_escalate"
            && req.printable_glyph_ratio.is_none()
        {
            ("garbled_tounicode_escalate", 0.0, 0.0)
        } else {
            classify_route(effective_entropy, effective_printable, 0.0, false)
        };

        current.route_decision = route_decision.to_string();
        current.estimated_cost_savings_pct = savings_pct;
        current.digital_skip_accuracy_pct = accuracy_pct;
        current.status = if degraded {
            "degraded_fallback".to_string()
        } else {
            "routed".to_string()
        };
        current.probe_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{:.6}:{:.6}:{}",
                tenant_id,
                current.document_id.trim(),
                current.page_count,
                effective_entropy,
                effective_printable,
                current.route_decision
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, &current.route_decision);
        current.audit_checksum = chain.head().to_string();
        current.latency_ms = start.elapsed().as_millis() as u64;
        current.sla_met = current.latency_ms < PROBE_SLA_MS;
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
    pub fn build_cloudevent(&self, resp: &PageRouterResponse) -> CloudEventEnvelope {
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
        PageRouterService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f41.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = PageRouterService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn born_digital_req() -> PageRouterRequest {
        PageRouterRequest {
            id: None,
            document_id: "doc-digital-001".into(),
            page_count: 12,
            text_layer_entropy: 4.3,
            printable_glyph_ratio: 0.97,
            replacement_char_ratio: 0.002,
            zero_egress_local: true,
            dag: None,
            correlation_id: Some("corr-f41".into()),
        }
    }

    #[test]
    fn routes_born_digital_fast_path_with_savings_and_digest() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", born_digital_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.route_decision, "born_digital_fast_path");
        assert!((resp.estimated_cost_savings_pct - 65.0).abs() < f64::EPSILON);
        assert!((resp.digital_skip_accuracy_pct - 99.4).abs() < f64::EPSILON);
        assert!(resp.sla_met);
        assert!(resp.zero_egress_local);
        assert_eq!(resp.probe_digest_blake3.len(), 64);
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn escalates_garbled_tounicode_on_replacement_or_low_printable_ratio() {
        let (_dir, svc, _, _) = make_service();

        let mut high_replacement = born_digital_req();
        high_replacement.replacement_char_ratio = 0.09;
        let (r1, _) = svc.create("t1", "i-rep", high_replacement).unwrap();
        assert_eq!(r1.route_decision, "garbled_tounicode_escalate");
        assert!((r1.estimated_cost_savings_pct - 0.0).abs() < f64::EPSILON);

        let mut low_printable = born_digital_req();
        low_printable.printable_glyph_ratio = 0.72;
        let (r2, _) = svc.create("t1", "i-print", low_printable).unwrap();
        assert_eq!(r2.route_decision, "garbled_tounicode_escalate");
    }

    #[test]
    fn routes_scanned_ocr_escalate_for_low_entropy_or_mid_printable() {
        let (_dir, svc, _, _) = make_service();
        let mut req = born_digital_req();
        req.text_layer_entropy = 1.2;
        req.printable_glyph_ratio = 0.88;
        let (resp, _) = svc.create("t1", "i-scan", req).unwrap();
        assert_eq!(resp.route_decision, "scanned_ocr_escalate");
        assert!((resp.estimated_cost_savings_pct - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn rejects_zero_egress_disabled_fail_closed() {
        let (_dir, svc, _, _) = make_service();
        let mut req = born_digital_req();
        req.zero_egress_local = false;
        assert!(matches!(
            svc.create("t1", "i-egress", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_invalid_document_id_pages_and_ratios() {
        let (_dir, svc, _, _) = make_service();

        let mut empty_doc = born_digital_req();
        empty_doc.document_id = "   ".into();
        assert!(matches!(
            svc.create("t1", "i-doc", empty_doc),
            Err(KernelError::Validation(_))
        ));

        let mut zero_pages = born_digital_req();
        zero_pages.page_count = 0;
        assert!(matches!(
            svc.create("t1", "i-p0", zero_pages),
            Err(KernelError::Validation(_))
        ));

        let mut too_many_pages = born_digital_req();
        too_many_pages.page_count = MAX_PAGE_COUNT + 1;
        assert!(matches!(
            svc.create("t1", "i-pmax", too_many_pages),
            Err(KernelError::Validation(_))
        ));

        let mut nan_entropy = born_digital_req();
        nan_entropy.text_layer_entropy = f64::NAN;
        assert!(matches!(
            svc.create("t1", "i-nan", nan_entropy),
            Err(KernelError::Validation(_))
        ));

        let mut bad_entropy = born_digital_req();
        bad_entropy.text_layer_entropy = 8.5;
        assert!(matches!(
            svc.create("t1", "i-ent", bad_entropy),
            Err(KernelError::Validation(_))
        ));

        let mut bad_printable = born_digital_req();
        bad_printable.printable_glyph_ratio = 1.1;
        assert!(matches!(
            svc.create("t1", "i-pr", bad_printable),
            Err(KernelError::Validation(_))
        ));

        let mut bad_replacement = born_digital_req();
        bad_replacement.replacement_char_ratio = -0.01;
        assert!(matches!(
            svc.create("t1", "i-rp", bad_replacement),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn idempotency_replay_and_mismatch_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (first, r1) = svc.create("t1", "idem-same", born_digital_req()).unwrap();
        let (second, r2) = svc.create("t1", "idem-same", born_digital_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(first.id, second.id);
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let mut modified = born_digital_req();
        modified.page_count = 24;
        let err = svc.create("t1", "idem-same", modified).unwrap_err();
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn optimistic_locking_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "i-lock", born_digital_req()).unwrap();
        assert!(matches!(
            svc.get("t2", &created.id),
            Err(KernelError::NotFound(_))
        ));

        let updated = svc
            .update(
                "t1",
                &created.id,
                PageRouterUpdateRequest {
                    expected_version: 1,
                    text_layer_entropy: Some(1.0),
                    printable_glyph_ratio: Some(0.85),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.route_decision, "scanned_ocr_escalate");

        let stale = svc.update(
            "t1",
            &created.id,
            PageRouterUpdateRequest {
                expected_version: 1,
                text_layer_entropy: Some(4.0),
                printable_glyph_ratio: Some(0.96),
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = born_digital_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "probe".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "classify".into(),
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
    fn degraded_mode_forces_local_pdfium_fallback() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t-deg", true);
        let (resp, _) = svc.create("t-deg", "i-deg", born_digital_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.route_decision, "local_pdfium_fallback");
        assert_eq!(resp.status, "degraded_fallback");
        assert!((resp.estimated_cost_savings_pct - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn soft_delete_does_not_resurrect_and_preserves_ledger() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", born_digital_req()).unwrap();
        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("t1").is_empty());
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn emits_valid_cloudevent_envelope() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "i-ce", born_digital_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);
        assert_eq!(ev.source, ROUTE_SHORT);
    }
}
