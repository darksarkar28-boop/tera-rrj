//! Feature `R34-F63`: R07 Accuracy, Latency & Per-Page Cost Telemetry (`ocr/cost-telemetry`).
//!
//! Emits bounded-cardinality per-tier accuracy, latency, and per-page cost telemetry with
//! strict zero-document-text privacy enforcement, `<=60s` alerting SLA evaluation, and
//! deterministic content-addressed metric digests.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F63";
pub const ENTITY_TABLE: &str = "tera_rrj_cost_telemetry_f63";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/cost-telemetry";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r07-accuracy-latency-per-page-cost-telemetry";
pub const EVENT_TYPE: &str = "com.signet.r34.r07_accuracy_latency_per_page_cost_telemetry.v1";

pub const DEFAULT_CER_PROXY: f64 = 0.015;
pub const ALERT_SLA_SECONDS_MAX: u64 = 60;
pub const ERROR_RATE_ALERT_THRESHOLD_PCT: f64 = 5.0;
pub const CER_ALERT_THRESHOLD: f64 = 0.10;
pub const ALLOWED_DOC_TYPE_BUCKETS: &[&str] = &[
    "invoice",
    "contract",
    "kyc_id",
    "medical",
    "financial_statement",
    "general_pdf",
    "other",
];
pub const ALLOWED_TIER_NAMES: &[&str] = &["fast_pdfium", "onnx_layout", "vlm_cascade"];

fn default_cer_proxy() -> f64 {
    DEFAULT_CER_PROXY
}

fn default_confidence_histogram() -> Vec<u32> {
    vec![0, 0, 0, 0, 0]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostTelemetryRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub doc_type_bucket: String,
    pub tier_name: String,
    pub page_count: u32,
    pub latency_p95_ms: u64,
    pub cost_micros_per_page: u64,
    #[serde(default = "default_cer_proxy")]
    pub cer_proxy: f64,
    #[serde(default = "default_confidence_histogram")]
    pub confidence_histogram: Vec<u32>,
    #[serde(default)]
    pub error_rate_pct: f64,
    #[serde(default)]
    pub raw_document_text_logged: bool,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostTelemetryUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub latency_p95_ms: Option<u64>,
    #[serde(default)]
    pub cost_micros_per_page: Option<u64>,
    #[serde(default)]
    pub cer_proxy: Option<f64>,
    #[serde(default)]
    pub confidence_histogram: Option<Vec<u32>>,
    #[serde(default)]
    pub error_rate_pct: Option<f64>,
    #[serde(default)]
    pub raw_document_text_logged: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostTelemetryResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub doc_type_bucket: String,
    pub tier_name: String,
    pub page_count: u32,
    pub latency_p95_ms: u64,
    pub cost_micros_per_page: u64,
    pub total_cost_micros: u64,
    pub cer_proxy: f64,
    pub confidence_histogram: Vec<u32>,
    pub error_rate_pct: f64,
    pub raw_document_text_logged: bool,
    pub alert_triggered: bool,
    pub alert_sla_seconds: u64,
    pub cost_optimizer_tip: String,
    pub metric_digest_sha256: String,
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

fn validate_rates(cer_proxy: f64, error_rate_pct: f64) -> Result<(), KernelError> {
    if !cer_proxy.is_finite() || !(0.0..=1.0).contains(&cer_proxy) {
        return Err(KernelError::Validation(
            "cer_proxy must be finite and within 0.0..=1.0".into(),
        ));
    }
    if !error_rate_pct.is_finite() || !(0.0..=100.0).contains(&error_rate_pct) {
        return Err(KernelError::Validation(
            "error_rate_pct must be finite and within 0.0..=100.0".into(),
        ));
    }
    Ok(())
}

pub fn validate_request(req: &CostTelemetryRequest) -> Result<(String, String), KernelError> {
    if req.raw_document_text_logged {
        return Err(KernelError::Validation(
            "raw_document_text_logged must be false (privacy rule: zero document text logged)"
                .into(),
        ));
    }
    let bucket = req.doc_type_bucket.trim().to_ascii_lowercase();
    if !ALLOWED_DOC_TYPE_BUCKETS.contains(&bucket.as_str()) {
        return Err(KernelError::Validation(format!(
            "doc_type_bucket '{}' not allowed (high-cardinality label protection)",
            req.doc_type_bucket
        )));
    }
    let tier = req.tier_name.trim().to_ascii_lowercase();
    if !ALLOWED_TIER_NAMES.contains(&tier.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported tier_name '{}': expected fast_pdfium, onnx_layout, or vlm_cascade",
            req.tier_name
        )));
    }
    if req.page_count == 0 {
        return Err(KernelError::Validation("page_count must be > 0".into()));
    }
    validate_rates(req.cer_proxy, req.error_rate_pct)?;
    Ok((bucket, tier))
}

fn compute_optimizer_tip(
    doc_type_bucket: &str,
    tier_name: &str,
    cer_proxy: f64,
    latency_p95_ms: u64,
    cost_micros_per_page: u64,
    alert_triggered: bool,
) -> String {
    if alert_triggered {
        format!(
            "alert_active: inspect drift and error spikes for bucket={doc_type_bucket} tier={tier_name}"
        )
    } else if tier_name == "vlm_cascade" && cer_proxy <= 0.02 && cost_micros_per_page >= 1_000 {
        format!(
            "candidate_downgrade: route {doc_type_bucket} from vlm_cascade to onnx_layout to reduce per-page cost"
        )
    } else if tier_name == "onnx_layout" && cer_proxy <= 0.01 && latency_p95_ms <= 250 {
        format!("candidate_downgrade: evaluate fast_pdfium for low-CER {doc_type_bucket} traffic")
    } else {
        "current_tier_within_cost_accuracy_envelope".to_string()
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_metric_digest(
    doc_type_bucket: &str,
    tier_name: &str,
    page_count: u32,
    latency_p95_ms: u64,
    cost_micros_per_page: u64,
    total_cost_micros: u64,
    cer_proxy: f64,
    error_rate_pct: f64,
    confidence_histogram: &[u32],
) -> String {
    let canonical = format!(
        "{doc_type_bucket}|{tier_name}|{page_count}|{latency_p95_ms}|{cost_micros_per_page}|{total_cost_micros}|{cer_proxy:.6}|{error_rate_pct:.6}|{confidence_histogram:?}"
    );
    blake3_hex(canonical.as_bytes())
}

pub struct CostTelemetryService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl CostTelemetryService {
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
        req: CostTelemetryRequest,
    ) -> Result<(CostTelemetryResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let (doc_type_bucket, tier_name) = validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "privacy_zero_text_guard".into(),
                "bounded_cardinality_label_check".into(),
                "cost_accuracy_alert_eval".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "f63-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let total_cost_micros = u64::from(req.page_count).saturating_mul(req.cost_micros_per_page);
        let alert_triggered = req.error_rate_pct >= ERROR_RATE_ALERT_THRESHOLD_PCT
            || req.cer_proxy >= CER_ALERT_THRESHOLD;
        let alert_sla_seconds = if alert_triggered {
            15
        } else {
            ALERT_SLA_SECONDS_MAX
        };
        let status = if degraded {
            "degraded_buffered_telemetry".to_string()
        } else if alert_triggered {
            "alert_triggered".to_string()
        } else {
            "telemetry_recorded".to_string()
        };

        let cost_optimizer_tip = compute_optimizer_tip(
            &doc_type_bucket,
            &tier_name,
            req.cer_proxy,
            req.latency_p95_ms,
            req.cost_micros_per_page,
            alert_triggered,
        );
        let metric_digest_sha256 = compute_metric_digest(
            &doc_type_bucket,
            &tier_name,
            req.page_count,
            req.latency_p95_ms,
            req.cost_micros_per_page,
            total_cost_micros,
            req.cer_proxy,
            req.error_rate_pct,
            &req.confidence_histogram,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("PRIVACY_VERIFIED", &status, &tier_name);
        chain.push(
            &status,
            "METRIC_DIGEST_EMITTED",
            &metric_digest_sha256[..16],
        );

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = CostTelemetryResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            doc_type_bucket,
            tier_name,
            page_count: req.page_count,
            latency_p95_ms: req.latency_p95_ms,
            cost_micros_per_page: req.cost_micros_per_page,
            total_cost_micros,
            cer_proxy: req.cer_proxy,
            confidence_histogram: req.confidence_histogram,
            error_rate_pct: req.error_rate_pct,
            raw_document_text_logged: false,
            alert_triggered,
            alert_sla_seconds,
            cost_optimizer_tip,
            metric_digest_sha256,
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
            action: "record_telemetry".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: CostTelemetryResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<CostTelemetryResponse, KernelError> {
        let record = self.repo.get_for_tenant(tenant_id, id).ok_or_else(|| {
            KernelError::NotFound(format!("cost telemetry record {id} not found"))
        })?;
        let mut out: CostTelemetryResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<CostTelemetryResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: CostTelemetryResponse =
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
        req: CostTelemetryUpdateRequest,
    ) -> Result<CostTelemetryResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        if req.raw_document_text_logged == Some(true) {
            return Err(KernelError::Validation(
                "raw_document_text_logged must be false (privacy rule: zero document text logged)"
                    .into(),
            ));
        }

        let mut current = self.get(tenant_id, id)?;
        if let Some(lat) = req.latency_p95_ms {
            current.latency_p95_ms = lat;
        }
        if let Some(cost) = req.cost_micros_per_page {
            current.cost_micros_per_page = cost;
        }
        if let Some(cer) = req.cer_proxy {
            current.cer_proxy = cer;
        }
        if let Some(hist) = req.confidence_histogram {
            current.confidence_histogram = hist;
        }
        if let Some(err_pct) = req.error_rate_pct {
            current.error_rate_pct = err_pct;
        }
        validate_rates(current.cer_proxy, current.error_rate_pct)?;

        current.total_cost_micros =
            u64::from(current.page_count).saturating_mul(current.cost_micros_per_page);
        current.alert_triggered = current.error_rate_pct >= ERROR_RATE_ALERT_THRESHOLD_PCT
            || current.cer_proxy >= CER_ALERT_THRESHOLD;
        current.alert_sla_seconds = if current.alert_triggered {
            15
        } else {
            ALERT_SLA_SECONDS_MAX
        };
        current.cost_optimizer_tip = compute_optimizer_tip(
            &current.doc_type_bucket,
            &current.tier_name,
            current.cer_proxy,
            current.latency_p95_ms,
            current.cost_micros_per_page,
            current.alert_triggered,
        );
        current.metric_digest_sha256 = compute_metric_digest(
            &current.doc_type_bucket,
            &current.tier_name,
            current.page_count,
            current.latency_p95_ms,
            current.cost_micros_per_page,
            current.total_cost_micros,
            current.cer_proxy,
            current.error_rate_pct,
            &current.confidence_histogram,
        );

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_buffered_telemetry".to_string()
        } else if current.alert_triggered {
            "alert_triggered".to_string()
        } else {
            "telemetry_recorded".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "metrics_recomputed");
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
    pub fn build_cloudevent(&self, resp: &CostTelemetryResponse) -> CloudEventEnvelope {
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
        CostTelemetryService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f63.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            CostTelemetryService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> CostTelemetryRequest {
        CostTelemetryRequest {
            id: None,
            doc_type_bucket: "invoice".into(),
            tier_name: "onnx_layout".into(),
            page_count: 10,
            latency_p95_ms: 180,
            cost_micros_per_page: 450,
            cer_proxy: DEFAULT_CER_PROXY,
            confidence_histogram: vec![1, 2, 5, 18, 74],
            error_rate_pct: 0.4,
            raw_document_text_logged: false,
            dag: None,
            correlation_id: Some("corr-f63".into()),
        }
    }

    #[test]
    fn records_telemetry_crud_and_computes_metrics() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.total_cost_micros, 4_500);
        assert!(!resp.alert_triggered);
        assert!(resp.alert_sla_seconds <= ALERT_SLA_SECONDS_MAX);
        assert_eq!(resp.confidence_histogram.len(), 5);
        assert_eq!(resp.metric_digest_sha256.len(), 64);
        assert_eq!(resp.status, "telemetry_recorded");
        assert!(resp.id.starts_with("f63-"));

        let fetched = svc.get("t1", &resp.id).unwrap();
        assert_eq!(fetched.id, resp.id);
        assert_eq!(svc.list("t1").len(), 1);
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn rejects_raw_document_text_logging_on_create_and_update() {
        let (_dir, svc, _, _) = make_service();
        let mut bad = valid_req();
        bad.raw_document_text_logged = true;
        assert!(matches!(
            svc.create("t1", "i-priv", bad),
            Err(KernelError::Validation(_))
        ));

        let (created, _) = svc.create("t1", "i-ok", valid_req()).unwrap();
        let bad_upd = svc.update(
            "t1",
            &created.id,
            CostTelemetryUpdateRequest {
                expected_version: 1,
                latency_p95_ms: None,
                cost_micros_per_page: None,
                cer_proxy: None,
                confidence_histogram: None,
                error_rate_pct: None,
                raw_document_text_logged: Some(true),
            },
        );
        assert!(matches!(bad_upd, Err(KernelError::Validation(_))));
    }

    #[test]
    fn rejects_high_cardinality_bucket_and_invalid_tier() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_bucket = valid_req();
        bad_bucket.doc_type_bucket = "invoice-customer-9918273".into();
        assert!(matches!(
            svc.create("t1", "i-bkt", bad_bucket),
            Err(KernelError::Validation(_))
        ));

        let mut bad_tier = valid_req();
        bad_tier.tier_name = "gpt_ultra_custom".into();
        assert!(matches!(
            svc.create("t1", "i-tier", bad_tier),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_zero_page_count_and_invalid_rates() {
        let (_dir, svc, _, _) = make_service();

        let mut zero_pages = valid_req();
        zero_pages.page_count = 0;
        assert!(matches!(
            svc.create("t1", "i-pg", zero_pages),
            Err(KernelError::Validation(_))
        ));

        let mut bad_cer = valid_req();
        bad_cer.cer_proxy = 1.5;
        assert!(matches!(
            svc.create("t1", "i-cer", bad_cer),
            Err(KernelError::Validation(_))
        ));

        let mut nan_cer = valid_req();
        nan_cer.cer_proxy = f64::NAN;
        assert!(matches!(
            svc.create("t1", "i-nan", nan_cer),
            Err(KernelError::Validation(_))
        ));

        let mut bad_err = valid_req();
        bad_err.error_rate_pct = -0.1;
        assert!(matches!(
            svc.create("t1", "i-err", bad_err),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn triggers_alert_on_error_rate_or_cer_thresholds() {
        let (_dir, svc, _, _) = make_service();

        let mut high_err = valid_req();
        high_err.error_rate_pct = 5.0;
        let (r1, _) = svc.create("t1", "i-a1", high_err).unwrap();
        assert!(r1.alert_triggered);
        assert!(r1.alert_sla_seconds <= 60);
        assert_eq!(r1.status, "alert_triggered");
        assert!(r1.cost_optimizer_tip.starts_with("alert_active:"));

        let mut high_cer = valid_req();
        high_cer.cer_proxy = 0.10;
        let (r2, _) = svc.create("t1", "i-a2", high_cer).unwrap();
        assert!(r2.alert_triggered);
        assert!(r2.alert_sla_seconds <= 60);

        let mut downgrade = valid_req();
        downgrade.tier_name = "vlm_cascade".into();
        downgrade.cost_micros_per_page = 1_500;
        downgrade.cer_proxy = 0.01;
        let (r3, _) = svc.create("t1", "i-opt", downgrade).unwrap();
        assert!(!r3.alert_triggered);
        assert!(r3.cost_optimizer_tip.contains("onnx_layout"));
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
        mod_req.latency_p95_ms = 220;
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (t1_rec, _) = svc.create("t1", "i-t1", valid_req()).unwrap();
        let (t2_rec, _) = svc.create("t2", "i-t2", valid_req()).unwrap();
        assert_ne!(t1_rec.id, t2_rec.id);
        assert!(matches!(
            svc.get("t2", &t1_rec.id),
            Err(KernelError::NotFound(_))
        ));

        let upd = svc
            .update(
                "t1",
                &t1_rec.id,
                CostTelemetryUpdateRequest {
                    expected_version: 1,
                    latency_p95_ms: Some(150),
                    cost_micros_per_page: Some(300),
                    cer_proxy: Some(0.12),
                    confidence_histogram: None,
                    error_rate_pct: None,
                    raw_document_text_logged: None,
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert_eq!(upd.total_cost_micros, 3_000);
        assert!(upd.alert_triggered);

        let stale = svc.update(
            "t1",
            &t1_rec.id,
            CostTelemetryUpdateRequest {
                expected_version: 1,
                latency_p95_ms: Some(140),
                cost_micros_per_page: None,
                cer_proxy: None,
                confidence_histogram: None,
                error_rate_pct: None,
                raw_document_text_logged: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn degraded_mode_and_cyclic_dag_rejection() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_buffered_telemetry");

        let mut cyc = valid_req();
        cyc.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "guard".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "eval".into(),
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
            svc.create("t1", "i-cyc", cyc),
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
        assert!(svc.list("t1").is_empty());
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}
