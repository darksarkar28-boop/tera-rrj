//! Feature `R34-F42`: Hybrid ONNX Layout + Open-Weight VLM Cascade (`ocr/vlm-cascade`).
//!
//! Routes pages through a 3-tier confidence cascade (`tier1_pdfium_fast`, `tier2_onnx_doclayout`,
//! `tier3_open_weight_vlm`) with degraded CPU fallback (`tier2_onnx_cpu_fallback`), enforces an
//! allowlist of open-weight VLM models, activates `dynamic_tile_batching` to mitigate GPU OOM
//! under low VRAM or high DPI, and evaluates the `<1100ms` latency + `>0.98` table F1 SLA.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F42";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/vlm-cascade";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/hybrid-onnx-layout-open-weight-vlm-cascade";
pub const EVENT_TYPE: &str = "com.signet.r34.hybrid_onnx_layout_open_weight_vlm_cascade.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_vlm_cascade_runs_f42";

pub const ALLOWED_VLM_MODELS: &[&str] =
    &["granite-docling-v2", "deepseek-ocr", "onnx-doclayout-only"];
pub const TIER1_CONFIDENCE_THRESHOLD: f64 = 0.92;
pub const TIER2_CONFIDENCE_THRESHOLD: f64 = 0.75;
pub const MIN_PAGE_DPI: u32 = 72;
pub const MAX_PAGE_DPI: u32 = 600;
pub const MIN_PAGE_LATENCY_MS: u32 = 1;
pub const MAX_PAGE_LATENCY_MS: u32 = 60_000;
pub const VRAM_TILING_THRESHOLD_MB: u32 = 8_192;
pub const DPI_TILING_THRESHOLD: u32 = 300;
pub const PAGE_LATENCY_SLA_MS: u32 = 1_100;
pub const TABLE_F1_SLA_MIN: f64 = 0.98;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlmCascadeRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub vlm_model: String,
    pub layout_confidence: f64,
    pub page_dpi: u32,
    pub gpu_vram_mb: u32,
    pub page_latency_ms: u32,
    pub table_f1: f64,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlmCascadeUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub layout_confidence: Option<f64>,
    #[serde(default)]
    pub page_latency_ms: Option<u32>,
    #[serde(default)]
    pub table_f1: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VlmCascadeResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub vlm_model: String,
    pub selected_tier: String,
    pub dynamic_tile_batching: bool,
    pub page_dpi: u32,
    pub gpu_vram_mb: u32,
    pub page_latency_ms: u32,
    pub table_f1: f64,
    pub sla_met: bool,
    pub cascade_digest_blake3: String,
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

fn validate_unit_interval(name: &str, value: f64) -> Result<(), KernelError> {
    if !(0.0..=1.0).contains(&value) {
        return Err(KernelError::Validation(format!(
            "{name} must be within 0.0..=1.0"
        )));
    }
    Ok(())
}

fn validate_page_latency(page_latency_ms: u32) -> Result<(), KernelError> {
    if !(MIN_PAGE_LATENCY_MS..=MAX_PAGE_LATENCY_MS).contains(&page_latency_ms) {
        return Err(KernelError::Validation(
            "page_latency_ms must be within 1..=60000".into(),
        ));
    }
    Ok(())
}

fn select_tier(layout_confidence: f64, degraded: bool) -> &'static str {
    if degraded {
        "tier2_onnx_cpu_fallback"
    } else if layout_confidence >= TIER1_CONFIDENCE_THRESHOLD {
        "tier1_pdfium_fast"
    } else if layout_confidence >= TIER2_CONFIDENCE_THRESHOLD {
        "tier2_onnx_doclayout"
    } else {
        "tier3_open_weight_vlm"
    }
}

fn compute_sla_met(page_latency_ms: u32, table_f1: f64) -> bool {
    page_latency_ms < PAGE_LATENCY_SLA_MS && table_f1 > TABLE_F1_SLA_MIN
}

fn compute_cascade_digest(
    tenant_id: &str,
    document_id: &str,
    vlm_model: &str,
    selected_tier: &str,
    dynamic_tile_batching: bool,
    page_dpi: u32,
    gpu_vram_mb: u32,
) -> String {
    blake3_hex(
        format!(
            "{tenant_id}:{document_id}:{vlm_model}:{selected_tier}:{dynamic_tile_batching}:{page_dpi}:{gpu_vram_mb}"
        )
        .as_bytes(),
    )
}

pub fn validate_request(req: &VlmCascadeRequest) -> Result<(), KernelError> {
    let doc_id = req.document_id.trim();
    if doc_id.is_empty()
        || !doc_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == ':' || c == '.')
    {
        return Err(KernelError::Validation(
            "document_id must be a non-empty alphanumeric/dash/underscore/colon/dot identifier"
                .into(),
        ));
    }
    let model = req.vlm_model.trim();
    if !ALLOWED_VLM_MODELS.contains(&model) {
        return Err(KernelError::Validation(format!(
            "unsupported or proprietary vlm_model: {model}"
        )));
    }
    validate_unit_interval("layout_confidence", req.layout_confidence)?;
    validate_unit_interval("table_f1", req.table_f1)?;
    if !(MIN_PAGE_DPI..=MAX_PAGE_DPI).contains(&req.page_dpi) {
        return Err(KernelError::Validation(
            "page_dpi must be within 72..=600".into(),
        ));
    }
    validate_page_latency(req.page_latency_ms)?;
    Ok(())
}

pub struct VlmCascadeService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl VlmCascadeService {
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
        req: VlmCascadeRequest,
    ) -> Result<(VlmCascadeResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "pdfium_fast_text_extract".into(),
                "onnx_doclayout_detect".into(),
                "open_weight_vlm_table_cascade".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f42-{}", &request_digest[..12]));

        let document_id = req.document_id.trim().to_string();
        let vlm_model = req.vlm_model.trim().to_string();
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let selected_tier = select_tier(req.layout_confidence, degraded).to_string();
        let dynamic_tile_batching =
            req.gpu_vram_mb < VRAM_TILING_THRESHOLD_MB || req.page_dpi > DPI_TILING_THRESHOLD;
        let sla_met = compute_sla_met(req.page_latency_ms, req.table_f1);
        let status = if degraded {
            "degraded_cpu_fallback".to_string()
        } else {
            "completed".to_string()
        };

        let cascade_digest_blake3 = compute_cascade_digest(
            tenant_id,
            &document_id,
            &vlm_model,
            &selected_tier,
            dynamic_tile_batching,
            req.page_dpi,
            req.gpu_vram_mb,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("RECEIVED", "VALIDATED", &vlm_model);
        chain.push("VALIDATED", &status, &selected_tier);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = VlmCascadeResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id,
            vlm_model,
            selected_tier,
            dynamic_tile_batching,
            page_dpi: req.page_dpi,
            gpu_vram_mb: req.gpu_vram_mb,
            page_latency_ms: req.page_latency_ms,
            table_f1: req.table_f1,
            sla_met,
            cascade_digest_blake3,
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

        let mut out: VlmCascadeResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<VlmCascadeResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("vlm cascade run {id} not found")))?;
        let mut out: VlmCascadeResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<VlmCascadeResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: VlmCascadeResponse = serde_json::from_str(&rec.payload_json).ok()?;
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
        req: VlmCascadeUpdateRequest,
    ) -> Result<VlmCascadeResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        if let Some(confidence) = req.layout_confidence {
            validate_unit_interval("layout_confidence", confidence)?;
            current.selected_tier = select_tier(confidence, degraded).to_string();
        } else if degraded {
            current.selected_tier = "tier2_onnx_cpu_fallback".to_string();
        }

        if let Some(page_latency_ms) = req.page_latency_ms {
            validate_page_latency(page_latency_ms)?;
            current.page_latency_ms = page_latency_ms;
        }

        if let Some(table_f1) = req.table_f1 {
            validate_unit_interval("table_f1", table_f1)?;
            current.table_f1 = table_f1;
        }

        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_cpu_fallback".to_string()
        } else {
            "completed".to_string()
        };
        current.sla_met = compute_sla_met(current.page_latency_ms, current.table_f1);
        current.cascade_digest_blake3 = compute_cascade_digest(
            tenant_id,
            &current.document_id,
            &current.vlm_model,
            &current.selected_tier,
            current.dynamic_tile_batching,
            current.page_dpi,
            current.gpu_vram_mb,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, &current.selected_tier);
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
    pub fn build_cloudevent(&self, resp: &VlmCascadeResponse) -> CloudEventEnvelope {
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
        VlmCascadeService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f42.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = VlmCascadeService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> VlmCascadeRequest {
        VlmCascadeRequest {
            id: None,
            document_id: "doc-invoice-2026-001".into(),
            vlm_model: "granite-docling-v2".into(),
            layout_confidence: 0.95,
            page_dpi: 300,
            gpu_vram_mb: 16_384,
            page_latency_ms: 820,
            table_f1: 0.991,
            dag: None,
            correlation_id: Some("corr-f42".into()),
        }
    }

    #[test]
    fn creates_tier1_pdfium_fast_run_with_sla_and_digest() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.selected_tier, "tier1_pdfium_fast");
        assert!(!resp.dynamic_tile_batching);
        assert!(resp.sla_met);
        assert!(!resp.degraded_mode);
        assert_eq!(resp.status, "completed");
        assert_eq!(resp.cascade_digest_blake3.len(), 64);
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn selects_tier2_onnx_and_tier3_vlm_based_on_confidence() {
        let (_dir, svc, _, _) = make_service();

        let mut tier2_req = valid_req();
        tier2_req.layout_confidence = 0.75;
        tier2_req.vlm_model = "onnx-doclayout-only".into();
        let (tier2_resp, _) = svc.create("t1", "idem-t2", tier2_req).unwrap();
        assert_eq!(tier2_resp.selected_tier, "tier2_onnx_doclayout");

        let mut tier3_req = valid_req();
        tier3_req.layout_confidence = 0.74;
        tier3_req.vlm_model = "deepseek-ocr".into();
        let (tier3_resp, _) = svc.create("t1", "idem-t3", tier3_req).unwrap();
        assert_eq!(tier3_resp.selected_tier, "tier3_open_weight_vlm");
    }

    #[test]
    fn enables_dynamic_tile_batching_for_low_vram_or_high_dpi() {
        let (_dir, svc, _, _) = make_service();

        let mut low_vram = valid_req();
        low_vram.gpu_vram_mb = 4_096;
        let (r1, _) = svc.create("t1", "idem-vram", low_vram).unwrap();
        assert!(r1.dynamic_tile_batching);

        let mut high_dpi = valid_req();
        high_dpi.page_dpi = 450;
        let (r2, _) = svc.create("t1", "idem-dpi", high_dpi).unwrap();
        assert!(r2.dynamic_tile_batching);
    }

    #[test]
    fn rejects_proprietary_and_unlisted_vlm_models() {
        let (_dir, svc, _, _) = make_service();

        for model in ["gpt-4o", "claude-3-5-sonnet", "gemini-2.5-pro", ""] {
            let mut req = valid_req();
            req.vlm_model = model.into();
            assert!(matches!(
                svc.create("t1", &format!("idem-{model}"), req),
                Err(KernelError::Validation(_))
            ));
        }
    }

    #[test]
    fn rejects_out_of_range_confidence_f1_dpi_and_latency() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_conf = valid_req();
        bad_conf.layout_confidence = 1.01;
        assert!(matches!(
            svc.create("t1", "i-conf-hi", bad_conf),
            Err(KernelError::Validation(_))
        ));

        let mut nan_f1 = valid_req();
        nan_f1.table_f1 = f64::NAN;
        assert!(matches!(
            svc.create("t1", "i-f1-nan", nan_f1),
            Err(KernelError::Validation(_))
        ));

        let mut low_dpi = valid_req();
        low_dpi.page_dpi = 71;
        assert!(matches!(
            svc.create("t1", "i-dpi-low", low_dpi),
            Err(KernelError::Validation(_))
        ));

        let mut high_dpi = valid_req();
        high_dpi.page_dpi = 601;
        assert!(matches!(
            svc.create("t1", "i-dpi-high", high_dpi),
            Err(KernelError::Validation(_))
        ));

        let mut zero_lat = valid_req();
        zero_lat.page_latency_ms = 0;
        assert!(matches!(
            svc.create("t1", "i-lat-zero", zero_lat),
            Err(KernelError::Validation(_))
        ));

        let mut high_lat = valid_req();
        high_lat.page_latency_ms = 60_001;
        assert!(matches!(
            svc.create("t1", "i-lat-high", high_lat),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn degraded_tenant_falls_back_to_tier2_onnx_cpu() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t-deg", true);

        let (resp, _) = svc.create("t-deg", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.selected_tier, "tier2_onnx_cpu_fallback");
        assert_eq!(resp.status, "degraded_cpu_fallback");
    }

    #[test]
    fn idempotency_replay_and_mismatch_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (first, r1) = svc.create("t1", "idem-same", valid_req()).unwrap();
        let (second, r2) = svc.create("t1", "idem-same", valid_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(first.id, second.id);
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let mut modified = valid_req();
        modified.page_latency_ms = 999;
        let err = svc.create("t1", "idem-same", modified).unwrap_err();
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn optimistic_locking_updates_tier_and_sla_with_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "i-lock", valid_req()).unwrap();
        assert!(matches!(
            svc.get("t2", &created.id),
            Err(KernelError::NotFound(_))
        ));

        let updated = svc
            .update(
                "t1",
                &created.id,
                VlmCascadeUpdateRequest {
                    expected_version: 1,
                    layout_confidence: Some(0.65),
                    page_latency_ms: Some(1_150),
                    table_f1: Some(0.985),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.selected_tier, "tier3_open_weight_vlm");
        assert_eq!(updated.page_latency_ms, 1_150);
        assert!(!updated.sla_met);

        let stale = svc.update(
            "t1",
            &created.id,
            VlmCascadeUpdateRequest {
                expected_version: 1,
                layout_confidence: None,
                page_latency_ms: Some(900),
                table_f1: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "layout".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "vlm".into(),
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
    fn soft_delete_does_not_resurrect_and_preserves_ledger() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", valid_req()).unwrap();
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
        let (created, _) = svc.create("t1", "i-ce", valid_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);
        assert_eq!(ev.source, ROUTE_SHORT);
    }
}
