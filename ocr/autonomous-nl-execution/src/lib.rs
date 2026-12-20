//! Feature `R34-F80`: Autonomous Natural-Language AI Execution (`ocr/autonomous-nl-execution`).
//!
//! Compiles natural-language OCR execution goals into deterministic + agentic `pdfocr-mcp` tool
//! plans (`route_optimal_ocr_engine`, `extract_layout_tables_json`, `verify_ocr_confidence_map`,
//! `redetect_handwriting_or_indic`, `stream_searchable_pdfa`) with durable R38 guardrails
//! (`auto_tier_cpu_before_gpu`, `max_gpu_usd_per_doc`, `zero_data_retention`, `min_char_confidence`)
//! and HITL confidence-heatmap flagging for cells below `min_char_confidence` (default `0.92`).

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F80";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/autonomous-nl-execution";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/autonomous-natural-language-ai-execution";
pub const EVENT_TYPE: &str = "com.signet.r34.autonomous_natural_language_ai_execution.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_autonomous_nl_execution_f80";
pub const DEFAULT_MIN_CHAR_CONFIDENCE: f64 = 0.92;
pub const ALLOWED_MCP_TOOLS: &[&str] = &[
    "route_optimal_ocr_engine",
    "extract_layout_tables_json",
    "verify_ocr_confidence_map",
    "redetect_handwriting_or_indic",
    "stream_searchable_pdfa",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PageCellSample {
    pub page_index: u32,
    pub cell_id: String,
    pub char_confidence: f64,
    #[serde(default)]
    pub has_handwriting_or_indic: bool,
    #[serde(default)]
    pub has_complex_table: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutonomousNlExecutionRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub natural_language_goal: String,
    #[serde(default = "default_auto_cpu")]
    pub auto_tier_cpu_before_gpu: bool,
    #[serde(default = "default_max_gpu_usd")]
    pub max_gpu_usd_per_doc: f64,
    #[serde(default = "default_zdr")]
    pub zero_data_retention: bool,
    #[serde(default = "default_min_conf")]
    pub min_char_confidence: f64,
    pub page_cells: Vec<PageCellSample>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_auto_cpu() -> bool {
    true
}

fn default_max_gpu_usd() -> f64 {
    0.25
}

fn default_zdr() -> bool {
    true
}

fn default_min_conf() -> f64 {
    DEFAULT_MIN_CHAR_CONFIDENCE
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutonomousNlExecutionUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub max_gpu_usd_per_doc: Option<f64>,
    #[serde(default)]
    pub min_char_confidence: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlCellFlag {
    pub page_index: u32,
    pub cell_id: String,
    pub char_confidence: f64,
    pub escalated_engine: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutonomousNlExecutionResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub natural_language_goal: String,
    pub auto_tier_cpu_before_gpu: bool,
    pub max_gpu_usd_per_doc: f64,
    pub zero_data_retention: bool,
    pub min_char_confidence: f64,
    pub deterministic_steps: Vec<String>,
    pub agentic_mcp_tools: Vec<String>,
    pub hitl_flagged_cells: usize,
    pub hitl_heatmap_flags: Vec<HitlCellFlag>,
    pub estimated_gpu_usd: f64,
    pub gpu_budget_met: bool,
    pub plan_digest_blake3: String,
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

pub fn validate_request(req: &AutonomousNlExecutionRequest) -> Result<(), KernelError> {
    let doc = req.document_id.trim();
    if doc.is_empty() || doc.contains("..") || doc.starts_with('/') {
        return Err(KernelError::Validation(
            "document_id must be a non-empty safe identifier".into(),
        ));
    }
    if req.natural_language_goal.trim().len() < 8 {
        return Err(KernelError::Validation(
            "natural_language_goal must be at least 8 characters".into(),
        ));
    }
    if !req.zero_data_retention {
        return Err(KernelError::Validation(
            "zero_data_retention must be true under R38 guardrails".into(),
        ));
    }
    if !req.max_gpu_usd_per_doc.is_finite() || req.max_gpu_usd_per_doc <= 0.0 {
        return Err(KernelError::Validation(
            "max_gpu_usd_per_doc must be finite and positive".into(),
        ));
    }
    if !req.min_char_confidence.is_finite() || !(0.5..=1.0).contains(&req.min_char_confidence) {
        return Err(KernelError::Validation(
            "min_char_confidence must be in 0.5..=1.0".into(),
        ));
    }
    if req.page_cells.is_empty() {
        return Err(KernelError::Validation(
            "page_cells must contain at least one sampled cell".into(),
        ));
    }
    for cell in &req.page_cells {
        if cell.page_index == 0 || cell.cell_id.trim().is_empty() {
            return Err(KernelError::Validation(
                "each page cell requires page_index >= 1 and non-empty cell_id".into(),
            ));
        }
        if !cell.char_confidence.is_finite() || !(0.0..=1.0).contains(&cell.char_confidence) {
            return Err(KernelError::Validation(
                "cell char_confidence must be in 0.0..=1.0".into(),
            ));
        }
    }
    Ok(())
}

/// Plans deterministic vs. agentic `pdfocr-mcp` tools, computes HITL confidence-heatmap flags
/// for cells below `min_char_confidence`, and estimates GPU spend under `auto_tier_cpu_before_gpu`.
#[must_use]
pub fn plan_autonomous_execution(
    goal: &str,
    auto_cpu: bool,
    min_conf: f64,
    cells: &[PageCellSample],
) -> (Vec<String>, Vec<String>, Vec<HitlCellFlag>, f64) {
    let deterministic_steps = vec![
        "pdfium_rasterize_deskew".into(),
        "tesseract_paddle_fast_cpu".into(),
        "bbox_coordinate_preserve".into(),
        "raw_scan_immutable_checkpoint".into(),
    ];

    let goal_lower = goal.to_ascii_lowercase();
    let mut mcp_tools = vec!["route_optimal_ocr_engine".to_string()];
    let any_table = cells.iter().any(|c| c.has_complex_table)
        || goal_lower.contains("table")
        || goal_lower.contains("invoice")
        || goal_lower.contains("json");
    if any_table {
        mcp_tools.push("extract_layout_tables_json".into());
    }
    let any_hw_indic = cells.iter().any(|c| c.has_handwriting_or_indic)
        || goal_lower.contains("handwrit")
        || goal_lower.contains("indic")
        || goal_lower.contains("hindi");
    if any_hw_indic {
        mcp_tools.push("redetect_handwriting_or_indic".into());
    }
    mcp_tools.push("verify_ocr_confidence_map".into());
    if goal_lower.contains("pdf/a")
        || goal_lower.contains("pdfa")
        || goal_lower.contains("searchable")
    {
        mcp_tools.push("stream_searchable_pdfa".into());
    }

    let mut hitl_flags = Vec::new();
    let mut gpu_cost = 0.0_f64;
    for c in cells {
        let base_cell_cost = if auto_cpu { 0.0005 } else { 0.004 };
        gpu_cost += base_cell_cost;
        if c.char_confidence < min_conf {
            let engine = if c.has_handwriting_or_indic {
                "olmOCR-2-7B".to_string()
            } else {
                "Granite-Docling-V2-2B".to_string()
            };
            gpu_cost += 0.004;
            hitl_flags.push(HitlCellFlag {
                page_index: c.page_index,
                cell_id: c.cell_id.clone(),
                char_confidence: c.char_confidence,
                escalated_engine: engine,
            });
        }
    }
    let rounded_gpu = (gpu_cost * 10_000.0).round() / 10_000.0;
    (deterministic_steps, mcp_tools, hitl_flags, rounded_gpu)
}

pub struct AutonomousNlExecutionService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl AutonomousNlExecutionService {
    #[must_use]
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
        req: AutonomousNlExecutionRequest,
    ) -> Result<(AutonomousNlExecutionResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "r38_guardrail_check".into(),
                "pdfocr_mcp_tool_plan".into(),
                "confidence_heatmap_escalation".into(),
                "audit_log_seal".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "anl-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let (deterministic_steps, agentic_mcp_tools, hitl_heatmap_flags, estimated_gpu_usd) =
            plan_autonomous_execution(
                &req.natural_language_goal,
                req.auto_tier_cpu_before_gpu,
                req.min_char_confidence,
                &req.page_cells,
            );
        let gpu_budget_met = estimated_gpu_usd <= req.max_gpu_usd_per_doc;
        let plan_digest_blake3 = blake3_hex(
            serde_json::to_vec(&(
                &deterministic_steps,
                &agentic_mcp_tools,
                &hitl_heatmap_flags,
            ))
            .unwrap_or_default()
            .as_slice(),
        );

        let status = if degraded {
            "degraded_cpu_only_plan".to_string()
        } else if !gpu_budget_met {
            "gpu_budget_cap_exceeded".to_string()
        } else if !hitl_heatmap_flags.is_empty() {
            "hitl_review_queued".to_string()
        } else {
            "straight_through_completed".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("R38_GUARDRAILS_OK", &status, &plan_digest_blake3[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = AutonomousNlExecutionResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            natural_language_goal: req.natural_language_goal,
            auto_tier_cpu_before_gpu: req.auto_tier_cpu_before_gpu,
            max_gpu_usd_per_doc: req.max_gpu_usd_per_doc,
            zero_data_retention: req.zero_data_retention,
            min_char_confidence: req.min_char_confidence,
            deterministic_steps,
            agentic_mcp_tools,
            hitl_flagged_cells: hitl_heatmap_flags.len(),
            hitl_heatmap_flags,
            estimated_gpu_usd,
            gpu_budget_met,
            plan_digest_blake3,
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
            action: "autonomous_nl_execute".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: AutonomousNlExecutionResponse = serde_json::from_str(&record.payload_json)?;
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
    ) -> Result<AutonomousNlExecutionResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("autonomous nl plan {id} not found")))?;
        let mut out: AutonomousNlExecutionResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<AutonomousNlExecutionResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: AutonomousNlExecutionResponse =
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
        req: AutonomousNlExecutionUpdateRequest,
    ) -> Result<AutonomousNlExecutionResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(max_gpu) = req.max_gpu_usd_per_doc {
            if !max_gpu.is_finite() || max_gpu <= 0.0 {
                return Err(KernelError::Validation(
                    "max_gpu_usd_per_doc must be finite and positive".into(),
                ));
            }
            current.max_gpu_usd_per_doc = max_gpu;
            current.gpu_budget_met = current.estimated_gpu_usd <= max_gpu;
        }
        if let Some(min_conf) = req.min_char_confidence {
            if !min_conf.is_finite() || !(0.5..=1.0).contains(&min_conf) {
                return Err(KernelError::Validation(
                    "min_char_confidence must be in 0.5..=1.0".into(),
                ));
            }
            current.min_char_confidence = min_conf;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_cpu_only_plan".to_string()
        } else if !current.gpu_budget_met {
            "gpu_budget_cap_exceeded".to_string()
        } else if current.hitl_flagged_cells > 0 {
            "hitl_review_queued".to_string()
        } else {
            "straight_through_completed".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push(
            "UPDATED",
            &current.status,
            &current.plan_digest_blake3[..16],
        );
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
        let mut out: AutonomousNlExecutionResponse = serde_json::from_str(&updated.payload_json)?;
        out.version = updated.version;
        out.status = updated.status;
        out.audit_checksum = updated.audit_checksum;
        out.updated_at_ms = updated.updated_at_ms;
        Ok(out)
    }

    pub fn soft_delete(&self, tenant_id: &str, id: &str) -> Result<bool, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        self.repo.soft_delete(tenant_id, id)?;
        Ok(true)
    }

    #[must_use]
    pub fn to_cloud_event(&self, resp: &AutonomousNlExecutionResponse) -> CloudEventEnvelope {
        CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            serde_json::json!({
                "feature_id": resp.feature_id,
                "document_id": resp.document_id,
                "agentic_mcp_tools": resp.agentic_mcp_tools,
                "hitl_flagged_cells": resp.hitl_flagged_cells,
                "estimated_gpu_usd": resp.estimated_gpu_usd,
                "gpu_budget_met": resp.gpu_budget_met,
                "plan_digest_blake3": resp.plan_digest_blake3,
                "status": resp.status,
                "version": resp.version,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tera_rrj_kernel::{DagEdge, DagNode};

    fn make_service() -> (AutonomousNlExecutionService, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo =
            Arc::new(WalEntityRepository::open(dir.path().join("f80.wal")).expect("wal repo"));
        let ledger = Arc::new(
            WalUsageLedger::open(dir.path().join("f80.ledger.wal"), 1000).expect("wal ledger"),
        );
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(32));
        (
            AutonomousNlExecutionService::new(repo, ledger, resilience, otel),
            dir,
        )
    }

    fn sample_req() -> AutonomousNlExecutionRequest {
        AutonomousNlExecutionRequest {
            id: None,
            document_id: "deed-bundle-12k.pdf".into(),
            natural_language_goal:
                "Digitize legacy Hindi/English property deeds into searchable PDF/A and JSON tables"
                    .into(),
            auto_tier_cpu_before_gpu: true,
            max_gpu_usd_per_doc: 0.25,
            zero_data_retention: true,
            min_char_confidence: 0.92,
            page_cells: vec![
                PageCellSample {
                    page_index: 1,
                    cell_id: "p1-c1".into(),
                    char_confidence: 0.98,
                    has_handwriting_or_indic: false,
                    has_complex_table: true,
                },
                PageCellSample {
                    page_index: 2,
                    cell_id: "p2-margin".into(),
                    char_confidence: 0.84,
                    has_handwriting_or_indic: true,
                    has_complex_table: false,
                },
            ],
            dag: None,
            correlation_id: Some("corr-f80".into()),
        }
    }

    #[test]
    fn happy_path_selects_mcp_tools_and_flags_low_confidence_hitl_cells() {
        let (svc, _dir) = make_service();
        let (resp, replayed) = svc
            .create("tenant-a", "idem-f80-1", sample_req())
            .expect("create");
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert!(resp.gpu_budget_met);
        assert_eq!(resp.hitl_flagged_cells, 1);
        assert_eq!(resp.hitl_heatmap_flags[0].escalated_engine, "olmOCR-2-7B");
        assert!(
            resp.agentic_mcp_tools
                .iter()
                .any(|t| t == "stream_searchable_pdfa")
        );
        assert!(
            resp.agentic_mcp_tools
                .iter()
                .any(|t| t == "redetect_handwriting_or_indic")
        );
        assert_eq!(resp.status, "hitl_review_queued");
    }

    #[test]
    fn rejects_disabled_zero_data_retention_guardrail() {
        let (svc, _dir) = make_service();
        let mut req = sample_req();
        req.zero_data_retention = false;
        assert!(matches!(
            svc.create("tenant-a", "idem-zdr", req).unwrap_err(),
            KernelError::Validation(_)
        ));
    }

    #[test]
    fn idempotency_replay_and_payload_mismatch_conflict() {
        let (svc, _dir) = make_service();
        let (first, r1) = svc
            .create("tenant-a", "idem-k", sample_req())
            .expect("first");
        assert!(!r1);
        let (second, r2) = svc
            .create("tenant-a", "idem-k", sample_req())
            .expect("replay");
        assert!(r2);
        assert_eq!(first.id, second.id);

        let mut changed = sample_req();
        changed.document_id = "other.pdf".into();
        assert!(matches!(
            svc.create("tenant-a", "idem-k", changed).unwrap_err(),
            KernelError::IdempotencyConflict(_)
        ));
    }

    #[test]
    fn optimistic_locking_update_and_conflict() {
        let (svc, _dir) = make_service();
        let (created, _) = svc
            .create("tenant-a", "idem-u", sample_req())
            .expect("create");
        let updated = svc
            .update(
                "tenant-a",
                &created.id,
                AutonomousNlExecutionUpdateRequest {
                    expected_version: 1,
                    max_gpu_usd_per_doc: Some(0.001),
                    min_char_confidence: None,
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert!(!updated.gpu_budget_met);
        assert_eq!(updated.status, "gpu_budget_cap_exceeded");

        let err = svc
            .update(
                "tenant-a",
                &created.id,
                AutonomousNlExecutionUpdateRequest {
                    expected_version: 1,
                    max_gpu_usd_per_doc: Some(0.5),
                    min_char_confidence: None,
                },
            )
            .unwrap_err();
        assert!(matches!(err, KernelError::VersionConflict { .. }));
    }

    #[test]
    fn soft_delete_and_cross_tenant_isolation() {
        let (svc, _dir) = make_service();
        let (created, _) = svc
            .create("tenant-a", "idem-d", sample_req())
            .expect("create");
        assert!(svc.get("tenant-b", &created.id).is_err());
        assert!(svc.soft_delete("tenant-a", &created.id).expect("delete"));
        assert!(svc.get("tenant-a", &created.id).is_err());
        assert!(svc.list("tenant-a").is_empty());
    }

    #[test]
    fn rejects_cyclic_dag_and_supports_degraded_mode_and_cloudevent() {
        let (svc, _dir) = make_service();
        let mut cyc = sample_req();
        cyc.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "route".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "verify".into(),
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
            svc.create("tenant-a", "idem-cyc", cyc).unwrap_err(),
            KernelError::Validation(_)
        ));

        svc.resilience.set_tenant_degraded("tenant-deg", true);
        let (deg, _) = svc
            .create("tenant-deg", "idem-deg", sample_req())
            .expect("degraded");
        assert!(deg.degraded_mode);
        assert_eq!(deg.status, "degraded_cpu_only_plan");
        let ce = svc.to_cloud_event(&deg);
        assert_eq!(ce.event_type, EVENT_TYPE);
    }
}
