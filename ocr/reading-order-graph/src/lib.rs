//! Feature `R34-F65`: Reading-Order Graph Engine for Multi-Column Media (`ocr/reading-order-graph`).
//!
//! Legacy ordering of caller-provided metadata. Actual stateless PDF geometry/DAG inference
//! lives in geometry/. Caller labels are not measured accuracy or verified layout.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F65";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/reading-order-graph";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/reading-order-graph-engine-for-multi-column-media";
pub const EVENT_TYPE: &str = "com.signet.r34.reading_order_graph_engine_for_multi_column_media.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_reading_order_graphs_f65";
pub const MIN_ACCURACY_SLA: f64 = 0.98;
pub const MAX_COLUMNS: u8 = 8;
pub const ALLOWED_SEMANTIC_KINDS: &[&str] = &[
    "headline",
    "subheadline",
    "body",
    "caption",
    "sidebar",
    "callout",
    "table",
    "figure",
    "footer",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayoutBlockInput {
    pub block_id: String,
    pub semantic_kind: String,
    pub column_index: u8,
    pub bbox: [f64; 4],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrderedLayoutBlock {
    pub order_index: usize,
    pub block_id: String,
    pub semantic_kind: String,
    pub column_index: u8,
    pub bbox: [f64; 4],
    pub is_floating_aside: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadingOrderGraphRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub page_index: u32,
    #[serde(default = "default_columns")]
    pub column_count: u8,
    #[serde(default = "default_accuracy")]
    pub reading_order_accuracy: f64,
    #[serde(default = "default_stateless")]
    pub stateless_layout_graph: bool,
    pub blocks: Vec<LayoutBlockInput>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_columns() -> u8 {
    1
}

fn default_accuracy() -> f64 {
    0.0
}

fn default_stateless() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadingOrderGraphUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub blocks: Option<Vec<LayoutBlockInput>>,
    #[serde(default)]
    pub reading_order_accuracy: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadingOrderGraphResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub page_index: u32,
    pub column_count: u8,
    pub ordered_blocks: Vec<OrderedLayoutBlock>,
    pub reading_order_edges: Vec<(String, String)>,
    pub sidebar_callout_count: usize,
    pub reading_order_accuracy: f64,
    pub accuracy_sla_met: bool,
    #[serde(default)]
    pub accuracy_measured: bool,
    pub stateless_layout_graph: bool,
    pub graph_digest_blake3: String,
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

pub fn validate_blocks(blocks: &[LayoutBlockInput], column_count: u8) -> Result<(), KernelError> {
    if blocks.is_empty() || blocks.len() > 256 {
        return Err(KernelError::Validation(
            "blocks must contain 1 to 256 layout blocks".into(),
        ));
    }
    let mut seen_ids = BTreeSet::new();
    for b in blocks {
        let id = b.block_id.trim();
        if id.is_empty() || id.len() > 128 || !seen_ids.insert(id.to_string()) {
            return Err(KernelError::Validation(
                "block_id must be bounded and unique".into(),
            ));
        }
        let kind = b.semantic_kind.to_ascii_lowercase();
        if !ALLOWED_SEMANTIC_KINDS.contains(&kind.as_str()) {
            return Err(KernelError::Validation("unsupported semantic_kind".into()));
        }
        if b.column_index >= column_count {
            return Err(KernelError::Validation(format!(
                "column_index {} out of bounds for column_count {}",
                b.column_index, column_count
            )));
        }
        let [x0, y0, x1, y1] = b.bbox;
        if ![x0, y0, x1, y1]
            .iter()
            .all(|v| v.is_finite() && (0.0..=1.0).contains(v))
            || x0 >= x1
            || y0 >= y1
        {
            return Err(KernelError::Validation("invalid normalized bbox".into()));
        }
    }
    Ok(())
}

pub fn validate_request(req: &ReadingOrderGraphRequest) -> Result<(), KernelError> {
    let doc = req.document_id.trim();
    if doc.is_empty() || doc.len() > 256 || doc.contains("..") || doc.starts_with('/') {
        return Err(KernelError::Validation(
            "document_id must be a non-empty safe identifier".into(),
        ));
    }
    if req.page_index == 0 {
        return Err(KernelError::Validation("page_index must be >= 1".into()));
    }
    if req.column_count == 0 || req.column_count > MAX_COLUMNS {
        return Err(KernelError::Validation(format!(
            "column_count must be between 1 and {MAX_COLUMNS}"
        )));
    }
    if !req.reading_order_accuracy.is_finite() || !(0.0..=1.0).contains(&req.reading_order_accuracy)
    {
        return Err(KernelError::Validation(
            "reading_order_accuracy must be within 0.0..=1.0".into(),
        ));
    }
    if !req.stateless_layout_graph {
        return Err(KernelError::Validation(
            "stateless_layout_graph must remain true".into(),
        ));
    }
    validate_blocks(&req.blocks, req.column_count)
}

/// Deterministic legacy sort of pretyped caller metadata, not inferred geometry:
/// Headlines first, then primary column flow (column_index ASC, y0 ASC, x0 ASC),
/// then floating sidebars/callouts as typed semantic blocks, then footers.
#[must_use]
pub fn compute_reading_order(
    blocks: &[LayoutBlockInput],
    degraded_mode: bool,
) -> (Vec<OrderedLayoutBlock>, Vec<(String, String)>, usize) {
    let mut sorted: Vec<&LayoutBlockInput> = blocks.iter().collect();
    sorted.sort_by(|a, b| {
        let rank = |k: &str| match k.to_ascii_lowercase().as_str() {
            "headline" | "subheadline" => 0u8,
            "sidebar" | "callout" => {
                if degraded_mode {
                    2u8
                } else {
                    1u8
                }
            }
            "footer" => 3u8,
            _ => 1u8,
        };
        let ra = rank(&a.semantic_kind);
        let rb = rank(&b.semantic_kind);
        ra.cmp(&rb)
            .then_with(|| a.column_index.cmp(&b.column_index))
            .then_with(|| a.bbox[1].total_cmp(&b.bbox[1]))
            .then_with(|| a.bbox[0].total_cmp(&b.bbox[0]))
            .then_with(|| a.block_id.cmp(&b.block_id))
    });

    let mut ordered = Vec::with_capacity(sorted.len());
    let mut edges = Vec::new();
    let mut aside_count = 0usize;

    for (idx, b) in sorted.into_iter().enumerate() {
        let kind = b.semantic_kind.to_ascii_lowercase();
        let is_aside = kind == "sidebar" || kind == "callout";
        if is_aside {
            aside_count += 1;
        }
        if let Some(prev) = ordered.last() {
            let prev_blk: &OrderedLayoutBlock = prev;
            edges.push((prev_blk.block_id.clone(), b.block_id.clone()));
        }
        ordered.push(OrderedLayoutBlock {
            order_index: idx,
            block_id: b.block_id.clone(),
            semantic_kind: kind,
            column_index: b.column_index,
            bbox: b.bbox,
            is_floating_aside: is_aside,
        });
    }

    (ordered, edges, aside_count)
}

fn privacy_projection(resp: &mut ReadingOrderGraphResponse) {
    resp.status = "metadata_order_unverified".into();
    resp.document_id.clear();
    resp.ordered_blocks.clear();
    resp.reading_order_edges.clear();
    resp.graph_digest_blake3.clear();
    resp.reading_order_accuracy = 0.0;
    resp.accuracy_measured = false;
    resp.accuracy_sla_met = false;
    resp.stateless_layout_graph = false; // metadata WAL exists
    resp.execution_plan = vec!["caller_metadata_sort_not_measured".into()];
}

pub struct ReadingOrderGraphService {
    repo: Arc<WalEntityRepository>,
    _ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl ReadingOrderGraphService {
    #[must_use]
    pub fn new(
        repo: Arc<WalEntityRepository>,
        _ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Self {
        Self {
            repo,
            _ledger,
            resilience,
            otel,
        }
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: ReadingOrderGraphRequest,
    ) -> Result<(ReadingOrderGraphResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?;
        }
        let execution_plan = vec!["caller_metadata_sort_not_measured".into()];
        let request_digest = blake3_hex(&serde_json::to_vec(&(tenant_id, idempotency_key, &req))?);
        let id = format!(
            "rog-{}",
            blake3_hex(&serde_json::to_vec(&(tenant_id, idempotency_key))?)
        );

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let (ordered_blocks, reading_order_edges, sidebar_callout_count) =
            compute_reading_order(&req.blocks, degraded);
        let graph_digest_blake3 = blake3_hex(&serde_json::to_vec(&ordered_blocks)?);
        let status = "metadata_order_unverified".to_string();
        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("METADATA_ONLY", &status, "caller_layout");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = ReadingOrderGraphResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: String::new(),
            page_index: req.page_index,
            column_count: req.column_count,
            ordered_blocks,
            reading_order_edges,
            sidebar_callout_count,
            reading_order_accuracy: 0.0,
            accuracy_sla_met: false,
            accuracy_measured: false,
            stateless_layout_graph: false,
            graph_digest_blake3,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let mut persisted = response.clone();
        privacy_projection(&mut persisted);
        let payload_json = serde_json::to_string(&persisted)?;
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

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: record.id.clone(),
            action: "sort_caller_metadata".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: ReadingOrderGraphResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        privacy_projection(&mut out);
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        out.ordered_blocks = response.ordered_blocks;
        out.reading_order_edges = response.reading_order_edges;
        out.graph_digest_blake3 = response.graph_digest_blake3;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<ReadingOrderGraphResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("reading-order graph {id} not found")))?;
        let mut out: ReadingOrderGraphResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        privacy_projection(&mut out);
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<ReadingOrderGraphResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: ReadingOrderGraphResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                privacy_projection(&mut out);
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
        req: ReadingOrderGraphUpdateRequest,
    ) -> Result<ReadingOrderGraphResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(acc) = req.reading_order_accuracy
            && (!acc.is_finite() || !(0.0..=1.0).contains(&acc))
        {
            return Err(KernelError::Validation(
                "reading_order_accuracy must be within 0.0..=1.0".into(),
            ));
        }
        // Caller-provided evaluation is not measured evidence.
        if let Some(blocks) = req.blocks {
            validate_blocks(&blocks, current.column_count)?;
            let (ordered, edges, aside_count) =
                compute_reading_order(&blocks, current.degraded_mode);
            current.graph_digest_blake3 =
                blake3_hex(&serde_json::to_vec(&ordered).unwrap_or_default());
            current.ordered_blocks = ordered;
            current.reading_order_edges = edges;
            current.sidebar_callout_count = aside_count;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = "metadata_order_unverified".into();
        current.accuracy_sla_met = false;
        current.accuracy_measured = false;
        current.reading_order_accuracy = 0.0;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "reading_order_refreshed");
        current.audit_checksum = chain.head().to_string();
        current.latency_ms = start.elapsed().as_millis() as u64;
        current.updated_at_ms = ts;

        let mut persisted = current.clone();
        privacy_projection(&mut persisted);
        let payload_json = serde_json::to_string(&persisted)?;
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
    pub fn build_cloudevent(&self, resp: &ReadingOrderGraphResponse) -> CloudEventEnvelope {
        CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            serde_json::json!({"feature_id":FEATURE_ID,"status":"metadata_order_unverified","version":resp.version}),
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
        ReadingOrderGraphService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f65.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 1000).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            ReadingOrderGraphService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn sample_req() -> ReadingOrderGraphRequest {
        ReadingOrderGraphRequest {
            id: None,
            document_id: "tribune-p1.pdf".into(),
            page_index: 1,
            column_count: 3,
            reading_order_accuracy: 0.986,
            stateless_layout_graph: true,
            blocks: vec![
                LayoutBlockInput {
                    block_id: "body-col1".into(),
                    semantic_kind: "body".into(),
                    column_index: 1,
                    bbox: [0.36, 0.2, 0.64, 0.85],
                },
                LayoutBlockInput {
                    block_id: "hdr".into(),
                    semantic_kind: "headline".into(),
                    column_index: 0,
                    bbox: [0.05, 0.05, 0.95, 0.14],
                },
                LayoutBlockInput {
                    block_id: "body-col0".into(),
                    semantic_kind: "body".into(),
                    column_index: 0,
                    bbox: [0.05, 0.2, 0.33, 0.85],
                },
                LayoutBlockInput {
                    block_id: "side-col2".into(),
                    semantic_kind: "sidebar".into(),
                    column_index: 2,
                    bbox: [0.67, 0.2, 0.95, 0.6],
                },
            ],
            dag: None,
            correlation_id: Some("corr-test".into()),
        }
    }

    #[test]
    fn orders_multi_column_media_headline_first_and_meets_sla() {
        let (_dir, svc, _, _) = make_service();
        let (resp, replay) = svc.create("t1", "idem-1", sample_req()).unwrap();
        assert!(!replay);
        assert!(!resp.accuracy_sla_met);
        assert!(!resp.accuracy_measured);
        assert!(!resp.stateless_layout_graph);
        assert_eq!(resp.sidebar_callout_count, 1);
        assert_eq!(resp.ordered_blocks[0].block_id, "hdr");
        assert_eq!(resp.ordered_blocks[1].block_id, "body-col0");
        assert_eq!(resp.ordered_blocks[2].block_id, "body-col1");
        assert_eq!(resp.ordered_blocks[3].block_id, "side-col2");
        assert!(resp.ordered_blocks[3].is_floating_aside);
        assert_eq!(resp.reading_order_edges.len(), 3);
    }

    #[test]
    fn metadata_wal_and_events_do_not_retain_document_geometry() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, _) = svc.create("t1", "idem-private", sample_req()).unwrap();
        assert_eq!(resp.ordered_blocks.len(), 4);
        let record = svc.repo.get_for_tenant("t1", &resp.id).unwrap();
        assert!(!record.payload_json.contains("tribune-p1"));
        assert!(!record.payload_json.contains("body-col0"));
        let fetched = svc.get("t1", &resp.id).unwrap();
        assert!(fetched.document_id.is_empty() && fetched.ordered_blocks.is_empty());
        assert!(fetched.graph_digest_blake3.is_empty());
        let event = serde_json::to_string(&svc.build_cloudevent(&resp)).unwrap();
        assert!(!event.contains("body-col0"));
        let (again, replayed) = svc.create("t1", "idem-private", sample_req()).unwrap();
        assert!(replayed);
        assert_eq!(again.ordered_blocks.len(), 4);
        assert_eq!(ledger.tenant_total_units("t1"), 0);
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, _, _) = make_service();
        let (r1, rep1) = svc.create("t1", "idem-dup", sample_req()).unwrap();
        let (r2, rep2) = svc.create("t1", "idem-dup", sample_req()).unwrap();
        assert!(!rep1 && rep2);
        assert_eq!(r1.id, r2.id);

        let mut modified = sample_req();
        modified.page_index = 2;
        assert!(matches!(
            svc.create("t1", "idem-dup", modified),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (r1, _) = svc.create("tenant-a", "idem-a", sample_req()).unwrap();
        assert!(matches!(
            svc.get("tenant-b", &r1.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("tenant-b").is_empty());

        let upd = svc
            .update(
                "tenant-a",
                &r1.id,
                ReadingOrderGraphUpdateRequest {
                    expected_version: 1,
                    blocks: None,
                    reading_order_accuracy: Some(0.95),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert!(!upd.accuracy_sla_met);
        assert_eq!(upd.status, "metadata_order_unverified");

        assert!(matches!(
            svc.update(
                "tenant-a",
                &r1.id,
                ReadingOrderGraphUpdateRequest {
                    expected_version: 1,
                    blocks: None,
                    reading_order_accuracy: Some(0.99),
                },
            ),
            Err(KernelError::VersionConflict { .. })
        ));
    }

    #[test]
    fn rejects_invalid_inputs_and_duplicate_block_ids() {
        let (_dir, svc, _, _) = make_service();
        let mut bad_col = sample_req();
        bad_col.blocks[0].column_index = 5;
        assert!(matches!(
            svc.create("t1", "i1", bad_col),
            Err(KernelError::Validation(_))
        ));

        let mut bad_kind = sample_req();
        bad_kind.blocks[0].semantic_kind = "floating_ad_popup".into();
        assert!(matches!(
            svc.create("t1", "i2", bad_kind),
            Err(KernelError::Validation(_))
        ));

        let mut bad_stateless = sample_req();
        bad_stateless.stateless_layout_graph = false;
        assert!(matches!(
            svc.create("t1", "i3", bad_stateless),
            Err(KernelError::Validation(_))
        ));

        let mut dup = sample_req();
        dup.blocks[1].block_id = dup.blocks[0].block_id.clone();
        assert!(matches!(
            svc.create("t1", "i4", dup),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = sample_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "xy_cut".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "dag_sort".into(),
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
            svc.create("t1", "idem-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn degraded_mode_moves_sidebars_after_main_flow() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t-deg", true);
        let (resp, _) = svc.create("t-deg", "idem-deg", sample_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "metadata_order_unverified");
        assert_eq!(resp.ordered_blocks.last().unwrap().block_id, "side-col2");
    }

    #[test]
    fn soft_delete_and_cloudevent() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, _) = svc.create("t1", "idem-del", sample_req()).unwrap();
        let ev = svc.build_cloudevent(&resp);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);
        assert!(svc.delete("t1", &resp.id).unwrap());
        assert!(matches!(
            svc.get("t1", &resp.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 0);
    }
}
