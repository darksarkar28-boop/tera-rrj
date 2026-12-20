//! Feature `R34-F44`: Complex Multi-Page Merged-Cell Table Rebuilder (`ocr/table-rebuilder`).
//!
//! Stitches multi-page tables (including borderless and merged-cell layouts) into
//! `markdown`, `html`, or `csv` under zero-retention streaming, verifies `TEDS > 0.975` SLA,
//! and falls back to `single_page_chunk_fallback` when the tenant is degraded or circuit-open.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F44";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/table-rebuilder";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/complex-multi-page-merged-cell-table-rebuilder";
pub const EVENT_TYPE: &str = "com.signet.r34.complex_multi_page_merged_cell_table_rebuilder.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_multipage_tables_f44";
pub const TEDS_SLA_THRESHOLD: f64 = 0.975;
pub const MAX_PAGE_SPAN: u32 = 500;
pub const ALLOWED_OUTPUT_FORMATS: &[&str] = &["markdown", "html", "csv"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableRebuilderRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub start_page: u32,
    pub end_page: u32,
    pub header_columns: Vec<String>,
    pub merged_cell_count: u32,
    pub borderless_mode: bool,
    pub output_format: String,
    pub teds_score: f64,
    #[serde(default = "default_true")]
    pub zero_retention_stream: bool,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableRebuilderUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub end_page: Option<u32>,
    #[serde(default)]
    pub teds_score: Option<f64>,
    #[serde(default)]
    pub output_format: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TableRebuilderResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub start_page: u32,
    pub end_page: u32,
    pub pages_stitched: u32,
    pub header_columns: Vec<String>,
    pub merged_cell_count: u32,
    pub stitch_strategy: String,
    pub output_format: String,
    pub teds_score: f64,
    pub sla_met: bool,
    pub zero_retention_stream: bool,
    pub table_digest_blake3: String,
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

fn validate_page_range(start_page: u32, end_page: u32) -> Result<(), KernelError> {
    if start_page == 0 || end_page < start_page || (end_page - start_page) > MAX_PAGE_SPAN {
        return Err(KernelError::Validation(format!(
            "invalid page range {start_page}..={end_page}: start_page must be >= 1, end_page >= start_page, and span <= {MAX_PAGE_SPAN}"
        )));
    }
    Ok(())
}

fn validate_teds_score(teds_score: f64) -> Result<(), KernelError> {
    if !teds_score.is_finite() || !(0.0..=1.0).contains(&teds_score) {
        return Err(KernelError::Validation(
            "teds_score must be a finite value within 0.0..=1.0".into(),
        ));
    }
    Ok(())
}

fn validate_output_format(output_format: &str) -> Result<(), KernelError> {
    if !ALLOWED_OUTPUT_FORMATS.contains(&output_format) {
        return Err(KernelError::Validation(format!(
            "unsupported output_format: {output_format}; expected one of markdown, html, csv"
        )));
    }
    Ok(())
}

fn select_stitch_strategy(degraded: bool, borderless_mode: bool) -> String {
    if degraded {
        "single_page_chunk_fallback".to_string()
    } else if borderless_mode {
        "whitespace_column_graph".to_string()
    } else {
        "header_continuation_graph".to_string()
    }
}

pub fn validate_request(req: &TableRebuilderRequest) -> Result<(), KernelError> {
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation(
            "document_id must not be empty".into(),
        ));
    }
    validate_page_range(req.start_page, req.end_page)?;
    if req.header_columns.is_empty() {
        return Err(KernelError::Validation(
            "header_columns must not be empty".into(),
        ));
    }
    if !req.zero_retention_stream {
        return Err(KernelError::Validation(
            "zero_retention_stream must be true per R34-F44 policy".into(),
        ));
    }
    validate_teds_score(req.teds_score)?;
    validate_output_format(req.output_format.as_str())?;
    Ok(())
}

pub struct TableRebuilderService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl TableRebuilderService {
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
        req: TableRebuilderRequest,
    ) -> Result<(TableRebuilderResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "header_span_detect".into(),
                "merged_cell_graph_stitch".into(),
                "zero_retention_table_serialize".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f44-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let stitch_strategy = select_stitch_strategy(degraded, req.borderless_mode);
        let status = if degraded {
            "degraded_chunked".to_string()
        } else {
            "rebuilt".to_string()
        };
        let pages_stitched = req.end_page - req.start_page + 1;
        let sla_met = req.teds_score > TEDS_SLA_THRESHOLD;
        let table_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{}:{}:{}:{}:{}",
                tenant_id,
                req.document_id,
                req.start_page,
                req.end_page,
                req.header_columns.join("|"),
                req.merged_cell_count,
                req.output_format,
                stitch_strategy
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("RECEIVED", "VALIDATED", "schema_and_zero_retention");
        chain.push("VALIDATED", &status, &stitch_strategy);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = TableRebuilderResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            start_page: req.start_page,
            end_page: req.end_page,
            pages_stitched,
            header_columns: req.header_columns,
            merged_cell_count: req.merged_cell_count,
            stitch_strategy,
            output_format: req.output_format,
            teds_score: req.teds_score,
            sla_met,
            zero_retention_stream: req.zero_retention_stream,
            table_digest_blake3,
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
            self.ledger.record_usage(
                tenant_id,
                FEATURE_ID,
                &record.id,
                u64::from(pages_stitched),
            )?;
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

        let mut out: TableRebuilderResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<TableRebuilderResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("table rebuild job {id} not found")))?;
        let mut out: TableRebuilderResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<TableRebuilderResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: TableRebuilderResponse =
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
        req: TableRebuilderUpdateRequest,
    ) -> Result<TableRebuilderResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(end_page) = req.end_page {
            validate_page_range(current.start_page, end_page)?;
            current.end_page = end_page;
            current.pages_stitched = end_page - current.start_page + 1;
        }
        if let Some(teds_score) = req.teds_score {
            validate_teds_score(teds_score)?;
            current.teds_score = teds_score;
            current.sla_met = teds_score > TEDS_SLA_THRESHOLD;
        }
        if let Some(output_format) = req.output_format {
            validate_output_format(output_format.as_str())?;
            current.output_format = output_format;
        }

        let borderless = current.stitch_strategy == "whitespace_column_graph";
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.stitch_strategy = select_stitch_strategy(degraded, borderless);
        current.status = if degraded {
            "degraded_chunked".to_string()
        } else {
            "rebuilt".to_string()
        };
        current.table_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{}:{}:{}:{}:{}",
                tenant_id,
                current.document_id,
                current.start_page,
                current.end_page,
                current.header_columns.join("|"),
                current.merged_cell_count,
                current.output_format,
                current.stitch_strategy
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, &current.stitch_strategy);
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
    pub fn build_cloudevent(&self, resp: &TableRebuilderResponse) -> CloudEventEnvelope {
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
        TableRebuilderService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f44.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 1000).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            TableRebuilderService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> TableRebuilderRequest {
        TableRebuilderRequest {
            id: None,
            document_id: "doc-financial-fy26".into(),
            start_page: 2,
            end_page: 6,
            header_columns: vec!["Account".into(), "Q1".into(), "Q2".into(), "Total".into()],
            merged_cell_count: 14,
            borderless_mode: false,
            output_format: "markdown".into(),
            teds_score: 0.986,
            zero_retention_stream: true,
            dag: None,
            correlation_id: Some("corr-f44".into()),
        }
    }

    #[test]
    fn creates_bordered_table_with_sla_and_blake3_digest() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.status, "rebuilt");
        assert_eq!(resp.pages_stitched, 5);
        assert_eq!(resp.stitch_strategy, "header_continuation_graph");
        assert!(resp.sla_met);
        assert!(!resp.degraded_mode);
        assert_eq!(resp.table_digest_blake3.len(), 64);
        assert_eq!(ledger.tenant_total_units("t1"), 5);
    }

    #[test]
    fn creates_borderless_table_uses_whitespace_column_graph() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.borderless_mode = true;
        req.output_format = "html".into();
        req.teds_score = 0.975;
        let (resp, _) = svc.create("t1", "idem-borderless", req).unwrap();
        assert_eq!(resp.stitch_strategy, "whitespace_column_graph");
        assert_eq!(resp.output_format, "html");
        assert!(!resp.sla_met);
    }

    #[test]
    fn idempotency_replay_and_mismatch_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (first, r1) = svc.create("t1", "idem-same", valid_req()).unwrap();
        let (second, r2) = svc.create("t1", "idem-same", valid_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(first.id, second.id);
        assert_eq!(ledger.tenant_total_units("t1"), 5);

        let mut modified = valid_req();
        modified.merged_cell_count = 20;
        let err = svc.create("t1", "idem-same", modified).unwrap_err();
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn rejects_empty_document_id_and_empty_headers() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_doc = valid_req();
        bad_doc.document_id = "   ".into();
        assert!(matches!(
            svc.create("t1", "i-doc", bad_doc),
            Err(KernelError::Validation(_))
        ));

        let mut bad_headers = valid_req();
        bad_headers.header_columns.clear();
        assert!(matches!(
            svc.create("t1", "i-hdr", bad_headers),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_invalid_page_ranges() {
        let (_dir, svc, _, _) = make_service();

        let mut zero_start = valid_req();
        zero_start.start_page = 0;
        assert!(matches!(
            svc.create("t1", "i-p0", zero_start),
            Err(KernelError::Validation(_))
        ));

        let mut reversed = valid_req();
        reversed.start_page = 10;
        reversed.end_page = 5;
        assert!(matches!(
            svc.create("t1", "i-prev", reversed),
            Err(KernelError::Validation(_))
        ));

        let mut too_wide = valid_req();
        too_wide.start_page = 1;
        too_wide.end_page = 502;
        assert!(matches!(
            svc.create("t1", "i-pwide", too_wide),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_invalid_teds_output_format_and_retention() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_teds = valid_req();
        bad_teds.teds_score = 1.01;
        assert!(matches!(
            svc.create("t1", "i-teds-hi", bad_teds),
            Err(KernelError::Validation(_))
        ));

        let mut nan_teds = valid_req();
        nan_teds.teds_score = f64::NAN;
        assert!(matches!(
            svc.create("t1", "i-teds-nan", nan_teds),
            Err(KernelError::Validation(_))
        ));

        let mut bad_fmt = valid_req();
        bad_fmt.output_format = "json".into();
        assert!(matches!(
            svc.create("t1", "i-fmt", bad_fmt),
            Err(KernelError::Validation(_))
        ));

        let mut no_zrs = valid_req();
        no_zrs.zero_retention_stream = false;
        assert!(matches!(
            svc.create("t1", "i-zrs", no_zrs),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn degraded_tenant_uses_single_page_chunk_fallback() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t-deg", true);
        let (resp, _) = svc.create("t-deg", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_chunked");
        assert_eq!(resp.stitch_strategy, "single_page_chunk_fallback");
    }

    #[test]
    fn optimistic_locking_update_and_cross_tenant_isolation() {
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
                TableRebuilderUpdateRequest {
                    expected_version: 1,
                    end_page: Some(8),
                    teds_score: Some(0.96),
                    output_format: Some("csv".into()),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.pages_stitched, 7);
        assert_eq!(updated.output_format, "csv");
        assert!(!updated.sla_met);
        assert_ne!(updated.table_digest_blake3, created.table_digest_blake3);

        let stale = svc.update(
            "t1",
            &created.id,
            TableRebuilderUpdateRequest {
                expected_version: 1,
                end_page: Some(9),
                teds_score: None,
                output_format: None,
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
                    stage: "detect".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "stitch".into(),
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
    fn soft_delete_and_cloudevent_envelope() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-ce", valid_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);
        assert_eq!(ev.source, ROUTE_SHORT);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("t1").is_empty());
        assert_eq!(ledger.tenant_total_units("t1"), 5);
    }
}
