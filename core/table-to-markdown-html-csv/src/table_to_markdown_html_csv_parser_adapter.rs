//! WAL-backed adapter factory and comprehensive unit test suite for Feature `R34-F02`.

use crate::table_to_markdown_html_csv_parser_schema::{
    ENTITY_TABLE, TableParseRequest, TableParseResponse, TableUpdateRequest,
};
use crate::table_to_markdown_html_csv_parser_service::TableParserService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OTEL_RING_CAPACITY, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub const DEFAULT_MAX_USAGE_UNITS_PER_TENANT: u64 = 10_000;
pub const DEFAULT_RATE_CAPACITY: f64 = 60.0;
pub const DEFAULT_RATE_REFILL_PER_SEC: f64 = 10.0;

/// Production adapter wiring WAL persistence (`tera_rrj_core_f02_state_f02.wal`),
/// immutable usage ledger, per-tenant resilience controller, and OTel telemetry ring buffer
/// to [`TableParserService`].
pub struct TableParserAdapter {
    service: TableParserService,
    usage_ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl TableParserAdapter {
    /// Opens `tera_rrj_core_f02_state_f02.wal` and its companion usage ledger inside `data_dir`
    /// with default quota and rate-limit settings.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, KernelError> {
        Self::open_with_limits(
            data_dir,
            DEFAULT_MAX_USAGE_UNITS_PER_TENANT,
            DEFAULT_RATE_CAPACITY,
            DEFAULT_RATE_REFILL_PER_SEC,
        )
    }

    /// Opens the adapter with explicit per-tenant quota and token-bucket rate-limit parameters.
    pub fn open_with_limits(
        data_dir: impl AsRef<Path>,
        max_units_per_tenant: u64,
        rate_capacity: f64,
        refill_per_sec: f64,
    ) -> Result<Self, KernelError> {
        let dir = data_dir.as_ref();
        let wal_path = dir.join(format!("{ENTITY_TABLE}.wal"));
        let usage_path = dir.join(format!("{ENTITY_TABLE}_usage.wal"));

        let repo = Arc::new(WalEntityRepository::open(wal_path)?);
        let usage_ledger = Arc::new(WalUsageLedger::open(usage_path, max_units_per_tenant)?);
        let resilience = Arc::new(TenantResilienceController::new(
            rate_capacity,
            refill_per_sec,
        ));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));

        let service = TableParserService::new(
            repo,
            Arc::clone(&usage_ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        );

        Ok(Self {
            service,
            usage_ledger,
            resilience,
            otel,
        })
    }

    #[must_use]
    pub fn service(&self) -> &TableParserService {
        &self.service
    }

    #[must_use]
    pub fn usage_ledger(&self) -> &Arc<WalUsageLedger> {
        &self.usage_ledger
    }

    #[must_use]
    pub fn resilience(&self) -> &Arc<TenantResilienceController> {
        &self.resilience
    }

    #[must_use]
    pub fn otel(&self) -> &Arc<OtelRingBuffer> {
        &self.otel
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: TableParseRequest,
    ) -> Result<(TableParseResponse, bool), KernelError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<TableParseResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<TableParseResponse> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: TableUpdateRequest,
    ) -> Result<TableParseResponse, KernelError> {
        self.service.update(tenant_id, id, req)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        self.service.delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        self.service.build_sse_events(tenant_id, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table_to_markdown_html_csv_parser_schema::{EVENT_TYPE, FEATURE_ID, SCHEMA_VERSION};
    use crate::table_to_markdown_html_csv_parser_service::{
        render_csv, render_html, render_markdown,
    };
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, verify_audit_chain};

    fn sample_request() -> TableParseRequest {
        TableParseRequest {
            schema_version: SCHEMA_VERSION.to_string(),
            document_id: "doc-q4-financials".to_string(),
            headers: vec!["Metric".to_string(), "Notes".to_string()],
            rows: vec![
                vec![
                    "Revenue".to_string(),
                    "Q4, \"final\" & <verified>".to_string(),
                ],
                vec!["Margin | Net".to_string(), "line1\nline2".to_string()],
            ],
            output_formats: vec![
                "markdown".to_string(),
                "html".to_string(),
                "csv".to_string(),
            ],
            max_cells_backpressure: None,
            dag: None,
            simulate_pool_degraded: None,
            correlation_id: Some("corr-test-1".to_string()),
        }
    }

    #[test]
    fn renders_markdown_html_and_csv_with_escaping() {
        let headers = vec!["Col|A".to_string(), "Col<B>".to_string()];
        let rows = vec![
            vec!["a,b".to_string(), "say \"hi\" & <bye>".to_string()],
            vec!["only-one-cell".to_string()],
        ];

        let md = render_markdown(&headers, &rows);
        assert!(md.contains("| Col\\|A | Col<B> |"));
        assert!(md.contains("| --- | --- |"));
        assert!(md.contains("| only-one-cell |  |"));

        let html = render_html(&headers, &rows);
        assert!(html.contains("<th>Col&lt;B&gt;</th>"));
        assert!(html.contains("<td>say &quot;hi&quot; &amp; &lt;bye&gt;</td>"));
        assert!(html.contains("<td>only-one-cell</td><td></td>"));

        let csv = render_csv(&headers, &rows);
        assert_eq!(
            csv,
            "Col|A,Col<B>\r\n\"a,b\",\"say \"\"hi\"\" & <bye>\"\r\nonly-one-cell,"
        );
    }

    #[test]
    fn enforces_idempotency_replay_and_conflict_409() {
        let dir = tempdir().expect("tempdir");
        let adapter = TableParserAdapter::open(dir.path()).expect("open");

        let req = sample_request();
        let (created, replay1) = adapter
            .create("tenant-alpha", "idem-001", req.clone())
            .expect("create");
        assert!(!replay1);
        assert!(!created.idempotent_replay);
        assert!(created.markdown.is_some());
        assert!(created.html.is_some());
        assert!(created.csv.is_some());
        assert!(verify_audit_chain(&created.transitions));
        assert_eq!(adapter.usage_ledger().tenant_total_units("tenant-alpha"), 1);

        // Identical payload replay returns existing record without charging extra usage.
        let (replayed, replay2) = adapter
            .create("tenant-alpha", "idem-001", req.clone())
            .expect("replay");
        assert!(replay2);
        assert!(replayed.idempotent_replay);
        assert_eq!(replayed.id, created.id);
        assert_eq!(adapter.usage_ledger().tenant_total_units("tenant-alpha"), 1);

        // Same idempotency key with mutated payload returns 409 Conflict.
        let mut mutated = req;
        mutated.document_id = "doc-different".to_string();
        let err = adapter
            .create("tenant-alpha", "idem-001", mutated)
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
    }

    #[test]
    fn enforces_optimistic_locking_409_and_updates_audit_chain() {
        let dir = tempdir().expect("tempdir");
        let adapter = TableParserAdapter::open(dir.path()).expect("open");

        let (created, _) = adapter
            .create("tenant-alpha", "idem-upd", sample_request())
            .expect("create");
        assert_eq!(created.version, 1);

        // Wrong expected_version -> 409 Conflict.
        let stale_err = adapter
            .update(
                "tenant-alpha",
                &created.id,
                TableUpdateRequest {
                    expected_version: 99,
                    headers: vec!["H1".to_string()],
                    rows: vec![vec!["V1".to_string()]],
                    output_formats: vec!["markdown".to_string()],
                },
            )
            .unwrap_err();
        assert_eq!(stale_err.status_code(), 409);

        // Matching expected_version -> version 2 with valid BLAKE3 audit chain.
        let updated = adapter
            .update(
                "tenant-alpha",
                &created.id,
                TableUpdateRequest {
                    expected_version: 1,
                    headers: vec!["H1".to_string()],
                    rows: vec![vec!["V2".to_string()]],
                    output_formats: vec!["csv".to_string()],
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.status, "updated");
        assert!(updated.csv.as_deref() == Some("H1\r\nV2"));
        assert!(updated.markdown.is_none());
        assert!(verify_audit_chain(&updated.transitions));
        assert_eq!(updated.transitions.len(), 3);
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_preserves_immutable_usage_ledger() {
        let dir = tempdir().expect("tempdir");
        let adapter = TableParserAdapter::open(dir.path()).expect("open");
        let req = sample_request();

        let (created, _) = adapter
            .create("tenant-alpha", "idem-del", req.clone())
            .expect("create");
        assert_eq!(adapter.usage_ledger().tenant_total_units("tenant-alpha"), 1);

        let deleted = adapter.delete("tenant-alpha", &created.id).expect("delete");
        assert_eq!(deleted.status, "deleted");
        assert!(deleted.deleted_at_ms.is_some());

        // Usage ledger is immutable: DELETE must never refund consumed quota.
        assert_eq!(adapter.usage_ledger().tenant_total_units("tenant-alpha"), 1);

        // Deleted record is invisible and cannot be resurrected even after restart.
        assert_eq!(
            adapter
                .get("tenant-alpha", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );

        let reopened = TableParserAdapter::open(dir.path()).expect("reopen");
        assert_eq!(
            reopened.usage_ledger().tenant_total_units("tenant-alpha"),
            1
        );
        let res_err = reopened
            .create("tenant-alpha", "idem-del", req)
            .unwrap_err();
        assert!(res_err.status_code() == 404 || res_err.status_code() == 409);
    }

    #[test]
    fn rejects_cyclic_dag_400_and_accepts_valid_dag() {
        let dir = tempdir().expect("tempdir");
        let adapter = TableParserAdapter::open(dir.path()).expect("open");

        let mut cyclic_req = sample_request();
        cyclic_req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "extract".to_string(),
                    stage: "parse".to_string(),
                },
                DagNode {
                    id: "render".to_string(),
                    stage: "format".to_string(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "extract".to_string(),
                    to: "render".to_string(),
                },
                DagEdge {
                    from: "render".to_string(),
                    to: "extract".to_string(),
                },
            ],
        });
        let err = adapter
            .create("tenant-alpha", "idem-cyclic", cyclic_req)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);

        let mut valid_req = sample_request();
        valid_req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "extract".to_string(),
                    stage: "parse".to_string(),
                },
                DagNode {
                    id: "render".to_string(),
                    stage: "format".to_string(),
                },
            ],
            edges: vec![DagEdge {
                from: "extract".to_string(),
                to: "render".to_string(),
            }],
        });
        let (ok_resp, _) = adapter
            .create("tenant-alpha", "idem-valid-dag", valid_req)
            .expect("valid dag");
        assert_eq!(ok_resp.status, "completed");
    }

    #[test]
    fn degraded_fallback_renders_locally_under_500ms_per_tenant() {
        let dir = tempdir().expect("tempdir");
        let adapter = TableParserAdapter::open(dir.path()).expect("open");

        let mut degraded_req = sample_request();
        degraded_req.simulate_pool_degraded = Some(true);

        let (degraded_resp, _) = adapter
            .create("tenant-degraded", "idem-deg", degraded_req)
            .expect("degraded fallback");
        assert!(degraded_resp.degraded_fallback_used);
        assert_eq!(degraded_resp.status, "degraded_completed");
        assert!(degraded_resp.latency_ms < 500);
        assert!(degraded_resp.markdown.is_some());
        let env = degraded_resp.error_envelope.expect("ses2 envelope");
        assert_eq!(env.code, "OWN02_PROVIDER_UNAVAILABLE");
        assert!(env.degraded_fallback_used);

        // Other tenants remain completely unaffected by tenant-degraded's state.
        let (healthy_resp, _) = adapter
            .create("tenant-healthy", "idem-ok", sample_request())
            .expect("healthy");
        assert!(!healthy_resp.degraded_fallback_used);
        assert!(healthy_resp.error_envelope.is_none());
    }

    #[test]
    fn enforces_tenant_isolation_rate_limiting_and_sse_events() {
        let dir = tempdir().expect("tempdir");
        let adapter = TableParserAdapter::open_with_limits(dir.path(), 100, 2.0, 0.0)
            .expect("open with tight rate limit");

        let (rec_a, _) = adapter
            .create("tenant-a", "idem-a1", sample_request())
            .expect("a1");
        let _ = adapter
            .create("tenant-a", "idem-a2", sample_request())
            .expect("a2");

        // Third request for tenant-a hits 429 rate limit.
        let rate_err = adapter
            .create("tenant-a", "idem-a3", sample_request())
            .unwrap_err();
        assert_eq!(rate_err.status_code(), 429);

        // Tenant-b is isolated: cannot view/delete tenant-a's data and has its own rate bucket.
        assert_eq!(
            adapter
                .get("tenant-b", &rec_a.id)
                .unwrap_err()
                .status_code(),
            404
        );
        assert!(adapter.list("tenant-b").is_empty());
        assert_eq!(
            adapter
                .delete("tenant-b", &rec_a.id)
                .unwrap_err()
                .status_code(),
            404
        );
        let (rec_b, _) = adapter
            .create("tenant-b", "idem-b1", sample_request())
            .expect("b1");
        assert_eq!(adapter.list("tenant-b").len(), 1);
        assert_eq!(adapter.list("tenant-a").len(), 2);

        // SSE CloudEvents 1.0 stream carries feature metadata and audit checksums.
        let events = adapter
            .build_sse_events("tenant-b", &rec_b.id)
            .expect("sse");
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].specversion, "1.0");
        assert_eq!(events[0].event_type, EVENT_TYPE);
        assert_eq!(events[0].tenant_id, "tenant-b");
        assert_eq!(events[0].data["feature_id"], FEATURE_ID);
    }

    #[test]
    fn rejects_invalid_schema_path_traversal_backpressure_and_unknown_format() {
        let dir = tempdir().expect("tempdir");
        let adapter = TableParserAdapter::open(dir.path()).expect("open");

        let mut bad_schema = sample_request();
        bad_schema.schema_version = "v1".to_string();
        assert_eq!(
            adapter
                .create("tenant-v", "k1", bad_schema)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut traversal = sample_request();
        traversal.document_id = "../etc/passwd".to_string();
        assert_eq!(
            adapter
                .create("tenant-v", "k2", traversal)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut empty_headers = sample_request();
        empty_headers.headers.clear();
        assert_eq!(
            adapter
                .create("tenant-v", "k3", empty_headers)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut unknown_fmt = sample_request();
        unknown_fmt.output_formats = vec!["xml".to_string()];
        assert_eq!(
            adapter
                .create("tenant-v", "k4", unknown_fmt)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut ragged_over_limit = sample_request();
        ragged_over_limit.max_cells_backpressure = Some(5);
        ragged_over_limit.rows = vec![vec!["a".into(), "b".into(), "c".into(), "d".into()]];
        assert_eq!(
            adapter
                .create("tenant-v", "k5", ragged_over_limit)
                .unwrap_err()
                .status_code(),
            400
        );
    }
}
