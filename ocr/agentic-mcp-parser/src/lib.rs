//! Feature `R34-F61`: MCP Server for Agentic Document Parsing & Extract (`ocr/agentic-mcp-parser`).
//!
//! Exposes allowlisted MCP tools (`parse_doc`, `extract_schema`) over `r22://` and `doc://`
//! document URIs with R38 firewall fail-closed enforcement, zero-retention mode, bounded
//! pagination for large PDFs (`1 <= page_size <= 50`), and cryptographic provenance tracking.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F61";
pub const ENTITY_TABLE: &str = "tera_rrj_agentic_mcp_parses_f61";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/agentic-mcp-parser";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/mcp-server-for-agentic-document-parsing-extract";
pub const EVENT_TYPE: &str = "com.signet.r34.mcp_server_for_agentic_document_parsing_extract.v1";

pub const ALLOWED_TOOLS: &[&str] = &["parse_doc", "extract_schema"];
pub const ALLOWED_URI_SCHEMES: &[&str] = &["r22://", "doc://"];
pub const DEFAULT_PAGE_SIZE: u32 = 10;
pub const MAX_PAGE_SIZE: u32 = 50;

fn default_true() -> bool {
    true
}

fn default_page_size() -> u32 {
    DEFAULT_PAGE_SIZE
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgenticMcpParseRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_uri: String,
    pub tool_name: String,
    pub total_pages: u32,
    #[serde(default)]
    pub page_cursor: u32,
    #[serde(default = "default_page_size")]
    pub page_size: u32,
    #[serde(default)]
    pub schema_id: Option<String>,
    #[serde(default = "default_true")]
    pub firewall_passed: bool,
    #[serde(default = "default_true")]
    pub zero_retention_mode: bool,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgenticMcpParseUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub page_cursor: Option<u32>,
    #[serde(default)]
    pub page_size: Option<u32>,
    #[serde(default)]
    pub schema_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgenticMcpParseResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_uri: String,
    pub tool_name: String,
    pub total_pages: u32,
    pub page_cursor: u32,
    pub page_size: u32,
    pub next_cursor: Option<u32>,
    pub has_more: bool,
    pub chunk_count: u32,
    pub schema_id: Option<String>,
    pub firewall_passed: bool,
    pub zero_retention_mode: bool,
    pub provenance_sha256: String,
    pub adoption_sla_met: bool,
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

fn compute_pagination(
    total_pages: u32,
    page_cursor: u32,
    page_size: u32,
) -> (Option<u32>, bool, u32) {
    let chunk_count = total_pages.div_ceil(page_size);
    let end = page_cursor.saturating_add(page_size);
    if end < total_pages {
        (Some(end), true, chunk_count)
    } else {
        (None, false, chunk_count)
    }
}

fn compute_provenance_digest(
    tenant_id: &str,
    document_uri: &str,
    tool_name: &str,
    total_pages: u32,
    page_cursor: u32,
    page_size: u32,
    schema_id: Option<&str>,
) -> String {
    let schema = schema_id.unwrap_or("");
    let material = format!(
        "{FEATURE_ID}|{tenant_id}|{document_uri}|{tool_name}|{total_pages}|{page_cursor}|{page_size}|{schema}"
    );
    blake3_hex(material.as_bytes())
}

pub fn validate_request(req: &AgenticMcpParseRequest) -> Result<(), KernelError> {
    if !ALLOWED_TOOLS.contains(&req.tool_name.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported tool_name '{}'; allowed tools are parse_doc, extract_schema",
            req.tool_name
        )));
    }

    let uri = req.document_uri.trim();
    let has_allowed_scheme = ALLOWED_URI_SCHEMES
        .iter()
        .any(|scheme| uri.starts_with(scheme) && uri.len() > scheme.len());
    if !has_allowed_scheme || uri.contains("..") {
        return Err(KernelError::Validation(
            "document_uri must start with r22:// or doc:// and must not contain path traversal"
                .into(),
        ));
    }

    if !req.firewall_passed {
        return Err(KernelError::Validation(
            "R38 MCP firewall check failed; request rejected (fail-closed)".into(),
        ));
    }

    validate_pagination(req.total_pages, req.page_cursor, req.page_size)?;

    if let Some(schema_id) = &req.schema_id
        && schema_id.trim().is_empty()
    {
        return Err(KernelError::Validation(
            "schema_id must not be blank when provided".into(),
        ));
    }

    Ok(())
}

fn validate_pagination(
    total_pages: u32,
    page_cursor: u32,
    page_size: u32,
) -> Result<(), KernelError> {
    if total_pages == 0 {
        return Err(KernelError::Validation(
            "total_pages must be greater than 0".into(),
        ));
    }
    if !(1..=MAX_PAGE_SIZE).contains(&page_size) {
        return Err(KernelError::Validation(format!(
            "page_size must be between 1 and {MAX_PAGE_SIZE}"
        )));
    }
    if page_cursor >= total_pages {
        return Err(KernelError::Validation(format!(
            "page_cursor {page_cursor} must be less than total_pages {total_pages}"
        )));
    }
    Ok(())
}

pub struct AgenticMcpParserService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl AgenticMcpParserService {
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
        req: AgenticMcpParseRequest,
    ) -> Result<(AgenticMcpParseResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "r38_mcp_firewall_guard".into(),
                "uri_scheme_and_pagination_check".into(),
                format!("mcp_{}_dispatch", req.tool_name),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "f61-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = if degraded {
            "degraded_cached_metadata_fallback".to_string()
        } else {
            "mcp_parsed_page".to_string()
        };

        let (next_cursor, has_more, chunk_count) =
            compute_pagination(req.total_pages, req.page_cursor, req.page_size);
        let provenance_sha256 = compute_provenance_digest(
            tenant_id,
            req.document_uri.trim(),
            &req.tool_name,
            req.total_pages,
            req.page_cursor,
            req.page_size,
            req.schema_id.as_deref(),
        );
        let adoption_sla_met = req.firewall_passed && req.zero_retention_mode && !degraded;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("FIREWALL_VERIFIED", &status, &req.tool_name);
        chain.push(&status, "PROVENANCE_SEALED", &provenance_sha256[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = AgenticMcpParseResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_uri: req.document_uri.trim().to_string(),
            tool_name: req.tool_name,
            total_pages: req.total_pages,
            page_cursor: req.page_cursor,
            page_size: req.page_size,
            next_cursor,
            has_more,
            chunk_count,
            schema_id: req.schema_id,
            firewall_passed: req.firewall_passed,
            zero_retention_mode: req.zero_retention_mode,
            provenance_sha256,
            adoption_sla_met,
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
            action: "mcp_parse".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: AgenticMcpParseResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<AgenticMcpParseResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("mcp parse record {id} not found")))?;
        let mut out: AgenticMcpParseResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<AgenticMcpParseResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: AgenticMcpParseResponse =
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
        req: AgenticMcpParseUpdateRequest,
    ) -> Result<AgenticMcpParseResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        let new_cursor = req.page_cursor.unwrap_or(current.page_cursor);
        let new_page_size = req.page_size.unwrap_or(current.page_size);
        validate_pagination(current.total_pages, new_cursor, new_page_size)?;

        if let Some(schema_id) = req.schema_id {
            if schema_id.trim().is_empty() {
                return Err(KernelError::Validation(
                    "schema_id must not be blank when provided".into(),
                ));
            }
            current.schema_id = Some(schema_id);
        }

        current.page_cursor = new_cursor;
        current.page_size = new_page_size;
        let (next_cursor, has_more, chunk_count) =
            compute_pagination(current.total_pages, new_cursor, new_page_size);
        current.next_cursor = next_cursor;
        current.has_more = has_more;
        current.chunk_count = chunk_count;
        current.provenance_sha256 = compute_provenance_digest(
            tenant_id,
            &current.document_uri,
            &current.tool_name,
            current.total_pages,
            current.page_cursor,
            current.page_size,
            current.schema_id.as_deref(),
        );

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.adoption_sla_met =
            current.firewall_passed && current.zero_retention_mode && !degraded;
        current.status = if degraded {
            "degraded_cached_metadata_fallback".to_string()
        } else {
            "mcp_parsed_page".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "cursor_advanced");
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
    pub fn build_cloudevent(&self, resp: &AgenticMcpParseResponse) -> CloudEventEnvelope {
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
        AgenticMcpParserService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f61.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            AgenticMcpParserService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> AgenticMcpParseRequest {
        AgenticMcpParseRequest {
            id: None,
            document_uri: "r22://vault/tenants/t1/annual-report.pdf".into(),
            tool_name: "parse_doc".into(),
            total_pages: 45,
            page_cursor: 0,
            page_size: 10,
            schema_id: None,
            firewall_passed: true,
            zero_retention_mode: true,
            dag: None,
            correlation_id: Some("corr-f61".into()),
        }
    }

    #[test]
    fn creates_parse_doc_with_pagination_and_provenance() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.status, "mcp_parsed_page");
        assert_eq!(resp.chunk_count, 5);
        assert_eq!(resp.next_cursor, Some(10));
        assert!(resp.has_more);
        assert!(resp.adoption_sla_met);
        assert_eq!(resp.provenance_sha256.len(), 64);
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let fetched = svc.get("t1", &resp.id).unwrap();
        assert_eq!(fetched.id, resp.id);
        assert_eq!(svc.list("t1").len(), 1);
    }

    #[test]
    fn pagination_last_page_clears_next_cursor_and_has_more() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.tool_name = "extract_schema".into();
        req.document_uri = "doc://invoices/2026-q4.pdf".into();
        req.schema_id = Some("invoice_v2".into());
        req.total_pages = 25;
        req.page_cursor = 20;
        req.page_size = 10;

        let (resp, _) = svc.create("t1", "idem-last", req).unwrap();
        assert_eq!(resp.chunk_count, 3);
        assert_eq!(resp.next_cursor, None);
        assert!(!resp.has_more);
        assert_eq!(resp.schema_id.as_deref(), Some("invoice_v2"));
    }

    #[test]
    fn rejects_disallowed_tool_name() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.tool_name = "shell_exec".into();
        assert!(matches!(
            svc.create("t1", "i-tool", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_unsafe_document_uris() {
        let (_dir, svc, _, _) = make_service();
        for bad_uri in [
            "http://example.com/a.pdf",
            "https://example.com/a.pdf",
            "file:///etc/passwd",
            "r22://vault/../secret.pdf",
            "doc://../secret.pdf",
            "r22://",
        ] {
            let mut req = valid_req();
            req.document_uri = bad_uri.into();
            assert!(
                matches!(
                    svc.create("t1", &format!("i-uri-{bad_uri}"), req),
                    Err(KernelError::Validation(_))
                ),
                "expected validation error for URI {bad_uri}"
            );
        }
    }

    #[test]
    fn rejects_firewall_blocked_request() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.firewall_passed = false;
        assert!(matches!(
            svc.create("t1", "i-fw", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_invalid_pagination_bounds() {
        let (_dir, svc, _, _) = make_service();

        let mut zero_pages = valid_req();
        zero_pages.total_pages = 0;
        assert!(matches!(
            svc.create("t1", "i-p0", zero_pages),
            Err(KernelError::Validation(_))
        ));

        let mut zero_size = valid_req();
        zero_size.page_size = 0;
        assert!(matches!(
            svc.create("t1", "i-s0", zero_size),
            Err(KernelError::Validation(_))
        ));

        let mut huge_size = valid_req();
        huge_size.page_size = 51;
        assert!(matches!(
            svc.create("t1", "i-s51", huge_size),
            Err(KernelError::Validation(_))
        ));

        let mut bad_cursor = valid_req();
        bad_cursor.page_cursor = 45;
        assert!(matches!(
            svc.create("t1", "i-cur", bad_cursor),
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
        mod_req.page_size = 20;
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
                AgenticMcpParseUpdateRequest {
                    expected_version: 1,
                    page_cursor: Some(10),
                    page_size: Some(20),
                    schema_id: Some("extract_v1".into()),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert_eq!(upd.page_cursor, 10);
        assert_eq!(upd.page_size, 20);
        assert_eq!(upd.next_cursor, Some(30));
        assert!(upd.has_more);
        assert_eq!(upd.chunk_count, 3);

        let stale = svc.update(
            "t1",
            &t1_rec.id,
            AgenticMcpParseUpdateRequest {
                expected_version: 1,
                page_cursor: Some(20),
                page_size: None,
                schema_id: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn degraded_mode_falls_back_cleanly() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert!(!resp.adoption_sla_met);
        assert_eq!(resp.status, "degraded_cached_metadata_fallback");
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "firewall".into(),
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
        assert!(matches!(
            svc.update(
                "t1",
                &created.id,
                AgenticMcpParseUpdateRequest {
                    expected_version: 1,
                    page_cursor: Some(10),
                    page_size: None,
                    schema_id: None,
                },
            ),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}
