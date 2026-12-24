//! Deterministic Markdown/HTML/CSV table renderers and persistent `TableParserService`
//! for Feature `R34-F02`.

use crate::table_to_markdown_html_csv_parser_schema::{
    EVENT_TYPE, FEATURE_ID, ROUTE_SHORT, TableParseRequest, TableParseResponse, TableUpdateRequest,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, Ses2ErrorEnvelope, TenantResilienceController, WalEntityRepository,
    WalUsageLedger, blake3_hex, compile_bounded_dag, now_ms,
};

fn write_markdown_cell(out: &mut String, cell: &str) {
    for ch in cell.chars() {
        match ch {
            '|' => out.push_str("\\|"),
            '\r' => {}
            '\n' => out.push(' '),
            other => out.push(other),
        }
    }
}

fn write_html_escaped(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
}

fn write_csv_field(out: &mut String, field: &str) {
    let needs_quoting = field
        .bytes()
        .any(|b| matches!(b, b',' | b'"' | b'\n' | b'\r'));
    if !needs_quoting {
        out.push_str(field);
        return;
    }
    out.push('"');
    for ch in field.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
}

fn effective_column_count(headers: &[String], rows: &[Vec<String>]) -> usize {
    let max_row_len = rows.iter().map(Vec::len).max().unwrap_or(0);
    headers.len().max(max_row_len)
}

/// Renders a table into deterministic GitHub-Flavored Markdown with pipe escaping.
#[must_use]
pub fn render_markdown(headers: &[String], rows: &[Vec<String>]) -> String {
    let cols = effective_column_count(headers, rows);
    if cols == 0 {
        return String::new();
    }

    let estimated = (rows.len() + 2) * cols * 12;
    let mut out = String::with_capacity(estimated);

    out.push('|');
    for idx in 0..cols {
        out.push(' ');
        if let Some(h) = headers.get(idx) {
            write_markdown_cell(&mut out, h);
        }
        out.push_str(" |");
    }
    out.push('\n');

    out.push('|');
    for _ in 0..cols {
        out.push_str(" --- |");
    }

    for row in rows {
        out.push('\n');
        out.push('|');
        for idx in 0..cols {
            out.push(' ');
            if let Some(cell) = row.get(idx) {
                write_markdown_cell(&mut out, cell);
            }
            out.push_str(" |");
        }
    }

    out
}

/// Renders a table into deterministic HTML with proper escaping of `&`, `<`, `>`, `"`, and `'`.
#[must_use]
pub fn render_html(headers: &[String], rows: &[Vec<String>]) -> String {
    let cols = effective_column_count(headers, rows);
    if cols == 0 {
        return String::from("<table></table>");
    }

    let estimated = 64 + (rows.len() + 1) * cols * 20;
    let mut out = String::with_capacity(estimated);

    out.push_str("<table><thead><tr>");
    for idx in 0..cols {
        out.push_str("<th>");
        if let Some(h) = headers.get(idx) {
            write_html_escaped(&mut out, h);
        }
        out.push_str("</th>");
    }
    out.push_str("</tr></thead><tbody>");

    for row in rows {
        out.push_str("<tr>");
        for idx in 0..cols {
            out.push_str("<td>");
            if let Some(cell) = row.get(idx) {
                write_html_escaped(&mut out, cell);
            }
            out.push_str("</td>");
        }
        out.push_str("</tr>");
    }

    out.push_str("</tbody></table>");
    out
}

/// Renders a table into deterministic RFC-4180 CSV with proper quoting and doubled quotes.
#[must_use]
pub fn render_csv(headers: &[String], rows: &[Vec<String>]) -> String {
    let cols = effective_column_count(headers, rows);
    if cols == 0 {
        return String::new();
    }

    let estimated = (rows.len() + 1) * cols * 12;
    let mut out = String::with_capacity(estimated);

    for idx in 0..cols {
        if idx > 0 {
            out.push(',');
        }
        if let Some(h) = headers.get(idx) {
            write_csv_field(&mut out, h);
        }
    }

    for row in rows {
        out.push_str("\r\n");
        for idx in 0..cols {
            if idx > 0 {
                out.push(',');
            }
            if let Some(cell) = row.get(idx) {
                write_csv_field(&mut out, cell);
            }
        }
    }

    out
}

struct RenderedArtifacts {
    markdown: Option<String>,
    html: Option<String>,
    csv: Option<String>,
    cache_digest: String,
}

fn render_requested_formats(
    headers: &[String],
    rows: &[Vec<String>],
    output_formats: &[String],
) -> RenderedArtifacts {
    let requested: BTreeSet<&str> = output_formats.iter().map(String::as_str).collect();
    let markdown = requested
        .contains("markdown")
        .then(|| render_markdown(headers, rows));
    let html = requested
        .contains("html")
        .then(|| render_html(headers, rows));
    let csv = requested.contains("csv").then(|| render_csv(headers, rows));

    let mut digest_input = String::new();
    if let Some(ref md) = markdown {
        digest_input.push_str("md:");
        digest_input.push_str(md);
    }
    if let Some(ref h) = html {
        digest_input.push_str("|html:");
        digest_input.push_str(h);
    }
    if let Some(ref c) = csv {
        digest_input.push_str("|csv:");
        digest_input.push_str(c);
    }
    let cache_digest = blake3_hex(digest_input.as_bytes());

    RenderedArtifacts {
        markdown,
        html,
        csv,
        cache_digest,
    }
}

fn append_audit_transition(
    transitions: &mut Vec<AuditTransition>,
    prev_checksum: &str,
    from_status: &str,
    to_status: &str,
    reason: &str,
) -> String {
    let sequence = (transitions.len() as u32) + 1;
    let timestamp_ms = now_ms();
    let audit_checksum = blake3_hex(
        format!("{prev_checksum}|{sequence}|{from_status}|{to_status}|{reason}|{timestamp_ms}")
            .as_bytes(),
    );
    transitions.push(AuditTransition {
        sequence,
        from_status: from_status.to_string(),
        to_status: to_status.to_string(),
        reason: reason.to_string(),
        timestamp_ms,
        prev_checksum: prev_checksum.to_string(),
        audit_checksum: audit_checksum.clone(),
    });
    audit_checksum
}

/// Core domain service for Feature `R34-F02` backed exclusively by WAL persistence,
/// immutable usage ledger, per-tenant resilience controller, and OTel ring buffer.
pub struct TableParserService {
    repo: Arc<WalEntityRepository>,
    usage_ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl TableParserService {
    #[must_use]
    pub fn new(
        repo: Arc<WalEntityRepository>,
        usage_ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Self {
        Self {
            repo,
            usage_ledger,
            resilience,
            otel,
        }
    }

    /// Creates a new parsed table record idempotently, enforcing rate limits, DAG validation,
    /// per-tenant degraded fallback, BLAKE3 audit chaining, and immutable usage accounting.
    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: TableParseRequest,
    ) -> Result<(TableParseResponse, bool), KernelError> {
        let start = Instant::now();
        let ts_ms = now_ms();

        if tenant_id.trim().is_empty() {
            return Err(KernelError::Validation(
                "tenant_id must be non-empty".to_string(),
            ));
        }
        if idempotency_key.trim().is_empty() {
            return Err(KernelError::Validation(
                "idempotency_key must be non-empty".to_string(),
            ));
        }

        self.resilience.check_rate_limit(tenant_id, ts_ms)?;
        let cell_count = req.validate()?;

        if let Some(ref dag) = req.dag {
            compile_bounded_dag(dag)?;
        }

        let fingerprint = req.fingerprint();
        let id = format!(
            "tbl-{}",
            &blake3_hex(format!("{FEATURE_ID}:{tenant_id}:{idempotency_key}").as_bytes())[..16]
        );
        let correlation_id = req
            .correlation_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| {
                format!(
                    "corr-{}",
                    &blake3_hex(format!("{id}:{ts_ms}").as_bytes())[..16]
                )
            });

        let simulated_degraded = req.simulate_pool_degraded.unwrap_or(false);
        if simulated_degraded {
            self.resilience.record_pool_failure(tenant_id, ts_ms);
            self.resilience.set_tenant_degraded(tenant_id, true);
        }

        let degraded_fallback_used = simulated_degraded
            || self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts_ms);

        let rendered = render_requested_formats(&req.headers, &req.rows, &req.output_formats);

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("init", "validated", "schema_and_dag_validated");

        let (status, error_envelope) = if degraded_fallback_used {
            chain.push(
                "validated",
                "degraded_completed",
                "per_tenant_local_fallback_rendered",
            );
            (
                "degraded_completed".to_string(),
                Some(Ses2ErrorEnvelope {
                    code: "OWN02_PROVIDER_UNAVAILABLE".to_string(),
                    message:
                        "Primary rendering pool unavailable; served deterministic local fallback"
                            .to_string(),
                    retryable: true,
                    degraded_fallback_used: true,
                    correlation_id: correlation_id.clone(),
                }),
            )
        } else {
            chain.push("validated", "completed", "table_rendered");
            ("completed".to_string(), None)
        };

        let latency_ms = start.elapsed().as_millis() as u64;
        let audit_checksum = chain.head().to_string();

        let response = TableParseResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            idempotent_replay: false,
            version: 1,
            status: status.clone(),
            markdown: rendered.markdown,
            html: rendered.html,
            csv: rendered.csv,
            cell_count,
            cache_digest: rendered.cache_digest,
            degraded_fallback_used,
            audit_checksum: audit_checksum.clone(),
            transitions: chain.transitions().to_vec(),
            latency_ms,
            correlation_id: correlation_id.clone(),
            error_envelope,
        };

        let payload_json = serde_json::to_string(&response)?;
        let record = FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: fingerprint,
            status,
            payload_json,
            audit_checksum,
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts_ms,
            updated_at_ms: ts_ms,
        };

        let (stored, is_replay) = self.repo.create_idempotent(record)?;
        if is_replay {
            let mut replayed: TableParseResponse = serde_json::from_str(&stored.payload_json)?;
            replayed.idempotent_replay = true;
            replayed.version = stored.version;
            replayed.status = stored.status;
            replayed.audit_checksum = stored.audit_checksum;
            self.otel.push(OtelEvent {
                feature_id: FEATURE_ID.to_string(),
                tenant_id: tenant_id.to_string(),
                correlation_id: replayed.correlation_id.clone(),
                action: "create_replay".to_string(),
                latency_ms: start.elapsed().as_millis() as u64,
                degraded: replayed.degraded_fallback_used,
                timestamp_ms: now_ms(),
            });
            return Ok((replayed, true));
        }

        self.usage_ledger
            .record_usage(tenant_id, FEATURE_ID, &stored.id, 1)?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id,
            action: "create".to_string(),
            latency_ms,
            degraded: degraded_fallback_used,
            timestamp_ms: now_ms(),
        });

        Ok((response, false))
    }

    /// Retrieves an active parsed table strictly scoped to `tenant_id`.
    pub fn get(&self, tenant_id: &str, id: &str) -> Result<TableParseResponse, KernelError> {
        let start = Instant::now();
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("table record '{id}' not found")))?;
        let mut resp: TableParseResponse = serde_json::from_str(&rec.payload_json)?;
        resp.version = rec.version;
        resp.status = rec.status;
        resp.audit_checksum = rec.audit_checksum;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: resp.correlation_id.clone(),
            action: "get".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded: resp.degraded_fallback_used,
            timestamp_ms: now_ms(),
        });
        Ok(resp)
    }

    /// Lists all active parsed tables strictly scoped to `tenant_id`.
    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<TableParseResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut resp: TableParseResponse = serde_json::from_str(&rec.payload_json).ok()?;
                resp.version = rec.version;
                resp.status = rec.status;
                resp.audit_checksum = rec.audit_checksum;
                Some(resp)
            })
            .collect()
    }

    /// Updates an active table record using optimistic locking (`expected_version -> 409`).
    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: TableUpdateRequest,
    ) -> Result<TableParseResponse, KernelError> {
        let start = Instant::now();
        let ts_ms = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts_ms)?;
        let cell_count = req.validate()?;

        let existing = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("table record '{id}' not found")))?;
        let mut resp: TableParseResponse = serde_json::from_str(&existing.payload_json)?;

        let rendered = render_requested_formats(&req.headers, &req.rows, &req.output_formats);
        let prev_status = existing.status.clone();
        let next_status = if resp.degraded_fallback_used {
            "degraded_updated".to_string()
        } else {
            "updated".to_string()
        };

        let new_audit_checksum = append_audit_transition(
            &mut resp.transitions,
            &existing.audit_checksum,
            &prev_status,
            &next_status,
            "table_re_rendered",
        );

        resp.idempotent_replay = false;
        resp.version = req.expected_version + 1;
        resp.status = next_status.clone();
        resp.markdown = rendered.markdown;
        resp.html = rendered.html;
        resp.csv = rendered.csv;
        resp.cell_count = cell_count;
        resp.cache_digest = rendered.cache_digest;
        resp.audit_checksum = new_audit_checksum.clone();
        resp.latency_ms = start.elapsed().as_millis() as u64;

        let new_payload_json = serde_json::to_string(&resp)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            next_status,
            new_payload_json,
            new_audit_checksum,
        )?;
        resp.version = updated.version;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: resp.correlation_id.clone(),
            action: "update".to_string(),
            latency_ms: resp.latency_ms,
            degraded: resp.degraded_fallback_used,
            timestamp_ms: now_ms(),
        });

        Ok(resp)
    }

    /// Soft-deletes a table record; never resurrects and never refunds immutable usage ledger units.
    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        let start = Instant::now();
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("del-{}", deleted.id),
            action: "delete".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded: false,
            timestamp_ms: now_ms(),
        });
        Ok(deleted)
    }

    /// Builds CloudEvents 1.0 envelopes for SSE streaming of a table record's audit transitions.
    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let resp = self.get(tenant_id, id)?;
        let events = resp
            .transitions
            .iter()
            .map(|transition| {
                let data = serde_json::json!({
                    "feature_id": FEATURE_ID,
                    "sequence": transition.sequence,
                    "from_status": transition.from_status,
                    "to_status": transition.to_status,
                    "reason": transition.reason,
                    "cell_count": resp.cell_count,
                    "cache_digest": resp.cache_digest,
                    "version": resp.version,
                });
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_SHORT,
                    &resp.id,
                    tenant_id,
                    &resp.correlation_id,
                    &transition.audit_checksum,
                    resp.degraded_fallback_used,
                    data,
                )
            })
            .collect();
        Ok(events)
    }
}
