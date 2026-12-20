//! Schema, validation, and canonical BLAKE3 fingerprinting for Feature `R34-F02`
//! (Table-to-Markdown/HTML/CSV Parser).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use tera_rrj_kernel::{AuditTransition, DagSpec, KernelError, Ses2ErrorEnvelope, blake3_hex};

pub const FEATURE_ID: &str = "R34-F02";
pub const EVENT_TYPE: &str = "com.signet.r34.table_to_markdown_html_csv_parser.v1";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/tables";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/table-to-markdown-html-csv-parser";
pub const ENTITY_TABLE: &str = "tera_rrj_core_f02_state_f02";
pub const SCHEMA_VERSION: &str = "v2";
pub const MAX_CELLS_HARD_LIMIT: usize = 10_000;

/// Request payload for creating a parsed table artifact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TableParseRequest {
    pub schema_version: String,
    pub document_id: String,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub output_formats: Vec<String>,
    #[serde(default)]
    pub max_cells_backpressure: Option<usize>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub simulate_pool_degraded: Option<bool>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

/// Request payload for updating an existing table artifact with optimistic locking.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TableUpdateRequest {
    pub expected_version: u64,
    pub headers: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub output_formats: Vec<String>,
}

/// Structured response for a parsed table artifact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TableParseResponse {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub idempotent_replay: bool,
    pub version: u64,
    pub status: String,
    pub markdown: Option<String>,
    pub html: Option<String>,
    pub csv: Option<String>,
    pub cell_count: usize,
    pub cache_digest: String,
    pub degraded_fallback_used: bool,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub latency_ms: u64,
    pub correlation_id: String,
    pub error_envelope: Option<Ses2ErrorEnvelope>,
}

/// Validates table headers, rows, output formats, and backpressure cell limits.
/// Returns the computed effective cell count on success.
pub fn validate_table_grid(
    headers: &[String],
    rows: &[Vec<String>],
    output_formats: &[String],
    max_cells_backpressure: Option<usize>,
) -> Result<usize, KernelError> {
    if headers.is_empty() {
        return Err(KernelError::Validation(
            "headers must contain at least one column".to_string(),
        ));
    }

    if output_formats.is_empty() {
        return Err(KernelError::Validation(
            "output_formats must contain at least one format".to_string(),
        ));
    }

    for fmt in output_formats {
        if !matches!(fmt.as_str(), "markdown" | "html" | "csv") {
            return Err(KernelError::Validation(format!(
                "unsupported output format '{fmt}'; expected one of markdown, html, csv"
            )));
        }
    }

    let limit = match max_cells_backpressure {
        Some(0) => {
            return Err(KernelError::Validation(
                "max_cells_backpressure must be at least 1".to_string(),
            ));
        }
        Some(n) if n > MAX_CELLS_HARD_LIMIT => {
            return Err(KernelError::Validation(format!(
                "max_cells_backpressure {n} exceeds hard limit {MAX_CELLS_HARD_LIMIT}"
            )));
        }
        Some(n) => n,
        None => MAX_CELLS_HARD_LIMIT,
    };

    let header_cols = headers.len();
    let mut cell_count = header_cols;
    for (row_idx, row) in rows.iter().enumerate() {
        let row_cells = row.len().max(header_cols);
        cell_count = cell_count.saturating_add(row_cells);
        if cell_count > limit {
            return Err(KernelError::Validation(format!(
                "table cell count {cell_count} at row {row_idx} exceeds backpressure limit {limit}"
            )));
        }
    }

    if cell_count > limit {
        return Err(KernelError::Validation(format!(
            "table cell count {cell_count} exceeds backpressure limit {limit}"
        )));
    }

    Ok(cell_count)
}

impl TableParseRequest {
    /// Strictly validates schema version, document_id safety, headers, backpressure limits, and output formats.
    pub fn validate(&self) -> Result<usize, KernelError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(KernelError::Validation(format!(
                "unsupported schema_version '{}'; expected '{SCHEMA_VERSION}'",
                self.schema_version
            )));
        }

        let doc_id = self.document_id.trim();
        if doc_id.is_empty()
            || doc_id.contains("..")
            || doc_id.contains('/')
            || doc_id.contains('\\')
            || doc_id.contains('\0')
            || doc_id.chars().any(char::is_control)
        {
            return Err(KernelError::Validation(
                "document_id must be non-empty and must not contain path traversal or control characters"
                    .to_string(),
            ));
        }

        validate_table_grid(
            &self.headers,
            &self.rows,
            &self.output_formats,
            self.max_cells_backpressure,
        )
    }

    /// Computes a canonical BLAKE3 hex fingerprint of the request payload for idempotency verification.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        #[derive(Serialize)]
        struct CanonicalPayload<'a> {
            schema_version: &'a str,
            document_id: &'a str,
            headers: &'a [String],
            rows: &'a [Vec<String>],
            output_formats: Vec<&'a str>,
            max_cells_backpressure: Option<usize>,
            dag: &'a Option<DagSpec>,
            simulate_pool_degraded: Option<bool>,
        }

        let normalized_formats: Vec<&str> = self
            .output_formats
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let canonical = CanonicalPayload {
            schema_version: self.schema_version.trim(),
            document_id: self.document_id.trim(),
            headers: &self.headers,
            rows: &self.rows,
            output_formats: normalized_formats,
            max_cells_backpressure: self.max_cells_backpressure,
            dag: &self.dag,
            simulate_pool_degraded: self.simulate_pool_degraded,
        };

        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        blake3_hex(&bytes)
    }
}

impl TableUpdateRequest {
    /// Strictly validates updated table headers, rows, backpressure limits, and output formats.
    pub fn validate(&self) -> Result<usize, KernelError> {
        if self.expected_version == 0 {
            return Err(KernelError::Validation(
                "expected_version must be >= 1".to_string(),
            ));
        }
        validate_table_grid(&self.headers, &self.rows, &self.output_formats, None)
    }
}
