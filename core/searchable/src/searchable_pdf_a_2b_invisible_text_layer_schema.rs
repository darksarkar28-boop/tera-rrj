//! Schema, constants, and strict fail-closed validation for Feature `R34-F05`
//! (Searchable PDF/A-2b Invisible Text Layer).

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{AuditTransition, DagSpec, KernelError, Ses2ErrorEnvelope};

pub const FEATURE_ID: &str = "R34-F05";
pub const EVENT_TYPE: &str = "com.signet.r34.searchable_pdf_a_2b_invisible_text_layer.v1";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/searchable";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/searchable-pdf-a-2b-invisible-text-layer";
pub const ENTITY_TABLE: &str = "tera_rrj_core_f05_state_f05";
pub const PDFA_CONFORMANCE: &str = "PDF/A-2b";
pub const SCHEMA_VERSION_V2: &str = "v2";
pub const MAX_SPANS_PER_DOCUMENT: usize = 10_000;
pub const MAX_FONT_SIZE_PT: f64 = 512.0;

fn default_schema_version() -> String {
    SCHEMA_VERSION_V2.to_string()
}

/// Positioned text span rendered into the PDF invisible text layer (`3 Tr`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InvisibleTextSpan {
    pub page: u32,
    pub x: f64,
    pub y: f64,
    pub font_size: f64,
    pub text: String,
}

/// Request payload for creating a searchable PDF/A-2b invisible text layer job.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchablePdfRequest {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub document_id: String,
    pub title: String,
    pub spans: Vec<InvisibleTextSpan>,
    pub embed_srgb_icc: bool,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub simulate_pool_degraded: Option<bool>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

/// Request payload for updating an existing searchable PDF/A-2b record with optimistic locking.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchablePdfUpdateRequest {
    pub expected_version: u64,
    pub title: String,
    pub spans: Vec<InvisibleTextSpan>,
    pub embed_srgb_icc: bool,
}

/// Response payload returned by `SearchablePdfService` and persisted in WAL state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SearchablePdfResponse {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub idempotent_replay: bool,
    pub version: u64,
    pub status: String,
    pub pdfa_conformance: String,
    pub pdf_text_operator_stream: String,
    pub xmp_metadata_xml: String,
    pub content_sha256: String,
    pub integrity_hmac_sha256: String,
    pub signature_verified: bool,
    pub degraded_fallback_used: bool,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub latency_ms: u64,
    pub correlation_id: String,
    pub error_envelope: Option<Ses2ErrorEnvelope>,
}

impl SearchablePdfRequest {
    /// Strict fail-closed validation for PDF/A-2b invisible text layer creation.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_version != SCHEMA_VERSION_V2 {
            return Err(KernelError::Validation(format!(
                "unsupported schema_version '{}'; expected '{SCHEMA_VERSION_V2}'",
                self.schema_version
            )));
        }
        validate_document_id(&self.document_id)?;
        validate_title(&self.title)?;
        validate_pdfa_icc_boundary(self.embed_srgb_icc)?;
        validate_spans(&self.spans)?;
        if let Some(cid) = &self.correlation_id {
            let trimmed = cid.trim();
            if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
                return Err(KernelError::Validation(
                    "correlation_id must be 1..=128 non-control characters".into(),
                ));
            }
        }
        Ok(())
    }
}

impl SearchablePdfUpdateRequest {
    /// Strict fail-closed validation for PDF/A-2b invisible text layer updates.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.expected_version == 0 {
            return Err(KernelError::Validation(
                "expected_version must be >= 1".into(),
            ));
        }
        validate_title(&self.title)?;
        validate_pdfa_icc_boundary(self.embed_srgb_icc)?;
        validate_spans(&self.spans)?;
        Ok(())
    }
}

fn validate_document_id(document_id: &str) -> Result<(), KernelError> {
    if document_id.is_empty() || document_id.len() > 128 {
        return Err(KernelError::Validation(
            "document_id must be 1..=128 characters".into(),
        ));
    }
    if document_id.contains("..") {
        return Err(KernelError::Validation(
            "document_id must not contain path traversal segments".into(),
        ));
    }
    if !document_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(KernelError::Validation(
            "document_id must contain only ASCII alphanumerics, '-', '_', or '.'".into(),
        ));
    }
    Ok(())
}

fn validate_title(title: &str) -> Result<(), KernelError> {
    let trimmed = title.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(KernelError::Validation(
            "title must be 1..=256 non-whitespace characters".into(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(KernelError::Validation(
            "title must not contain control characters".into(),
        ));
    }
    Ok(())
}

fn validate_pdfa_icc_boundary(embed_srgb_icc: bool) -> Result<(), KernelError> {
    if !embed_srgb_icc {
        return Err(KernelError::Validation(
            "PDF/A-2b fail-closed boundary: embed_srgb_icc must be true to satisfy ISO 19005-2 OutputIntent"
                .into(),
        ));
    }
    Ok(())
}

fn validate_spans(spans: &[InvisibleTextSpan]) -> Result<(), KernelError> {
    if spans.is_empty() {
        return Err(KernelError::Validation(
            "spans must contain at least one invisible text span".into(),
        ));
    }
    if spans.len() > MAX_SPANS_PER_DOCUMENT {
        return Err(KernelError::Validation(format!(
            "span count {} exceeds maximum {MAX_SPANS_PER_DOCUMENT}",
            spans.len()
        )));
    }
    for (idx, span) in spans.iter().enumerate() {
        if span.page == 0 {
            return Err(KernelError::Validation(format!(
                "span[{idx}].page must be >= 1"
            )));
        }
        if !span.x.is_finite() || !span.y.is_finite() {
            return Err(KernelError::Validation(format!(
                "span[{idx}] coordinates (x, y) must be finite numbers"
            )));
        }
        if !span.font_size.is_finite() || span.font_size <= 0.0 || span.font_size > MAX_FONT_SIZE_PT
        {
            return Err(KernelError::Validation(format!(
                "span[{idx}].font_size must be finite and in (0, {MAX_FONT_SIZE_PT}]"
            )));
        }
        if span.text.trim().is_empty() {
            return Err(KernelError::Validation(format!(
                "span[{idx}].text must not be empty"
            )));
        }
        if span.text.contains('\0') {
            return Err(KernelError::Validation(format!(
                "span[{idx}].text must not contain NUL bytes"
            )));
        }
    }
    Ok(())
}
