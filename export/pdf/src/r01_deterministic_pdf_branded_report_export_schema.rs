//! Strict `OWN-01` schema and validation for `R34-F24` R01 Deterministic PDF & Branded Report Export.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F24";
pub const ENTITY_TABLE: &str = "tera_rrj_document_export_jobs_f24";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/export-pdf";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r01-deterministic-pdf-branded-report-export";
pub const EVENT_TYPE: &str = "com.signet.r34.r01_deterministic_pdf_branded_report_export.v1";

pub const PDF_A2B_STANDARD: &str = "PDF/A-2b";
pub const PDF_RENDER_SLA_P95_MS: u64 = 900;
pub const MAX_SECTIONS: usize = 64;
pub const DETERMINISTIC_CREATED_AT: &str = "1970-01-01T00:00:00Z";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSection {
    pub heading: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfA2bManifest {
    pub standard: String,
    pub title: String,
    pub brand_hex: String,
    pub producer: String,
    pub created_at_utc: String,
    pub section_count: usize,
    pub canonical_html: String,
    pub ast_json: String,
    pub artifact_checksum: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportPdfRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub template_id: String,
    pub title: String,
    pub brand_hex: String,
    pub sections: Vec<ReportSection>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportPdfUpdateRequest {
    pub expected_version: u64,
    pub title: Option<String>,
    pub brand_hex: Option<String>,
    pub sections: Option<Vec<ReportSection>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportPdfResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub template_id: String,
    pub title: String,
    pub brand_hex: String,
    pub manifest: PdfA2bManifest,
    pub artifact_checksum: String,
    pub sla_p95_ms: u64,
    pub sla_met: bool,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn validate_brand_hex(brand_hex: &str) -> Result<(), KernelError> {
    let trimmed = brand_hex.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 7 || bytes[0] != b'#' || !bytes[1..].iter().all(u8::is_ascii_hexdigit) {
        return Err(KernelError::Validation(
            "brand_hex must match exact '#RRGGBB' hex format".into(),
        ));
    }
    Ok(())
}

pub fn validate_sections(sections: &[ReportSection]) -> Result<(), KernelError> {
    if sections.is_empty() {
        return Err(KernelError::Validation(
            "sections must contain at least 1 section".into(),
        ));
    }
    if sections.len() > MAX_SECTIONS {
        return Err(KernelError::Validation(format!(
            "sections count {} exceeds max {MAX_SECTIONS}",
            sections.len()
        )));
    }
    for (idx, section) in sections.iter().enumerate() {
        if section.heading.trim().is_empty() {
            return Err(KernelError::Validation(format!(
                "section[{idx}].heading must not be empty"
            )));
        }
        if section.body.trim().is_empty() {
            return Err(KernelError::Validation(format!(
                "section[{idx}].body must not be empty"
            )));
        }
    }
    Ok(())
}

pub fn validate_request(req: &ExportPdfRequest) -> Result<(), KernelError> {
    let template_id = req.template_id.trim();
    if template_id.is_empty() || template_id.len() > 128 {
        return Err(KernelError::Validation(
            "template_id must be non-empty and at most 128 chars".into(),
        ));
    }
    let title = req.title.trim();
    if title.is_empty() || title.len() > 256 {
        return Err(KernelError::Validation(
            "title must be non-empty and at most 256 chars".into(),
        ));
    }
    validate_brand_hex(&req.brand_hex)?;
    validate_sections(&req.sections)?;
    Ok(())
}
