//! Schema and validation for `R34-F30` R34 Neural OCR & R43 Attachment Ingestion.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F30";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/ingest-ocr";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r34-neural-ocr-r43-attachment-ingestion";
pub const EVENT_TYPE: &str = "com.signet.r34.r34_neural_ocr_r43_attachment_ingestion.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_ocr_extraction_jobs_f30";

pub const MAX_ATTACHMENT_BYTES: u64 = 50 * 1024 * 1024;
pub const PAGE_SLA_P95_MS: u64 = 1_200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NeuralOcrEngine {
    Tesseract,
    Surya,
    PaddleOcr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestOcrRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub attachment_name: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub page_count: u32,
    pub baseline_confidence: f64,
    #[serde(default)]
    pub contains_complex_script: bool,
    #[serde(default = "default_page_latency_ms")]
    pub page_latency_ms: u64,
    pub content_preview: String,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
}

fn default_page_latency_ms() -> u64 {
    480
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestOcrUpdateRequest {
    pub expected_version: u64,
    pub baseline_confidence: Option<f64>,
    pub contains_complex_script: Option<bool>,
    pub page_latency_ms: Option<u64>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestOcrResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub attachment_name: String,
    pub mime_type: String,
    pub size_bytes: u64,
    pub page_count: u32,
    pub baseline_confidence: f64,
    pub contains_complex_script: bool,
    pub selected_engine: NeuralOcrEngine,
    pub page_latency_ms: u64,
    pub sla_met: bool,
    pub content_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn validate_request(req: &IngestOcrRequest) -> Result<(), KernelError> {
    let name = req.attachment_name.trim();
    if name.is_empty()
        || name.len() > 256
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
    {
        return Err(KernelError::Validation(
            "attachment_name must be a safe basename without path traversal".into(),
        ));
    }
    const ALLOWED_MIMES: &[&str] = &[
        "application/pdf",
        "image/png",
        "image/jpeg",
        "image/tiff",
        "image/webp",
    ];
    if !ALLOWED_MIMES.contains(&req.mime_type.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported attachment mime_type '{}'",
            req.mime_type
        )));
    }
    if req.size_bytes == 0 || req.size_bytes > MAX_ATTACHMENT_BYTES {
        return Err(KernelError::Validation(
            "size_bytes must be between 1 and 52428800 bytes".into(),
        ));
    }
    if req.page_count == 0 || req.page_count > 2_000 {
        return Err(KernelError::Validation(
            "page_count must be between 1 and 2000".into(),
        ));
    }
    if !req.baseline_confidence.is_finite()
        || req.baseline_confidence < 0.0
        || req.baseline_confidence > 1.0
    {
        return Err(KernelError::Validation(
            "baseline_confidence must be within 0.0..=1.0".into(),
        ));
    }
    if req.content_preview.trim().is_empty() {
        return Err(KernelError::Validation(
            "content_preview must be non-empty".into(),
        ));
    }
    Ok(())
}
