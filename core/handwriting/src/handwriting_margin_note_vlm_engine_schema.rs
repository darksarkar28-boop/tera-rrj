//! Schema definitions and strict validation for Feature R34-F04
//! (Handwriting & Margin-Note VLM Engine).

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{AuditTransition, DagSpec, KernelError, Ses2ErrorEnvelope};

pub const FEATURE_ID: &str = "R34-F04";
pub const EVENT_TYPE: &str = "com.signet.r34.handwriting_margin_note_vlm_engine.v1";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/handwriting";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/handwriting-margin-note-vlm-engine";
pub const ENTITY_TABLE: &str = "tera_rrj_core_f04_state_f04";

pub const SCHEMA_VERSION_V2: &str = "v2";
pub const MAX_REGIONS: usize = 256;
pub const ENGINE_VLM_PRIMARY: &str = "minicpm_v_vlm";
pub const ENGINE_HEURISTIC_FALLBACK: &str = "heuristic_stroke_offline";
pub const CLASSIFICATION_MARGIN_NOTE: &str = "margin_note";
pub const CLASSIFICATION_INLINE_HANDWRITING: &str = "inline_handwriting";

fn default_schema_version() -> String {
    SCHEMA_VERSION_V2.to_string()
}

fn default_confidence_threshold() -> f64 {
    0.70
}

/// Normalized bounding box in `[0.0, 1.0]` page coordinates.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BoundingBox {
    pub page: u32,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

impl BoundingBox {
    /// Validates finite normalized coordinates in `[0.0, 1.0]` with positive width and height.
    pub fn validate(&self) -> Result<(), KernelError> {
        if !self.x.is_finite() || !self.y.is_finite() || !self.w.is_finite() || !self.h.is_finite()
        {
            return Err(KernelError::Validation(
                "bounding box coordinates must be finite numbers".into(),
            ));
        }
        if !(0.0..=1.0).contains(&self.x) || !(0.0..=1.0).contains(&self.y) {
            return Err(KernelError::Validation(format!(
                "bounding box origin ({}, {}) must be within [0.0, 1.0]",
                self.x, self.y
            )));
        }
        if self.w <= 0.0 || self.h <= 0.0 || self.w > 1.0 || self.h > 1.0 {
            return Err(KernelError::Validation(format!(
                "bounding box dimensions ({}, {}) must be in (0.0, 1.0]",
                self.w, self.h
            )));
        }
        if self.x + self.w > 1.0 + 1e-6 || self.y + self.h > 1.0 + 1e-6 {
            return Err(KernelError::Validation(
                "bounding box extends beyond normalized [0.0, 1.0] page bounds".into(),
            ));
        }
        Ok(())
    }
}

/// Input ink region extracted from a page for handwriting or margin-note recognition.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InkRegionInput {
    pub region_id: String,
    pub bbox: BoundingBox,
    pub raw_text_hint: String,
    pub stroke_density: f64,
    pub is_margin_note: bool,
}

impl InkRegionInput {
    /// Validates region metadata, bounding box, and stroke density.
    pub fn validate(&self) -> Result<(), KernelError> {
        let rid = self.region_id.trim();
        if rid.is_empty() || rid.chars().any(char::is_control) {
            return Err(KernelError::Validation(
                "region_id must be non-empty and free of control characters".into(),
            ));
        }
        self.bbox.validate()?;
        if !self.stroke_density.is_finite() || self.stroke_density < 0.0 {
            return Err(KernelError::Validation(format!(
                "stroke_density for region '{rid}' must be finite and non-negative"
            )));
        }
        Ok(())
    }
}

/// Recognized text span grounded to a normalized source bounding box with a BLAKE3 digest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GroundedSpan {
    pub region_id: String,
    pub bbox: BoundingBox,
    pub extracted_text: String,
    pub calibrated_confidence: f64,
    pub classification: String,
    pub span_digest: String,
}

/// Request payload to run the handwriting and margin-note VLM engine.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HandwritingRequest {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub document_id: String,
    pub regions: Vec<InkRegionInput>,
    #[serde(default = "default_confidence_threshold")]
    pub confidence_threshold: f64,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub simulate_pool_degraded: Option<bool>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

impl HandwritingRequest {
    /// Validates schema version, document identifier, regions, and confidence threshold.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_version != SCHEMA_VERSION_V2 {
            return Err(KernelError::Validation(format!(
                "unsupported schema_version '{}'; expected '{SCHEMA_VERSION_V2}'",
                self.schema_version
            )));
        }
        let doc_id = self.document_id.trim();
        if doc_id.is_empty() || doc_id.chars().any(char::is_control) {
            return Err(KernelError::Validation(
                "document_id must be non-empty and free of control characters".into(),
            ));
        }
        validate_regions_and_threshold(&self.regions, self.confidence_threshold)
    }
}

/// Request payload to update an existing handwriting recognition record with optimistic locking.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HandwritingUpdateRequest {
    pub expected_version: u64,
    pub regions: Vec<InkRegionInput>,
    pub confidence_threshold: f64,
}

impl HandwritingUpdateRequest {
    /// Validates optimistic version, regions, and confidence threshold.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.expected_version == 0 {
            return Err(KernelError::Validation(
                "expected_version must be >= 1".into(),
            ));
        }
        validate_regions_and_threshold(&self.regions, self.confidence_threshold)
    }
}

fn validate_regions_and_threshold(
    regions: &[InkRegionInput],
    confidence_threshold: f64,
) -> Result<(), KernelError> {
    if regions.is_empty() {
        return Err(KernelError::Validation(
            "regions must contain at least 1 ink region".into(),
        ));
    }
    if regions.len() > MAX_REGIONS {
        return Err(KernelError::Validation(format!(
            "regions count {} exceeds maximum {MAX_REGIONS}",
            regions.len()
        )));
    }
    if !confidence_threshold.is_finite() || !(0.0..=1.0).contains(&confidence_threshold) {
        return Err(KernelError::Validation(
            "confidence_threshold must be a finite value in [0.0, 1.0]".into(),
        ));
    }
    for region in regions {
        region.validate()?;
    }
    Ok(())
}

/// Structured response returned by the handwriting and margin-note VLM engine.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HandwritingResponse {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub idempotent_replay: bool,
    pub version: u64,
    pub status: String,
    pub engine_used: String,
    pub spans: Vec<GroundedSpan>,
    pub mean_confidence: f64,
    pub schema_compliant: bool,
    pub degraded_fallback_used: bool,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub latency_ms: u64,
    pub correlation_id: String,
    pub error_envelope: Option<Ses2ErrorEnvelope>,
}
