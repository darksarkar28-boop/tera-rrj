//! Schema and strict validation for R34-F01 Adaptive Multi-Engine Confidence Router.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{
    AuditTransition, DagEdge, DagNode, DagSpec, KernelError, Ses2ErrorEnvelope, blake3_hex,
};

pub const FEATURE_ID: &str = "R34-F01";
pub const EVENT_TYPE: &str = "com.signet.r34.adaptive_multi_engine_confidence_router.v1";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/adaptive";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/adaptive-multi-engine-confidence-router";
pub const ENTITY_TABLE: &str = "tera_rrj_core_f01_state_f01";
pub const SCHEMA_VERSION: &str = "v2";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OcrEngineKind {
    NativePdfium,
    Tesseract,
    Surya,
    PaddleOcr,
    EasyOcr,
    MiniCpmV,
    IndraOcr,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdaptiveRouterRequest {
    pub schema_version: String,
    pub document_id: String,
    pub mime_type: String,
    pub page_count: u32,
    pub native_text_confidence: f64,
    pub native_text_sample: Option<String>,
    pub confidence_threshold: f64,
    pub preferred_engines: Vec<OcrEngineKind>,
    pub dag: Option<DagSpec>,
    pub simulate_pool_degraded: Option<bool>,
    pub correlation_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdaptiveRouterUpdateRequest {
    pub expected_version: u64,
    pub confidence_threshold: f64,
    pub preferred_engines: Vec<OcrEngineKind>,
    pub native_text_sample: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AdaptiveRouterResponse {
    pub schema_version: String,
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub idempotent_replay: bool,
    pub version: u64,
    pub status: String,
    pub selected_engine: OcrEngineKind,
    pub confidence_score: f64,
    pub degraded_fallback_used: bool,
    pub compiled_plan_hash: String,
    pub execution_order: Vec<String>,
    pub extracted_text: String,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub latency_ms: u64,
    pub correlation_id: String,
    pub error_envelope: Option<Ses2ErrorEnvelope>,
}

impl AdaptiveRouterRequest {
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(KernelError::Validation(format!(
                "unsupported schema_version '{}', expected '{SCHEMA_VERSION}'",
                self.schema_version
            )));
        }
        let doc = self.document_id.trim();
        if doc.is_empty()
            || doc.len() > 160
            || doc.contains("..")
            || doc.contains('/')
            || doc.contains('\\')
        {
            return Err(KernelError::Validation("invalid document_id".into()));
        }
        if !matches!(
            self.mime_type.as_str(),
            "application/pdf" | "image/png" | "image/jpeg" | "image/tiff"
        ) {
            return Err(KernelError::Validation(format!(
                "unsupported mime_type '{}'",
                self.mime_type
            )));
        }
        if self.page_count == 0 || self.page_count > 10_000 {
            return Err(KernelError::Validation(
                "page_count must be between 1 and 10000".into(),
            ));
        }
        if !self.native_text_confidence.is_finite()
            || !(0.0..=1.0).contains(&self.native_text_confidence)
        {
            return Err(KernelError::Validation(
                "native_text_confidence must be finite in [0.0, 1.0]".into(),
            ));
        }
        if !self.confidence_threshold.is_finite()
            || !(0.0..=1.0).contains(&self.confidence_threshold)
        {
            return Err(KernelError::Validation(
                "confidence_threshold must be finite in [0.0, 1.0]".into(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn canonical_fingerprint(&self) -> String {
        let norm_conf = if self.native_text_confidence == 0.0 {
            0.0_f64.to_bits()
        } else {
            self.native_text_confidence.to_bits()
        };
        let norm_thr = if self.confidence_threshold == 0.0 {
            0.0_f64.to_bits()
        } else {
            self.confidence_threshold.to_bits()
        };
        let payload = serde_json::json!({
            "schema_version": self.schema_version,
            "document_id": self.document_id,
            "mime_type": self.mime_type,
            "page_count": self.page_count,
            "native_text_confidence_bits": norm_conf,
            "confidence_threshold_bits": norm_thr,
            "native_text_sample": self.native_text_sample,
            "preferred_engines": self.preferred_engines,
            "dag": self.dag,
            "simulate_pool_degraded": self.simulate_pool_degraded.unwrap_or(false),
        });
        blake3_hex(payload.to_string().as_bytes())
    }
}

#[must_use]
pub fn default_adaptive_dag() -> DagSpec {
    DagSpec {
        nodes: vec![
            DagNode {
                id: "n1_native".into(),
                stage: "extract_native_text".into(),
            },
            DagNode {
                id: "n2_score".into(),
                stage: "score_confidence".into(),
            },
            DagNode {
                id: "n3_route".into(),
                stage: "select_engine".into(),
            },
            DagNode {
                id: "n4_tesseract".into(),
                stage: "run_tesseract".into(),
            },
            DagNode {
                id: "n5_neural".into(),
                stage: "run_neural_pool".into(),
            },
            DagNode {
                id: "n6_merge".into(),
                stage: "merge_and_verify".into(),
            },
            DagNode {
                id: "n7_checkpoint".into(),
                stage: "emit_checkpoint".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "n1_native".into(),
                to: "n2_score".into(),
            },
            DagEdge {
                from: "n2_score".into(),
                to: "n3_route".into(),
            },
            DagEdge {
                from: "n3_route".into(),
                to: "n4_tesseract".into(),
            },
            DagEdge {
                from: "n4_tesseract".into(),
                to: "n5_neural".into(),
            },
            DagEdge {
                from: "n5_neural".into(),
                to: "n6_merge".into(),
            },
            DagEdge {
                from: "n6_merge".into(),
                to: "n7_checkpoint".into(),
            },
        ],
    }
}
