//! Schema and strict validation for R34-F07 Automated PII Detection & Redaction Coords.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{AuditTransition, DagEdge, DagNode, DagSpec, KernelError, blake3_hex};

pub const FEATURE_ID: &str = "R34-F07";
pub const ENTITY_TABLE: &str = "tera_rrj_core_f07_state_f07";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/pii-redaction";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/automated-pii-detection-redaction-coords";
pub const EVENT_TYPE: &str = "com.signet.r34.automated_pii_detection_redaction_coords.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";
pub const MAX_TOKENS: usize = 2000;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TextTokenBox {
    pub token: String,
    pub page: u32,
    pub x0: f32,
    pub y0: f32,
    pub x1: f32,
    pub y1: f32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RedactionCoord {
    pub entity_type: String,
    pub masked_preview: String,
    pub token_blake3: String,
    pub page: u32,
    pub x0: f32,
    pub y0: f32,
    pub x1: f32,
    pub y1: f32,
    pub confidence: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PiiRedactionRequest {
    pub id: Option<String>,
    pub document_id: String,
    pub policy: Option<String>,
    pub tokens: Vec<TextTokenBox>,
    pub dag: Option<DagSpec>,
    pub correlation_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PiiRedactionUpdateRequest {
    pub expected_version: u64,
    pub policy: Option<String>,
    pub status_note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PiiRedactionResponse {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub policy: String,
    pub findings_count: usize,
    pub redactions: Vec<RedactionCoord>,
    pub degraded_fallback: bool,
    pub execution_plan: Vec<String>,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Validates that a redaction policy is one of `strict`, `standard`, or `audit_only`.
pub fn validate_policy(policy: &str) -> Result<(), KernelError> {
    if matches!(policy, "strict" | "standard" | "audit_only") {
        Ok(())
    } else {
        Err(KernelError::Validation(format!(
            "unsupported policy '{policy}'; expected strict, standard, or audit_only"
        )))
    }
}

fn norm_f32_bits(value: f32) -> u32 {
    if value == 0.0 {
        0.0_f32.to_bits()
    } else {
        value.to_bits()
    }
}

impl TextTokenBox {
    pub fn validate(&self, index: usize) -> Result<(), KernelError> {
        let coords = [self.x0, self.y0, self.x1, self.y1];
        if coords.iter().any(|v| !v.is_finite() || *v < 0.0) {
            return Err(KernelError::Validation(format!(
                "token[{index}] bounding box must have finite non-negative coordinates"
            )));
        }
        if self.x0 > self.x1 || self.y0 > self.y1 {
            return Err(KernelError::Validation(format!(
                "token[{index}] bounding box requires x0 <= x1 and y0 <= y1"
            )));
        }
        Ok(())
    }
}

impl PiiRedactionRequest {
    #[must_use]
    pub fn resolved_policy(&self) -> &str {
        self.policy.as_deref().unwrap_or("standard")
    }

    pub fn validate(&self) -> Result<(), KernelError> {
        if let Some(ref raw_id) = self.id {
            let trimmed = raw_id.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || trimmed.contains("..")
                || trimmed.contains('/')
                || trimmed.contains('\\')
                || trimmed.chars().any(char::is_control)
            {
                return Err(KernelError::Validation("invalid request id".into()));
            }
        }

        let doc = self.document_id.trim();
        if doc.is_empty()
            || doc.len() > 160
            || doc.contains("..")
            || doc.contains('/')
            || doc.contains('\\')
            || doc.chars().any(char::is_control)
        {
            return Err(KernelError::Validation("invalid document_id".into()));
        }

        validate_policy(self.resolved_policy())?;

        if self.tokens.is_empty() {
            return Err(KernelError::Validation(
                "tokens must contain at least 1 TextTokenBox".into(),
            ));
        }
        if self.tokens.len() > MAX_TOKENS {
            return Err(KernelError::Validation(format!(
                "tokens count {} exceeds max {}",
                self.tokens.len(),
                MAX_TOKENS
            )));
        }

        for (idx, token_box) in self.tokens.iter().enumerate() {
            token_box.validate(idx)?;
        }

        Ok(())
    }

    #[must_use]
    pub fn canonical_fingerprint(&self) -> String {
        let canonical_tokens: Vec<serde_json::Value> = self
            .tokens
            .iter()
            .map(|t| {
                serde_json::json!({
                    "token": t.token,
                    "page": t.page,
                    "x0_bits": norm_f32_bits(t.x0),
                    "y0_bits": norm_f32_bits(t.y0),
                    "x1_bits": norm_f32_bits(t.x1),
                    "y1_bits": norm_f32_bits(t.y1),
                })
            })
            .collect();

        let payload = serde_json::json!({
            "schema_version": SCHEMA_VERSION_V2,
            "id": self.id,
            "document_id": self.document_id,
            "policy": self.resolved_policy(),
            "tokens": canonical_tokens,
            "dag": self.dag,
        });
        blake3_hex(payload.to_string().as_bytes())
    }
}

impl PiiRedactionUpdateRequest {
    pub fn validate(&self) -> Result<(), KernelError> {
        if let Some(ref policy) = self.policy {
            validate_policy(policy)?;
        }
        if let Some(ref note) = self.status_note
            && (note.len() > 512 || note.chars().any(char::is_control))
        {
            return Err(KernelError::Validation(
                "status_note must be <= 512 chars without control characters".into(),
            ));
        }
        Ok(())
    }
}

#[must_use]
pub fn default_pii_redaction_dag() -> DagSpec {
    DagSpec {
        nodes: vec![
            DagNode {
                id: "n1_normalize".into(),
                stage: "normalize_token_boxes".into(),
            },
            DagNode {
                id: "n2_scan_pii".into(),
                stage: "scan_pii_patterns".into(),
            },
            DagNode {
                id: "n3_mask_hash".into(),
                stage: "mask_and_blake3_hash".into(),
            },
            DagNode {
                id: "n4_coords".into(),
                stage: "assemble_redaction_coords".into(),
            },
            DagNode {
                id: "n5_audit".into(),
                stage: "seal_audit_chain".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "n1_normalize".into(),
                to: "n2_scan_pii".into(),
            },
            DagEdge {
                from: "n2_scan_pii".into(),
                to: "n3_mask_hash".into(),
            },
            DagEdge {
                from: "n3_mask_hash".into(),
                to: "n4_coords".into(),
            },
            DagEdge {
                from: "n4_coords".into(),
                to: "n5_audit".into(),
            },
        ],
    }
}
