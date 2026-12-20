//! Schema and strict validation for R34-F12 Typed MCP Server & Tool-Schema Contract.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tera_rrj_kernel::{AuditTransition, CompiledDag, DagEdge, DagNode, DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F12";
pub const ENTITY_TABLE: &str = "tera_rrj_mcp_tool_invocations_f12";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/mcp";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/typed-mcp-server-tool-schema-contract";
pub const EVENT_TYPE: &str = "com.signet.r34.typed_mcp_server_tool_schema_contract.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";

pub const ALLOWED_TOOLS: &[&str] = &[
    "ocr.extract",
    "table.parse",
    "pii.redact",
    "pdf.searchable",
    "search.hybrid",
];

pub const VALID_APPROVAL_STATES: &[&str] =
    &["pending_approval", "approved", "rejected", "auto_approved"];

pub const ALLOWED_CAPABILITY_SCOPES: &[&str] = &[
    "mcp:invoke",
    "mcp:read",
    "ocr:read",
    "ocr:write",
    "table:parse",
    "pii:redact",
    "pdf:write",
    "search:read",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpRequest {
    pub id: Option<String>,
    pub tool_name: String,
    pub tool_version: String,
    pub required_params: Vec<String>,
    pub params: BTreeMap<String, serde_json::Value>,
    pub requires_hitl_approval: bool,
    pub approval_state: Option<String>,
    pub capability_scopes: Vec<String>,
    pub dag: Option<DagSpec>,
    pub correlation_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpUpdateRequest {
    pub expected_version: u64,
    pub approval_state: Option<String>,
    pub status_note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct McpResponse {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub tool_name: String,
    pub tool_version: String,
    pub approval_state: String,
    pub params_validated: bool,
    pub params_blake3: String,
    pub capability_scopes: Vec<String>,
    pub degraded_fallback: bool,
    pub execution_plan: CompiledDag,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Validates that an approval state belongs to the allowed HITL state set.
pub fn validate_approval_state(state: &str) -> Result<(), KernelError> {
    if !VALID_APPROVAL_STATES.contains(&state) {
        return Err(KernelError::Validation(format!(
            "invalid approval_state '{state}'"
        )));
    }
    Ok(())
}

/// Computes lowercase hex BLAKE3 digest of raw bytes.
#[must_use]
pub fn blake3_hex_digest(bytes: &[u8]) -> String {
    let hash = blake3::hash(bytes);
    hex::encode(hash.as_bytes())
}

impl McpRequest {
    pub fn validate(&self) -> Result<(), KernelError> {
        if let Some(ref raw_id) = self.id {
            let id = raw_id.trim();
            if id.is_empty()
                || id.len() > 128
                || id.contains("..")
                || id.contains('/')
                || id.contains('\\')
                || id.chars().any(char::is_control)
            {
                return Err(KernelError::Validation("invalid invocation id".into()));
            }
        }

        if !ALLOWED_TOOLS.contains(&self.tool_name.as_str()) {
            return Err(KernelError::Validation(format!(
                "tool_name '{}' is not in the MCP allowlist",
                self.tool_name
            )));
        }

        let version = self.tool_version.trim();
        if version.is_empty() || version.len() > 32 || version.chars().any(char::is_control) {
            return Err(KernelError::Validation("invalid tool_version".into()));
        }

        for required in &self.required_params {
            let key = required.trim();
            if key.is_empty() {
                return Err(KernelError::Validation(
                    "required_params must not contain empty keys".into(),
                ));
            }
            match self.params.get(key) {
                Some(val) if !val.is_null() => {}
                Some(_) => {
                    return Err(KernelError::Validation(format!(
                        "required parameter '{key}' must be non-null"
                    )));
                }
                None => {
                    return Err(KernelError::Validation(format!(
                        "missing required parameter '{key}'"
                    )));
                }
            }
        }

        if let Some(ref state) = self.approval_state {
            validate_approval_state(state)?;
        }

        for scope in &self.capability_scopes {
            let trimmed = scope.trim();
            if trimmed.is_empty()
                || trimmed.contains('*')
                || trimmed.starts_with("root:")
                || trimmed.starts_with("admin:")
                || trimmed.starts_with("system:")
                || trimmed.starts_with("super:")
                || !ALLOWED_CAPABILITY_SCOPES.contains(&trimmed)
            {
                return Err(KernelError::Validation(format!(
                    "disallowed or unknown capability scope '{scope}'"
                )));
            }
        }

        if let Some(ref corr) = self.correlation_id {
            let c = corr.trim();
            if c.is_empty() || c.len() > 128 || c.chars().any(char::is_control) {
                return Err(KernelError::Validation("invalid correlation_id".into()));
            }
        }

        Ok(())
    }

    pub fn params_blake3(&self) -> Result<String, KernelError> {
        let serialized = serde_json::to_vec(&self.params)?;
        Ok(blake3_hex_digest(&serialized))
    }

    pub fn canonical_fingerprint(&self) -> Result<String, KernelError> {
        let payload = serde_json::json!({
            "schema_version": SCHEMA_VERSION_V2,
            "id": self.id,
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "required_params": self.required_params,
            "params": self.params,
            "requires_hitl_approval": self.requires_hitl_approval,
            "approval_state": self.approval_state,
            "capability_scopes": self.capability_scopes,
            "dag": self.dag,
        });
        let serialized = serde_json::to_vec(&payload)?;
        Ok(blake3_hex_digest(&serialized))
    }
}

#[must_use]
pub fn default_mcp_dag() -> DagSpec {
    DagSpec {
        nodes: vec![
            DagNode {
                id: "n1_schema".into(),
                stage: "validate_tool_schema".into(),
            },
            DagNode {
                id: "n2_scope".into(),
                stage: "verify_capability_scopes".into(),
            },
            DagNode {
                id: "n3_hitl".into(),
                stage: "evaluate_hitl_gate".into(),
            },
            DagNode {
                id: "n4_dispatch".into(),
                stage: "dispatch_typed_tool".into(),
            },
            DagNode {
                id: "n5_audit".into(),
                stage: "emit_cloudevent_audit".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "n1_schema".into(),
                to: "n2_scope".into(),
            },
            DagEdge {
                from: "n2_scope".into(),
                to: "n3_hitl".into(),
            },
            DagEdge {
                from: "n3_hitl".into(),
                to: "n4_dispatch".into(),
            },
            DagEdge {
                from: "n4_dispatch".into(),
                to: "n5_audit".into(),
            },
        ],
    }
}
