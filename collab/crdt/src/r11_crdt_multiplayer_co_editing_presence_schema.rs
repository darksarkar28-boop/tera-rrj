//! Strict schema and validation for `R34-F22` R11 CRDT Multiplayer Co-Editing & Presence.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F22";
pub const ENTITY_TABLE: &str = "tera_rrj_collab_crdt_snapshots_f22";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/crdt";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r11-crdt-multiplayer-co-editing-presence";
pub const EVENT_TYPE: &str = "com.signet.r34.r11_crdt_multiplayer_co_editing_presence.v1";

pub const MAX_CONCURRENT_EDITORS: usize = 250;
pub const PRESENCE_SLA_MIN_EDITORS: usize = 25;
pub const PRESENCE_SLA_P95_MS: u32 = 40;
pub const MAX_CONTENT_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresenceCursor {
    pub actor_id: String,
    pub block_id: String,
    pub offset: usize,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrdtSnapshotRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub doc_id: String,
    pub state_vector: BTreeMap<String, u64>,
    pub content: String,
    #[serde(default)]
    pub presence_cursors: Vec<PresenceCursor>,
    #[serde(default = "default_propagation_p95_ms")]
    pub propagation_p95_ms: u32,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_propagation_p95_ms() -> u32 {
    12
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrdtSnapshotUpdateRequest {
    pub expected_version: u64,
    pub state_vector_delta: BTreeMap<String, u64>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub presence_cursors: Option<Vec<PresenceCursor>>,
    #[serde(default)]
    pub propagation_p95_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrdtSnapshotResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub doc_id: String,
    pub state_vector: BTreeMap<String, u64>,
    pub content: String,
    pub snapshot_digest_blake3: String,
    pub presence_cursors: Vec<PresenceCursor>,
    pub active_editor_count: usize,
    pub propagation_p95_ms: u32,
    pub presence_sla_met: bool,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn validate_identifier(value: &str, field_name: &str, max_len: usize) -> Result<(), KernelError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(KernelError::Validation(format!(
            "{field_name} must be non-empty and at most {max_len} chars"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(KernelError::Validation(format!(
            "{field_name} must not contain control characters"
        )));
    }
    Ok(())
}

pub fn validate_state_vector(state_vector: &BTreeMap<String, u64>) -> Result<(), KernelError> {
    if state_vector.len() > MAX_CONCURRENT_EDITORS {
        return Err(KernelError::Validation(format!(
            "state_vector client count {} exceeds max {MAX_CONCURRENT_EDITORS}",
            state_vector.len()
        )));
    }
    for client_id in state_vector.keys() {
        validate_identifier(client_id, "state_vector client_id", 96)?;
    }
    Ok(())
}

pub fn validate_presence_cursors(cursors: &[PresenceCursor]) -> Result<(), KernelError> {
    if cursors.len() > MAX_CONCURRENT_EDITORS {
        return Err(KernelError::Validation(format!(
            "presence_cursors count {} exceeds max {MAX_CONCURRENT_EDITORS}",
            cursors.len()
        )));
    }
    let mut seen_actors = HashSet::with_capacity(cursors.len());
    for cursor in cursors {
        validate_identifier(&cursor.actor_id, "presence actor_id", 96)?;
        validate_identifier(&cursor.block_id, "presence block_id", 128)?;
        if !seen_actors.insert(cursor.actor_id.trim()) {
            return Err(KernelError::Validation(format!(
                "duplicate presence cursor for actor_id '{}'",
                cursor.actor_id
            )));
        }
    }
    Ok(())
}

pub fn validate_request(req: &CrdtSnapshotRequest) -> Result<(), KernelError> {
    validate_identifier(&req.doc_id, "doc_id", 128)?;
    validate_state_vector(&req.state_vector)?;
    if req.content.len() > MAX_CONTENT_BYTES {
        return Err(KernelError::Validation(format!(
            "content size {} exceeds max {MAX_CONTENT_BYTES} bytes",
            req.content.len()
        )));
    }
    validate_presence_cursors(&req.presence_cursors)?;
    Ok(())
}

pub fn validate_update_request(req: &CrdtSnapshotUpdateRequest) -> Result<(), KernelError> {
    validate_state_vector(&req.state_vector_delta)?;
    if let Some(content) = &req.content
        && content.len() > MAX_CONTENT_BYTES
    {
        return Err(KernelError::Validation(format!(
            "content size {} exceeds max {MAX_CONTENT_BYTES} bytes",
            content.len()
        )));
    }
    if let Some(cursors) = &req.presence_cursors {
        validate_presence_cursors(cursors)?;
    }
    Ok(())
}
