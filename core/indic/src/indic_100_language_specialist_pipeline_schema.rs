//! Schema definitions, validation, and canonical BLAKE3 fingerprinting for
//! Feature `R34-F03` (Indic & 100-Language Specialist Pipeline).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tera_rrj_kernel::{
    AuditTransition, DagSpec, KernelError, Ses2ErrorEnvelope, blake3_hex, compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F03";
pub const EVENT_TYPE: &str = "com.signet.r34.indic_100_language_specialist_pipeline.v1";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/indic";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/indic-100-language-specialist-pipeline";
pub const ENTITY_TABLE: &str = "tera_rrj_core_f03_state_f03";

const MAX_DOCUMENT_ID_LEN: usize = 128;
const MAX_CORRELATION_ID_LEN: usize = 128;
const MAX_SOURCE_TEXT_BYTES: usize = 512 * 1024;
const MAX_LANGUAGE_HINTS: usize = 32;
const MAX_LANGUAGE_HINT_LEN: usize = 32;
const MAX_DELTAS: usize = 2048;
const MAX_REPLICA_ID_LEN: usize = 128;
const MAX_SEGMENT_ID_LEN: usize = 128;
const MAX_DELTA_TEXT_BYTES: usize = 64 * 1024;

/// A conflict-free Last-Write-Wins (LWW) Lamport delta operation targeting a document segment.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IndicDeltaOp {
    pub replica_id: String,
    pub lamport_ts: u64,
    pub segment_id: String,
    pub text: String,
}

impl IndicDeltaOp {
    pub fn validate(&self) -> Result<(), KernelError> {
        validate_identifier("replica_id", &self.replica_id, MAX_REPLICA_ID_LEN)?;
        validate_identifier("segment_id", &self.segment_id, MAX_SEGMENT_ID_LEN)?;
        if self.lamport_ts == 0 {
            return Err(KernelError::Validation(
                "delta lamport_ts must be greater than 0".to_string(),
            ));
        }
        if self.text.len() > MAX_DELTA_TEXT_BYTES {
            return Err(KernelError::Validation(format!(
                "delta text for segment '{}' exceeds max {} bytes",
                self.segment_id, MAX_DELTA_TEXT_BYTES
            )));
        }
        Ok(())
    }
}

/// Request payload for creating an Indic & 100-Language specialist pipeline job.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IndicPipelineRequest {
    pub schema_version: String,
    pub document_id: String,
    pub source_text: String,
    #[serde(default)]
    pub language_hints: Vec<String>,
    #[serde(default)]
    pub deltas: Vec<IndicDeltaOp>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub simulate_pool_degraded: Option<bool>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

impl IndicPipelineRequest {
    /// Strictly validates all request fields, language hints, deltas, and optional DAG.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.schema_version != "v2" {
            return Err(KernelError::Validation(format!(
                "unsupported schema_version '{}'; expected 'v2'",
                self.schema_version
            )));
        }
        validate_identifier("document_id", &self.document_id, MAX_DOCUMENT_ID_LEN)?;
        if self.source_text.trim().is_empty() && self.deltas.is_empty() {
            return Err(KernelError::Validation(
                "source_text cannot be empty when deltas are empty".to_string(),
            ));
        }
        if self.source_text.len() > MAX_SOURCE_TEXT_BYTES {
            return Err(KernelError::Validation(format!(
                "source_text exceeds max {MAX_SOURCE_TEXT_BYTES} bytes"
            )));
        }
        validate_language_hints(&self.language_hints)?;
        validate_deltas(&self.deltas)?;

        if let Some(ref corr) = self.correlation_id {
            validate_identifier("correlation_id", corr, MAX_CORRELATION_ID_LEN)?;
        }
        if let Some(ref dag_spec) = self.dag {
            compile_bounded_dag(dag_spec)?;
        }
        Ok(())
    }

    /// Computes a deterministic canonical BLAKE3 fingerprint of the semantic request payload.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut sorted_hints: Vec<String> = self
            .language_hints
            .iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        sorted_hints.sort();
        sorted_hints.dedup();

        let mut canonical_deltas: Vec<(&str, u64, &str, &str)> = self
            .deltas
            .iter()
            .map(|d| {
                (
                    d.segment_id.as_str(),
                    d.lamport_ts,
                    d.replica_id.as_str(),
                    d.text.as_str(),
                )
            })
            .collect();
        canonical_deltas.sort();

        let dag_canonical = self.dag.as_ref().map(|spec| {
            let mut nodes: Vec<(&str, &str)> = spec
                .nodes
                .iter()
                .map(|n| (n.id.as_str(), n.stage.as_str()))
                .collect();
            nodes.sort();
            let mut edges: Vec<(&str, &str)> = spec
                .edges
                .iter()
                .map(|e| (e.from.as_str(), e.to.as_str()))
                .collect();
            edges.sort();
            (nodes, edges)
        });

        let payload = serde_json::json!({
            "feature_id": FEATURE_ID,
            "schema_version": self.schema_version,
            "document_id": self.document_id.trim(),
            "source_text": self.source_text,
            "language_hints": sorted_hints,
            "deltas": canonical_deltas,
            "dag": dag_canonical,
            "simulate_pool_degraded": self.simulate_pool_degraded.unwrap_or(false),
        });
        let raw = serde_json::to_vec(&payload).unwrap_or_default();
        blake3_hex(&raw)
    }
}

/// Request payload for updating an existing pipeline entity with optimistic locking.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IndicUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub deltas: Vec<IndicDeltaOp>,
    #[serde(default)]
    pub language_hints: Vec<String>,
}

impl IndicUpdateRequest {
    /// Strictly validates update fields.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.expected_version == 0 {
            return Err(KernelError::Validation(
                "expected_version must be greater than 0".to_string(),
            ));
        }
        if self.deltas.is_empty() && self.language_hints.is_empty() {
            return Err(KernelError::Validation(
                "update must include at least one delta or language_hint".to_string(),
            ));
        }
        validate_language_hints(&self.language_hints)?;
        validate_deltas(&self.deltas)?;
        Ok(())
    }
}

/// Canonical response returned by all `R34-F03` pipeline operations.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IndicPipelineResponse {
    pub id: String,
    pub tenant_id: String,
    pub idempotency_key: String,
    pub idempotent_replay: bool,
    pub version: u64,
    pub status: String,
    pub detected_scripts: Vec<String>,
    pub primary_language: String,
    pub recommended_engine: String,
    pub reconciled_segments: BTreeMap<String, String>,
    pub lamport_clock: u64,
    pub snapshot_checksum: String,
    pub degraded_fallback_used: bool,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub latency_ms: u64,
    pub correlation_id: String,
    pub error_envelope: Option<Ses2ErrorEnvelope>,
}

fn validate_identifier(field: &str, value: &str, max_len: usize) -> Result<(), KernelError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(KernelError::Validation(format!("{field} cannot be empty")));
    }
    if trimmed.len() > max_len {
        return Err(KernelError::Validation(format!(
            "{field} exceeds max length {max_len}"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(KernelError::Validation(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(())
}

fn validate_language_hints(hints: &[String]) -> Result<(), KernelError> {
    if hints.len() > MAX_LANGUAGE_HINTS {
        return Err(KernelError::Validation(format!(
            "language_hints count {} exceeds max {MAX_LANGUAGE_HINTS}",
            hints.len()
        )));
    }
    for hint in hints {
        let trimmed = hint.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_LANGUAGE_HINT_LEN {
            return Err(KernelError::Validation(format!(
                "invalid language hint '{hint}'"
            )));
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(KernelError::Validation(format!(
                "language hint '{hint}' contains invalid characters"
            )));
        }
    }
    Ok(())
}

fn validate_deltas(deltas: &[IndicDeltaOp]) -> Result<(), KernelError> {
    if deltas.len() > MAX_DELTAS {
        return Err(KernelError::Validation(format!(
            "deltas count {} exceeds max {MAX_DELTAS}",
            deltas.len()
        )));
    }
    for delta in deltas {
        delta.validate()?;
    }
    Ok(())
}
