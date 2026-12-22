//! Schema and strict validation for R34-F10 R38 Unified AI Router & DLP Guardrails.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{
    AuditTransition, CompiledDag, DagEdge, DagNode, DagSpec, KernelError, blake3_hex,
};

pub const FEATURE_ID: &str = "R34-F10";
pub const ENTITY_TABLE: &str = "tera_rrj_ai_routing_traces_f10";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/ai-router";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r38-unified-ai-router-dlp-guardrails";
pub const EVENT_TYPE: &str = "com.signet.r34.r38_unified_ai_router_dlp_guardrails.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AiRouteRequest {
    pub id: Option<String>,
    pub prompt_summary: String,
    pub prompt_length_tokens: u32,
    pub max_cost_microusd: u64,
    pub max_latency_ms: u32,
    pub min_quality_score: f32,
    pub dlp_mode: String,
    pub candidate_models: Vec<String>,
    pub dag: Option<DagSpec>,
    pub correlation_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AiRouteUpdateRequest {
    pub expected_version: u64,
    pub dlp_mode: Option<String>,
    pub max_cost_microusd: Option<u64>,
    pub status_note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ParetoCandidate {
    pub model_id: String,
    pub est_cost_microusd: u64,
    pub est_latency_ms: u32,
    pub quality_score: f32,
    pub dominated: bool,
}

/// Original routing limits, persisted so a later update cannot bypass them.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RouteConstraints {
    pub max_cost_microusd: u64,
    pub max_latency_ms: u32,
    pub min_quality_score: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AiRouteResponse {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub selected_model: String,
    pub est_cost_microusd: u64,
    pub est_latency_ms: u32,
    pub quality_score: f32,
    pub dlp_mode: String,
    pub dlp_blocked_patterns: Vec<String>,
    pub prompt_blake3: String,
    pub pareto_frontier: Vec<ParetoCandidate>,
    #[serde(default)]
    pub route_constraints: Option<RouteConstraints>,
    pub degraded_fallback: bool,
    pub execution_plan: CompiledDag,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl AiRouteRequest {
    pub fn validate(&self) -> Result<(), KernelError> {
        if let Some(ref custom_id) = self.id {
            let trimmed = custom_id.trim();
            if trimmed.is_empty()
                || trimmed.len() > 160
                || trimmed.contains("..")
                || trimmed.contains('/')
                || trimmed.contains('\\')
                || trimmed.chars().any(char::is_control)
            {
                return Err(KernelError::Validation("invalid request id".into()));
            }
        }
        if self.prompt_summary.trim().is_empty() {
            return Err(KernelError::Validation(
                "prompt_summary must not be empty".into(),
            ));
        }
        validate_dlp_mode(&self.dlp_mode)?;
        if !self.min_quality_score.is_finite() || !(0.0..=1.0).contains(&self.min_quality_score) {
            return Err(KernelError::Validation(
                "min_quality_score must be finite in [0.0, 1.0]".into(),
            ));
        }
        if self.max_latency_ms == 0 {
            return Err(KernelError::Validation(
                "max_latency_ms must be greater than 0".into(),
            ));
        }
        Ok(())
    }

    #[must_use]
    pub fn canonical_fingerprint(&self) -> String {
        let norm_quality = if self.min_quality_score == 0.0 {
            0.0_f32.to_bits()
        } else {
            self.min_quality_score.to_bits()
        };
        let payload = serde_json::json!({
            "schema_version": SCHEMA_VERSION_V2,
            "routing_policy_revision": 2,
            "id": self.id,
            "prompt_summary": self.prompt_summary,
            "prompt_length_tokens": self.prompt_length_tokens,
            "max_cost_microusd": self.max_cost_microusd,
            "max_latency_ms": self.max_latency_ms,
            "min_quality_score_bits": norm_quality,
            "dlp_mode": self.dlp_mode,
            "candidate_models": self.candidate_models,
            "dag": self.dag,
        });
        blake3_hex(payload.to_string().as_bytes())
    }
}

impl AiRouteUpdateRequest {
    pub fn validate(&self) -> Result<(), KernelError> {
        if let Some(ref mode) = self.dlp_mode {
            validate_dlp_mode(mode)?;
        }
        Ok(())
    }
}

pub fn validate_dlp_mode(mode: &str) -> Result<(), KernelError> {
    if !matches!(mode, "block" | "redact" | "audit") {
        return Err(KernelError::Validation(format!(
            "unsupported dlp_mode '{mode}', expected one of: block, redact, audit"
        )));
    }
    Ok(())
}

#[must_use]
pub fn default_ai_router_dag() -> DagSpec {
    DagSpec {
        nodes: vec![
            DagNode {
                id: "n1_dlp_scan".into(),
                stage: "scan_dlp_guardrails".into(),
            },
            DagNode {
                id: "n2_catalog_filter".into(),
                stage: "filter_model_catalog".into(),
            },
            DagNode {
                id: "n3_pareto_rank".into(),
                stage: "compute_pareto_frontier".into(),
            },
            DagNode {
                id: "n4_route_select".into(),
                stage: "select_optimal_model".into(),
            },
            DagNode {
                id: "n5_audit_commit".into(),
                stage: "commit_wal_and_audit".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "n1_dlp_scan".into(),
                to: "n2_catalog_filter".into(),
            },
            DagEdge {
                from: "n2_catalog_filter".into(),
                to: "n3_pareto_rank".into(),
            },
            DagEdge {
                from: "n3_pareto_rank".into(),
                to: "n4_route_select".into(),
            },
            DagEdge {
                from: "n4_route_select".into(),
                to: "n5_audit_commit".into(),
            },
        ],
    }
}
