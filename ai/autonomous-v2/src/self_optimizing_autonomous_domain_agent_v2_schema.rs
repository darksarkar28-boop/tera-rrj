//! Schema and validation for `R34-F35` Self-Optimizing Autonomous Domain Agent v2.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F35";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/autonomous-v2";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/self-optimizing-autonomous-domain-agent-v2";
pub const EVENT_TYPE: &str = "com.signet.r34.self_optimizing_autonomous_domain_agent_v2.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_autonomous_agent_runs_f35";

pub const MAX_AGENT_STEPS: u8 = 16;
pub const STEP_SLA_MS: u64 = 1_200;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutonomousAgentRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub objective: String,
    pub domain: String,
    pub max_steps: u8,
    pub token_budget: u32,
    pub baseline_reward: f64,
    pub observed_reward: f64,
    #[serde(default = "default_step_latency_ms")]
    pub step_latency_ms: u64,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
}

fn default_step_latency_ms() -> u64 {
    420
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutonomousAgentUpdateRequest {
    pub expected_version: u64,
    pub max_steps: Option<u8>,
    pub observed_reward: Option<f64>,
    pub step_latency_ms: Option<u64>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutonomousAgentResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub objective: String,
    pub domain: String,
    pub max_steps: u8,
    pub effective_steps: u8,
    pub token_budget: u32,
    pub baseline_reward: f64,
    pub observed_reward: f64,
    pub reward_delta: f64,
    pub self_improved: bool,
    pub step_latency_ms: u64,
    pub sla_met: bool,
    pub allowed_tools: Vec<String>,
    pub trajectory_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn validate_request(req: &AutonomousAgentRequest) -> Result<(), KernelError> {
    if req.objective.trim().is_empty() || req.objective.len() > 512 {
        return Err(KernelError::Validation(
            "objective must be 1..=512 characters".into(),
        ));
    }
    if req.domain.trim().is_empty() || req.domain.len() > 64 {
        return Err(KernelError::Validation(
            "domain must be 1..=64 characters".into(),
        ));
    }
    if req.max_steps == 0 || req.max_steps > MAX_AGENT_STEPS {
        return Err(KernelError::Validation(format!(
            "max_steps must be within 1..={MAX_AGENT_STEPS}"
        )));
    }
    if req.token_budget == 0 || req.token_budget > 500_000 {
        return Err(KernelError::Validation(
            "token_budget must be within 1..=500000".into(),
        ));
    }
    if !req.baseline_reward.is_finite()
        || !req.observed_reward.is_finite()
        || !(0.0..=1.0).contains(&req.baseline_reward)
        || !(0.0..=1.0).contains(&req.observed_reward)
    {
        return Err(KernelError::Validation(
            "rewards must be finite values within 0.0..=1.0".into(),
        ));
    }
    for tool in &req.allowed_tools {
        if tool == "*" || tool.contains("shell") || tool.contains("root") {
            return Err(KernelError::Validation(format!(
                "privileged or wildcard tool '{tool}' is forbidden"
            )));
        }
    }
    Ok(())
}
