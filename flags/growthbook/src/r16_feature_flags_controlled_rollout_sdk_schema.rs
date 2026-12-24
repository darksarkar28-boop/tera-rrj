//! Schema and validation for `R34-F25` R16 Feature Flags & Controlled Rollout SDK.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F25";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/flags";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r16-feature-flags-controlled-rollout-sdk";
pub const EVENT_TYPE: &str = "com.signet.r34.r16_feature_flags_controlled_rollout_sdk.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_experiment_assignments_f25";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureFlagRequest {
    pub id: Option<String>,
    pub flag_key: String,
    pub subject_id: String,
    pub rollout_bps: u16,
    #[serde(default)]
    pub kill_switch: bool,
    #[serde(default)]
    pub allowlist: Vec<String>,
    pub salt: String,
    #[serde(default = "default_eval_latency_us")]
    pub eval_latency_us: u64,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
}

fn default_eval_latency_us() -> u64 {
    250
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureFlagUpdateRequest {
    pub expected_version: u64,
    pub rollout_bps: Option<u16>,
    pub kill_switch: Option<bool>,
    pub allowlist: Option<Vec<String>>,
    pub eval_latency_us: Option<u64>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureFlagResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub flag_key: String,
    pub subject_id: String,
    pub rollout_bps: u16,
    pub kill_switch: bool,
    pub allowlist: Vec<String>,
    pub salt: String,
    pub bucket_bps: u16,
    pub variant: String,
    pub enabled: bool,
    pub eval_latency_us: u64,
    pub sla_met: bool,
    pub assignment_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn validate_request(req: &FeatureFlagRequest) -> Result<(), KernelError> {
    if req.flag_key.trim().is_empty() || req.flag_key.len() > 128 {
        return Err(KernelError::Validation(
            "flag_key must be between 1 and 128 characters".into(),
        ));
    }
    if req.subject_id.trim().is_empty() || req.subject_id.len() > 128 {
        return Err(KernelError::Validation(
            "subject_id must be between 1 and 128 characters".into(),
        ));
    }
    if req.salt.trim().is_empty() || req.salt.len() > 128 {
        return Err(KernelError::Validation(
            "salt must be between 1 and 128 characters".into(),
        ));
    }
    if req.rollout_bps > 10_000 {
        return Err(KernelError::Validation(
            "rollout_bps must be within 0..=10000 basis points".into(),
        ));
    }
    if req.allowlist.len() > 500 {
        return Err(KernelError::Validation(
            "allowlist cannot exceed 500 subjects".into(),
        ));
    }
    Ok(())
}
