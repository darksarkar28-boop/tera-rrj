//! Schema and capability-manifest validation for `R34-F32` Sandboxed Plugin & Marketplace Hook Runtime.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F32";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/plugins";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/sandboxed-plugin-marketplace-hook-runtime";
pub const EVENT_TYPE: &str = "com.signet.r34.sandboxed_plugin_marketplace_hook_runtime.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_installed_extensions_f32";

pub const ALLOWED_HOOK_POINTS: &[&str] = &["pre_ocr", "post_ocr", "post_export", "on_webhook"];
pub const ALLOWED_CAPABILITIES: &[&str] =
    &["ocr:read", "table:transform", "export:hook", "webhook:emit"];
pub const MAX_MEMORY_LIMIT_MB: u32 = 128;
pub const MAX_TIMEOUT_MS: u32 = 5_000;
pub const COLD_START_SLA_MS: u32 = 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifestRequest {
    pub id: Option<String>,
    pub plugin_id: String,
    pub hook_point: String,
    pub wasm_sha256: String,
    pub capabilities: Vec<String>,
    pub memory_limit_mb: u32,
    pub timeout_ms: u32,
    #[serde(default = "default_cold_start_ms")]
    pub cold_start_ms: u32,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
}

fn default_cold_start_ms() -> u32 {
    8
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifestUpdateRequest {
    pub expected_version: u64,
    pub hook_point: Option<String>,
    pub wasm_sha256: Option<String>,
    pub capabilities: Option<Vec<String>>,
    pub memory_limit_mb: Option<u32>,
    pub timeout_ms: Option<u32>,
    pub cold_start_ms: Option<u32>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifestResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub plugin_id: String,
    pub hook_point: String,
    pub wasm_sha256: String,
    pub capabilities: Vec<String>,
    pub memory_limit_mb: u32,
    pub timeout_ms: u32,
    pub cold_start_ms: u32,
    pub cold_start_sla_met: bool,
    pub sandboxed: bool,
    pub manifest_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn validate_plugin_id(plugin_id: &str) -> Result<(), KernelError> {
    let len = plugin_id.len();
    if len == 0 || len > 128 {
        return Err(KernelError::Validation(
            "plugin_id must be between 1 and 128 characters".into(),
        ));
    }
    let valid_chars = plugin_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
    if !valid_chars || plugin_id.contains("..") {
        return Err(KernelError::Validation(
            "plugin_id contains unsafe characters".into(),
        ));
    }
    Ok(())
}

pub fn validate_hook_point(hook_point: &str) -> Result<(), KernelError> {
    if !ALLOWED_HOOK_POINTS.contains(&hook_point) {
        return Err(KernelError::Validation(format!(
            "hook_point '{hook_point}' is not allowed; expected one of {ALLOWED_HOOK_POINTS:?}"
        )));
    }
    Ok(())
}

pub fn validate_wasm_sha256(wasm_sha256: &str) -> Result<(), KernelError> {
    let is_valid = wasm_sha256.len() == 64
        && wasm_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !is_valid {
        return Err(KernelError::Validation(
            "wasm_sha256 must be exactly 64 lowercase hexadecimal characters".into(),
        ));
    }
    Ok(())
}

pub fn validate_capabilities(capabilities: &[String]) -> Result<(), KernelError> {
    if capabilities.is_empty() {
        return Err(KernelError::Validation(
            "capabilities must be non-empty".into(),
        ));
    }
    for cap in capabilities {
        if cap.contains('*') || cap == "fs:root" || cap == "exec:shell" {
            return Err(KernelError::Validation(format!(
                "privileged or wildcard capability '{cap}' is rejected"
            )));
        }
        if !ALLOWED_CAPABILITIES.contains(&cap.as_str()) {
            return Err(KernelError::Validation(format!(
                "capability '{cap}' is not in allowlist {ALLOWED_CAPABILITIES:?}"
            )));
        }
    }
    Ok(())
}

pub fn validate_resource_limits(memory_limit_mb: u32, timeout_ms: u32) -> Result<(), KernelError> {
    if !(1..=MAX_MEMORY_LIMIT_MB).contains(&memory_limit_mb) {
        return Err(KernelError::Validation(format!(
            "memory_limit_mb must be within 1..={MAX_MEMORY_LIMIT_MB}"
        )));
    }
    if !(1..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(KernelError::Validation(format!(
            "timeout_ms must be within 1..={MAX_TIMEOUT_MS}"
        )));
    }
    Ok(())
}

pub fn validate_request(req: &PluginManifestRequest) -> Result<(), KernelError> {
    validate_plugin_id(&req.plugin_id)?;
    validate_hook_point(&req.hook_point)?;
    validate_wasm_sha256(&req.wasm_sha256)?;
    validate_capabilities(&req.capabilities)?;
    validate_resource_limits(req.memory_limit_mb, req.timeout_ms)?;
    Ok(())
}
