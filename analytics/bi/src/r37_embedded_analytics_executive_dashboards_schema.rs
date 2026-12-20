//! Strict `OWN-15` schema and validation for `R34-F23` R37 Embedded Analytics & Executive Dashboards.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F23";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/bi";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r37-embedded-analytics-executive-dashboards";
pub const EVENT_TYPE: &str = "com.signet.r34.r37_embedded_analytics_executive_dashboards.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_report_schedules_f23";

pub const MIN_SIGNING_SECRET_LEN: usize = 32;
pub const MAX_EMBED_TOKEN_TTL_SECS: u64 = 900;
pub const RENDER_P95_SLA_MS: u64 = 250;
const MAX_ALLOWED_WIDGETS: usize = 64;

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct EmbedTokenClaims {
    pub tenant_id: String,
    pub dashboard_id: String,
    pub issued_at_epoch_secs: u64,
    pub expires_at_epoch_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportScheduleRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub dashboard_id: String,
    pub allowed_widgets: Vec<String>,
    pub cron_schedule: String,
    pub render_p95_ms: u64,
    pub embed_ttl_secs: u64,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportScheduleUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub allowed_widgets: Option<Vec<String>>,
    #[serde(default)]
    pub cron_schedule: Option<String>,
    #[serde(default)]
    pub render_p95_ms: Option<u64>,
    #[serde(default)]
    pub embed_ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportScheduleResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub dashboard_id: String,
    pub allowed_widgets: Vec<String>,
    pub cron_schedule: String,
    pub render_p95_ms: u64,
    pub sla_met: bool,
    pub embed_token: String,
    pub embed_ttl_secs: u64,
    pub embed_token_expires_at_epoch_secs: u64,
    pub schedule_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn validate_signing_secret(secret: &[u8]) -> Result<(), KernelError> {
    if secret.len() < MIN_SIGNING_SECRET_LEN {
        return Err(KernelError::Validation(format!(
            "signing secret length {} is below minimum required {MIN_SIGNING_SECRET_LEN} bytes",
            secret.len()
        )));
    }
    Ok(())
}

pub fn validate_identifier(field: &str, value: &str) -> Result<(), KernelError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(KernelError::Validation(format!(
            "{field} must be 1..=128 characters"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b':')
    {
        return Err(KernelError::Validation(format!(
            "{field} contains invalid characters"
        )));
    }
    Ok(())
}

pub fn validate_allowed_widgets(widgets: &[String]) -> Result<(), KernelError> {
    if widgets.is_empty() || widgets.len() > MAX_ALLOWED_WIDGETS {
        return Err(KernelError::Validation(format!(
            "allowed_widgets must contain 1..={MAX_ALLOWED_WIDGETS} entries"
        )));
    }
    let mut seen = HashSet::with_capacity(widgets.len());
    for widget in widgets {
        validate_identifier("allowed_widgets entry", widget)?;
        if !seen.insert(widget.trim()) {
            return Err(KernelError::Validation(format!(
                "duplicate widget id '{}' in allowed_widgets",
                widget.trim()
            )));
        }
    }
    Ok(())
}

pub fn validate_cron_schedule(cron: &str) -> Result<(), KernelError> {
    let trimmed = cron.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(char::is_control) {
        return Err(KernelError::Validation(
            "cron_schedule must be 1..=64 printable characters".into(),
        ));
    }
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(KernelError::Validation(
            "cron_schedule must have exactly 5 whitespace-separated fields".into(),
        ));
    }
    Ok(())
}

pub fn validate_embed_ttl(ttl_secs: u64) -> Result<(), KernelError> {
    if ttl_secs == 0 || ttl_secs > MAX_EMBED_TOKEN_TTL_SECS {
        return Err(KernelError::Validation(format!(
            "embed_ttl_secs must be within 1..={MAX_EMBED_TOKEN_TTL_SECS} seconds"
        )));
    }
    Ok(())
}

pub fn validate_request(req: &ReportScheduleRequest) -> Result<(), KernelError> {
    validate_identifier("dashboard_id", &req.dashboard_id)?;
    validate_allowed_widgets(&req.allowed_widgets)?;
    validate_cron_schedule(&req.cron_schedule)?;
    validate_embed_ttl(req.embed_ttl_secs)?;
    if req.render_p95_ms == 0 {
        return Err(KernelError::Validation(
            "render_p95_ms must be greater than 0".into(),
        ));
    }
    Ok(())
}
