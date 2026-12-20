//! Schema and validation for `R34-F34` Offline-First Responsive PWA & Push Alerts.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F34";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/pwa";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/offline-first-responsive-pwa-push-alerts";
pub const EVENT_TYPE: &str = "com.signet.r34.offline_first_responsive_pwa_push_alerts.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_mobile_sync_cursors_f34";

pub const MAX_PENDING_MUTATIONS: u32 = 10_000;
pub const LIGHTHOUSE_PWA_SLA_MIN: u8 = 95;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobilePwaRequest {
    pub id: Option<String>,
    pub device_id: String,
    pub storage_engine: String,
    pub sync_cursor: u64,
    pub pending_mutations: u32,
    #[serde(default)]
    pub push_endpoint: Option<String>,
    pub lighthouse_pwa_score: u8,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobilePwaUpdateRequest {
    pub expected_version: u64,
    pub storage_engine: Option<String>,
    pub sync_cursor: Option<u64>,
    pub pending_mutations: Option<u32>,
    #[serde(default)]
    pub push_endpoint: Option<Option<String>>,
    pub lighthouse_pwa_score: Option<u8>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MobilePwaResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub device_id: String,
    pub storage_engine: String,
    pub sync_cursor: u64,
    pub pending_mutations: u32,
    pub push_endpoint: Option<String>,
    pub push_enabled: bool,
    pub lighthouse_pwa_score: u8,
    pub sla_met: bool,
    pub sync_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn validate_device_id(device_id: &str) -> Result<(), KernelError> {
    if device_id.is_empty() || device_id.len() > 128 {
        return Err(KernelError::Validation(
            "device_id must be between 1 and 128 characters".into(),
        ));
    }
    let all_safe = device_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if !all_safe {
        return Err(KernelError::Validation(
            "device_id may only contain ASCII alphanumeric characters, '-', '_', '.', or ':'"
                .into(),
        ));
    }
    Ok(())
}

pub fn validate_storage_engine(storage_engine: &str) -> Result<(), KernelError> {
    if storage_engine != "indexeddb" && storage_engine != "opfs" {
        return Err(KernelError::Validation(
            "storage_engine must be either 'indexeddb' or 'opfs'".into(),
        ));
    }
    Ok(())
}

pub fn validate_push_endpoint(endpoint: &str) -> Result<(), KernelError> {
    if endpoint.is_empty() || endpoint.len() > 2048 || endpoint.chars().any(char::is_whitespace) {
        return Err(KernelError::Validation(
            "push_endpoint must be a non-empty HTTPS URL without whitespace".into(),
        ));
    }
    if endpoint.chars().any(char::is_control) {
        return Err(KernelError::Validation(
            "push_endpoint must not contain control characters".into(),
        ));
    }
    let Some(rest) = endpoint.strip_prefix("https://") else {
        return Err(KernelError::Validation(
            "push_endpoint must use the 'https://' scheme".into(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(KernelError::Validation(
            "push_endpoint must include a valid host".into(),
        ));
    }
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let host_lower = host.to_ascii_lowercase();
    if host_lower.is_empty()
        || host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower == "127.0.0.1"
        || host_lower.starts_with("169.254.")
        || host_lower == "::1"
    {
        return Err(KernelError::Validation(format!(
            "push_endpoint host '{host}' is blocked by SSRF policy"
        )));
    }
    Ok(())
}

pub fn validate_request(req: &MobilePwaRequest) -> Result<(), KernelError> {
    validate_device_id(&req.device_id)?;
    validate_storage_engine(&req.storage_engine)?;
    if req.pending_mutations > MAX_PENDING_MUTATIONS {
        return Err(KernelError::Validation(format!(
            "pending_mutations must be within 0..={MAX_PENDING_MUTATIONS}"
        )));
    }
    if req.lighthouse_pwa_score > 100 {
        return Err(KernelError::Validation(
            "lighthouse_pwa_score must be within 0..=100".into(),
        ));
    }
    if let Some(endpoint) = &req.push_endpoint {
        validate_push_endpoint(endpoint)?;
    }
    Ok(())
}
