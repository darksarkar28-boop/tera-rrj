//! Schema and validation for `R34-F33` Full i18n, RTL & Regional Compliance Pack.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F33";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/i18n";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/full-i18n-rtl-regional-compliance-pack";
pub const EVENT_TYPE: &str = "com.signet.r34.full_i18n_rtl_regional_compliance_pack.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_i18n_override_bundles_f33";

pub const ALLOWED_COMPLIANCE_PACKS: &[&str] =
    &["EU-GDPR", "IN-DPDP", "US-CCPA", "JP-APPI", "SA-PDPL"];
pub const MAX_ICU_MESSAGES: usize = 256;
pub const MAX_GZIPPED_BYTES: u32 = 65_536;
pub const SLA_MAX_GZIPPED_BYTES: u32 = 15_360;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct I18nPackRequest {
    pub id: Option<String>,
    pub locale: String,
    pub compliance_pack: String,
    pub messages: BTreeMap<String, String>,
    pub gzipped_bytes: u32,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct I18nPackUpdateRequest {
    pub expected_version: u64,
    pub compliance_pack: Option<String>,
    pub messages: Option<BTreeMap<String, String>>,
    pub gzipped_bytes: Option<u32>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct I18nPackResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub locale: String,
    pub text_direction: String,
    pub compliance_pack: String,
    pub messages: BTreeMap<String, String>,
    pub message_count: usize,
    pub gzipped_bytes: u32,
    pub sla_met: bool,
    pub bundle_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Validates that `compliance_pack` is one of the supported regional compliance packs.
pub fn validate_compliance_pack(pack: &str) -> Result<(), KernelError> {
    if ALLOWED_COMPLIANCE_PACKS.contains(&pack) {
        return Ok(());
    }
    Err(KernelError::Validation(format!(
        "unsupported compliance_pack '{pack}'; expected one of: {}",
        ALLOWED_COMPLIANCE_PACKS.join(", ")
    )))
}

/// Validates that `gzipped_bytes` is within the hard bound `1..=65536`.
pub fn validate_gzipped_bytes(gzipped_bytes: u32) -> Result<(), KernelError> {
    if !(1..=MAX_GZIPPED_BYTES).contains(&gzipped_bytes) {
        return Err(KernelError::Validation(format!(
            "gzipped_bytes must be within 1..={MAX_GZIPPED_BYTES}, got {gzipped_bytes}"
        )));
    }
    Ok(())
}

/// Validates ICU message map size, non-empty keys, balanced `{}` braces, and absence of `<script` tags.
pub fn validate_icu_messages(messages: &BTreeMap<String, String>) -> Result<(), KernelError> {
    if messages.is_empty() || messages.len() > MAX_ICU_MESSAGES {
        return Err(KernelError::Validation(format!(
            "messages must contain between 1 and {MAX_ICU_MESSAGES} entries, got {}",
            messages.len()
        )));
    }
    for (key, value) in messages {
        if key.trim().is_empty() {
            return Err(KernelError::Validation(
                "ICU message key must not be empty".into(),
            ));
        }
        if key.to_ascii_lowercase().contains("<script")
            || value.to_ascii_lowercase().contains("<script")
        {
            return Err(KernelError::Validation(format!(
                "XSS <script> tag rejected in ICU message '{key}'"
            )));
        }
        let mut depth: i32 = 0;
        for ch in value.chars() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth < 0 {
                        return Err(KernelError::Validation(format!(
                            "unbalanced closing '}}' in ICU message '{key}'"
                        )));
                    }
                }
                _ => {}
            }
        }
        if depth != 0 {
            return Err(KernelError::Validation(format!(
                "unbalanced opening '{{' in ICU message '{key}'"
            )));
        }
    }
    Ok(())
}

/// Validates the full create request for `R34-F33`.
pub fn validate_request(req: &I18nPackRequest) -> Result<(), KernelError> {
    if req.locale.trim().is_empty() || req.locale.len() > 35 {
        return Err(KernelError::Validation(
            "locale must be between 1 and 35 characters".into(),
        ));
    }
    validate_compliance_pack(&req.compliance_pack)?;
    validate_gzipped_bytes(req.gzipped_bytes)?;
    validate_icu_messages(&req.messages)?;
    Ok(())
}
