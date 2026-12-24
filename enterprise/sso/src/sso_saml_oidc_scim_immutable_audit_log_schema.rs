//! Strict `OWN-19` schema and validation for `R34-F27` SSO (SAML/OIDC), SCIM & Immutable Audit Log.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F27";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/sso";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/sso-saml-oidc-scim-immutable-audit-log";
pub const EVENT_TYPE: &str = "com.signet.r34.sso_saml_oidc_scim_immutable_audit_log.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_enterprise_scim_sync_f27";

pub const MIN_SIGNING_SECRET_LEN: usize = 32;
pub const MAX_ASSERTION_TTL_SECS: u64 = 3_600;
const DEFAULT_ASSERTION_TTL_SECS: u64 = 900;
const MAX_SCIM_GROUP_MAPPINGS: usize = 128;
const MAX_SCIM_MEMBERS_COUNT: u64 = 1_000_000;

pub const ALLOWED_INTERNAL_ROLES: &[&str] = &[
    "ocr:read",
    "ocr:write",
    "ocr:admin",
    "audit:read",
    "billing:read",
    "admin",
    "viewer",
    "operator",
];

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct SsoAssertionClaims {
    pub tenant_id: String,
    pub issuer: String,
    pub subject: String,
    pub issued_at_epoch_secs: u64,
    pub expires_at_epoch_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoScimConfigRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub protocol: String,
    pub issuer_url: String,
    pub idp_entity_id: String,
    pub scim_group_mappings: BTreeMap<String, String>,
    pub scim_members_count: u64,
    #[serde(default)]
    pub assertion_subject: Option<String>,
    #[serde(default)]
    pub assertion_ttl_secs: Option<u64>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoScimConfigUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub issuer_url: Option<String>,
    #[serde(default)]
    pub idp_entity_id: Option<String>,
    #[serde(default)]
    pub scim_group_mappings: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub scim_members_count: Option<u64>,
    #[serde(default)]
    pub assertion_ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoScimConfigResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub protocol: String,
    pub issuer_url: String,
    pub idp_entity_id: String,
    pub scim_group_mappings: BTreeMap<String, String>,
    pub scim_members_count: u64,
    pub sso_assertion: String,
    pub assertion_ttl_secs: u64,
    pub assertion_expires_at_epoch_secs: u64,
    pub config_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn default_assertion_ttl_secs() -> u64 {
    DEFAULT_ASSERTION_TTL_SECS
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

pub fn validate_subject(subject: &str) -> Result<(), KernelError> {
    let trimmed = subject.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(KernelError::Validation(
            "subject must be 1..=256 non-whitespace printable characters".into(),
        ));
    }
    Ok(())
}

pub fn validate_idp_entity_id(entity_id: &str) -> Result<(), KernelError> {
    let trimmed = entity_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(KernelError::Validation(
            "idp_entity_id must be 1..=256 non-whitespace printable characters".into(),
        ));
    }
    Ok(())
}

pub fn validate_protocol(protocol: &str) -> Result<(), KernelError> {
    match protocol.trim() {
        "saml2" | "oidc" => Ok(()),
        other => Err(KernelError::Validation(format!(
            "unsupported SSO protocol '{other}'; expected 'saml2' or 'oidc'"
        ))),
    }
}

pub fn validate_issuer_url(url: &str) -> Result<(), KernelError> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(KernelError::Validation(
            "issuer_url must be 1..=512 non-whitespace printable characters".into(),
        ));
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(KernelError::Validation(
            "issuer_url must use https:// scheme".into(),
        ));
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(KernelError::Validation(
            "issuer_url has empty authority or disallowed userinfo".into(),
        ));
    }

    let host = extract_host(authority)?;
    let lower = host.to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower == "metadata.google.internal"
    {
        return Err(KernelError::Validation(format!(
            "issuer_url host '{host}' is blocked by SSRF policy"
        )));
    }

    if let Ok(ip4) = lower.parse::<Ipv4Addr>() {
        if is_blocked_ipv4(ip4) {
            return Err(KernelError::Validation(format!(
                "issuer_url IPv4 host '{ip4}' is blocked by SSRF policy"
            )));
        }
    } else if let Ok(ip6) = lower.parse::<Ipv6Addr>()
        && is_blocked_ipv6(ip6)
    {
        return Err(KernelError::Validation(format!(
            "issuer_url IPv6 host '{ip6}' is blocked by SSRF policy"
        )));
    }

    Ok(())
}

fn extract_host(authority: &str) -> Result<&str, KernelError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, suffix)) = after_open.split_once(']') else {
            return Err(KernelError::Validation(
                "issuer_url contains unclosed IPv6 literal".into(),
            ));
        };
        if !suffix.is_empty() {
            let Some(port_str) = suffix.strip_prefix(':') else {
                return Err(KernelError::Validation(
                    "issuer_url contains invalid IPv6 port suffix".into(),
                ));
            };
            validate_port(port_str)?;
        }
        return Ok(ipv6_host);
    }

    if let Some((host, port_str)) = authority.split_once(':') {
        validate_port(port_str)?;
        return Ok(host);
    }

    Ok(authority)
}

fn validate_port(port_str: &str) -> Result<(), KernelError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| KernelError::Validation("issuer_url contains invalid port".into()))?;
    if port == 0 {
        return Err(KernelError::Validation(
            "issuer_url port must be within 1..=65535".into(),
        ));
    }
    Ok(())
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1])
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    let seg0 = ip.segments()[0];
    // Unique local (fc00::/7) and link-local (fe80::/10)
    if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
        return true;
    }
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }
    false
}

pub fn validate_scim_group_mappings(
    mappings: &BTreeMap<String, String>,
) -> Result<(), KernelError> {
    if mappings.is_empty() || mappings.len() > MAX_SCIM_GROUP_MAPPINGS {
        return Err(KernelError::Validation(format!(
            "scim_group_mappings must contain 1..={MAX_SCIM_GROUP_MAPPINGS} entries"
        )));
    }
    for (group, role) in mappings {
        let group_trimmed = group.trim();
        if group_trimmed.is_empty()
            || group_trimmed.len() > 128
            || group_trimmed.chars().any(char::is_control)
        {
            return Err(KernelError::Validation(
                "scim_group_mappings keys must be 1..=128 printable characters".into(),
            ));
        }
        let role_trimmed = role.trim();
        if role_trimmed.is_empty() || !ALLOWED_INTERNAL_ROLES.contains(&role_trimmed) {
            return Err(KernelError::Validation(format!(
                "unknown or empty internal role '{role_trimmed}' in scim_group_mappings"
            )));
        }
    }
    Ok(())
}

pub fn validate_scim_members_count(count: u64) -> Result<(), KernelError> {
    if count > MAX_SCIM_MEMBERS_COUNT {
        return Err(KernelError::Validation(format!(
            "scim_members_count {count} exceeds max {MAX_SCIM_MEMBERS_COUNT}"
        )));
    }
    Ok(())
}

pub fn validate_assertion_ttl(ttl_secs: u64) -> Result<(), KernelError> {
    if ttl_secs == 0 || ttl_secs > MAX_ASSERTION_TTL_SECS {
        return Err(KernelError::Validation(format!(
            "assertion TTL {ttl_secs}s must be within 1..={MAX_ASSERTION_TTL_SECS} seconds"
        )));
    }
    Ok(())
}

pub fn validate_request(req: &SsoScimConfigRequest) -> Result<(), KernelError> {
    validate_protocol(&req.protocol)?;
    validate_issuer_url(&req.issuer_url)?;
    validate_idp_entity_id(&req.idp_entity_id)?;
    validate_scim_group_mappings(&req.scim_group_mappings)?;
    validate_scim_members_count(req.scim_members_count)?;
    if let Some(subject) = &req.assertion_subject {
        validate_subject(subject)?;
    }
    let ttl = req.assertion_ttl_secs.unwrap_or(DEFAULT_ASSERTION_TTL_SECS);
    validate_assertion_ttl(ttl)?;
    Ok(())
}
