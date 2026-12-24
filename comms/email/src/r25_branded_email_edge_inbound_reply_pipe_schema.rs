//! Schema and validation for `R34-F26` R25 Branded Email Edge & Inbound Reply Pipe.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F26";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/email";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r25-branded-email-edge-inbound-reply-pipe";
pub const EVENT_TYPE: &str = "com.signet.r34.r25_branded_email_edge_inbound_reply_pipe.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_comms_delivery_log_f26";
pub const DELIVERY_SLA_MS: u64 = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommsEmailRequest {
    pub id: Option<String>,
    pub sender_domain: String,
    pub from_address: String,
    pub recipient_address: String,
    pub subject: String,
    #[serde(default)]
    pub body_text: String,
    pub dkim_selector: String,
    pub mta_sts_mode: String,
    pub direction: String,
    #[serde(default)]
    pub in_reply_to_thread_id: Option<String>,
    #[serde(default = "default_delivery_latency_ms")]
    pub delivery_latency_ms: u64,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
}

fn default_delivery_latency_ms() -> u64 {
    120
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommsEmailUpdateRequest {
    pub expected_version: u64,
    pub subject: Option<String>,
    pub body_text: Option<String>,
    pub mta_sts_mode: Option<String>,
    pub delivery_latency_ms: Option<u64>,
    #[serde(default)]
    pub in_reply_to_thread_id: Option<String>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommsEmailResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub sender_domain: String,
    pub from_address: String,
    pub recipient_address: String,
    pub subject: String,
    pub body_text: String,
    pub dkim_selector: String,
    pub dkim_digest_blake3: String,
    pub mta_sts_mode: String,
    pub mta_sts_enforced: bool,
    pub direction: String,
    pub in_reply_to_thread_id: Option<String>,
    pub delivery_latency_ms: u64,
    pub sla_met: bool,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn has_crlf_or_nul(value: &str) -> bool {
    value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn is_valid_lowercase_dns_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || has_crlf_or_nul(domain) {
        return false;
    }
    if domain.chars().any(char::is_whitespace) || !domain.contains('.') {
        return false;
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
    }
    true
}

fn parse_email_domain<'a>(address: &'a str, field_name: &str) -> Result<&'a str, KernelError> {
    if address.is_empty()
        || address.len() > 254
        || has_crlf_or_nul(address)
        || address.chars().any(char::is_whitespace)
    {
        return Err(KernelError::Validation(format!(
            "{field_name} must be a valid email address without whitespace or CRLF characters"
        )));
    }
    let mut parts = address.split('@');
    let local = parts.next().unwrap_or_default();
    let domain = parts.next().unwrap_or_default();
    if local.is_empty() || domain.is_empty() || parts.next().is_some() {
        return Err(KernelError::Validation(format!(
            "{field_name} must contain exactly one '@' separating local part and domain"
        )));
    }
    if local.len() > 64 || !is_valid_lowercase_dns_domain(domain) {
        return Err(KernelError::Validation(format!(
            "{field_name} contains an invalid local part or DNS domain"
        )));
    }
    Ok(domain)
}

pub(crate) fn validate_subject(subject: &str) -> Result<(), KernelError> {
    if subject.is_empty() || subject.len() > 256 || subject.trim().is_empty() {
        return Err(KernelError::Validation(
            "subject must be between 1 and 256 non-blank characters".into(),
        ));
    }
    if has_crlf_or_nul(subject) {
        return Err(KernelError::Validation(
            "subject must not contain CR, LF, or NUL header-injection characters".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_mta_sts_mode(mode: &str) -> Result<(), KernelError> {
    if mode != "enforce" && mode != "testing" {
        return Err(KernelError::Validation(
            "mta_sts_mode must be either 'enforce' or 'testing'".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_direction(direction: &str) -> Result<(), KernelError> {
    if direction != "outbound" && direction != "inbound_reply" {
        return Err(KernelError::Validation(
            "direction must be either 'outbound' or 'inbound_reply'".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_selector(selector: &str) -> Result<(), KernelError> {
    if selector.is_empty()
        || selector.len() > 63
        || has_crlf_or_nul(selector)
        || selector.starts_with('-')
        || selector.ends_with('-')
        || !selector
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(KernelError::Validation(
            "dkim_selector must be 1..=63 lowercase DNS-label characters".into(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_thread_id(thread_id: &str) -> Result<(), KernelError> {
    if thread_id.trim().is_empty() || thread_id.len() > 128 || has_crlf_or_nul(thread_id) {
        return Err(KernelError::Validation(
            "in_reply_to_thread_id must be 1..=128 characters without CR/LF/NUL".into(),
        ));
    }
    Ok(())
}

pub fn validate_request(req: &CommsEmailRequest) -> Result<(), KernelError> {
    if !is_valid_lowercase_dns_domain(&req.sender_domain) {
        return Err(KernelError::Validation(
            "sender_domain must be a strict lowercase DNS domain without whitespace or CRLF".into(),
        ));
    }
    let from_domain = parse_email_domain(&req.from_address, "from_address")?;
    if from_domain != req.sender_domain {
        return Err(KernelError::Validation(format!(
            "from_address domain '{from_domain}' does not match sender_domain '{}'",
            req.sender_domain
        )));
    }
    let _recipient_domain = parse_email_domain(&req.recipient_address, "recipient_address")?;
    validate_subject(&req.subject)?;
    validate_selector(&req.dkim_selector)?;
    validate_mta_sts_mode(&req.mta_sts_mode)?;
    validate_direction(&req.direction)?;
    if let Some(ref thread_id) = req.in_reply_to_thread_id {
        validate_thread_id(thread_id)?;
    }
    if req.body_text.len() > 65_536 {
        return Err(KernelError::Validation(
            "body_text cannot exceed 65536 bytes".into(),
        ));
    }
    Ok(())
}
