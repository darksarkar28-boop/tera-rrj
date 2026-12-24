//! Schema and strict SSRF/input validation for R34-F13 R03 CloudEvents & Durable Workflow Bridge.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use tera_rrj_kernel::{
    AuditTransition, CompiledDag, DagEdge, DagNode, DagSpec, KernelError, blake3_hex,
};

pub const FEATURE_ID: &str = "R34-F13";
pub const ENTITY_TABLE: &str = "tera_rrj_cloudevents_outbox_f13";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/cloudevents";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r03-cloudevents-durable-workflow-bridge";
pub const EVENT_TYPE: &str = "com.signet.r34.r03_cloudevents_durable_workflow_bridge.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";

pub const MAX_ALLOWED_RETRIES: u32 = 10;
pub const DEFAULT_MAX_RETRIES: u32 = 3;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkflowBridgeRequest {
    pub id: Option<String>,
    pub workflow_id: String,
    pub target_endpoint: String,
    pub event_subject: String,
    pub event_payload: serde_json::Value,
    pub max_retries: Option<u32>,
    pub dag: Option<DagSpec>,
    pub correlation_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkflowBridgeUpdateRequest {
    pub expected_version: u64,
    pub delivery_status: Option<String>,
    pub retry_count: Option<u32>,
    pub status_note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkflowBridgeResponse {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub workflow_id: String,
    pub target_endpoint: String,
    pub event_subject: String,
    pub outbox_id: String,
    pub event_blake3: String,
    pub delivery_status: String,
    pub retry_count: u32,
    pub max_retries: u32,
    pub next_backoff_ms: u64,
    pub degraded_fallback: bool,
    pub execution_plan: CompiledDag,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
}

fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    if segs[0..5] == [0, 0, 0, 0, 0] && segs[5] == 0xffff {
        let mapped = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return is_blocked_ipv4(mapped);
    }
    let seg0 = segs[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00
        || (seg0 & 0xffc0) == 0xfe80
}

/// Validates that `endpoint` uses `https://` and does not target SSRF/local/metadata hosts.
pub fn validate_target_endpoint(endpoint: &str) -> Result<(), KernelError> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
        return Err(KernelError::Validation("invalid target_endpoint".into()));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(KernelError::Validation(
            "target_endpoint must not contain whitespace".into(),
        ));
    }

    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(KernelError::Validation(
            "target_endpoint must start with https://".into(),
        ));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(KernelError::Validation(
            "target_endpoint is missing a host".into(),
        ));
    }
    if authority.contains('@') {
        return Err(KernelError::Validation(
            "target_endpoint must not contain embedded credentials".into(),
        ));
    }

    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(end_bracket) = bracketed.find(']') else {
            return Err(KernelError::Validation(
                "target_endpoint has malformed IPv6 host".into(),
            ));
        };
        &bracketed[..end_bracket]
    } else {
        authority.split(':').next().unwrap_or("")
    };

    let host_lower = host.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
        return Err(KernelError::Validation(
            "target_endpoint host must not be empty".into(),
        ));
    }

    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower == "metadata.google.internal"
        || host_lower == "metadata.goog"
        || host_lower == "169.254.169.254"
        || host_lower == "127.0.0.1"
        || host_lower == "0.0.0.0"
        || host_lower == "::1"
    {
        return Err(KernelError::Validation(format!(
            "target_endpoint host '{host_lower}' is blocked by SSRF policy"
        )));
    }

    if let Ok(ip) = host_lower.parse::<IpAddr>() {
        let blocked = match ip {
            IpAddr::V4(v4) => is_blocked_ipv4(v4),
            IpAddr::V6(v6) => is_blocked_ipv6(v6),
        };
        if blocked {
            return Err(KernelError::Validation(format!(
                "target_endpoint IP '{host_lower}' is blocked by SSRF policy"
            )));
        }
    }

    Ok(())
}

impl WorkflowBridgeRequest {
    pub fn validate(&self) -> Result<(), KernelError> {
        if let Some(ref custom_id) = self.id {
            let id = custom_id.trim();
            if id.is_empty()
                || id.len() > 128
                || id.chars().any(char::is_control)
                || id.contains("..")
                || id.contains('/')
                || id.contains('\\')
            {
                return Err(KernelError::Validation("invalid request id".into()));
            }
        }

        let wf = self.workflow_id.trim();
        if wf.is_empty() || wf.len() > 160 || wf.chars().any(char::is_control) || wf.contains("..")
        {
            return Err(KernelError::Validation(
                "workflow_id must be non-empty and valid".into(),
            ));
        }

        let subject = self.event_subject.trim();
        if subject.is_empty() || subject.len() > 256 || subject.chars().any(char::is_control) {
            return Err(KernelError::Validation(
                "event_subject must be non-empty and valid".into(),
            ));
        }

        validate_target_endpoint(&self.target_endpoint)?;

        if let Some(retries) = self.max_retries
            && retries > MAX_ALLOWED_RETRIES
        {
            return Err(KernelError::Validation(format!(
                "max_retries {retries} exceeds allowed range 0..={MAX_ALLOWED_RETRIES}"
            )));
        }

        Ok(())
    }

    #[must_use]
    pub fn canonical_fingerprint(&self) -> String {
        let payload = serde_json::json!({
            "schema_version": SCHEMA_VERSION_V2,
            "id": self.id,
            "workflow_id": self.workflow_id.trim(),
            "target_endpoint": self.target_endpoint.trim(),
            "event_subject": self.event_subject.trim(),
            "event_payload": self.event_payload,
            "max_retries": self.max_retries.unwrap_or(DEFAULT_MAX_RETRIES),
            "dag": self.dag,
        });
        blake3_hex(payload.to_string().as_bytes())
    }
}

impl WorkflowBridgeUpdateRequest {
    pub fn validate(&self, max_retries: u32) -> Result<(), KernelError> {
        if let Some(ref status) = self.delivery_status
            && !matches!(
                status.as_str(),
                "queued"
                    | "delivering"
                    | "delivered"
                    | "retrying"
                    | "degraded_queued"
                    | "dead_letter"
            )
        {
            return Err(KernelError::Validation(format!(
                "unsupported delivery_status '{status}'"
            )));
        }
        if let Some(retry_count) = self.retry_count
            && (retry_count > MAX_ALLOWED_RETRIES || retry_count > max_retries)
        {
            return Err(KernelError::Validation(format!(
                "retry_count {retry_count} exceeds max_retries {max_retries}"
            )));
        }
        if let Some(ref note) = self.status_note
            && (note.len() > 512 || note.chars().any(char::is_control))
        {
            return Err(KernelError::Validation("invalid status_note".into()));
        }
        Ok(())
    }
}

#[must_use]
pub fn default_workflow_bridge_dag() -> DagSpec {
    DagSpec {
        nodes: vec![
            DagNode {
                id: "n1_validate_endpoint".into(),
                stage: "ssrf_and_schema_guard".into(),
            },
            DagNode {
                id: "n2_sign_cloudevent".into(),
                stage: "envelope_blake3_digest".into(),
            },
            DagNode {
                id: "n3_commit_outbox".into(),
                stage: "durable_wal_outbox".into(),
            },
            DagNode {
                id: "n4_dispatch_webhook".into(),
                stage: "n8n_https_delivery".into(),
            },
            DagNode {
                id: "n5_ack_checkpoint".into(),
                stage: "audit_checkpoint".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "n1_validate_endpoint".into(),
                to: "n2_sign_cloudevent".into(),
            },
            DagEdge {
                from: "n2_sign_cloudevent".into(),
                to: "n3_commit_outbox".into(),
            },
            DagEdge {
                from: "n3_commit_outbox".into(),
                to: "n4_dispatch_webhook".into(),
            },
            DagEdge {
                from: "n4_dispatch_webhook".into(),
                to: "n5_ack_checkpoint".into(),
            },
        ],
    }
}
