//! Schema & validation contracts for Feature `R34-F09` (R22 Authzed ReBAC & Tenant Isolation).

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{AuditTransition, DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F09";
pub const ENTITY_TABLE: &str = "tera_rrj_reliability_incidents_f09";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/rebac";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r22-authzed-rebac-tenant-isolation";
pub const EVENT_TYPE: &str = "com.signet.r34.r22_authzed_rebac_tenant_isolation.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";
pub const MAX_TUPLES_PER_POLICY: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelationTuple {
    pub resource_type: String,
    pub resource_id: String,
    pub relation: String,
    pub subject_type: String,
    pub subject_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RebacCheckQuery {
    pub resource_type: String,
    pub resource_id: String,
    pub permission: String,
    pub subject_type: String,
    pub subject_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RebacPolicyRequest {
    pub id: Option<String>,
    pub policy_name: String,
    pub target_tenant_id: Option<String>,
    pub tuples: Vec<RelationTuple>,
    pub check: Option<RebacCheckQuery>,
    pub outbox_replay: Option<bool>,
    pub dag: Option<DagSpec>,
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RebacUpdateRequest {
    pub expected_version: u64,
    pub policy_name: Option<String>,
    pub tuples: Option<Vec<RelationTuple>>,
    pub check: Option<RebacCheckQuery>,
    pub status_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RebacPolicyResponse {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub policy_name: String,
    pub tuple_count: usize,
    pub tuples: Vec<RelationTuple>,
    pub check_allowed: Option<bool>,
    pub check_trace: Vec<String>,
    pub outbox_event_id: String,
    pub policy_blake3: String,
    pub degraded_fallback: bool,
    pub execution_plan: Vec<String>,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn valid_identifier(field: &str, val: &str) -> Result<(), KernelError> {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(KernelError::Validation(format!(
            "{field} must be 1..=128 characters"
        )));
    }
    if trimmed.contains("..") || trimmed.contains('\0') {
        return Err(KernelError::Validation(format!(
            "{field} contains forbidden path traversal or null byte"
        )));
    }
    Ok(())
}

pub fn validate_tuple(t: &RelationTuple) -> Result<(), KernelError> {
    valid_identifier("resource_type", &t.resource_type)?;
    valid_identifier("resource_id", &t.resource_id)?;
    valid_identifier("relation", &t.relation)?;
    valid_identifier("subject_type", &t.subject_type)?;
    valid_identifier("subject_id", &t.subject_id)?;
    const ALLOWED_RELATIONS: &[&str] = &[
        "owner", "admin", "editor", "writer", "viewer", "reader", "member", "parent",
    ];
    if !ALLOWED_RELATIONS.contains(&t.relation.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported ReBAC relation '{}'",
            t.relation
        )));
    }
    Ok(())
}

pub fn validate_create_request(
    tenant_id: &str,
    req: &RebacPolicyRequest,
) -> Result<(), KernelError> {
    valid_identifier("policy_name", &req.policy_name)?;
    if let Some(target) = &req.target_tenant_id
        && !target.trim().is_empty()
        && target.trim() != tenant_id
    {
        return Err(KernelError::Validation(format!(
            "cross-tenant IDOR attempt blocked: target_tenant_id '{target}' != authenticated tenant '{tenant_id}'"
        )));
    }
    if req.tuples.is_empty() {
        return Err(KernelError::Validation(
            "at least one relation tuple is required".into(),
        ));
    }
    if req.tuples.len() > MAX_TUPLES_PER_POLICY {
        return Err(KernelError::Validation(format!(
            "tuple count {} exceeds hard limit {MAX_TUPLES_PER_POLICY}",
            req.tuples.len()
        )));
    }
    for t in &req.tuples {
        validate_tuple(t)?;
    }
    if let Some(q) = &req.check {
        valid_identifier("check.resource_type", &q.resource_type)?;
        valid_identifier("check.resource_id", &q.resource_id)?;
        valid_identifier("check.permission", &q.permission)?;
        valid_identifier("check.subject_type", &q.subject_type)?;
        valid_identifier("check.subject_id", &q.subject_id)?;
    }
    Ok(())
}
