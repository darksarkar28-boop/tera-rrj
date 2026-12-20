//! Schema and validation contracts for Feature `R34-F15` (Automated Contract, Load & Regression CI Suite).

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{AuditTransition, DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F15";
pub const ENTITY_TABLE: &str = "tera_rrj_ci_quality_snapshots_f15";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/ci-suite";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/automated-contract-load-regression-ci-suite";
pub const EVENT_TYPE: &str = "com.signet.r34.automated_contract_load_regression_ci_suite.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaFieldSpec {
    pub name: String,
    pub field_type: String,
    pub required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftFinding {
    pub severity: String,
    pub field_name: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiQualityRequest {
    pub id: Option<String>,
    pub suite_name: String,
    pub baseline_fields: Vec<SchemaFieldSpec>,
    pub candidate_fields: Vec<SchemaFieldSpec>,
    pub p95_latency_ms: u64,
    pub sla_budget_ms: u64,
    pub idor_cases_tested: u32,
    pub idor_cases_passed: u32,
    pub dag: Option<DagSpec>,
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiQualityUpdateRequest {
    pub expected_version: u64,
    pub p95_latency_ms: Option<u64>,
    pub candidate_fields: Option<Vec<SchemaFieldSpec>>,
    pub status_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiQualityResponse {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub suite_name: String,
    pub gate_passed: bool,
    pub breaking_drift_count: usize,
    pub drift_findings: Vec<DriftFinding>,
    pub p95_latency_ms: u64,
    pub sla_budget_ms: u64,
    pub idor_cases_tested: u32,
    pub idor_cases_passed: u32,
    pub snapshot_blake3: String,
    pub degraded_fallback: bool,
    pub execution_plan: Vec<String>,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn validate_request(req: &CiQualityRequest) -> Result<(), KernelError> {
    if req.suite_name.trim().is_empty() || req.suite_name.contains("..") {
        return Err(KernelError::Validation(
            "suite_name must be non-empty and must not contain path traversal".into(),
        ));
    }
    if req.sla_budget_ms == 0 {
        return Err(KernelError::Validation(
            "sla_budget_ms must be greater than zero".into(),
        ));
    }
    if req.idor_cases_passed > req.idor_cases_tested {
        return Err(KernelError::Validation(
            "idor_cases_passed cannot exceed idor_cases_tested".into(),
        ));
    }
    Ok(())
}
