//! Schema, validation, and BLAKE3 contract-freeze model for Feature `R34-F16`
//! (Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use tera_rrj_kernel::{AuditTransition, DagEdge, DagNode, KernelError};

pub const FEATURE_ID: &str = "R34-F16";
pub const ENTITY_TABLE: &str = "tera_rrj_api_key_grants_f16";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/sdk-v1";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/frozen-v1-0-openapi-grpc-typed-client-sdks";
pub const EVENT_TYPE: &str = "com.signet.r34.frozen_v1_0_openapi_grpc_typed_client_sdks.v1";
pub const FROZEN_API_VERSION: &str = "v1.0";
pub const OPENAPI_SPEC_VERSION: &str = "3.1.0";
pub const ALLOWED_LANGUAGES: [&str; 5] = ["typescript", "python", "rust", "go", "java"];

/// Request to freeze a v1.0 OpenAPI 3.1 / gRPC contract and issue scoped SDK API-key grants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkV1Request {
    #[serde(default)]
    pub id: Option<String>,
    pub contract_name: String,
    pub api_version: String,
    pub target_languages: Vec<String>,
    pub openapi_paths: Vec<String>,
    pub grpc_methods: Vec<String>,
    pub grant_scopes: Vec<String>,
    pub sla_auth_budget_ms: u32,
    #[serde(default)]
    pub dag: Vec<DagNode>,
    #[serde(default)]
    pub dag_edges: Vec<DagEdge>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

/// Optimistically locked update request for target languages, grant scopes, or grant deprecation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkV1UpdateRequest {
    pub expected_version: u64,
    pub target_languages: Option<Vec<String>>,
    pub grant_scopes: Option<Vec<String>>,
    pub deprecate_grant: Option<bool>,
}

/// Persisted domain record stored inside `WalEntityRepository` (`tera_rrj_api_key_grants_f16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkV1Record {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub contract_name: String,
    pub api_version: String,
    pub openapi_spec_version: String,
    pub target_languages: Vec<String>,
    pub openapi_paths: Vec<String>,
    pub grpc_methods: Vec<String>,
    pub grant_scopes: Vec<String>,
    pub sla_auth_budget_ms: u32,
    pub contract_fingerprint: String,
    pub schema_freeze_checksum: String,
    pub generated_sdks: Vec<String>,
    pub cached_manifest: String,
    pub deprecated: bool,
    pub degraded_fallback: bool,
    pub execution_plan: Vec<String>,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// API response payload for Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkV1Response {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub contract_name: String,
    pub api_version: String,
    pub openapi_spec_version: String,
    pub target_languages: Vec<String>,
    pub openapi_paths: Vec<String>,
    pub grpc_methods: Vec<String>,
    pub grant_scopes: Vec<String>,
    pub sla_auth_budget_ms: u32,
    pub contract_fingerprint: String,
    pub schema_freeze_checksum: String,
    pub generated_sdks: Vec<String>,
    pub cached_manifest: String,
    pub deprecated: bool,
    pub degraded_fallback: bool,
    pub execution_plan: Vec<String>,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl From<SdkV1Record> for SdkV1Response {
    fn from(record: SdkV1Record) -> Self {
        Self {
            id: record.id,
            tenant_id: record.tenant_id,
            version: record.version,
            status: record.status,
            contract_name: record.contract_name,
            api_version: record.api_version,
            openapi_spec_version: record.openapi_spec_version,
            target_languages: record.target_languages,
            openapi_paths: record.openapi_paths,
            grpc_methods: record.grpc_methods,
            grant_scopes: record.grant_scopes,
            sla_auth_budget_ms: record.sla_auth_budget_ms,
            contract_fingerprint: record.contract_fingerprint,
            schema_freeze_checksum: record.schema_freeze_checksum,
            generated_sdks: record.generated_sdks,
            cached_manifest: record.cached_manifest,
            deprecated: record.deprecated,
            degraded_fallback: record.degraded_fallback,
            execution_plan: record.execution_plan,
            audit_checksum: record.audit_checksum,
            transitions: record.transitions,
            created_at_ms: record.created_at_ms,
            updated_at_ms: record.updated_at_ms,
        }
    }
}

/// Computes lowercase hex BLAKE3 digest.
#[must_use]
pub fn blake3_digest_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

/// Computes a deterministic BLAKE3 fingerprint of the full frozen v1.0 contract & grant request.
#[must_use]
pub fn compute_contract_fingerprint(
    contract_name: &str,
    api_version: &str,
    target_languages: &[String],
    openapi_paths: &[String],
    grpc_methods: &[String],
    grant_scopes: &[String],
    sla_auth_budget_ms: u32,
) -> String {
    let langs: BTreeSet<String> = target_languages
        .iter()
        .map(|l| l.trim().to_ascii_lowercase())
        .collect();
    let paths: BTreeSet<&str> = openapi_paths.iter().map(|p| p.trim()).collect();
    let methods: BTreeSet<&str> = grpc_methods.iter().map(|m| m.trim()).collect();
    let scopes: BTreeSet<&str> = grant_scopes.iter().map(|s| s.trim()).collect();

    let canonical = serde_json::json!({
        "contract_name": contract_name.trim(),
        "api_version": api_version.trim(),
        "openapi_spec_version": OPENAPI_SPEC_VERSION,
        "target_languages": langs,
        "openapi_paths": paths,
        "grpc_methods": methods,
        "grant_scopes": scopes,
        "sla_auth_budget_ms": sla_auth_budget_ms,
    });
    blake3_digest_hex(&serde_json::to_vec(&canonical).unwrap_or_default())
}

/// Computes a deterministic BLAKE3 schema-freeze checksum over OpenAPI 3.1 paths and gRPC methods.
#[must_use]
pub fn compute_schema_freeze_checksum(
    api_version: &str,
    openapi_paths: &[String],
    grpc_methods: &[String],
) -> String {
    let paths: BTreeSet<&str> = openapi_paths.iter().map(|p| p.trim()).collect();
    let methods: BTreeSet<&str> = grpc_methods.iter().map(|m| m.trim()).collect();
    let canonical = serde_json::json!({
        "freeze": "OPENAPI_3_1_GRPC_V1_0",
        "api_version": api_version.trim(),
        "openapi_spec_version": OPENAPI_SPEC_VERSION,
        "openapi_paths": paths,
        "grpc_methods": methods,
    });
    blake3_digest_hex(&serde_json::to_vec(&canonical).unwrap_or_default())
}

/// Validates and normalizes `target_languages` against the strict allowlist.
pub fn validate_target_languages(languages: &[String]) -> Result<Vec<String>, KernelError> {
    if languages.is_empty() {
        return Err(KernelError::Validation(
            "target_languages must contain at least one supported language".into(),
        ));
    }
    let mut normalized = BTreeSet::new();
    for lang in languages {
        let clean = lang.trim().to_ascii_lowercase();
        if !ALLOWED_LANGUAGES.contains(&clean.as_str()) {
            return Err(KernelError::Validation(format!(
                "unsupported target language '{lang}'; allowed: {}",
                ALLOWED_LANGUAGES.join(", ")
            )));
        }
        normalized.insert(clean);
    }
    Ok(normalized.into_iter().collect())
}

/// Validates API-key `grant_scopes`, strictly rejecting wildcards (`*`), `root`, and `admin:all`.
pub fn validate_grant_scopes(scopes: &[String]) -> Result<Vec<String>, KernelError> {
    if scopes.is_empty() {
        return Err(KernelError::Validation(
            "grant_scopes must contain at least one least-privilege scope".into(),
        ));
    }
    let mut normalized = BTreeSet::new();
    for scope in scopes {
        let trimmed = scope.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(KernelError::Validation(
                "grant_scopes entries must be non-empty without control characters".into(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains('*') || lower == "root" || lower == "admin:all" {
            return Err(KernelError::Validation(format!(
                "over-privileged or wildcard grant scope '{trimmed}' is forbidden"
            )));
        }
        normalized.insert(trimmed.to_string());
    }
    Ok(normalized.into_iter().collect())
}

/// Validates a full [`SdkV1Request`] enforcing frozen `"v1.0"` semantics and schema invariants.
pub fn validate_request(req: &SdkV1Request) -> Result<(Vec<String>, Vec<String>), KernelError> {
    let name = req.contract_name.trim();
    if name.is_empty() || name.contains("..") || name.chars().any(char::is_control) {
        return Err(KernelError::Validation(
            "contract_name must be non-empty and must not contain path traversal or control chars"
                .into(),
        ));
    }
    if req.api_version.trim() != FROZEN_API_VERSION {
        return Err(KernelError::Validation(format!(
            "api_version '{}' violates frozen '{}' contract semantics",
            req.api_version, FROZEN_API_VERSION
        )));
    }
    if req.sla_auth_budget_ms == 0 {
        return Err(KernelError::Validation(
            "sla_auth_budget_ms must be greater than zero".into(),
        ));
    }
    if req.openapi_paths.is_empty() && req.grpc_methods.is_empty() {
        return Err(KernelError::Validation(
            "at least one openapi_path or grpc_method is required".into(),
        ));
    }
    for path in &req.openapi_paths {
        let p = path.trim();
        if !p.starts_with('/') || p.contains("..") || p.chars().any(char::is_control) {
            return Err(KernelError::Validation(format!(
                "invalid OpenAPI path '{path}'"
            )));
        }
    }
    for method in &req.grpc_methods {
        let m = method.trim();
        if m.is_empty() || !m.contains('/') || m.contains("..") || m.chars().any(char::is_control) {
            return Err(KernelError::Validation(format!(
                "invalid gRPC method '{method}'; expected 'package.Service/Method'"
            )));
        }
    }
    let languages = validate_target_languages(&req.target_languages)?;
    let scopes = validate_grant_scopes(&req.grant_scopes)?;
    Ok((languages, scopes))
}
