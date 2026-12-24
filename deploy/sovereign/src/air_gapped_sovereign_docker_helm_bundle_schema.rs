//! Schema and fail-closed validation for `R34-F31` Air-Gapped Sovereign Docker/Helm Bundle.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F31";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/sovereign";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/air-gapped-sovereign-docker-helm-bundle";
pub const EVENT_TYPE: &str = "com.signet.r34.air_gapped_sovereign_docker_helm_bundle.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_deployment_release_meta_f31";

pub const COLD_BOOT_SLA_SECS: u64 = 90;
pub const MIN_REPLICA_COUNT: u16 = 1;
pub const MAX_REPLICA_COUNT: u16 = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SovereignDeployRequest {
    pub id: Option<String>,
    pub release_name: String,
    pub helm_chart_version: String,
    pub oci_image_digests: Vec<String>,
    pub air_gap_egress_blocked: bool,
    pub cold_boot_secs: u64,
    pub replica_count: u16,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SovereignDeployUpdateRequest {
    pub expected_version: u64,
    pub helm_chart_version: Option<String>,
    pub oci_image_digests: Option<Vec<String>>,
    pub air_gap_egress_blocked: Option<bool>,
    pub cold_boot_secs: Option<u64>,
    pub replica_count: Option<u16>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SovereignDeployResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub release_name: String,
    pub helm_chart_version: String,
    pub oci_image_digests: Vec<String>,
    pub air_gap_egress_blocked: bool,
    pub cold_boot_secs: u64,
    pub cold_boot_sla_met: bool,
    pub replica_count: u16,
    pub bundle_manifest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Validates a Helm release name (1..=128 safe ASCII characters).
pub fn validate_release_name(release_name: &str) -> Result<(), KernelError> {
    if release_name.is_empty() || release_name.len() > 128 {
        return Err(KernelError::Validation(
            "release_name must be between 1 and 128 characters".into(),
        ));
    }
    let valid_chars = release_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid_chars {
        return Err(KernelError::Validation(
            "release_name may only contain ASCII alphanumeric, '-', '_', or '.' characters".into(),
        ));
    }
    Ok(())
}

/// Validates a semver-like Helm chart version (non-empty, no whitespace).
pub fn validate_helm_chart_version(version: &str) -> Result<(), KernelError> {
    if version.is_empty() || version.len() > 64 {
        return Err(KernelError::Validation(
            "helm_chart_version must be between 1 and 64 characters".into(),
        ));
    }
    if version.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(KernelError::Validation(
            "helm_chart_version must not contain whitespace".into(),
        ));
    }
    let core = version
        .split_once('+')
        .map_or(version, |(before, _)| before);
    let (base, prerelease) = core
        .split_once('-')
        .map_or((core, None), |(b, p)| (b, Some(p)));
    let parts: Vec<&str> = base.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(KernelError::Validation(
            "helm_chart_version must follow semver MAJOR.MINOR.PATCH format".into(),
        ));
    }
    if let Some(pre) = prerelease
        && (pre.is_empty()
            || !pre
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')))
    {
        return Err(KernelError::Validation(
            "helm_chart_version prerelease suffix contains invalid characters".into(),
        ));
    }
    Ok(())
}

/// Validates a single pinned OCI image digest (`sha256:` followed by 64 lowercase hex chars).
pub fn validate_oci_image_digest(digest: &str) -> Result<(), KernelError> {
    let Some(hex_part) = digest.strip_prefix("sha256:") else {
        return Err(KernelError::Validation(format!(
            "OCI image digest '{digest}' must start with 'sha256:'"
        )));
    };
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(KernelError::Validation(format!(
            "OCI image digest '{digest}' must contain exactly 64 lowercase hex characters"
        )));
    }
    Ok(())
}

/// Validates a non-empty list of pinned OCI image digests.
pub fn validate_oci_image_digests(digests: &[String]) -> Result<(), KernelError> {
    if digests.is_empty() {
        return Err(KernelError::Validation(
            "oci_image_digests must contain at least one pinned sha256 digest".into(),
        ));
    }
    for digest in digests {
        validate_oci_image_digest(digest)?;
    }
    Ok(())
}

/// Validates replica count bounds (`1..=64`).
pub fn validate_replica_count(replica_count: u16) -> Result<(), KernelError> {
    if !(MIN_REPLICA_COUNT..=MAX_REPLICA_COUNT).contains(&replica_count) {
        return Err(KernelError::Validation(format!(
            "replica_count must be within {MIN_REPLICA_COUNT}..={MAX_REPLICA_COUNT}"
        )));
    }
    Ok(())
}

/// Validates all fields of a [`SovereignDeployRequest`], failing closed on egress violation.
pub fn validate_request(req: &SovereignDeployRequest) -> Result<(), KernelError> {
    validate_release_name(&req.release_name)?;
    validate_helm_chart_version(&req.helm_chart_version)?;
    validate_oci_image_digests(&req.oci_image_digests)?;
    if !req.air_gap_egress_blocked {
        return Err(KernelError::Validation(
            "air_gap_egress_blocked must be true for sovereign air-gapped deployments".into(),
        ));
    }
    validate_replica_count(req.replica_count)?;
    Ok(())
}
