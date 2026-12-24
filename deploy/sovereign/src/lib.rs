//! Feature `R34-F31`: Air-Gapped Sovereign Docker/Helm Bundle (`deploy/sovereign`).

pub mod air_gapped_sovereign_docker_helm_bundle_adapter;
pub mod air_gapped_sovereign_docker_helm_bundle_schema;
pub mod air_gapped_sovereign_docker_helm_bundle_service;
pub mod oci_layout;

pub use air_gapped_sovereign_docker_helm_bundle_adapter::SovereignDeployAdapter;
pub use air_gapped_sovereign_docker_helm_bundle_schema::{
    COLD_BOOT_SLA_SECS, ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, MAX_REPLICA_COUNT, MIN_REPLICA_COUNT,
    ROUTE_ALIAS, ROUTE_SHORT, SovereignDeployRequest, SovereignDeployResponse,
    SovereignDeployUpdateRequest, validate_helm_chart_version, validate_oci_image_digest,
    validate_release_name, validate_request,
};
pub use air_gapped_sovereign_docker_helm_bundle_service::{
    SovereignDeployService, compute_bundle_manifest_blake3,
};
