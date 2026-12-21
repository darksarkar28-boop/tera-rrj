//! Feature `R34-F32`: Sandboxed Plugin & Marketplace Hook Runtime (`plugins/runtime`).

pub mod pure_hook;
pub mod sandboxed_plugin_marketplace_hook_runtime_adapter;
pub mod sandboxed_plugin_marketplace_hook_runtime_schema;
pub mod sandboxed_plugin_marketplace_hook_runtime_service;

pub use sandboxed_plugin_marketplace_hook_runtime_adapter::PluginRuntimeAdapter;
pub use sandboxed_plugin_marketplace_hook_runtime_schema::{
    ALLOWED_CAPABILITIES, ALLOWED_HOOK_POINTS, COLD_START_SLA_MS, ENTITY_TABLE, EVENT_TYPE,
    FEATURE_ID, MAX_MEMORY_LIMIT_MB, MAX_TIMEOUT_MS, PluginManifestRequest, PluginManifestResponse,
    PluginManifestUpdateRequest, ROUTE_ALIAS, ROUTE_SHORT, validate_capabilities,
    validate_hook_point, validate_plugin_id, validate_request, validate_wasm_sha256,
};
pub use sandboxed_plugin_marketplace_hook_runtime_service::{
    PluginRuntimeService, compute_manifest_digest_blake3,
};
