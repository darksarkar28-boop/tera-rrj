//! R34-F11: R07 Telemetry, Error & Usage Metering Hook (`OWN-02`).

pub mod r07_telemetry_error_usage_metering_hook_adapter;
pub mod r07_telemetry_error_usage_metering_hook_schema;
pub mod r07_telemetry_error_usage_metering_hook_service;

pub use r07_telemetry_error_usage_metering_hook_adapter::TelemetryAdapter;
pub use r07_telemetry_error_usage_metering_hook_schema::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, MAX_SPANS_PER_WINDOW, ROUTE_ALIAS, ROUTE_SHORT,
    SCHEMA_VERSION_V2, TelemetryRequest, TelemetryResponse, TelemetrySpanInput,
    TelemetryUpdateRequest, default_telemetry_dag,
};
pub use r07_telemetry_error_usage_metering_hook_service::{TelemetryService, blake3_sample_bucket};
