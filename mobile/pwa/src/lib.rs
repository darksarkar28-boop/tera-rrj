//! Feature `R34-F34`: Offline-First Responsive PWA & Push Alerts (`mobile/pwa`).

pub mod offline_first_responsive_pwa_push_alerts_adapter;
pub mod offline_first_responsive_pwa_push_alerts_schema;
pub mod offline_first_responsive_pwa_push_alerts_service;

pub use offline_first_responsive_pwa_push_alerts_adapter::MobilePwaAdapter;
pub use offline_first_responsive_pwa_push_alerts_schema::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, LIGHTHOUSE_PWA_SLA_MIN, MAX_PENDING_MUTATIONS,
    MobilePwaRequest, MobilePwaResponse, MobilePwaUpdateRequest, ROUTE_ALIAS, ROUTE_SHORT,
    validate_device_id, validate_push_endpoint, validate_request, validate_storage_engine,
};
pub use offline_first_responsive_pwa_push_alerts_service::{
    MobilePwaService, compute_sync_digest_blake3, merge_monotonic_cursor,
};
