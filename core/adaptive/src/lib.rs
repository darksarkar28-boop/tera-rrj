//! R34-F01: Adaptive Multi-Engine Confidence Router (`OWN-02`).

pub mod adaptive_multi_engine_confidence_router_adapter;
pub mod adaptive_multi_engine_confidence_router_schema;
pub mod adaptive_multi_engine_confidence_router_service;

pub use adaptive_multi_engine_confidence_router_adapter::AdaptiveRouterAdapter;
pub use adaptive_multi_engine_confidence_router_schema::{
    AdaptiveRouterRequest, AdaptiveRouterResponse, AdaptiveRouterUpdateRequest, ENTITY_TABLE,
    EVENT_TYPE, FEATURE_ID, OcrEngineKind, ROUTE_ALIAS, ROUTE_SHORT,
};
pub use adaptive_multi_engine_confidence_router_service::AdaptiveRouterService;
