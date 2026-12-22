//! R34-F10: R38 Unified AI Router & DLP Guardrails (`OWN-04`).

pub mod loopback_provider;
pub mod r38_unified_ai_router_dlp_guardrails_adapter;
pub mod r38_unified_ai_router_dlp_guardrails_schema;
pub mod r38_unified_ai_router_dlp_guardrails_service;

pub use r38_unified_ai_router_dlp_guardrails_adapter::AiRouterAdapter;
pub use r38_unified_ai_router_dlp_guardrails_schema::{
    AiRouteRequest, AiRouteResponse, AiRouteUpdateRequest, ENTITY_TABLE, EVENT_TYPE, FEATURE_ID,
    ParetoCandidate, ROUTE_ALIAS, ROUTE_SHORT, RouteConstraints, SCHEMA_VERSION_V2,
    default_ai_router_dag,
};
pub use r38_unified_ai_router_dlp_guardrails_service::{
    AiRouterService, DlpScanResult, ModelCatalogEntry, compute_pareto_frontier, model_catalog,
    scan_and_apply_dlp,
};
