//! Feature `R34-F03` — Indic & 100-Language Specialist Pipeline (`tera-rrj-indic`).

pub mod indic_100_language_specialist_pipeline_adapter;
pub mod indic_100_language_specialist_pipeline_schema;
pub mod indic_100_language_specialist_pipeline_service;

pub use indic_100_language_specialist_pipeline_adapter::IndicPipelineAdapter;
pub use indic_100_language_specialist_pipeline_schema::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, IndicDeltaOp, IndicPipelineRequest,
    IndicPipelineResponse, IndicUpdateRequest, ROUTE_ALIAS, ROUTE_SHORT,
};
pub use indic_100_language_specialist_pipeline_service::{
    IndicPipelineService, LwwSegmentWinner, detect_scripts, reconcile_deltas,
};
