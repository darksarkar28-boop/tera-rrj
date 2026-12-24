//! Feature R34-F04: Handwriting & Margin-Note VLM Engine (`tera-rrj-handwriting`).

pub mod handwriting_margin_note_vlm_engine_adapter;
pub mod handwriting_margin_note_vlm_engine_schema;
pub mod handwriting_margin_note_vlm_engine_service;

pub use handwriting_margin_note_vlm_engine_adapter::{
    DEFAULT_MAX_UNITS_PER_TENANT, DEFAULT_RATE_CAPACITY, DEFAULT_REFILL_PER_SEC, HandwritingAdapter,
};
pub use handwriting_margin_note_vlm_engine_schema::{
    BoundingBox, CLASSIFICATION_INLINE_HANDWRITING, CLASSIFICATION_MARGIN_NOTE,
    ENGINE_HEURISTIC_FALLBACK, ENGINE_VLM_PRIMARY, ENTITY_TABLE, EVENT_TYPE, FEATURE_ID,
    GroundedSpan, HandwritingRequest, HandwritingResponse, HandwritingUpdateRequest,
    InkRegionInput, MAX_REGIONS, ROUTE_ALIAS, ROUTE_SHORT, SCHEMA_VERSION_V2,
};
pub use handwriting_margin_note_vlm_engine_service::{
    HandwritingService, calibrate_confidence, compute_span_digest, verify_span_digest,
};
