//! R34-F07: Automated PII Detection & Redaction Coords (`OWN-02`).

pub mod automated_pii_detection_redaction_coords_adapter;
pub mod automated_pii_detection_redaction_coords_schema;
pub mod automated_pii_detection_redaction_coords_service;

pub use automated_pii_detection_redaction_coords_adapter::PiiRedactionAdapter;
pub use automated_pii_detection_redaction_coords_schema::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, MAX_TOKENS, PiiRedactionRequest, PiiRedactionResponse,
    PiiRedactionUpdateRequest, ROUTE_ALIAS, ROUTE_SHORT, RedactionCoord, SCHEMA_VERSION_V2,
    TextTokenBox, default_pii_redaction_dag, validate_policy,
};
pub use automated_pii_detection_redaction_coords_service::{
    PiiRedactionService, detect_pii_redactions,
};
