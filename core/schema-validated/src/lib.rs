//! R34-F06: Schema-Validated Invoice/KYC Extractor (`OWN-02`).

pub mod schema_validated_invoice_kyc_extractor_adapter;
pub mod schema_validated_invoice_kyc_extractor_schema;
pub mod schema_validated_invoice_kyc_extractor_service;

pub use schema_validated_invoice_kyc_extractor_adapter::SchemaValidatedAdapter;
pub use schema_validated_invoice_kyc_extractor_schema::{
    ENTITY_TABLE, EVENT_TYPE, ExtractionDocumentType, ExtractionRequest, ExtractionResponse,
    ExtractionUpdateRequest, FEATURE_ID, LineItem, ROUTE_ALIAS, ROUTE_SHORT, SCHEMA_VERSION_V2,
    canonical_request_fingerprint, compute_extracted_fields_digest, default_extraction_dag,
    validate_request,
};
pub use schema_validated_invoice_kyc_extractor_service::SchemaValidatedService;
