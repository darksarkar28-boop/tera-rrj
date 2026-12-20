//! Feature `R34-F05` — Searchable PDF/A-2b Invisible Text Layer (`tera-rrj-searchable`).

pub mod searchable_pdf_a_2b_invisible_text_layer_adapter;
pub mod searchable_pdf_a_2b_invisible_text_layer_schema;
pub mod searchable_pdf_a_2b_invisible_text_layer_service;

pub use searchable_pdf_a_2b_invisible_text_layer_adapter::SearchablePdfAdapter;
pub use searchable_pdf_a_2b_invisible_text_layer_schema::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, InvisibleTextSpan, MAX_FONT_SIZE_PT,
    MAX_SPANS_PER_DOCUMENT, PDFA_CONFORMANCE, ROUTE_ALIAS, ROUTE_SHORT, SCHEMA_VERSION_V2,
    SearchablePdfRequest, SearchablePdfResponse, SearchablePdfUpdateRequest,
};
pub use searchable_pdf_a_2b_invisible_text_layer_service::{
    SearchablePdfService, escape_pdf_literal_string, escape_xml_text,
    generate_pdf_invisible_text_stream, generate_pdfa_2b_xmp_xml,
};
