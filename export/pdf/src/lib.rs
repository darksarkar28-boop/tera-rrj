//! Feature `R34-F24`: R01 Deterministic PDF & Branded Report Export (`OWN-01`, `export/pdf`).

pub mod r01_deterministic_pdf_branded_report_export_adapter;
pub mod r01_deterministic_pdf_branded_report_export_schema;
pub mod r01_deterministic_pdf_branded_report_export_service;

pub use r01_deterministic_pdf_branded_report_export_adapter::ExportPdfAdapter;
pub use r01_deterministic_pdf_branded_report_export_schema::{
    DETERMINISTIC_CREATED_AT, ENTITY_TABLE, EVENT_TYPE, ExportPdfRequest, ExportPdfResponse,
    ExportPdfUpdateRequest, FEATURE_ID, MAX_SECTIONS, PDF_A2B_STANDARD, PDF_RENDER_SLA_P95_MS,
    PdfA2bManifest, ROUTE_ALIAS, ROUTE_SHORT, ReportSection, validate_brand_hex, validate_request,
    validate_sections,
};
pub use r01_deterministic_pdf_branded_report_export_service::{
    ExportPdfService, render_deterministic_pdf_a2b_manifest, sanitize_report_html,
};
