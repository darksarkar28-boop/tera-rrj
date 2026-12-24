//! Feature `R34-F30`: R34 Neural OCR & R43 Attachment Ingestion (`OWN-02`, `ingest/ocr`).

pub mod r34_neural_ocr_r43_attachment_ingestion_adapter;
pub mod r34_neural_ocr_r43_attachment_ingestion_schema;
pub mod r34_neural_ocr_r43_attachment_ingestion_service;
pub mod tesseract_page;

pub use r34_neural_ocr_r43_attachment_ingestion_adapter::IngestOcrAdapter;
pub use r34_neural_ocr_r43_attachment_ingestion_schema::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, IngestOcrRequest, IngestOcrResponse,
    IngestOcrUpdateRequest, NeuralOcrEngine, ROUTE_ALIAS, ROUTE_SHORT,
};
pub use r34_neural_ocr_r43_attachment_ingestion_service::{
    IngestOcrService, select_neural_ocr_engine,
};
