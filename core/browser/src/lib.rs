//! R34-F08: Browser WASM+WebGPU Zero-Upload OCR (`OWN-02`).

pub mod browser_wasm_webgpu_zero_upload_ocr_adapter;
pub mod browser_wasm_webgpu_zero_upload_ocr_schema;
pub mod browser_wasm_webgpu_zero_upload_ocr_service;

pub use browser_wasm_webgpu_zero_upload_ocr_adapter::BrowserOcrAdapter;
pub use browser_wasm_webgpu_zero_upload_ocr_schema::{
    BrowserOcrSessionRequest, BrowserOcrSessionResponse, BrowserOcrUpdateRequest, CapabilityGrant,
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, MAX_CPU_BUDGET_MS, MAX_RAM_QUOTA_MB, MIN_CPU_BUDGET_MS,
    MIN_RAM_QUOTA_MB, ROUTE_ALIAS, ROUTE_SHORT, SCHEMA_VERSION_V2, default_browser_ocr_dag,
};
pub use browser_wasm_webgpu_zero_upload_ocr_service::BrowserOcrService;
