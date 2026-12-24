//! Feature `R34-F19`: Zero-Friction Importer & Interactive Templates (`tera-rrj-onboarding`).

pub mod zero_friction_importer_interactive_templates_adapter;
pub mod zero_friction_importer_interactive_templates_schema;
pub mod zero_friction_importer_interactive_templates_service;

pub use zero_friction_importer_interactive_templates_adapter::OnboardingAdapter;
pub use zero_friction_importer_interactive_templates_schema::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, IMPORT_SOURCE_ALLOWLIST, MAX_LCP_TARGET_MS,
    MAX_SAMPLE_DOC_COUNT, MIN_SAMPLE_DOC_COUNT, OFFLINE_STARTER_TEMPLATE_PACK, OnboardingError,
    OnboardingRecord, OnboardingRequest, OnboardingResponse, OnboardingStage,
    OnboardingUpdateRequest, ROUTE_ALIAS, ROUTE_SHORT, SCHEMA_VERSION_V2, STARTER_DEMO_SOURCE,
    StarterImportReceipt, StarterPreview, TEMPLATE_ID_ALLOWLIST, starter_template,
};
pub use zero_friction_importer_interactive_templates_service::OnboardingService;
