//! Feature `R34-F33`: Full i18n, RTL & Regional Compliance Pack (`ux/i18n`).

pub mod catalog;
pub mod full_i18n_rtl_regional_compliance_pack_adapter;
pub mod full_i18n_rtl_regional_compliance_pack_schema;
pub mod full_i18n_rtl_regional_compliance_pack_service;

pub use full_i18n_rtl_regional_compliance_pack_adapter::I18nPackAdapter;
pub use full_i18n_rtl_regional_compliance_pack_schema::{
    ALLOWED_COMPLIANCE_PACKS, ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, I18nPackRequest,
    I18nPackResponse, I18nPackUpdateRequest, MAX_GZIPPED_BYTES, MAX_ICU_MESSAGES, ROUTE_ALIAS,
    ROUTE_SHORT, SLA_MAX_GZIPPED_BYTES, validate_compliance_pack, validate_gzipped_bytes,
    validate_icu_messages, validate_request,
};
pub use full_i18n_rtl_regional_compliance_pack_service::{
    I18nPackService, compute_bundle_digest_blake3, detect_text_direction,
};
