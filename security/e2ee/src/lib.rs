//! Feature `R34-F18`: R08 Zero-Knowledge E2EE Sensitive Vault Mode (`tera-rrj-e2ee`).

pub mod r08_zero_knowledge_e2ee_sensitive_vault_mode_adapter;
pub mod r08_zero_knowledge_e2ee_sensitive_vault_mode_schema;
pub mod r08_zero_knowledge_e2ee_sensitive_vault_mode_service;

pub use r08_zero_knowledge_e2ee_sensitive_vault_mode_adapter::E2eeVaultAdapter;
pub use r08_zero_knowledge_e2ee_sensitive_vault_mode_schema::{
    ALLOWED_CIPHER_SUITES, ALLOWED_KEY_WRAP_ALGS, ALLOWED_REBAC_RELATIONS, E2eeVaultError,
    E2eeVaultRecord, E2eeVaultRequest, E2eeVaultResponse, E2eeVaultUpdateRequest, ENTITY_TABLE,
    EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS, ROUTE_SHORT, SCHEMA_VERSION_V2,
    compute_ciphertext_envelope_digest, validate_rebac_relation, validate_request,
    verify_aad_blake3_ct,
};
pub use r08_zero_knowledge_e2ee_sensitive_vault_mode_service::E2eeVaultService;
