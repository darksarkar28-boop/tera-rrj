//! Feature `R34-F27`: SSO (SAML/OIDC), SCIM & Immutable Audit Log (`OWN-19`, `enterprise/sso`).

pub mod sso_saml_oidc_scim_immutable_audit_log_adapter;
pub mod sso_saml_oidc_scim_immutable_audit_log_schema;
pub mod sso_saml_oidc_scim_immutable_audit_log_service;

pub use sso_saml_oidc_scim_immutable_audit_log_adapter::EnterpriseSsoAdapter;
pub use sso_saml_oidc_scim_immutable_audit_log_schema::{
    ALLOWED_INTERNAL_ROLES, ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, MAX_ASSERTION_TTL_SECS,
    MIN_SIGNING_SECRET_LEN, ROUTE_ALIAS, ROUTE_SHORT, SsoAssertionClaims, SsoScimConfigRequest,
    SsoScimConfigResponse, SsoScimConfigUpdateRequest,
};
pub use sso_saml_oidc_scim_immutable_audit_log_service::{
    EnterpriseSsoService, sign_sso_assertion, verify_sso_assertion,
};
