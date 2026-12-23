//! Feature `R34-F09`: R22 Authzed ReBAC & Tenant Isolation (`tera-rrj-rebac`).

pub mod r22_authzed_rebac_tenant_isolation_adapter;
pub mod r22_authzed_rebac_tenant_isolation_schema;
pub mod r22_authzed_rebac_tenant_isolation_service;

pub use r22_authzed_rebac_tenant_isolation_adapter::RebacAdapter;
pub use r22_authzed_rebac_tenant_isolation_schema::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS, ROUTE_SHORT, RebacCheckQuery,
    RebacPolicyRequest, RebacPolicyResponse, RebacUpdateRequest, RelationTuple, SCHEMA_VERSION_V2,
};
pub use r22_authzed_rebac_tenant_isolation_service::{RebacService, evaluate_rebac_permission};
