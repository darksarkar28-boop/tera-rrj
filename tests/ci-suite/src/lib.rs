//! Feature `R34-F15`: Automated Contract, Load & Regression CI Suite (`tera-rrj-ci-suite`).

pub mod automated_contract_load_regression_ci_suite_adapter;
pub mod automated_contract_load_regression_ci_suite_schema;
pub mod automated_contract_load_regression_ci_suite_service;

pub use automated_contract_load_regression_ci_suite_adapter::CiSuiteAdapter;
pub use automated_contract_load_regression_ci_suite_schema::{
    CiQualityRequest, CiQualityResponse, CiQualityUpdateRequest, DriftFinding, ENTITY_TABLE,
    EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS, ROUTE_SHORT, SCHEMA_VERSION_V2, SchemaFieldSpec,
};
pub use automated_contract_load_regression_ci_suite_service::{
    CiSuiteService, detect_schema_drift,
};
