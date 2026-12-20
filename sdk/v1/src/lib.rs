//! Feature `R34-F16`: Frozen v1.0 OpenAPI/gRPC & Typed Client SDKs (`tera-rrj-sdk-v1`).

pub mod frozen_v1_0_openapi_grpc_typed_client_sdks_adapter;
pub mod frozen_v1_0_openapi_grpc_typed_client_sdks_schema;
pub mod frozen_v1_0_openapi_grpc_typed_client_sdks_service;

pub use frozen_v1_0_openapi_grpc_typed_client_sdks_adapter::SdkV1Adapter;
pub use frozen_v1_0_openapi_grpc_typed_client_sdks_schema::{
    ALLOWED_LANGUAGES, ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, FROZEN_API_VERSION,
    OPENAPI_SPEC_VERSION, ROUTE_ALIAS, ROUTE_SHORT, SdkV1Record, SdkV1Request, SdkV1Response,
    SdkV1UpdateRequest, compute_contract_fingerprint, compute_schema_freeze_checksum,
};
pub use frozen_v1_0_openapi_grpc_typed_client_sdks_service::{SdkV1Error, SdkV1Service};
