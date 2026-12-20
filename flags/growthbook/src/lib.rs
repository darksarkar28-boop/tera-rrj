//! Feature `R34-F25`: R16 Feature Flags & Controlled Rollout SDK (`OWN-14`, `flags/growthbook`).

pub mod r16_feature_flags_controlled_rollout_sdk_adapter;
pub mod r16_feature_flags_controlled_rollout_sdk_schema;
pub mod r16_feature_flags_controlled_rollout_sdk_service;

pub use r16_feature_flags_controlled_rollout_sdk_adapter::FeatureFlagsAdapter;
pub use r16_feature_flags_controlled_rollout_sdk_schema::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, FeatureFlagRequest, FeatureFlagResponse,
    FeatureFlagUpdateRequest, ROUTE_ALIAS, ROUTE_SHORT,
};
pub use r16_feature_flags_controlled_rollout_sdk_service::{
    FeatureFlagsService, compute_sticky_bucket_bps, evaluate_rollout,
};
