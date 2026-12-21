//! Feature `R34-F20`: Stripe/Usage Metering & Self-Serve Billing (`OWN-14`, `billing/metering`).

pub mod reconciliation;
pub mod stripe_usage_metering_self_serve_billing_adapter;
pub mod stripe_usage_metering_self_serve_billing_schema;
pub mod stripe_usage_metering_self_serve_billing_service;

pub use stripe_usage_metering_self_serve_billing_adapter::BillingAdapter;
pub use stripe_usage_metering_self_serve_billing_schema::{
    BillingEntitlementRequest, BillingEntitlementResponse, BillingEntitlementUpdateRequest,
    BillingPlanTier, ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS, ROUTE_SHORT,
    UsageWindowSummary,
};
pub use stripe_usage_metering_self_serve_billing_service::{
    BillingEntitlementService, compute_windowed_overage_cents,
};
