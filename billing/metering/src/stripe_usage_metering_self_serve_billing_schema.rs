//! Strict `OWN-14` schema and validation for `R34-F20` Stripe/Usage Metering & Self-Serve Billing.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F20";
pub const ENTITY_TABLE: &str = "tera_rrj_billing_entitlements_f20";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/billing";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/stripe-usage-metering-self-serve-billing";
pub const EVENT_TYPE: &str = "com.signet.r34.stripe_usage_metering_self_serve_billing.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingPlanTier {
    Free,
    Pro,
    Team,
    Enterprise,
}

impl BillingPlanTier {
    #[must_use]
    pub fn included_units(self) -> u64 {
        match self {
            Self::Free => 1_000,
            Self::Pro => 50_000,
            Self::Team => 250_000,
            Self::Enterprise => 2_500_000,
        }
    }

    #[must_use]
    pub fn unit_overage_cents_per_1k(self) -> u64 {
        match self {
            Self::Free => 0,
            Self::Pro => 400,
            Self::Team => 300,
            Self::Enterprise => 180,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UsageWindowSummary {
    pub period_start_ms: u64,
    pub period_end_ms: u64,
    pub metered_units: u64,
    pub included_units: u64,
    pub overage_units: u64,
    pub overage_cents: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingEntitlementRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub stripe_customer_ref: String,
    pub plan_tier: BillingPlanTier,
    pub period_start_ms: u64,
    pub period_end_ms: u64,
    pub metered_units: u64,
    pub hard_cap_units: Option<u64>,
    pub allow_overage: bool,
    pub cached_entitlement_sla_ms: u32,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingEntitlementUpdateRequest {
    pub expected_version: u64,
    pub plan_tier: Option<BillingPlanTier>,
    pub additional_metered_units: u64,
    pub allow_overage: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BillingEntitlementResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub stripe_customer_ref: String,
    pub plan_tier: BillingPlanTier,
    /// WAL records are previews, not trusted settlement or admission decisions.
    #[serde(default)]
    pub authoritative: bool,
    pub entitlement_active: bool,
    pub allow_overage: bool,
    pub hard_cap_units: Option<u64>,
    pub usage_window: UsageWindowSummary,
    pub entitlement_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn validate_request(req: &BillingEntitlementRequest) -> Result<(), KernelError> {
    let cust = req.stripe_customer_ref.trim();
    if cust.is_empty() || cust.len() > 96 || !cust.starts_with("cus_") {
        return Err(KernelError::Validation(
            "stripe_customer_ref must start with 'cus_' and be 5..=96 chars".into(),
        ));
    }
    if !cust
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(KernelError::Validation(
            "stripe_customer_ref contains invalid characters".into(),
        ));
    }
    if req.period_end_ms <= req.period_start_ms {
        return Err(KernelError::Validation(
            "period_end_ms must be strictly greater than period_start_ms".into(),
        ));
    }
    if req.cached_entitlement_sla_ms == 0 || req.cached_entitlement_sla_ms > 10 {
        return Err(KernelError::Validation(
            "cached_entitlement_sla_ms must be within 1..=10ms SLA".into(),
        ));
    }
    if req.plan_tier == BillingPlanTier::Free && req.allow_overage {
        return Err(KernelError::Validation(
            "Free tier cannot enable metered overage billing".into(),
        ));
    }
    if let Some(cap) = req.hard_cap_units
        && cap < req.plan_tier.included_units()
    {
        return Err(KernelError::Validation(
            "hard_cap_units cannot be smaller than plan included_units".into(),
        ));
    }
    Ok(())
}
