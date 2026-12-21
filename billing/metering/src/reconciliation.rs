//! Read-only billing estimates sourced from the foundation's committed usage ledger.

use crate::{BillingPlanTier, FEATURE_ID, UsageWindowSummary, compute_windowed_overage_cents};
use postgres::GenericClient;
use tera_rrj_kernel::KernelError;

const MAX_WINDOW_MS: u64 = 366 * 24 * 60 * 60 * 1000;

// PostgreSQL sums BIGINT as NUMERIC. Keep full precision through the conversion;
// do not narrow it to a database BIGINT or a floating-point number.
const TENANT_WINDOW: &str = "
    SELECT COALESCE(SUM(units_consumed), 0)::text
    FROM tera_rrj.tera_rrj_usage_ledger
    WHERE tenant_id = $1 AND recorded_at_ms >= $2 AND recorded_at_ms < $3
      AND feature_id <> $4";

/// Policy resolved internally by the caller; never deserialize this from an HTTP body.
#[derive(Debug, Clone, Copy)]
pub struct BillingPolicy {
    pub tier: BillingPlanTier,
    pub allow_overage: bool,
    pub hard_cap_units: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct LedgerEstimate {
    pub usage: UsageWindowSummary,
    pub within_policy: bool,
}

/// An advisory estimate from committed ledger entries in `[start_ms, end_ms)`.
///
/// Require the authenticated tenant and server-owned, effective plan version from
/// the caller. Use a hostname-verified TLS connection with a SELECT-only DB role.
/// This does not authorize jobs, update quotas, emit Stripe meter events, or invoice.
pub fn estimate_from_ledger(
    client: &mut impl GenericClient,
    tenant: &str,
    start_ms: u64,
    end_ms: u64,
    policy: BillingPolicy,
) -> Result<LedgerEstimate, KernelError> {
    if tenant.trim() != tenant
        || tenant.is_empty()
        || tenant.len() > 128
        || tenant.chars().any(char::is_control)
    {
        return Err(KernelError::Validation(
            "Invalid billing tenant identifier".into(),
        ));
    }
    let (start, end) = window(start_ms, end_ms)?;
    if policy.tier == BillingPlanTier::Free && policy.allow_overage {
        return Err(KernelError::Validation(
            "Free tier cannot enable metered overage billing".into(),
        ));
    }
    let result = client
        .query_one(TENANT_WINDOW, &[&tenant, &start, &end, &FEATURE_ID])
        .map_err(|_| KernelError::Io(std::io::Error::other("Billing usage ledger unavailable")))?;
    let raw: String = result
        .try_get(0)
        .map_err(|_| KernelError::Corruption("Invalid billing sum result type".into()))?;
    summarize(start_ms, end_ms, policy, &raw)
}

fn window(start_ms: u64, end_ms: u64) -> Result<(i64, i64), KernelError> {
    let invalid = || KernelError::Validation("Invalid billing window bounds".into());
    let duration = end_ms.checked_sub(start_ms).ok_or_else(invalid)?;
    if duration == 0 || duration > MAX_WINDOW_MS {
        return Err(invalid());
    }
    Ok((
        i64::try_from(start_ms).map_err(|_| invalid())?,
        i64::try_from(end_ms).map_err(|_| invalid())?,
    ))
}

fn summarize(
    start_ms: u64,
    end_ms: u64,
    policy: BillingPolicy,
    raw: &str,
) -> Result<LedgerEstimate, KernelError> {
    let units = raw
        .parse::<u64>()
        .map_err(|_| KernelError::Corruption("Billing usage sum exceeds supported range".into()))?;
    let (overage_units, overage_cents) =
        compute_windowed_overage_cents(policy.tier, units, policy.allow_overage);
    Ok(LedgerEstimate {
        usage: UsageWindowSummary {
            period_start_ms: start_ms,
            period_end_ms: end_ms,
            metered_units: units,
            included_units: policy.tier.included_units(),
            overage_units,
            overage_cents,
        },
        within_policy: policy.hard_cap_units.is_none_or(|cap| units <= cap)
            && (overage_units == 0 || policy.allow_overage),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_rejects_zero_reversal_overlong_and_bigint_overflow() {
        assert_eq!(window(0, 1).unwrap(), (0, 1));
        for (start, end) in [
            (1, 1),
            (2, 1),
            (0, MAX_WINDOW_MS + 1),
            (i64::MAX as u64, i64::MAX as u64 + 1),
        ] {
            assert!(window(start, end).is_err());
        }
    }

    #[test]
    fn rounded_overage_and_policy_are_based_on_full_integer_sum() {
        let policy = BillingPolicy {
            tier: BillingPlanTier::Pro,
            allow_overage: true,
            hard_cap_units: Some(51_000),
        };
        let estimate = summarize(0, 1, policy, "51001").unwrap();
        assert_eq!(estimate.usage.overage_units, 1_001);
        assert_eq!(estimate.usage.overage_cents, 800);
        assert!(!estimate.within_policy);
        assert!(summarize(0, 1, policy, "-1").is_err());
        assert!(summarize(0, 1, policy, "18446744073709551616").is_err());
        assert_eq!(
            summarize(0, 1, policy, "9223372036854775808")
                .unwrap()
                .usage
                .metered_units,
            9_223_372_036_854_775_808
        );
    }
}
