//! Run only against a disposable migrated PostgreSQL fixture with a read-only login.

use native_tls::TlsConnector;
use postgres::{Config, config::SslMode};
use postgres_native_tls::MakeTlsConnector;
use tera_rrj_billing::{
    BillingPlanTier,
    reconciliation::{BillingPolicy, estimate_from_ledger},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dsn = std::env::var("TERA_RRJ_TEST_BILLING_DATABASE_URL")?;
    let mut config: Config = dsn.parse()?;
    config.ssl_mode(SslMode::Require);
    let mut client = config.connect(MakeTlsConnector::new(TlsConnector::new()?))?;
    let policy = BillingPolicy {
        tier: BillingPlanTier::Pro,
        allow_overage: true,
        hard_cap_units: None,
    };
    let tenant_a = estimate_from_ledger(&mut client, "fixture-a", 100, 200, policy)?;
    let tenant_b = estimate_from_ledger(&mut client, "fixture-b", 100, 200, policy)?;
    let empty = estimate_from_ledger(&mut client, "fixture-empty", 100, 200, policy)?;
    assert_eq!(tenant_a.usage.metered_units, 51_001);
    assert_eq!(tenant_a.usage.overage_cents, 800);
    assert_eq!(tenant_b.usage.metered_units, 77);
    assert_eq!(empty.usage.metered_units, 0);
    assert_eq!(
        estimate_from_ledger(&mut client, "fixture-a", 200, 201, policy)?
            .usage
            .metered_units,
        900
    );
    println!(
        "Verified tenant windows, exclusive end, empty window, legacy bookkeeping exclusion, and estimated overage."
    );
    Ok(())
}
