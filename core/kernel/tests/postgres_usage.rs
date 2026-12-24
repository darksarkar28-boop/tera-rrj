#![cfg(feature = "postgres")]

use std::sync::{Arc, Barrier};
use std::thread;

use r2d2_postgres::{
    PostgresConnectionManager,
    postgres::{Client, NoTls},
    r2d2::Pool,
};
use tera_rrj_kernel::{KernelError, pg_usage::PgUsageLedger};

fn dsn() -> String {
    std::env::var("TERA_RRJ_TEST_DATABASE_URL").expect("disposable PostgreSQL database DSN")
}

fn store() -> PgUsageLedger<PostgresConnectionManager<NoTls>> {
    let manager = PostgresConnectionManager::new(dsn().parse().unwrap(), NoTls);
    PgUsageLedger::from_pool(Pool::builder().max_size(2).build(manager).unwrap())
}

fn quota(tenant: &str, limit: i64) {
    Client::connect(&dsn(), NoTls)
        .unwrap()
        .execute(
            "INSERT INTO tera_rrj.tera_rrj_usage_quotas (tenant_id, max_units) VALUES ($1, $2)",
            &[&tenant, &limit],
        )
        .unwrap();
}

#[test]
fn concurrent_replicas_cannot_overspend_a_tenant_quota() {
    quota("pg-quota-race", 10);
    quota("pg-quota-other-tenant", 10);
    let gate = Arc::new(Barrier::new(2));
    let workers = (0..2)
        .map(|i| {
            let replica = store();
            let gate = Arc::clone(&gate);
            thread::spawn(move || {
                gate.wait();
                replica.record_usage_once("pg-quota-race", "ocr", &format!("job-{i}"), 6)
            })
        })
        .collect::<Vec<_>>();
    let results = workers
        .into_iter()
        .map(|w| w.join().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(r, Err(KernelError::RateLimited(_))))
            .count(),
        1
    );
    let replica = store();
    assert_eq!(replica.tenant_total_units("pg-quota-race").unwrap(), 6);
    assert!(
        replica
            .record_usage_once("pg-quota-other-tenant", "ocr", "job-0", 10)
            .is_ok()
    );
    assert_eq!(
        replica.tenant_total_units("pg-quota-other-tenant").unwrap(),
        10
    );
}

#[test]
fn concurrent_same_job_is_replayed_without_double_charge() {
    quota("pg-quota-replay", 5);
    let gate = Arc::new(Barrier::new(2));
    let a = store();
    let b = store();
    let g = Arc::clone(&gate);
    let first = thread::spawn(move || {
        g.wait();
        a.record_usage_once("pg-quota-replay", "ocr", "job", 5)
            .unwrap()
    });
    gate.wait();
    let second = b
        .record_usage_once("pg-quota-replay", "ocr", "job", 5)
        .unwrap();
    let first = first.join().unwrap();
    assert_eq!(first.0, second.0);
    assert_ne!(first.1, second.1);
    assert_eq!(b.tenant_total_units("pg-quota-replay").unwrap(), 5);
    assert!(matches!(
        b.record_usage_once("pg-quota-replay", "ocr", "job", 4),
        Err(KernelError::IdempotencyConflict(_))
    ));
    assert!(matches!(
        b.record_usage_once("pg-quota-unknown", "ocr", "job", 1),
        Err(KernelError::RateLimited(_))
    ));
    assert!(matches!(
        b.record_usage_once("pg-quota-replay", "ocr", "job", 0),
        Err(KernelError::Validation(_))
    ));
}
