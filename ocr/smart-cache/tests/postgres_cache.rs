//! Run only against an explicitly provided disposable PostgreSQL test database.
use r2d2_postgres::{
    PostgresConnectionManager,
    postgres::{Config, NoTls},
    r2d2::Pool,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Duration;
use tera_rrj_kernel::{KernelError, pg_usage::PgUsageLedger};
use tera_rrj_smart_cache::{FEATURE_ID, Retention, Scope, SmartCache, Source};

type Manager = PostgresConnectionManager<NoTls>;
fn pool(dsn: &str) -> Pool<Manager> {
    Pool::builder()
        .max_size(4)
        .connection_timeout(Duration::from_secs(5))
        .build(PostgresConnectionManager::new(
            dsn.parse::<Config>().unwrap(),
            NoTls,
        ))
        .unwrap()
}
fn scope(tenant: &str) -> Scope {
    Scope {
        tenant_id: tenant.into(),
        access_scope: "acl-v1".into(),
        model_sha256: [1; 32],
        config_sha256: [2; 32],
        schema_sha256: [3; 32],
    }
}
const CACHE: Retention = Retention::Cache { ttl_seconds: 86400 };
const RESULT: &[u8] = b"synthetic OCR result";

#[test]
fn real_postgres_cache_replicas_credit_isolation_and_expiry() {
    let dsn =
        std::env::var("TERA_RRJ_F55_TEST_DSN").expect("explicit disposable test database required");
    let state = pool(&dsn);
    let ledger = PgUsageLedger::from_pool(state.clone());
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let a = format!("f55-a-{suffix}");
    let b = format!("f55-b-{suffix}");
    let q = format!("f55-quota-{suffix}");
    let mut conn = state.get().unwrap();
    for (tenant, limit) in [(&a, 10_i64), (&b, 10), (&q, 0)] {
        conn.execute(
            "INSERT INTO tera_rrj.tera_rrj_usage_quotas(tenant_id,max_units) VALUES($1,$2)",
            &[tenant, &limit],
        )
        .unwrap();
    }
    drop(conn);
    let key = [7; 32]; // synthetic fixture key only
    let first =
        Arc::new(SmartCache::new(state.clone(), pool(&dsn), key, "fixture".into()).unwrap());
    let second = SmartCache::new(pool(&dsn), pool(&dsn), key, "fixture".into()).unwrap();
    let sa = scope(&a);
    let sb = scope(&b);
    let calls = Arc::new(AtomicUsize::new(0));
    let (started, entered) = mpsc::channel();
    let (release, wait) = mpsc::channel();
    let worker = {
        let first = Arc::clone(&first);
        let sa = sa.clone();
        let calls = Arc::clone(&calls);
        std::thread::spawn(move || {
            first
                .get_or_compute(&sa, CACHE, b"page", |input| {
                    assert_eq!(input, b"page");
                    calls.fetch_add(1, Ordering::SeqCst);
                    started.send(()).unwrap();
                    wait.recv_timeout(Duration::from_secs(5)).unwrap();
                    Ok(RESULT.to_vec())
                })
                .unwrap()
        })
    };
    entered.recv_timeout(Duration::from_secs(5)).unwrap();
    let busy = second
        .get_or_compute(&sa, CACHE, b"page", |_| panic!("duplicate OCR"))
        .err()
        .unwrap();
    assert_eq!(busy.status_code(), 429);
    release.send(()).unwrap();
    let fresh = worker.join().unwrap();
    assert_eq!(fresh.source, Source::Fresh);
    assert_eq!(fresh.charged_units, Some(1));
    assert_eq!(fresh.bytes, RESULT);
    assert_eq!(ledger.tenant_total_units(&a).unwrap(), 1);
    let hit = second
        .get_or_compute(&sa, CACHE, b"page", |_| panic!("cache hit invoked OCR"))
        .unwrap();
    assert_eq!(hit.source, Source::Hit);
    assert_eq!(hit.charged_units, Some(0));
    assert_eq!(hit.bytes, RESULT);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(ledger.tenant_total_units(&a).unwrap(), 1);

    let reopened = SmartCache::new(pool(&dsn), pool(&dsn), key, "fixture".into()).unwrap();
    assert_eq!(
        reopened
            .get_or_compute(&sa, CACHE, b"page", |_| panic!("persistent cache missed"))
            .unwrap()
            .source,
        Source::Hit
    );
    assert_eq!(
        second
            .get_or_compute(&sb, CACHE, b"page", |_| Ok(b"tenant b result".to_vec()))
            .unwrap()
            .source,
        Source::Fresh
    );
    assert_eq!(ledger.tenant_total_units(&b).unwrap(), 1);
    let revised = Scope {
        schema_sha256: [4; 32],
        ..sa.clone()
    };
    assert_eq!(
        second
            .get_or_compute(&revised, CACHE, b"page", |_| Ok(b"schema v2".to_vec()))
            .unwrap()
            .source,
        Source::Fresh
    );
    let acl = Scope {
        access_scope: "acl-v2".into(),
        ..sa.clone()
    };
    assert_eq!(
        second
            .get_or_compute(&acl, CACHE, b"page", |_| Ok(b"acl v2".to_vec()))
            .unwrap()
            .source,
        Source::Fresh
    );
    assert_eq!(ledger.tenant_total_units(&a).unwrap(), 3);

    let bypass = second
        .get_or_compute(&sa, Retention::Disabled, b"page", |_| {
            Ok(b"bypassed".to_vec())
        })
        .unwrap();
    assert_eq!(bypass.source, Source::Bypassed);
    assert_eq!(bypass.charged_units, None);
    assert_eq!(ledger.tenant_total_units(&a).unwrap(), 3);
    let qerr = second
        .get_or_compute(&scope(&q), CACHE, b"page", |_| Ok(RESULT.to_vec()))
        .err()
        .unwrap();
    assert!(matches!(qerr, KernelError::RateLimited(_)));
    assert_eq!(ledger.tenant_total_units(&q).unwrap(), 0);
    let mut conn = state.get().unwrap();
    let count:i64=conn.query_one("SELECT count(*) FROM tera_rrj.tera_rrj_feature_state WHERE feature_id=$1 AND tenant_id=$2",&[&FEATURE_ID,&q]).unwrap().get(0);
    assert_eq!(count, 0);
    let rows=conn.query("SELECT id,payload_json FROM tera_rrj.tera_rrj_feature_state WHERE feature_id=$1 AND tenant_id=$2",&[&FEATURE_ID,&a]).unwrap();
    assert_eq!(rows.len(), 3);
    for row in &rows {
        let payload: String = row.get(1);
        assert!(
            !payload.contains("synthetic OCR result")
                && !payload.contains("schema v2")
                && !payload.contains("acl v2")
        );
    }

    // Inject an expired synthetic cache record (no waiting for wall-clock TTL).
    // The maintenance path must scrub only the chosen tenant, preserving ledger.
    for tenant in [&a, &b] {
        conn.execute("INSERT INTO tera_rrj.tera_rrj_feature_state(feature_id,tenant_id,id,idempotency_key,request_fingerprint,status,payload_json,audit_checksum,version,created_at_ms,updated_at_ms) VALUES($1,$2,'expired-fixture','expired-fixture','expired-fixture','cached','{\"expires_ms\":1,\"ciphertext\":\"synthetic\"}','fixture',1,1,1)",&[&FEATURE_ID,tenant]).unwrap();
    }
    assert_eq!(second.purge_expired(&a, 1).unwrap(), 1);
    let cleared: (String, String) = {
        let row=conn.query_one("SELECT status,payload_json FROM tera_rrj.tera_rrj_feature_state WHERE feature_id=$1 AND tenant_id=$2 AND id='expired-fixture'",&[&FEATURE_ID,&a]).unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!(cleared, ("expired".into(), "{}".into()));
    let other:String=conn.query_one("SELECT status FROM tera_rrj.tera_rrj_feature_state WHERE feature_id=$1 AND tenant_id=$2 AND id='expired-fixture'",&[&FEATURE_ID,&b]).unwrap().get(0);
    assert_eq!(other, "cached");
    assert_eq!(ledger.tenant_total_units(&a).unwrap(), 3);
}
