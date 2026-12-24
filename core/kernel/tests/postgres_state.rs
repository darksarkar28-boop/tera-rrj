#![cfg(feature = "postgres")]

use std::{
    sync::{Arc, Barrier},
    thread,
};

use r2d2_postgres::{PostgresConnectionManager, postgres::NoTls, r2d2::Pool};
use tera_rrj_kernel::{FeatureStateRecord, KernelError, pg_state::PgFeatureStore};

fn store(feature: &str) -> PgFeatureStore<PostgresConnectionManager<NoTls>> {
    let dsn =
        std::env::var("TERA_RRJ_TEST_DATABASE_URL").expect("disposable PostgreSQL database DSN");
    let pool = Pool::builder()
        .max_size(2)
        .build(PostgresConnectionManager::new(dsn.parse().unwrap(), NoTls))
        .unwrap();
    PgFeatureStore::from_pool(pool, feature).unwrap()
}

fn record(tenant: &str, id: &str, key: &str) -> FeatureStateRecord {
    FeatureStateRecord {
        id: id.into(),
        tenant_id: tenant.into(),
        idempotency_key: key.into(),
        request_fingerprint: "fingerprint-1".into(),
        status: "created".into(),
        payload_json: r#"{"input":"hello"}"#.into(),
        audit_checksum: "checksum-1".into(),
        version: 1,
        deleted_at_ms: None,
        created_at_ms: 1,
        updated_at_ms: 1,
    }
}

#[test]
fn concurrent_replays_do_not_create_duplicate_feature_records() {
    let first = store("test-replay");
    let second = store("test-replay");
    let gate = Arc::new(Barrier::new(2));
    let other_gate = Arc::clone(&gate);
    let thread = thread::spawn(move || {
        other_gate.wait();
        first
            .create_idempotent(record("tenant", "id1", "key"))
            .unwrap()
    });
    gate.wait();
    let result = second
        .create_idempotent(record("tenant", "id2", "key"))
        .unwrap();
    let other = thread.join().unwrap();
    assert_eq!(result.0, other.0);
    assert_ne!(result.1, other.1);
    let mut conflict = record("tenant", "id3", "key");
    conflict.request_fingerprint = "different".into();
    assert!(matches!(
        second.create_idempotent(conflict),
        Err(KernelError::IdempotencyConflict(_))
    ));
}

#[test]
fn one_of_two_competing_versioned_writes_wins() {
    let first = store("test-race");
    let second = store("test-race");
    first
        .create_idempotent(record("tenant", "id", "key"))
        .unwrap();
    let gate = Arc::new(Barrier::new(2));
    let other_gate = Arc::clone(&gate);
    let worker = thread::spawn(move || {
        other_gate.wait();
        first.update_optimistic("tenant", "id", 1, "queued", "{}", "audit-a")
    });
    gate.wait();
    let results = [
        second.update_optimistic("tenant", "id", 1, "running", "{}", "audit-b"),
        worker.join().unwrap(),
    ];
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|r| matches!(
                r,
                Err(KernelError::VersionConflict {
                    expected: 1,
                    actual: 2
                })
            ))
            .count(),
        1
    );
    assert_eq!(
        second
            .get_for_tenant("tenant", "id")
            .unwrap()
            .unwrap()
            .version,
        2
    );
}

#[test]
fn delete_cannot_resurrect_and_pagination_is_tenant_and_feature_scoped() {
    let a = store("test-scope-a");
    let b = store("test-scope-b");
    let x = record("tenant-a", "1", "key-1");
    a.create_idempotent(x.clone()).unwrap();
    a.create_idempotent(record("tenant-a", "2", "key-2"))
        .unwrap();
    a.create_idempotent(record("tenant-b", "1", "key-1"))
        .unwrap();
    b.create_idempotent(record("tenant-b", "1", "key-1"))
        .unwrap();
    assert!(b.get_for_tenant("tenant-a", "1").unwrap().is_none());
    assert!(a.get_for_tenant("unknown", "1").unwrap().is_none());
    let first = a.list_for_tenant("tenant-a", None, 1).unwrap();
    assert_eq!(first, vec![x.clone()]);
    assert_eq!(
        a.list_for_tenant("tenant-a", Some(&first[0].id), 1)
            .unwrap()[0]
            .id,
        "2"
    );
    let deleted = a.soft_delete("tenant-a", "1", 1).unwrap();
    assert_eq!(deleted.status, "deleted");
    assert!(deleted.deleted_at_ms.is_some());
    assert!(a.get_for_tenant("tenant-a", "1").unwrap().is_none());
    assert!(a.get_for_tenant("tenant-b", "1").unwrap().is_some());
    assert!(matches!(
        a.create_idempotent(x),
        Err(KernelError::NotFound(_))
    ));
    assert!(matches!(
        a.create_idempotent(record("tenant-a", "1", "another-key")),
        Err(KernelError::IdempotencyConflict(_))
    ));
    assert!(matches!(
        a.update_optimistic("tenant-a", "1", 2, "active", "{}", "a"),
        Err(KernelError::NotFound(_))
    ));
}

#[test]
fn a_delete_racing_an_update_cannot_remove_the_winning_revision() {
    let writer = store("test-delete-race");
    let deleter = store("test-delete-race");
    writer
        .create_idempotent(record("tenant", "id", "key"))
        .unwrap();
    let gate = Arc::new(Barrier::new(2));
    let other = Arc::clone(&gate);
    let worker = thread::spawn(move || {
        other.wait();
        writer.update_optimistic("tenant", "id", 1, "done", "{}", "audit")
    });
    gate.wait();
    let removed = deleter.soft_delete("tenant", "id", 1);
    let updated = worker.join().unwrap();
    let live = deleter.get_for_tenant("tenant", "id").unwrap();
    match (removed, updated) {
        (Ok(tombstone), Err(KernelError::NotFound(_))) => {
            assert_eq!(tombstone.version, 2);
            assert!(tombstone.deleted_at_ms.is_some());
            assert!(live.is_none());
        }
        (
            Err(KernelError::VersionConflict {
                expected: 1,
                actual: 2,
            }),
            Ok(saved),
        ) => {
            assert_eq!(saved.version, 2);
            assert_eq!(live, Some(saved));
        }
        other => panic!("inconsistent mutation results: {other:?}"),
    }
}
