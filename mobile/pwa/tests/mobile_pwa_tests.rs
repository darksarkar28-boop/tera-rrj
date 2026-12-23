use std::sync::Arc;
use tempfile::TempDir;
use tera_rrj_kernel::{
    DagEdge, DagNode, DagSpec, KernelError, OtelRingBuffer, TenantResilienceController,
    WalUsageLedger,
};
use tera_rrj_mobile_pwa::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, MobilePwaAdapter, MobilePwaRequest,
    MobilePwaUpdateRequest, ROUTE_ALIAS, ROUTE_SHORT, compute_sync_digest_blake3,
    merge_monotonic_cursor,
};

fn setup_adapter(
    rate_capacity: f64,
) -> (
    TempDir,
    MobilePwaAdapter,
    Arc<WalUsageLedger>,
    Arc<TenantResilienceController>,
    Arc<OtelRingBuffer>,
) {
    let dir = TempDir::new().expect("tempdir");
    let ledger =
        Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).expect("ledger"));
    let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
    let otel = Arc::new(OtelRingBuffer::new(128));
    let adapter =
        MobilePwaAdapter::open(dir.path(), ledger.clone(), resilience.clone(), otel.clone())
            .expect("adapter");
    (dir, adapter, ledger, resilience, otel)
}

fn sample_req() -> MobilePwaRequest {
    MobilePwaRequest {
        id: None,
        device_id: "ios-pwa-001.prod".into(),
        storage_engine: "opfs".into(),
        sync_cursor: 42,
        pending_mutations: 3,
        push_endpoint: Some("https://fcm.googleapis.com/fcm/send/device-token-1".into()),
        lighthouse_pwa_score: 98,
        correlation_id: Some("corr-f34-1".into()),
        dag: None,
    }
}

#[test]
fn create_monotonic_cursor_lighthouse_sla_and_blake3_digest() {
    assert_eq!(FEATURE_ID, "R34-F34");
    assert_eq!(ROUTE_SHORT, "/api/v2/tera_rrj/pwa");
    assert_eq!(
        ROUTE_ALIAS,
        "/api/v2/tera_rrj/offline-first-responsive-pwa-push-alerts"
    );
    assert_eq!(
        EVENT_TYPE,
        "com.signet.r34.offline_first_responsive_pwa_push_alerts.v1"
    );
    assert_eq!(ENTITY_TABLE, "tera_rrj_mobile_sync_cursors_f34");

    assert_eq!(merge_monotonic_cursor(42, 10), 42);
    assert_eq!(merge_monotonic_cursor(42, 99), 99);

    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, replayed) = adapter
        .create_or_replay("tenant-a", "idem-create", sample_req())
        .expect("create");
    assert!(!replayed);
    assert_eq!(created.sync_cursor, 42);
    assert!(created.push_enabled);
    assert!(created.sla_met);
    assert_eq!(created.status, "sync_pending");

    let expected_digest = compute_sync_digest_blake3(
        "tenant-a",
        "ios-pwa-001.prod",
        "opfs",
        42,
        3,
        Some("https://fcm.googleapis.com/fcm/send/device-token-1"),
        98,
    );
    assert_eq!(created.sync_digest_blake3, expected_digest);
    assert_eq!(created.sync_digest_blake3.len(), 64);

    let mut below_sla = sample_req();
    below_sla.lighthouse_pwa_score = 94;
    let (low, _) = adapter
        .create_or_replay("tenant-a", "idem-low-sla", below_sla)
        .expect("create low sla");
    assert!(!low.sla_met);
}

#[test]
fn rejects_non_https_ssrf_push_endpoints_and_bad_storage_engine() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(20.0);

    let blocked_endpoints = [
        "http://fcm.googleapis.com/fcm/send/abc",
        "https://localhost/push",
        "https://127.0.0.1:8443/push",
        "https://169.254.169.254/latest/meta-data",
        "https://[::1]/push",
        "https://sub.localhost/hook",
    ];
    for (idx, endpoint) in blocked_endpoints.iter().enumerate() {
        let mut req = sample_req();
        req.push_endpoint = Some((*endpoint).to_string());
        let err = adapter
            .create_or_replay("tenant-a", &format!("idem-ssrf-{idx}"), req)
            .expect_err("expected validation error");
        assert!(matches!(err, KernelError::Validation(_)));
        assert_eq!(err.status_code(), 400);
    }

    let mut bad_engine = sample_req();
    bad_engine.storage_engine = "localstorage".into();
    let err = adapter
        .create_or_replay("tenant-a", "idem-bad-engine", bad_engine)
        .expect_err("expected validation error");
    assert!(matches!(err, KernelError::Validation(_)));
    assert_eq!(err.status_code(), 400);

    let mut bad_device = sample_req();
    bad_device.device_id = "bad device/id!".into();
    let err = adapter
        .create_or_replay("tenant-a", "idem-bad-device", bad_device)
        .expect_err("expected validation error");
    assert!(matches!(err, KernelError::Validation(_)));
    assert_eq!(err.status_code(), 400);

    let mut too_many = sample_req();
    too_many.pending_mutations = 10_001;
    let err = adapter
        .create_or_replay("tenant-a", "idem-too-many", too_many)
        .expect_err("expected validation error");
    assert!(matches!(err, KernelError::Validation(_)));
    assert_eq!(err.status_code(), 400);
}

#[test]
fn idempotent_replay_and_conflict() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, replayed) = adapter
        .create_or_replay("tenant-a", "idem-1", sample_req())
        .expect("create");
    assert!(!replayed);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let (again, replayed2) = adapter
        .create_or_replay("tenant-a", "idem-1", sample_req())
        .expect("replay");
    assert!(replayed2);
    assert_eq!(again.id, created.id);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let mut modified = sample_req();
    modified.sync_cursor = 99;
    let err = adapter
        .create_or_replay("tenant-a", "idem-1", modified)
        .expect_err("expected idempotency conflict");
    assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    assert_eq!(err.status_code(), 409);
}

#[test]
fn tenant_isolation_blocks_cross_tenant_read() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-iso", sample_req())
        .expect("create");
    assert!(adapter.get("tenant-b", &created.id).is_err());
    assert!(adapter.list("tenant-b").is_empty());
    assert_eq!(adapter.list("tenant-a").len(), 1);
}

#[test]
fn optimistic_locking_and_monotonic_cursor_update() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-opt", sample_req())
        .expect("create");

    let conflict = adapter
        .update_optimistic(
            "tenant-a",
            &created.id,
            MobilePwaUpdateRequest {
                expected_version: 99,
                storage_engine: None,
                sync_cursor: Some(100),
                pending_mutations: None,
                push_endpoint: None,
                lighthouse_pwa_score: None,
                correlation_id: None,
            },
        )
        .expect_err("expected version conflict");
    assert!(matches!(conflict, KernelError::VersionConflict { .. }));
    assert_eq!(conflict.status_code(), 409);

    // Incoming cursor smaller than current must not regress
    let updated = adapter
        .update_optimistic(
            "tenant-a",
            &created.id,
            MobilePwaUpdateRequest {
                expected_version: 1,
                storage_engine: Some("indexeddb".into()),
                sync_cursor: Some(10),
                pending_mutations: Some(0),
                push_endpoint: None,
                lighthouse_pwa_score: Some(96),
                correlation_id: Some("corr-f34-upd".into()),
            },
        )
        .expect("update");
    assert_eq!(updated.version, 2);
    assert_eq!(updated.sync_cursor, 42);
    assert_eq!(updated.storage_engine, "indexeddb");
    assert_eq!(updated.status, "synced");
    assert!(updated.sla_met);
    assert_ne!(updated.sync_digest_blake3, created.sync_digest_blake3);
}

#[test]
fn soft_delete_does_not_resurrect() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-del", sample_req())
        .expect("create");
    adapter
        .soft_delete("tenant-a", &created.id)
        .expect("soft delete");
    assert!(adapter.get("tenant-a", &created.id).is_err());
    assert!(adapter.list("tenant-a").is_empty());

    let resurrect_err = adapter
        .create_or_replay("tenant-a", "idem-del", sample_req())
        .expect_err("must not resurrect");
    assert!(matches!(resurrect_err, KernelError::NotFound(_)));
}

#[test]
fn per_tenant_degraded_mode_and_rate_limit() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(1.0);
    adapter.set_tenant_degraded("tenant-a", true);
    let (resp, _) = adapter
        .create_or_replay("tenant-a", "idem-deg", sample_req())
        .expect("create degraded");
    assert!(resp.degraded_mode);
    assert!(!resp.push_enabled);
    assert_eq!(resp.status, "degraded_offline_only");

    let err = adapter
        .create_or_replay("tenant-a", "idem-deg-2", sample_req())
        .expect_err("expected rate limit");
    assert!(matches!(err, KernelError::RateLimited(_)));
    assert_eq!(err.status_code(), 429);
}

#[test]
fn rejects_cyclic_dag() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let mut cyc = sample_req();
    cyc.dag = Some(DagSpec {
        nodes: vec![
            DagNode {
                id: "queue".into(),
                stage: "opfs".into(),
            },
            DagNode {
                id: "push".into(),
                stage: "webpush".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "queue".into(),
                to: "push".into(),
            },
            DagEdge {
                from: "push".into(),
                to: "queue".into(),
            },
        ],
    });
    let err = adapter
        .create_or_replay("tenant-a", "idem-cyc", cyc)
        .expect_err("expected cyclic DAG rejection");
    assert!(matches!(err, KernelError::Validation(_)));
    assert_eq!(err.status_code(), 400);
}

#[test]
fn wal_persistence_across_restart_sse_and_otel() {
    let (dir, adapter, ledger, res, otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-wal", sample_req())
        .expect("create");
    let events = adapter
        .build_sse_events("tenant-a", &created.id)
        .expect("sse events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, EVENT_TYPE);
    assert_eq!(adapter.otel_snapshot().len(), 1);
    drop(adapter);

    let reopened = MobilePwaAdapter::open(dir.path(), ledger, res, otel).expect("reopen");
    let loaded = reopened.get("tenant-a", &created.id).expect("get reopened");
    assert_eq!(loaded.id, created.id);
    assert_eq!(loaded.sync_cursor, created.sync_cursor);
    assert_eq!(loaded.sync_digest_blake3, created.sync_digest_blake3);
    assert_eq!(reopened.usage_units("tenant-a"), 1);
}
