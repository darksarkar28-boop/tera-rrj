use std::collections::BTreeMap;
use std::sync::Arc;
use tempfile::TempDir;
use tera_rrj_crdt::{
    CrdtCollabAdapter, CrdtSnapshotRequest, CrdtSnapshotUpdateRequest, EVENT_TYPE, FEATURE_ID,
    MAX_CONCURRENT_EDITORS, PresenceCursor, compute_snapshot_digest, merge_state_vectors,
};
use tera_rrj_kernel::{
    DagEdge, DagNode, DagSpec, KernelError, OtelRingBuffer, TenantResilienceController,
    WalUsageLedger,
};

fn setup_adapter(
    rate_capacity: f64,
) -> (
    TempDir,
    CrdtCollabAdapter,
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
        CrdtCollabAdapter::open(dir.path(), ledger.clone(), resilience.clone(), otel.clone())
            .expect("adapter");
    (dir, adapter, ledger, resilience, otel)
}

fn sample_req() -> CrdtSnapshotRequest {
    let mut sv = BTreeMap::new();
    sv.insert("client-a".into(), 3);
    sv.insert("client-b".into(), 7);
    CrdtSnapshotRequest {
        id: None,
        doc_id: "doc-architecture-v1".into(),
        state_vector: sv,
        content: "Initial multiplayer CRDT paragraph.".into(),
        presence_cursors: vec![
            PresenceCursor {
                actor_id: "editor-1".into(),
                block_id: "blk-1".into(),
                offset: 12,
                active: true,
            },
            PresenceCursor {
                actor_id: "editor-2".into(),
                block_id: "blk-2".into(),
                offset: 4,
                active: false,
            },
        ],
        propagation_p95_ms: 18,
        dag: None,
        correlation_id: Some("corr-f22-test".into()),
    }
}

#[test]
fn creates_snapshot_with_canonical_blake3_digest_and_otel() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(20.0);
    let req = sample_req();
    let expected_digest = compute_snapshot_digest(&req.doc_id, &req.state_vector, &req.content);

    let (resp, replayed) = adapter
        .create_or_replay("tenant-a", "idem-1", req)
        .expect("create");
    assert!(!replayed);
    assert_eq!(resp.feature_id, FEATURE_ID);
    assert_eq!(resp.status, "synced");
    assert_eq!(resp.version, 1);
    assert_eq!(resp.active_editor_count, 1);
    assert!(resp.presence_sla_met);
    assert_eq!(resp.snapshot_digest_blake3.len(), 64);
    assert_eq!(resp.snapshot_digest_blake3, expected_digest);
    assert_eq!(adapter.usage_units("tenant-a"), 1);
    assert!(!adapter.otel_snapshot().is_empty());

    let events = adapter
        .build_sse_events("tenant-a", &resp.id)
        .expect("sse events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].specversion, "1.0");
    assert_eq!(events[0].event_type, EVENT_TYPE);
}

#[test]
fn merge_state_vectors_is_commutative_idempotent_and_associative() {
    let mut a = BTreeMap::new();
    a.insert("c1".into(), 5);
    a.insert("c2".into(), 2);

    let mut b = BTreeMap::new();
    b.insert("c2".into(), 9);
    b.insert("c3".into(), 4);

    let mut c = BTreeMap::new();
    c.insert("c1".into(), 3);
    c.insert("c3".into(), 10);

    let ab = merge_state_vectors(&a, &b);
    let ba = merge_state_vectors(&b, &a);
    assert_eq!(ab, ba, "merge must be commutative");

    let aa = merge_state_vectors(&a, &a);
    assert_eq!(aa, a, "merge must be idempotent");

    let ab_c = merge_state_vectors(&ab, &c);
    let a_bc = merge_state_vectors(&a, &merge_state_vectors(&b, &c));
    assert_eq!(ab_c, a_bc, "merge must be associative");

    assert_eq!(ab_c.get("c1"), Some(&5));
    assert_eq!(ab_c.get("c2"), Some(&9));
    assert_eq!(ab_c.get("c3"), Some(&10));
}

#[test]
fn enforces_idempotent_replay_and_payload_mismatch_conflict() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(20.0);
    let (first, r1) = adapter
        .create_or_replay("tenant-a", "idem-x", sample_req())
        .expect("first");
    assert!(!r1);

    let (second, r2) = adapter
        .create_or_replay("tenant-a", "idem-x", sample_req())
        .expect("replay");
    assert!(r2);
    assert_eq!(first.id, second.id);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let mut mutated = sample_req();
    mutated.content = "Conflicting payload".into();
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "idem-x", mutated),
        Err(e) if e.status_code() == 409
    ));
}

#[test]
fn isolates_tenants_strictly() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(20.0);
    let (created, _) = adapter
        .create_or_replay("tenant-alpha", "idem-t", sample_req())
        .expect("create");

    assert!(adapter.get("tenant-alpha", &created.id).is_ok());
    assert!(matches!(
        adapter.get("tenant-beta", &created.id),
        Err(KernelError::NotFound(_))
    ));
    assert_eq!(adapter.list("tenant-alpha").len(), 1);
    assert!(adapter.list("tenant-beta").is_empty());
}

#[test]
fn enforces_optimistic_lock_409_and_merges_state_vector_delta() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(20.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-u", sample_req())
        .expect("create");

    let mut delta = BTreeMap::new();
    delta.insert("client-a".into(), 1); // lower than stored 3 -> must stay 3
    delta.insert("client-b".into(), 11); // higher than stored 7 -> must advance to 11
    delta.insert("client-c".into(), 4); // new client -> inserted as 4

    let stale = CrdtSnapshotUpdateRequest {
        expected_version: 99,
        state_vector_delta: delta.clone(),
        content: None,
        presence_cursors: None,
        propagation_p95_ms: None,
    };
    assert!(matches!(
        adapter.update_optimistic("tenant-a", &created.id, stale),
        Err(e) if e.status_code() == 409
    ));

    let valid = CrdtSnapshotUpdateRequest {
        expected_version: 1,
        state_vector_delta: delta,
        content: Some("Updated multiplayer CRDT paragraph.".into()),
        presence_cursors: None,
        propagation_p95_ms: Some(22),
    };
    let updated = adapter
        .update_optimistic("tenant-a", &created.id, valid)
        .expect("update");
    assert_eq!(updated.version, 2);
    assert_eq!(updated.state_vector.get("client-a"), Some(&3));
    assert_eq!(updated.state_vector.get("client-b"), Some(&11));
    assert_eq!(updated.state_vector.get("client-c"), Some(&4));
    assert_eq!(
        updated.snapshot_digest_blake3,
        compute_snapshot_digest(&updated.doc_id, &updated.state_vector, &updated.content)
    );
}

#[test]
fn soft_delete_prevents_resurrection_and_preserves_usage_ledger() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(20.0);
    let req = sample_req();
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-del", req.clone())
        .expect("create");
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    adapter
        .soft_delete("tenant-a", &created.id)
        .expect("soft delete");
    assert!(matches!(
        adapter.get("tenant-a", &created.id),
        Err(KernelError::NotFound(_))
    ));
    assert!(adapter.list("tenant-a").is_empty());
    assert!(
        adapter
            .create_or_replay("tenant-a", "idem-del", req)
            .is_err()
    );
    assert_eq!(adapter.usage_units("tenant-a"), 1);
}

#[test]
fn validates_presence_bounds_duplicates_sla_flag_and_cyclic_dag() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(20.0);

    // 25+ editors meeting <40ms P95 SLA
    let mut ok_req = sample_req();
    ok_req.presence_cursors = (0..30)
        .map(|i| PresenceCursor {
            actor_id: format!("editor-{i}"),
            block_id: "blk-shared".into(),
            offset: i,
            active: true,
        })
        .collect();
    ok_req.propagation_p95_ms = 39;
    let (ok_resp, _) = adapter
        .create_or_replay("tenant-a", "idem-sla-ok", ok_req)
        .expect("sla ok");
    assert_eq!(ok_resp.active_editor_count, 30);
    assert!(ok_resp.presence_sla_met);
    assert_eq!(ok_resp.status, "synced");

    // 25+ editors breaching <40ms P95 SLA
    let mut breach_req = sample_req();
    breach_req.doc_id = "doc-sla-breach".into();
    breach_req.propagation_p95_ms = 45;
    let (breach_resp, _) = adapter
        .create_or_replay("tenant-a", "idem-sla-breach", breach_req)
        .expect("sla breach recorded");
    assert!(!breach_resp.presence_sla_met);
    assert_eq!(breach_resp.status, "synced_sla_breach");

    // Exceeding MAX_CONCURRENT_EDITORS (250) rejected
    let mut too_many = sample_req();
    too_many.presence_cursors = (0..=MAX_CONCURRENT_EDITORS)
        .map(|i| PresenceCursor {
            actor_id: format!("editor-{i}"),
            block_id: "blk-1".into(),
            offset: i,
            active: true,
        })
        .collect();
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "idem-too-many", too_many),
        Err(KernelError::Validation(_))
    ));

    // Duplicate actor cursor rejected
    let mut dup_req = sample_req();
    dup_req.presence_cursors.push(PresenceCursor {
        actor_id: "editor-1".into(),
        block_id: "blk-3".into(),
        offset: 0,
        active: true,
    });
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "idem-dup", dup_req),
        Err(KernelError::Validation(_))
    ));

    // Cyclic DAG rejected
    let mut cyclic_req = sample_req();
    cyclic_req.dag = Some(DagSpec {
        nodes: vec![
            DagNode {
                id: "n1".into(),
                stage: "merge".into(),
            },
            DagNode {
                id: "n2".into(),
                stage: "broadcast".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "n1".into(),
                to: "n2".into(),
            },
            DagEdge {
                from: "n2".into(),
                to: "n1".into(),
            },
        ],
    });
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "idem-dag", cyclic_req),
        Err(KernelError::Validation(_))
    ));
}

#[test]
fn isolates_degraded_mode_and_rate_limit_429_per_tenant() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(1.0);
    adapter.set_tenant_degraded("tenant-deg", true);

    let (resp, _) = adapter
        .create_or_replay("tenant-deg", "idem-deg-1", sample_req())
        .expect("degraded create");
    assert!(resp.degraded_mode);
    assert_eq!(resp.status, "degraded_local_buffer");

    assert!(matches!(
        adapter.create_or_replay("tenant-deg", "idem-deg-2", sample_req()),
        Err(KernelError::RateLimited(_))
    ));

    let (healthy, _) = adapter
        .create_or_replay("tenant-ok", "idem-ok-1", sample_req())
        .expect("healthy tenant unaffected");
    assert!(!healthy.degraded_mode);
    assert_eq!(healthy.status, "synced");
}

#[test]
fn persists_crdt_snapshots_across_wal_restart() {
    let dir = TempDir::new().expect("tempdir");
    let created_id: String;
    let created_digest: String;

    {
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).expect("l1"));
        let res = Arc::new(TenantResilienceController::new(20.0, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(64));
        let adapter = CrdtCollabAdapter::open(dir.path(), ledger, res, otel).expect("open1");

        let (resp, _) = adapter
            .create_or_replay("tenant-persist", "idem-p1", sample_req())
            .expect("create");
        created_id = resp.id;
        created_digest = resp.snapshot_digest_blake3;
    }

    let ledger =
        Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).expect("l2"));
    let res = Arc::new(TenantResilienceController::new(20.0, 0.0));
    let otel = Arc::new(OtelRingBuffer::new(64));
    let reloaded = CrdtCollabAdapter::open(dir.path(), ledger, res, otel).expect("open2");

    let fetched = reloaded
        .get("tenant-persist", &created_id)
        .expect("persisted record");
    assert_eq!(fetched.id, created_id);
    assert_eq!(fetched.snapshot_digest_blake3, created_digest);
    assert_eq!(fetched.state_vector.get("client-b"), Some(&7));
    assert_eq!(reloaded.usage_units("tenant-persist"), 1);
}
