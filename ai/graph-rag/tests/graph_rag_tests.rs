use std::sync::Arc;
use tempfile::TempDir;
use tera_rrj_graph_rag::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, GraphEntity, GraphRagAdapter, GraphRagRequest,
    GraphRagUpdateRequest, GraphRelation, ROUTE_ALIAS, ROUTE_SHORT, compute_enrichment_score,
    compute_subgraph_digest_blake3, traverse_multi_hop_subgraph,
};
use tera_rrj_kernel::{
    DagEdge, DagNode, DagSpec, KernelError, OtelRingBuffer, TenantResilienceController,
    WalUsageLedger,
};

fn setup_adapter(
    rate_capacity: f64,
) -> (
    TempDir,
    GraphRagAdapter,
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
        GraphRagAdapter::open(dir.path(), ledger.clone(), resilience.clone(), otel.clone())
            .expect("open adapter");
    (dir, adapter, ledger, resilience, otel)
}

fn sample_entities() -> Vec<GraphEntity> {
    vec![
        GraphEntity {
            id: "e1".into(),
            label: "Invoice".into(),
            entity_type: "document".into(),
        },
        GraphEntity {
            id: "e2".into(),
            label: "Vendor".into(),
            entity_type: "org".into(),
        },
        GraphEntity {
            id: "e3".into(),
            label: "Contract".into(),
            entity_type: "document".into(),
        },
        GraphEntity {
            id: "e4".into(),
            label: "Clause".into(),
            entity_type: "policy".into(),
        },
    ]
}

fn sample_relations() -> Vec<GraphRelation> {
    vec![
        GraphRelation {
            source_id: "e1".into(),
            target_id: "e2".into(),
            relation: "billed_by".into(),
            weight: 1.0,
        },
        GraphRelation {
            source_id: "e2".into(),
            target_id: "e3".into(),
            relation: "governed_by".into(),
            weight: 0.8,
        },
        GraphRelation {
            source_id: "e3".into(),
            target_id: "e4".into(),
            relation: "contains".into(),
            weight: 0.5,
        },
    ]
}

fn sample_request() -> GraphRagRequest {
    GraphRagRequest {
        id: None,
        seed_entity_id: "e1".into(),
        max_hops: 2,
        entities: sample_entities(),
        relations: sample_relations(),
        correlation_id: Some("corr-f28-1".into()),
        dag: None,
    }
}

#[test]
fn create_multi_hop_bfs_and_blake3_digest() {
    assert_eq!(FEATURE_ID, "R34-F28");
    assert_eq!(ROUTE_SHORT, "/api/v2/tera_rrj/graph-rag");
    assert_eq!(
        ROUTE_ALIAS,
        "/api/v2/tera_rrj/r42-lightrag-multi-hop-context-enrichment"
    );
    assert_eq!(
        EVENT_TYPE,
        "com.signet.r34.r42_lightrag_multi_hop_context_enrichment.v1"
    );
    assert_eq!(ENTITY_TABLE, "tera_rrj_graph_sync_entities_f28");

    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (resp, replayed) = adapter
        .create_or_replay("tenant-a", "idem-bfs", sample_request())
        .expect("create");
    assert!(!replayed);
    assert_eq!(resp.reachable_entity_ids, vec!["e1", "e2", "e3"]);
    assert_eq!(resp.reachable_edge_count, 2);
    assert_eq!(resp.effective_hops, 2);
    assert!(!resp.degraded_mode);

    let expected_score = compute_enrichment_score("e1", 2, &sample_entities(), &sample_relations());
    assert!((resp.enrichment_score - 1.4).abs() < 1e-9);
    assert!((resp.enrichment_score - expected_score).abs() < 1e-9);

    let expected_digest = compute_subgraph_digest_blake3(
        &resp.reachable_entity_ids,
        &sample_entities(),
        &sample_relations(),
    );
    assert_eq!(resp.subgraph_digest_blake3, expected_digest);
    assert_eq!(resp.subgraph_digest_blake3.len(), 64);
    assert_eq!(adapter.otel_snapshot().len(), 1);
}

#[test]
fn cycle_safe_traversal_terminates_deterministically() {
    let entities = sample_entities();
    let cyclic_relations = vec![
        GraphRelation {
            source_id: "e1".into(),
            target_id: "e2".into(),
            relation: "links".into(),
            weight: 0.9,
        },
        GraphRelation {
            source_id: "e2".into(),
            target_id: "e1".into(),
            relation: "backlinks".into(),
            weight: 0.9,
        },
        GraphRelation {
            source_id: "e2".into(),
            target_id: "e2".into(),
            relation: "self".into(),
            weight: 0.5,
        },
        GraphRelation {
            source_id: "e2".into(),
            target_id: "e3".into(),
            relation: "reaches".into(),
            weight: 0.7,
        },
        GraphRelation {
            source_id: "e3".into(),
            target_id: "e1".into(),
            relation: "closes_loop".into(),
            weight: 0.4,
        },
    ];

    let reached = traverse_multi_hop_subgraph("e1", 4, &entities, &cyclic_relations);
    assert_eq!(reached, vec!["e1", "e2", "e3"]);
}

#[test]
fn rejects_invalid_max_hops_missing_seed_and_cyclic_dag() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);

    let mut zero_hops = sample_request();
    zero_hops.max_hops = 0;
    let err0 = adapter
        .create_or_replay("tenant-a", "idem-h0", zero_hops)
        .unwrap_err();
    assert_eq!(err0.status_code(), 400);

    let mut five_hops = sample_request();
    five_hops.max_hops = 5;
    let err5 = adapter
        .create_or_replay("tenant-a", "idem-h5", five_hops)
        .unwrap_err();
    assert_eq!(err5.status_code(), 400);

    let mut missing_seed = sample_request();
    missing_seed.seed_entity_id = "non-existent".into();
    let err_seed = adapter
        .create_or_replay("tenant-a", "idem-seed", missing_seed)
        .unwrap_err();
    assert_eq!(err_seed.status_code(), 400);

    let mut bad_weight = sample_request();
    bad_weight.relations[0].weight = 1.5;
    let err_weight = adapter
        .create_or_replay("tenant-a", "idem-weight", bad_weight)
        .unwrap_err();
    assert_eq!(err_weight.status_code(), 400);

    let mut cyclic_dag = sample_request();
    cyclic_dag.dag = Some(DagSpec {
        nodes: vec![
            DagNode {
                id: "a".into(),
                stage: "s1".into(),
            },
            DagNode {
                id: "b".into(),
                stage: "s2".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "a".into(),
                to: "b".into(),
            },
            DagEdge {
                from: "b".into(),
                to: "a".into(),
            },
        ],
    });
    let err_dag = adapter
        .create_or_replay("tenant-a", "idem-dag", cyclic_dag)
        .unwrap_err();
    assert_eq!(err_dag.status_code(), 400);
}

#[test]
fn idempotent_replay_and_conflict() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (first, replayed1) = adapter
        .create_or_replay("tenant-a", "idem-1", sample_request())
        .expect("first create");
    assert!(!replayed1);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let (second, replayed2) = adapter
        .create_or_replay("tenant-a", "idem-1", sample_request())
        .expect("replay");
    assert!(replayed2);
    assert_eq!(first.id, second.id);
    assert_eq!(first.subgraph_digest_blake3, second.subgraph_digest_blake3);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let mut modified = sample_request();
    modified.max_hops = 3;
    let conflict = adapter
        .create_or_replay("tenant-a", "idem-1", modified)
        .unwrap_err();
    assert_eq!(conflict.status_code(), 409);
    assert!(matches!(conflict, KernelError::IdempotencyConflict(_)));
}

#[test]
fn tenant_isolation_prevents_cross_tenant_access() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-iso", sample_request())
        .expect("create");
    assert!(adapter.get("tenant-b", &created.id).is_err());
    assert!(adapter.list("tenant-b").is_empty());
    assert_eq!(adapter.list("tenant-a").len(), 1);
}

#[test]
fn optimistic_locking_conflict_and_valid_update() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-opt", sample_request())
        .expect("create");
    assert_eq!(created.version, 1);

    let conflict = adapter
        .update_optimistic(
            "tenant-a",
            &created.id,
            GraphRagUpdateRequest {
                expected_version: 99,
                seed_entity_id: None,
                max_hops: Some(3),
                entities: None,
                relations: None,
                correlation_id: None,
            },
        )
        .unwrap_err();
    assert_eq!(conflict.status_code(), 409);
    assert!(matches!(conflict, KernelError::VersionConflict { .. }));

    let updated = adapter
        .update_optimistic(
            "tenant-a",
            &created.id,
            GraphRagUpdateRequest {
                expected_version: 1,
                seed_entity_id: None,
                max_hops: Some(3),
                entities: None,
                relations: None,
                correlation_id: Some("corr-upd".into()),
            },
        )
        .expect("update");
    assert_eq!(updated.version, 2);
    assert_eq!(updated.reachable_entity_ids, vec!["e1", "e2", "e3", "e4"]);
    assert_eq!(updated.reachable_edge_count, 3);
}

#[test]
fn soft_delete_prevents_resurrection() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-del", sample_request())
        .expect("create");
    adapter
        .soft_delete("tenant-a", &created.id)
        .expect("soft delete");
    assert!(adapter.get("tenant-a", &created.id).is_err());
    assert!(adapter.list("tenant-a").is_empty());

    let resurrect = adapter
        .create_or_replay("tenant-a", "idem-del", sample_request())
        .unwrap_err();
    assert!(resurrect.status_code() == 404 || resurrect.status_code() == 409);
    assert_eq!(adapter.usage_units("tenant-a"), 1);
}

#[test]
fn per_tenant_degraded_mode_falls_back_to_1_hop_and_rate_limits() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(1.0);
    adapter.set_tenant_degraded("tenant-a", true);

    let (resp, _) = adapter
        .create_or_replay("tenant-a", "idem-deg", sample_request())
        .expect("degraded create");
    assert!(resp.degraded_mode);
    assert_eq!(resp.status, "degraded_1hop_fallback");
    assert_eq!(resp.max_hops, 2);
    assert_eq!(resp.effective_hops, 1);
    assert_eq!(resp.reachable_entity_ids, vec!["e1", "e2"]);

    let rate_err = adapter
        .create_or_replay("tenant-a", "idem-deg-2", sample_request())
        .unwrap_err();
    assert_eq!(rate_err.status_code(), 429);
    assert!(matches!(rate_err, KernelError::RateLimited(_)));
}

#[test]
fn wal_persistence_across_restart_and_sse_events() {
    let (dir, adapter, ledger, res, otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-wal", sample_request())
        .expect("create");

    let events = adapter
        .build_sse_events("tenant-a", &created.id)
        .expect("sse events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, EVENT_TYPE);
    assert_eq!(events[1].source, ROUTE_SHORT);
    drop(adapter);

    let reopened = GraphRagAdapter::open(dir.path(), ledger, res, otel).expect("reopen");
    let loaded = reopened.get("tenant-a", &created.id).expect("get reloaded");
    assert_eq!(loaded.id, created.id);
    assert_eq!(
        loaded.subgraph_digest_blake3,
        created.subgraph_digest_blake3
    );
    assert_eq!(loaded.reachable_entity_ids, created.reachable_entity_ids);
}
