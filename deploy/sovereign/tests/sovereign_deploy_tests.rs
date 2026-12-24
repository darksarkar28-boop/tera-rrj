use std::sync::Arc;
use tempfile::TempDir;
use tera_rrj_kernel::{
    DagEdge, DagNode, DagSpec, KernelError, OtelRingBuffer, TenantResilienceController,
    WalUsageLedger,
};
use tera_rrj_sovereign::{
    COLD_BOOT_SLA_SECS, ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS, ROUTE_SHORT,
    SovereignDeployAdapter, SovereignDeployRequest, SovereignDeployUpdateRequest,
    compute_bundle_manifest_blake3,
};

const DIGEST_A: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const DIGEST_B: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn setup_adapter(
    rate_capacity: f64,
) -> (
    TempDir,
    SovereignDeployAdapter,
    Arc<WalUsageLedger>,
    Arc<TenantResilienceController>,
    Arc<OtelRingBuffer>,
) {
    let dir = TempDir::new().unwrap();
    let ledger = Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).unwrap());
    let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
    let otel = Arc::new(OtelRingBuffer::new(128));
    let adapter =
        SovereignDeployAdapter::open(dir.path(), ledger.clone(), resilience.clone(), otel.clone())
            .unwrap();
    (dir, adapter, ledger, resilience, otel)
}

fn sample_req() -> SovereignDeployRequest {
    SovereignDeployRequest {
        id: None,
        release_name: "tera-sovereign-prod".into(),
        helm_chart_version: "2.4.1".into(),
        oci_image_digests: vec![DIGEST_B.into(), DIGEST_A.into()],
        air_gap_egress_blocked: true,
        cold_boot_secs: 45,
        replica_count: 3,
        correlation_id: Some("corr-f31-1".into()),
        dag: None,
    }
}

#[test]
fn constants_match_r34_f31_contract() {
    assert_eq!(FEATURE_ID, "R34-F31");
    assert_eq!(ROUTE_SHORT, "/api/v2/tera_rrj/sovereign");
    assert_eq!(
        ROUTE_ALIAS,
        "/api/v2/tera_rrj/air-gapped-sovereign-docker-helm-bundle"
    );
    assert_eq!(
        EVENT_TYPE,
        "com.signet.r34.air_gapped_sovereign_docker_helm_bundle.v1"
    );
    assert_eq!(ENTITY_TABLE, "tera_rrj_deployment_release_meta_f31");
    assert_eq!(COLD_BOOT_SLA_SECS, 90);
}

#[test]
fn create_computes_deterministic_blake3_manifest_and_checks_sla() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, replayed) = adapter
        .create_or_replay("tenant-a", "idem-create", sample_req())
        .unwrap();
    assert!(!replayed);
    assert!(created.cold_boot_sla_met);
    assert_eq!(created.status, "reconciled");
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let expected_digest = compute_bundle_manifest_blake3(
        "tera-sovereign-prod",
        "2.4.1",
        &[DIGEST_A.to_string(), DIGEST_B.to_string()],
    );
    assert_eq!(created.bundle_manifest_blake3, expected_digest);
    assert_eq!(created.bundle_manifest_blake3.len(), 64);

    let mut slow = sample_req();
    slow.cold_boot_secs = 95;
    let (slow_resp, _) = adapter
        .create_or_replay("tenant-a", "idem-slow", slow)
        .unwrap();
    assert!(!slow_resp.cold_boot_sla_met);
    assert_eq!(slow_resp.status, "reconciled_sla_breach");
}

#[test]
fn rejects_unpinned_invalid_oci_digest_and_egress_open() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);

    let mut bad_prefix = sample_req();
    bad_prefix.oci_image_digests = vec!["latest".into()];
    let err1 = adapter
        .create_or_replay("tenant-a", "idem-bad-1", bad_prefix)
        .unwrap_err();
    assert!(matches!(err1, KernelError::Validation(_)));
    assert_eq!(err1.status_code(), 400);

    let mut bad_hex = sample_req();
    bad_hex.oci_image_digests =
        vec!["sha256:0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef".into()];
    let err2 = adapter
        .create_or_replay("tenant-a", "idem-bad-2", bad_hex)
        .unwrap_err();
    assert!(matches!(err2, KernelError::Validation(_)));
    assert_eq!(err2.status_code(), 400);

    let mut empty_digests = sample_req();
    empty_digests.oci_image_digests.clear();
    let err3 = adapter
        .create_or_replay("tenant-a", "idem-bad-3", empty_digests)
        .unwrap_err();
    assert!(matches!(err3, KernelError::Validation(_)));
    assert_eq!(err3.status_code(), 400);

    let mut egress_open = sample_req();
    egress_open.air_gap_egress_blocked = false;
    let err4 = adapter
        .create_or_replay("tenant-a", "idem-bad-4", egress_open)
        .unwrap_err();
    assert!(matches!(err4, KernelError::Validation(_)));
    assert_eq!(err4.status_code(), 400);
}

#[test]
fn idempotent_replay_and_conflict() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, replayed) = adapter
        .create_or_replay("tenant-a", "idem-1", sample_req())
        .unwrap();
    assert!(!replayed);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let (again, replayed2) = adapter
        .create_or_replay("tenant-a", "idem-1", sample_req())
        .unwrap();
    assert!(replayed2);
    assert_eq!(again.id, created.id);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let mut modified = sample_req();
    modified.replica_count = 5;
    let err = adapter
        .create_or_replay("tenant-a", "idem-1", modified)
        .unwrap_err();
    assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    assert_eq!(err.status_code(), 409);
}

#[test]
fn tenant_isolation_blocks_cross_tenant_read() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-iso", sample_req())
        .unwrap();
    assert!(adapter.get("tenant-b", &created.id).is_err());
    assert!(adapter.list("tenant-b").is_empty());
    assert_eq!(adapter.list("tenant-a").len(), 1);
}

#[test]
fn optimistic_locking_and_update() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-opt", sample_req())
        .unwrap();

    let conflict = adapter
        .update_optimistic(
            "tenant-a",
            &created.id,
            SovereignDeployUpdateRequest {
                expected_version: 99,
                helm_chart_version: Some("2.5.0".into()),
                oci_image_digests: None,
                air_gap_egress_blocked: None,
                cold_boot_secs: None,
                replica_count: None,
                correlation_id: None,
            },
        )
        .unwrap_err();
    assert!(matches!(conflict, KernelError::VersionConflict { .. }));
    assert_eq!(conflict.status_code(), 409);

    let updated = adapter
        .update_optimistic(
            "tenant-a",
            &created.id,
            SovereignDeployUpdateRequest {
                expected_version: 1,
                helm_chart_version: Some("2.5.0".into()),
                oci_image_digests: None,
                air_gap_egress_blocked: Some(true),
                cold_boot_secs: Some(60),
                replica_count: Some(5),
                correlation_id: Some("corr-upd".into()),
            },
        )
        .unwrap();
    assert_eq!(updated.version, 2);
    assert_eq!(updated.helm_chart_version, "2.5.0");
    assert_eq!(updated.replica_count, 5);
    assert_ne!(
        updated.bundle_manifest_blake3,
        created.bundle_manifest_blake3
    );
}

#[test]
fn soft_delete_does_not_resurrect() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-del", sample_req())
        .unwrap();
    adapter.soft_delete("tenant-a", &created.id).unwrap();
    assert!(adapter.get("tenant-a", &created.id).is_err());
    assert!(adapter.list("tenant-a").is_empty());
    assert_eq!(adapter.usage_units("tenant-a"), 1);
}

#[test]
fn per_tenant_degraded_mode_and_rate_limit() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(1.0);
    adapter.set_tenant_degraded("tenant-a", true);
    let (resp, _) = adapter
        .create_or_replay("tenant-a", "idem-deg", sample_req())
        .unwrap();
    assert!(resp.degraded_mode);
    assert_eq!(resp.status, "degraded_queued_local");
    assert!(!adapter.otel_snapshot().is_empty());

    let err = adapter
        .create_or_replay("tenant-a", "idem-deg-2", sample_req())
        .unwrap_err();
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
                id: "render".into(),
                stage: "helm".into(),
            },
            DagNode {
                id: "verify".into(),
                stage: "digest".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "render".into(),
                to: "verify".into(),
            },
            DagEdge {
                from: "verify".into(),
                to: "render".into(),
            },
        ],
    });
    let err = adapter
        .create_or_replay("tenant-a", "idem-cyc", cyc)
        .unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));
    assert_eq!(err.status_code(), 400);
}

#[test]
fn wal_persistence_across_restart_and_sse_envelopes() {
    let (dir, adapter, ledger, res, otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-wal", sample_req())
        .unwrap();
    let events = adapter.build_sse_events("tenant-a", &created.id).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, EVENT_TYPE);
    assert_eq!(events[0].source, ROUTE_SHORT);
    drop(adapter);

    let reopened = SovereignDeployAdapter::open(dir.path(), ledger, res, otel).unwrap();
    let loaded = reopened.get("tenant-a", &created.id).unwrap();
    assert_eq!(loaded.id, created.id);
    assert_eq!(
        loaded.bundle_manifest_blake3,
        created.bundle_manifest_blake3
    );
}
