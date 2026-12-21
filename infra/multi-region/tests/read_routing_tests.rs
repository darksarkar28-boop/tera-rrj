use std::sync::Arc;
use tempfile::TempDir;
use tera_rrj_kernel::{
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};
use tera_rrj_multi_region::read_routing::{ReadObservation, ReadPolicy};
use tera_rrj_multi_region::{MultiRegionService, MultiRegionShardRequest};

fn setup() -> (
    TempDir,
    MultiRegionService,
    String,
    Arc<TenantResilienceController>,
) {
    let dir = TempDir::new().unwrap();
    let resilience = Arc::new(TenantResilienceController::new(10.0, 0.0));
    let service = MultiRegionService::new(
        Arc::new(WalEntityRepository::open(dir.path().join("shards.wal")).unwrap()),
        Arc::new(WalUsageLedger::open(dir.path().join("usage.wal"), 100).unwrap()),
        resilience.clone(),
        Arc::new(OtelRingBuffer::new(32)),
    );
    let (shard, _) = service
        .create(
            "tenant-a",
            "operator",
            MultiRegionShardRequest {
                idempotency_key: "shard".into(),
                home_region: "us-east-1".into(),
                replica_regions: vec!["eu-central-1".into(), "ap-south-1".into()],
                edge_ttfb_ms: 48,
                quorum_size: 2,
                workflow_edges: Vec::new(),
                degraded_fallback_enabled: true,
            },
            1_000,
        )
        .unwrap();
    (dir, service, shard.id, resilience)
}

fn probe(id: &str, region: &str, time: u64, healthy: bool, position: u64) -> ReadObservation {
    ReadObservation {
        tenant_id: "tenant-a".into(),
        shard_id: id.into(),
        placement_version: 1,
        region: region.into(),
        observed_at_ms: time,
        healthy,
        applied_position: position,
    }
}
const POLICY: ReadPolicy = ReadPolicy {
    allow_replica: true,
    minimum_position: 10,
};

#[test]
fn prefers_home_then_fails_over_to_the_most_current_replica() {
    let (_dir, service, id, _) = setup();
    let mut observed = vec![
        probe(&id, "us-east-1", 9_000, true, 10),
        probe(&id, "eu-central-1", 9_000, true, 20),
        probe(&id, "ap-south-1", 9_000, true, 25),
    ];
    let route = service
        .route_read("tenant-a", &id, POLICY, &observed, 10_000)
        .unwrap()
        .unwrap();
    assert_eq!(route.region, "us-east-1");
    assert!(!route.is_replica);
    observed.push(probe(&id, "us-east-1", 9_500, false, 10));
    let route = service
        .route_read("tenant-a", &id, POLICY, &observed, 10_000)
        .unwrap()
        .unwrap();
    assert_eq!(route.region, "ap-south-1");
    assert!(route.is_replica);
}

#[test]
fn refuses_stale_lagging_future_or_ambiguous_observations() {
    let (_dir, service, id, _) = setup();
    let seen = [
        probe(&id, "us-east-1", 2_000, true, 100),
        probe(&id, "us-east-1", 10_100, true, 100),
        probe(&id, "eu-central-1", 9_000, true, 9),
        probe(&id, "ap-south-1", 9_000, true, 12),
        probe(&id, "ap-south-1", 9_000, false, 12),
    ];
    assert_eq!(
        service
            .route_read("tenant-a", &id, POLICY, &seen, 10_000)
            .unwrap(),
        None
    );
}

#[test]
fn denies_cross_tenant_or_outdated_placement_and_obeys_live_degraded_mode() {
    let (_dir, service, id, resilience) = setup();
    let good = probe(&id, "eu-central-1", 9_000, true, 12);
    let mut outsider = good.clone();
    outsider.tenant_id = "tenant-b".into();
    let mut wrong_record = good.clone();
    wrong_record.shard_id = "other-shard".into();
    let mut old = good.clone();
    old.placement_version = 0;
    assert!(
        service
            .route_read("tenant-b", &id, POLICY, std::slice::from_ref(&good), 10_000)
            .is_err()
    );
    assert_eq!(
        service
            .route_read(
                "tenant-a",
                &id,
                POLICY,
                &[outsider, wrong_record, old],
                10_000
            )
            .unwrap(),
        None
    );
    let home_only = ReadPolicy {
        allow_replica: false,
        ..POLICY
    };
    assert_eq!(
        service
            .route_read(
                "tenant-a",
                &id,
                home_only,
                std::slice::from_ref(&good),
                10_000
            )
            .unwrap(),
        None
    );
    resilience.set_tenant_degraded("tenant-a", true);
    assert_eq!(
        service
            .route_read("tenant-a", &id, POLICY, &[good], 10_000)
            .unwrap(),
        None
    );
}
