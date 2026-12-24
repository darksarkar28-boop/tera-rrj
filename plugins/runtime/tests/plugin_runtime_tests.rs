use std::sync::Arc;
use tempfile::TempDir;
use tera_rrj_kernel::{
    DagEdge, DagNode, DagSpec, KernelError, OtelRingBuffer, TenantResilienceController,
    WalUsageLedger,
};
use tera_rrj_plugins::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, PluginManifestRequest, PluginManifestUpdateRequest,
    PluginRuntimeAdapter, ROUTE_ALIAS, ROUTE_SHORT, compute_manifest_digest_blake3,
};

fn setup_adapter(
    rate_capacity: f64,
) -> (
    TempDir,
    PluginRuntimeAdapter,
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
        PluginRuntimeAdapter::open(dir.path(), ledger.clone(), resilience.clone(), otel.clone())
            .expect("adapter");
    (dir, adapter, ledger, resilience, otel)
}

fn sample_req() -> PluginManifestRequest {
    PluginManifestRequest {
        id: None,
        plugin_id: "acme.invoice-normalizer".into(),
        hook_point: "post_ocr".into(),
        wasm_sha256: "a".repeat(64),
        capabilities: vec!["ocr:read".into(), "table:transform".into()],
        memory_limit_mb: 64,
        timeout_ms: 1_500,
        cold_start_ms: 12,
        correlation_id: Some("corr-f32-1".into()),
        dag: None,
    }
}

#[test]
fn create_manifest_digest_blake3_and_cold_start_sla() {
    assert_eq!(FEATURE_ID, "R34-F32");
    assert_eq!(ROUTE_SHORT, "/api/v2/tera_rrj/plugins");
    assert_eq!(
        ROUTE_ALIAS,
        "/api/v2/tera_rrj/sandboxed-plugin-marketplace-hook-runtime"
    );
    assert_eq!(
        EVENT_TYPE,
        "com.signet.r34.sandboxed_plugin_marketplace_hook_runtime.v1"
    );
    assert_eq!(ENTITY_TABLE, "tera_rrj_installed_extensions_f32");

    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let req = sample_req();
    let expected_digest = compute_manifest_digest_blake3(
        "tenant-a",
        &req.plugin_id,
        &req.hook_point,
        &req.wasm_sha256,
        &req.capabilities,
        req.memory_limit_mb,
        req.timeout_ms,
    );
    let (created, replayed) = adapter
        .create_or_replay("tenant-a", "idem-1", req)
        .expect("create");
    assert!(!replayed);
    assert!(created.sandboxed);
    assert!(created.cold_start_sla_met);
    assert!(created.cold_start_ms <= 20);
    assert_eq!(created.manifest_digest_blake3, expected_digest);
    assert_eq!(created.manifest_digest_blake3.len(), 64);
    assert_eq!(adapter.otel_snapshot().len(), 1);
}

#[test]
fn rejects_privileged_capabilities_bad_wasm_sha256_and_memory_overflow() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);

    for bad_cap in ["*", "fs:root", "exec:shell", "net:*"] {
        let mut req = sample_req();
        req.capabilities = vec![bad_cap.into()];
        let err = adapter
            .create_or_replay("tenant-a", &format!("idem-cap-{bad_cap}"), req)
            .expect_err("should reject privileged capability");
        assert!(matches!(err, KernelError::Validation(_)));
        assert_eq!(err.status_code(), 400);
    }

    let mut bad_sha = sample_req();
    bad_sha.wasm_sha256 = "DEAD_BEEF".into();
    let err_sha = adapter
        .create_or_replay("tenant-a", "idem-bad-sha", bad_sha)
        .expect_err("should reject bad wasm_sha256");
    assert!(matches!(err_sha, KernelError::Validation(_)));
    assert_eq!(err_sha.status_code(), 400);

    let mut bad_mem = sample_req();
    bad_mem.memory_limit_mb = 256;
    let err_mem = adapter
        .create_or_replay("tenant-a", "idem-bad-mem", bad_mem)
        .expect_err("should reject memory overflow");
    assert!(matches!(err_mem, KernelError::Validation(_)));
    assert_eq!(err_mem.status_code(), 400);
}

#[test]
fn idempotent_replay_and_conflict() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, replayed) = adapter
        .create_or_replay("tenant-a", "idem-rep", sample_req())
        .expect("create");
    assert!(!replayed);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let (again, replayed2) = adapter
        .create_or_replay("tenant-a", "idem-rep", sample_req())
        .expect("replay");
    assert!(replayed2);
    assert_eq!(again.id, created.id);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let mut modified = sample_req();
    modified.timeout_ms = 3_000;
    let err = adapter
        .create_or_replay("tenant-a", "idem-rep", modified)
        .expect_err("should conflict");
    assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    assert_eq!(err.status_code(), 409);
}

#[test]
fn tenant_isolation_blocks_cross_tenant_access() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-iso", sample_req())
        .expect("create");
    assert!(adapter.get("tenant-b", &created.id).is_err());
    assert!(adapter.list("tenant-b").is_empty());
}

#[test]
fn optimistic_locking_enforces_version_check() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-opt", sample_req())
        .expect("create");

    let conflict = adapter
        .update_optimistic(
            "tenant-a",
            &created.id,
            PluginManifestUpdateRequest {
                expected_version: 99,
                hook_point: Some("post_export".into()),
                wasm_sha256: None,
                capabilities: None,
                memory_limit_mb: None,
                timeout_ms: None,
                cold_start_ms: None,
                correlation_id: None,
            },
        )
        .expect_err("should fail version check");
    assert!(matches!(conflict, KernelError::VersionConflict { .. }));
    assert_eq!(conflict.status_code(), 409);

    let updated = adapter
        .update_optimistic(
            "tenant-a",
            &created.id,
            PluginManifestUpdateRequest {
                expected_version: 1,
                hook_point: Some("post_export".into()),
                wasm_sha256: None,
                capabilities: Some(vec!["export:hook".into()]),
                memory_limit_mb: Some(96),
                timeout_ms: Some(2_000),
                cold_start_ms: Some(15),
                correlation_id: Some("corr-f32-upd".into()),
            },
        )
        .expect("update");
    assert_eq!(updated.version, 2);
    assert_eq!(updated.hook_point, "post_export");
    assert_eq!(updated.memory_limit_mb, 96);
    assert!(updated.cold_start_sla_met);
}

#[test]
fn soft_delete_does_not_resurrect() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-del", sample_req())
        .expect("create");
    adapter
        .soft_delete("tenant-a", &created.id)
        .expect("soft_delete");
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
        .expect("create degraded");
    assert!(resp.degraded_mode);
    assert_eq!(resp.status, "degraded_bypass");

    let err = adapter
        .create_or_replay("tenant-a", "idem-deg-2", sample_req())
        .expect_err("should rate limit");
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
                id: "verify".into(),
                stage: "s1".into(),
            },
            DagNode {
                id: "attest".into(),
                stage: "s2".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "verify".into(),
                to: "attest".into(),
            },
            DagEdge {
                from: "attest".into(),
                to: "verify".into(),
            },
        ],
    });
    let err = adapter
        .create_or_replay("tenant-a", "idem-cyc", cyc)
        .expect_err("should reject cycle");
    assert!(matches!(err, KernelError::Validation(_)));
    assert_eq!(err.status_code(), 400);
}

#[test]
fn wal_persistence_across_restart_and_sse_envelopes() {
    let (dir, adapter, ledger, res, otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-wal", sample_req())
        .expect("create");
    let events = adapter
        .build_sse_events("tenant-a", &created.id)
        .expect("sse");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, EVENT_TYPE);
    drop(adapter);

    let reopened = PluginRuntimeAdapter::open(dir.path(), ledger, res, otel).expect("reopen");
    let loaded = reopened.get("tenant-a", &created.id).expect("get");
    assert_eq!(loaded.id, created.id);
    assert_eq!(
        loaded.manifest_digest_blake3,
        created.manifest_digest_blake3
    );
    assert_eq!(loaded.plugin_id, created.plugin_id);
}
