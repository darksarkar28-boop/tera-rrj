//! Integration tests for `R34-F26` R25 Branded Email Edge & Inbound Reply Pipe.

use std::sync::Arc;
use tempfile::TempDir;
use tera_rrj_comms_email::{
    CommsEmailAdapter, CommsEmailRequest, CommsEmailUpdateRequest, ENTITY_TABLE, EVENT_TYPE,
    FEATURE_ID, ROUTE_ALIAS, ROUTE_SHORT, compute_dkim_blake3_digest,
};
use tera_rrj_kernel::{
    DagEdge, DagNode, DagSpec, KernelError, OtelRingBuffer, TenantResilienceController,
    WalUsageLedger,
};

fn setup_adapter(
    rate_capacity: f64,
) -> (
    TempDir,
    CommsEmailAdapter,
    Arc<WalUsageLedger>,
    Arc<TenantResilienceController>,
    Arc<OtelRingBuffer>,
) {
    let dir = TempDir::new().unwrap();
    let ledger = Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).unwrap());
    let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
    let otel = Arc::new(OtelRingBuffer::new(128));
    let adapter =
        CommsEmailAdapter::open(dir.path(), ledger.clone(), resilience.clone(), otel.clone())
            .unwrap();
    (dir, adapter, ledger, resilience, otel)
}

fn sample_req() -> CommsEmailRequest {
    CommsEmailRequest {
        id: None,
        sender_domain: "mail.signet.example".into(),
        from_address: "alerts@mail.signet.example".into(),
        recipient_address: "ops@customer.example".into(),
        subject: "Invoice #1042 ready for review".into(),
        body_text: "Your statement is attached.".into(),
        dkim_selector: "sig2026".into(),
        mta_sts_mode: "enforce".into(),
        direction: "outbound".into(),
        in_reply_to_thread_id: Some("thr-1042".into()),
        delivery_latency_ms: 145,
        correlation_id: Some("corr-f26-1".into()),
        dag: None,
    }
}

#[test]
fn create_computes_dkim_blake3_digest_and_enforces_mta_sts() {
    assert_eq!(FEATURE_ID, "R34-F26");
    assert_eq!(ROUTE_SHORT, "/api/v2/tera_rrj/email");
    assert_eq!(
        ROUTE_ALIAS,
        "/api/v2/tera_rrj/r25-branded-email-edge-inbound-reply-pipe"
    );
    assert_eq!(
        EVENT_TYPE,
        "com.signet.r34.r25_branded_email_edge_inbound_reply_pipe.v1"
    );
    assert_eq!(ENTITY_TABLE, "tera_rrj_comms_delivery_log_f26");

    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let req = sample_req();
    let expected_digest = compute_dkim_blake3_digest(
        "tenant-a",
        &req.sender_domain,
        &req.dkim_selector,
        &req.from_address,
        &req.recipient_address,
        &req.subject,
        &req.body_text,
    );

    let (created, replayed) = adapter
        .create_or_replay("tenant-a", "idem-create", req)
        .unwrap();
    assert!(!replayed);
    assert_eq!(created.dkim_digest_blake3, expected_digest);
    assert_eq!(created.dkim_digest_blake3.len(), 64);
    assert!(created.mta_sts_enforced);
    assert!(created.sla_met);
    assert_eq!(created.status, "delivered_enforced");
    assert_eq!(adapter.usage_units("tenant-a"), 1);
    assert_eq!(adapter.otel_snapshot().len(), 1);
}

#[test]
fn rejects_crlf_header_injection_and_domain_mismatch() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);

    let mut crlf_subject = sample_req();
    crlf_subject.subject = "Hello\r\nBcc: attacker@evil.example".into();
    let err_subject = adapter
        .create_or_replay("tenant-a", "idem-crlf-subj", crlf_subject)
        .unwrap_err();
    assert_eq!(err_subject.status_code(), 400);
    assert!(matches!(err_subject, KernelError::Validation(_)));

    let mut bad_domain = sample_req();
    bad_domain.from_address = "spoof@other.example".into();
    let err_domain = adapter
        .create_or_replay("tenant-a", "idem-bad-domain", bad_domain)
        .unwrap_err();
    assert_eq!(err_domain.status_code(), 400);
    assert!(matches!(err_domain, KernelError::Validation(_)));

    let mut uppercase_domain = sample_req();
    uppercase_domain.sender_domain = "Mail.Signet.Example".into();
    assert_eq!(
        adapter
            .create_or_replay("tenant-a", "idem-upper-domain", uppercase_domain)
            .unwrap_err()
            .status_code(),
        400
    );
}

#[test]
fn idempotent_replay_and_conflict_return_409() {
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
    modified.subject = "Different subject".into();
    let err = adapter
        .create_or_replay("tenant-a", "idem-1", modified)
        .unwrap_err();
    assert_eq!(err.status_code(), 409);
    assert!(matches!(err, KernelError::IdempotencyConflict(_)));
}

#[test]
fn tenant_isolation_blocks_cross_tenant_read_and_list() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-iso", sample_req())
        .unwrap();
    assert!(adapter.get("tenant-b", &created.id).is_err());
    assert!(adapter.list("tenant-b").is_empty());
    assert_eq!(adapter.list("tenant-a").len(), 1);
}

#[test]
fn optimistic_locking_rejects_stale_version_with_409() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-opt", sample_req())
        .unwrap();

    let conflict = adapter
        .update_optimistic(
            "tenant-a",
            &created.id,
            CommsEmailUpdateRequest {
                expected_version: 99,
                subject: Some("Updated subject".into()),
                body_text: None,
                mta_sts_mode: None,
                delivery_latency_ms: None,
                in_reply_to_thread_id: None,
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
            CommsEmailUpdateRequest {
                expected_version: 1,
                subject: Some("Updated subject".into()),
                body_text: Some("Updated body.".into()),
                mta_sts_mode: Some("testing".into()),
                delivery_latency_ms: Some(620),
                in_reply_to_thread_id: Some("thr-1042-v2".into()),
                correlation_id: Some("corr-f26-2".into()),
            },
        )
        .unwrap();
    assert_eq!(updated.version, 2);
    assert!(!updated.mta_sts_enforced);
    assert!(!updated.sla_met);
    assert_eq!(updated.status, "delivered_testing");
    assert_ne!(updated.dkim_digest_blake3, created.dkim_digest_blake3);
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

    let err = adapter
        .create_or_replay("tenant-a", "idem-del", sample_req())
        .unwrap_err();
    assert!(err.status_code() == 404 || err.status_code() == 409);
}

#[test]
fn per_tenant_degraded_mode_and_rate_limit_429() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(1.0);
    adapter.set_tenant_degraded("tenant-a", true);
    let (resp, _) = adapter
        .create_or_replay("tenant-a", "idem-deg", sample_req())
        .unwrap();
    assert!(resp.degraded_mode);
    assert_eq!(resp.status, "degraded_queued");

    let err = adapter
        .create_or_replay("tenant-a", "idem-deg-2", sample_req())
        .unwrap_err();
    assert_eq!(err.status_code(), 429);
    assert!(matches!(err, KernelError::RateLimited(_)));
}

#[test]
fn rejects_cyclic_dag_with_400() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let mut cyc = sample_req();
    cyc.dag = Some(DagSpec {
        nodes: vec![
            DagNode {
                id: "sign".into(),
                stage: "dkim".into(),
            },
            DagNode {
                id: "relay".into(),
                stage: "smtp".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "sign".into(),
                to: "relay".into(),
            },
            DagEdge {
                from: "relay".into(),
                to: "sign".into(),
            },
        ],
    });
    let err = adapter
        .create_or_replay("tenant-a", "idem-cyc", cyc)
        .unwrap_err();
    assert_eq!(err.status_code(), 400);
    assert!(matches!(err, KernelError::Validation(_)));
}

#[test]
fn wal_persistence_across_restart_and_sse_events() {
    let (dir, adapter, ledger, res, otel) = setup_adapter(10.0);
    let mut req = sample_req();
    req.direction = "inbound_reply".into();
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-wal", req)
        .unwrap();
    assert_eq!(created.status, "inbound_routed");

    let events = adapter.build_sse_events("tenant-a", &created.id).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, EVENT_TYPE);
    assert_eq!(events[1].source, ROUTE_SHORT);
    drop(adapter);

    let reopened = CommsEmailAdapter::open(dir.path(), ledger, res, otel).unwrap();
    let loaded = reopened.get("tenant-a", &created.id).unwrap();
    assert_eq!(loaded.id, created.id);
    assert_eq!(loaded.dkim_digest_blake3, created.dkim_digest_blake3);
    assert_eq!(loaded.status, "inbound_routed");
}
