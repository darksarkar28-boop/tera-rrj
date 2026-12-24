use std::collections::BTreeMap;
use std::sync::Arc;
use tempfile::TempDir;
use tera_rrj_i18n::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, I18nPackAdapter, I18nPackRequest, I18nPackUpdateRequest,
    ROUTE_ALIAS, ROUTE_SHORT, SLA_MAX_GZIPPED_BYTES, compute_bundle_digest_blake3,
    detect_text_direction, validate_icu_messages,
};
use tera_rrj_kernel::{
    DagEdge, DagNode, DagSpec, KernelError, OtelRingBuffer, TenantResilienceController,
    WalUsageLedger,
};

fn setup_adapter(
    rate_capacity: f64,
) -> (
    TempDir,
    I18nPackAdapter,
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
        I18nPackAdapter::open(dir.path(), ledger.clone(), resilience.clone(), otel.clone())
            .expect("adapter");
    (dir, adapter, ledger, resilience, otel)
}

fn sample_messages() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("greeting".into(), "Welcome, {user}!".into());
    m.insert(
        "items".into(),
        "{count, plural, one {# item} other {# items}}".into(),
    );
    m
}

fn sample_req(locale: &str, compliance_pack: &str, gzipped_bytes: u32) -> I18nPackRequest {
    I18nPackRequest {
        id: None,
        locale: locale.into(),
        compliance_pack: compliance_pack.into(),
        messages: sample_messages(),
        gzipped_bytes,
        correlation_id: Some("corr-f33-1".into()),
        dag: None,
    }
}

#[test]
fn create_rtl_detection_sla_and_blake3_digest() {
    assert_eq!(FEATURE_ID, "R34-F33");
    assert_eq!(ROUTE_SHORT, "/api/v2/tera_rrj/i18n");
    assert_eq!(
        ROUTE_ALIAS,
        "/api/v2/tera_rrj/full-i18n-rtl-regional-compliance-pack"
    );
    assert_eq!(
        EVENT_TYPE,
        "com.signet.r34.full_i18n_rtl_regional_compliance_pack.v1"
    );
    assert_eq!(ENTITY_TABLE, "tera_rrj_i18n_override_bundles_f33");

    assert_eq!(detect_text_direction("ar-SA"), "rtl");
    assert_eq!(detect_text_direction("HE-IL"), "rtl");
    assert_eq!(detect_text_direction("fa_IR"), "rtl");
    assert_eq!(detect_text_direction("ur-PK"), "rtl");
    assert_eq!(detect_text_direction("hi-IN"), "ltr");
    assert_eq!(detect_text_direction("en-US"), "ltr");

    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (ar_resp, replayed) = adapter
        .create_or_replay(
            "tenant-a",
            "idem-ar",
            sample_req("ar-SA", "SA-PDPL", SLA_MAX_GZIPPED_BYTES),
        )
        .expect("create ar-SA");
    assert!(!replayed);
    assert_eq!(ar_resp.text_direction, "rtl");
    assert!(ar_resp.sla_met);
    assert_eq!(ar_resp.message_count, 2);

    let expected_digest = compute_bundle_digest_blake3(
        "tenant-a",
        "ar-SA",
        "rtl",
        "SA-PDPL",
        SLA_MAX_GZIPPED_BYTES,
        &sample_messages(),
    );
    assert_eq!(ar_resp.bundle_digest_blake3, expected_digest);
    assert_eq!(ar_resp.bundle_digest_blake3.len(), 64);

    let (hi_resp, _) = adapter
        .create_or_replay(
            "tenant-a",
            "idem-hi",
            sample_req("hi-IN", "IN-DPDP", SLA_MAX_GZIPPED_BYTES + 1),
        )
        .expect("create hi-IN");
    assert_eq!(hi_resp.text_direction, "ltr");
    assert!(!hi_resp.sla_met);
    assert_eq!(adapter.otel_snapshot().len(), 2);
}

#[test]
fn rejects_unbalanced_icu_braces_xss_and_unknown_compliance_pack() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);

    let mut unbalanced = sample_req("en-US", "US-CCPA", 1024);
    unbalanced
        .messages
        .insert("bad".into(), "Hello {name".into());
    let err = adapter
        .create_or_replay("tenant-a", "idem-unbal", unbalanced)
        .unwrap_err();
    assert!(matches!(err, KernelError::Validation(_)));
    assert_eq!(err.status_code(), 400);

    let mut closing_first = BTreeMap::new();
    closing_first.insert("bad".into(), "Hello }name{".into());
    assert!(matches!(
        validate_icu_messages(&closing_first).unwrap_err(),
        KernelError::Validation(_)
    ));

    let mut xss = sample_req("en-US", "EU-GDPR", 1024);
    xss.messages
        .insert("xss".into(), "<SCRIPT>alert(1)</SCRIPT>".into());
    let xss_err = adapter
        .create_or_replay("tenant-a", "idem-xss", xss)
        .unwrap_err();
    assert!(matches!(xss_err, KernelError::Validation(_)));
    assert_eq!(xss_err.status_code(), 400);

    let bad_pack = sample_req("ja-JP", "XX-UNKNOWN", 1024);
    let pack_err = adapter
        .create_or_replay("tenant-a", "idem-pack", bad_pack)
        .unwrap_err();
    assert!(matches!(pack_err, KernelError::Validation(_)));
    assert_eq!(pack_err.status_code(), 400);
}

#[test]
fn rejects_empty_messages_and_out_of_bounds_gzipped_bytes() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);

    let mut empty = sample_req("en-US", "EU-GDPR", 512);
    empty.messages.clear();
    assert!(matches!(
        adapter
            .create_or_replay("tenant-a", "idem-empty", empty)
            .unwrap_err(),
        KernelError::Validation(_)
    ));

    let zero_bytes = sample_req("en-US", "EU-GDPR", 0);
    assert!(matches!(
        adapter
            .create_or_replay("tenant-a", "idem-zero", zero_bytes)
            .unwrap_err(),
        KernelError::Validation(_)
    ));

    let oversized = sample_req("en-US", "EU-GDPR", 65_537);
    assert!(matches!(
        adapter
            .create_or_replay("tenant-a", "idem-big", oversized)
            .unwrap_err(),
        KernelError::Validation(_)
    ));
}

#[test]
fn idempotent_replay_and_conflict() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, replayed) = adapter
        .create_or_replay("tenant-a", "idem-1", sample_req("ja-JP", "JP-APPI", 4096))
        .expect("create");
    assert!(!replayed);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let (again, replayed2) = adapter
        .create_or_replay("tenant-a", "idem-1", sample_req("ja-JP", "JP-APPI", 4096))
        .expect("replay");
    assert!(replayed2);
    assert_eq!(again.id, created.id);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let conflict = adapter
        .create_or_replay("tenant-a", "idem-1", sample_req("ja-JP", "EU-GDPR", 4096))
        .unwrap_err();
    assert!(matches!(conflict, KernelError::IdempotencyConflict(_)));
    assert_eq!(conflict.status_code(), 409);
}

#[test]
fn tenant_isolation_blocks_cross_tenant_access() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-iso", sample_req("fr-FR", "EU-GDPR", 2048))
        .expect("create");
    assert!(adapter.get("tenant-b", &created.id).is_err());
    assert!(adapter.list("tenant-b").is_empty());
    assert_eq!(adapter.list("tenant-a").len(), 1);
}

#[test]
fn optimistic_locking_enforces_version_conflict() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-opt", sample_req("de-DE", "EU-GDPR", 2048))
        .expect("create");

    let conflict = adapter
        .update_optimistic(
            "tenant-a",
            &created.id,
            I18nPackUpdateRequest {
                expected_version: 99,
                compliance_pack: Some("US-CCPA".into()),
                messages: None,
                gzipped_bytes: None,
                correlation_id: None,
            },
        )
        .unwrap_err();
    assert!(matches!(conflict, KernelError::VersionConflict { .. }));
    assert_eq!(conflict.status_code(), 409);

    let mut updated_msgs = sample_messages();
    updated_msgs.insert("farewell".into(), "Goodbye, {user}".into());
    let updated = adapter
        .update_optimistic(
            "tenant-a",
            &created.id,
            I18nPackUpdateRequest {
                expected_version: 1,
                compliance_pack: Some("US-CCPA".into()),
                messages: Some(updated_msgs),
                gzipped_bytes: Some(8192),
                correlation_id: Some("corr-upd".into()),
            },
        )
        .expect("update");
    assert_eq!(updated.version, 2);
    assert_eq!(updated.compliance_pack, "US-CCPA");
    assert_eq!(updated.message_count, 3);
    assert_eq!(updated.gzipped_bytes, 8192);
    assert_ne!(updated.bundle_digest_blake3, created.bundle_digest_blake3);
}

#[test]
fn soft_delete_does_not_resurrect() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-del", sample_req("ar-EG", "SA-PDPL", 1024))
        .expect("create");
    adapter
        .soft_delete("tenant-a", &created.id)
        .expect("soft_delete");
    assert!(adapter.get("tenant-a", &created.id).is_err());
    assert!(adapter.list("tenant-a").is_empty());
    // Usage ledger is immutable and never refunded on delete.
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let res_err = adapter
        .create_or_replay("tenant-a", "idem-del", sample_req("ar-EG", "SA-PDPL", 1024))
        .unwrap_err();
    assert!(res_err.status_code() == 404 || res_err.status_code() == 409);
}

#[test]
fn per_tenant_degraded_mode_and_rate_limit() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(1.0);
    adapter.set_tenant_degraded("tenant-a", true);
    let (resp, _) = adapter
        .create_or_replay("tenant-a", "idem-deg", sample_req("en-US", "US-CCPA", 1024))
        .expect("degraded create");
    assert!(resp.degraded_mode);
    assert_eq!(resp.status, "degraded_fallback");

    let rate_err = adapter
        .create_or_replay(
            "tenant-a",
            "idem-deg-2",
            sample_req("en-US", "US-CCPA", 1024),
        )
        .unwrap_err();
    assert!(matches!(rate_err, KernelError::RateLimited(_)));
    assert_eq!(rate_err.status_code(), 429);

    // Tenant B is unaffected by Tenant A's degraded mode or rate limit.
    let (b_resp, _) = adapter
        .create_or_replay("tenant-b", "idem-b", sample_req("en-US", "EU-GDPR", 1024))
        .expect("tenant-b create");
    assert!(!b_resp.degraded_mode);
    assert_eq!(b_resp.status, "compiled");
}

#[test]
fn rejects_cyclic_dag() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let mut cyc = sample_req("en-US", "EU-GDPR", 1024);
    cyc.dag = Some(DagSpec {
        nodes: vec![
            DagNode {
                id: "extract".into(),
                stage: "icu".into(),
            },
            DagNode {
                id: "digest".into(),
                stage: "blake3".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "extract".into(),
                to: "digest".into(),
            },
            DagEdge {
                from: "digest".into(),
                to: "extract".into(),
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
fn wal_persistence_across_restart_and_sse_events() {
    let (dir, adapter, ledger, res, otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-wal", sample_req("ur-PK", "IN-DPDP", 3072))
        .expect("create");
    let events = adapter
        .build_sse_events("tenant-a", &created.id)
        .expect("sse");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, EVENT_TYPE);
    assert_eq!(
        events[1].data["bundle_digest_blake3"],
        created.bundle_digest_blake3
    );
    drop(adapter);

    let reopened = I18nPackAdapter::open(dir.path(), ledger, res, otel).expect("reopen");
    let loaded = reopened.get("tenant-a", &created.id).expect("get");
    assert_eq!(loaded.id, created.id);
    assert_eq!(loaded.text_direction, "rtl");
    assert_eq!(loaded.bundle_digest_blake3, created.bundle_digest_blake3);
}
