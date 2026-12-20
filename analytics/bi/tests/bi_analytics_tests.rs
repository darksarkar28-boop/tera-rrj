use tempfile::TempDir;
use tera_rrj_bi::{
    BiAnalyticsAdapter, EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS, ROUTE_SHORT, ReportScheduleRequest,
    ReportScheduleUpdateRequest, mint_signed_embed_token, verify_signed_embed_token,
};
use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, KernelError};

fn valid_secret() -> Vec<u8> {
    b"r34-f23-test-signing-key-32bytes".to_vec()
}

fn sample_req() -> ReportScheduleRequest {
    ReportScheduleRequest {
        id: None,
        dashboard_id: "exec_overview_q4".into(),
        allowed_widgets: vec!["rev_kpi".into(), "churn_trend".into()],
        cron_schedule: "0 6 * * 1".into(),
        render_p95_ms: 140,
        embed_ttl_secs: 300,
        dag: None,
        correlation_id: Some("corr-f23-test-1".into()),
    }
}

#[test]
fn create_mints_signed_embed_token_and_verifies_constant_time() {
    let dir = TempDir::new().unwrap();
    let adapter = BiAnalyticsAdapter::open(dir.path(), valid_secret()).unwrap();

    assert_eq!(FEATURE_ID, "R34-F23");
    assert_eq!(ROUTE_SHORT, "/api/v2/tera_rrj/bi");
    assert_eq!(
        ROUTE_ALIAS,
        "/api/v2/tera_rrj/r37-embedded-analytics-executive-dashboards"
    );
    assert_eq!(
        EVENT_TYPE,
        "com.signet.r34.r37_embedded_analytics_executive_dashboards.v1"
    );

    let (resp, replayed) = adapter
        .create_or_replay("tenant-a", "idem-1", sample_req())
        .unwrap();
    assert!(!replayed);
    assert!(resp.sla_met);
    assert_eq!(resp.status, "active");
    assert_eq!(resp.schedule_digest_blake3.len(), 64);
    assert_eq!(adapter.usage_units("tenant-a"), 1);
    assert!(!adapter.otel_snapshot().is_empty());

    let verify_now = resp.embed_token_expires_at_epoch_secs - 10;
    let claims = adapter
        .verify_embed_token(&resp.embed_token, "tenant-a", verify_now)
        .unwrap();
    assert_eq!(claims.tenant_id, "tenant-a");
    assert_eq!(claims.dashboard_id, "exec_overview_q4");

    let events = adapter.build_sse_events("tenant-a", &resp.id).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].specversion, "1.0");
    assert_eq!(events[0].event_type, EVENT_TYPE);
}

#[test]
fn rejects_embed_token_ttl_above_900_or_zero() {
    let secret = valid_secret();
    assert!(matches!(
        mint_signed_embed_token(&secret, "tenant-a", "dash-1", 0, 1_700_000_000),
        Err(KernelError::Validation(_))
    ));
    assert!(matches!(
        mint_signed_embed_token(&secret, "tenant-a", "dash-1", 901, 1_700_000_000),
        Err(KernelError::Validation(_))
    ));

    let dir = TempDir::new().unwrap();
    let adapter = BiAnalyticsAdapter::open(dir.path(), secret).unwrap();
    let mut bad_req = sample_req();
    bad_req.embed_ttl_secs = 1_200;
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "idem-ttl", bad_req),
        Err(KernelError::Validation(_))
    ));
}

#[test]
fn rejects_short_signing_secret_fail_closed() {
    let dir = TempDir::new().unwrap();
    let short_secret = b"too-short-secret".to_vec();
    assert!(matches!(
        BiAnalyticsAdapter::open(dir.path(), short_secret.clone()),
        Err(KernelError::Validation(_))
    ));
    assert!(matches!(
        mint_signed_embed_token(&short_secret, "tenant-a", "dash-1", 300, 1_700_000_000),
        Err(KernelError::Validation(_))
    ));
    assert!(matches!(
        verify_signed_embed_token(&short_secret, "emb1.aa.bb", "tenant-a", 1_700_000_000),
        Err(KernelError::Validation(_))
    ));
}

#[test]
fn rejects_cross_tenant_expired_and_tampered_embed_tokens() {
    let secret = valid_secret();
    let now = 1_700_000_000u64;
    let token = mint_signed_embed_token(&secret, "tenant-a", "dash-exec", 120, now).unwrap();

    // Cross-tenant reuse rejected
    assert!(matches!(
        verify_signed_embed_token(&secret, &token, "tenant-b", now + 30),
        Err(KernelError::Validation(_))
    ));

    // Expired token rejected (boundary at == expires_at)
    assert!(matches!(
        verify_signed_embed_token(&secret, &token, "tenant-a", now + 120),
        Err(KernelError::Validation(_))
    ));

    // Tampered signature rejected
    let mut tampered = token.clone();
    let last_char = tampered.pop().unwrap();
    tampered.push(if last_char == '0' { '1' } else { '0' });
    assert!(matches!(
        verify_signed_embed_token(&secret, &tampered, "tenant-a", now + 30),
        Err(KernelError::Validation(_))
    ));
}

#[test]
fn enforces_idempotent_replay_and_409_payload_conflict() {
    let dir = TempDir::new().unwrap();
    let adapter = BiAnalyticsAdapter::open(dir.path(), valid_secret()).unwrap();

    let (first, r1) = adapter
        .create_or_replay("tenant-a", "idem-dup", sample_req())
        .unwrap();
    assert!(!r1);
    let (second, r2) = adapter
        .create_or_replay("tenant-a", "idem-dup", sample_req())
        .unwrap();
    assert!(r2);
    assert_eq!(first.id, second.id);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let mut diff = sample_req();
    diff.render_p95_ms = 220;
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "idem-dup", diff),
        Err(e) if e.status_code() == 409
    ));
}

#[test]
fn enforces_strict_tenant_isolation_on_get_list_update_delete() {
    let dir = TempDir::new().unwrap();
    let adapter = BiAnalyticsAdapter::open(dir.path(), valid_secret()).unwrap();

    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-iso", sample_req())
        .unwrap();
    assert_eq!(adapter.list("tenant-a").len(), 1);
    assert!(adapter.list("tenant-b").is_empty());

    assert!(matches!(
        adapter.get("tenant-b", &created.id),
        Err(KernelError::NotFound(_))
    ));
    assert!(matches!(
        adapter.update_optimistic(
            "tenant-b",
            &created.id,
            ReportScheduleUpdateRequest {
                expected_version: 1,
                allowed_widgets: None,
                cron_schedule: None,
                render_p95_ms: Some(100),
                embed_ttl_secs: None,
            }
        ),
        Err(KernelError::NotFound(_))
    ));
    assert!(matches!(
        adapter.soft_delete("tenant-b", &created.id),
        Err(KernelError::NotFound(_))
    ));
}

#[test]
fn enforces_optimistic_locking_409_and_updates_schedule() {
    let dir = TempDir::new().unwrap();
    let adapter = BiAnalyticsAdapter::open(dir.path(), valid_secret()).unwrap();

    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-upd", sample_req())
        .unwrap();
    assert_eq!(created.version, 1);

    let stale = ReportScheduleUpdateRequest {
        expected_version: 99,
        allowed_widgets: None,
        cron_schedule: Some("0 8 * * *".into()),
        render_p95_ms: None,
        embed_ttl_secs: None,
    };
    assert!(matches!(
        adapter.update_optimistic("tenant-a", &created.id, stale),
        Err(e) if e.status_code() == 409
    ));

    let valid = ReportScheduleUpdateRequest {
        expected_version: 1,
        allowed_widgets: Some(vec!["rev_kpi".into(), "margin_waterfall".into()]),
        cron_schedule: Some("0 8 * * *".into()),
        render_p95_ms: Some(260),
        embed_ttl_secs: Some(600),
    };
    let updated = adapter
        .update_optimistic("tenant-a", &created.id, valid)
        .unwrap();
    assert_eq!(updated.version, 2);
    assert!(!updated.sla_met);
    assert_eq!(updated.status, "sla_warning");
    assert_eq!(updated.embed_ttl_secs, 600);
    assert_eq!(updated.allowed_widgets.len(), 2);
}

#[test]
fn soft_delete_prevents_resurrection_and_preserves_usage_ledger() {
    let dir = TempDir::new().unwrap();
    let adapter = BiAnalyticsAdapter::open(dir.path(), valid_secret()).unwrap();

    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-del", sample_req())
        .unwrap();
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    adapter.soft_delete("tenant-a", &created.id).unwrap();
    assert!(matches!(
        adapter.get("tenant-a", &created.id),
        Err(KernelError::NotFound(_))
    ));
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "idem-del", sample_req()),
        Err(KernelError::NotFound(_))
    ));
    assert_eq!(adapter.usage_units("tenant-a"), 1);
}

#[test]
fn persists_records_and_tombstones_across_wal_restart() {
    let dir = TempDir::new().unwrap();
    let created_id = {
        let adapter = BiAnalyticsAdapter::open(dir.path(), valid_secret()).unwrap();
        let (created, _) = adapter
            .create_or_replay("tenant-a", "idem-keep", sample_req())
            .unwrap();
        let mut del_req = sample_req();
        del_req.dashboard_id = "dash_to_delete".into();
        let (to_del, _) = adapter
            .create_or_replay("tenant-a", "idem-gone", del_req)
            .unwrap();
        adapter.soft_delete("tenant-a", &to_del.id).unwrap();
        (created.id, to_del.id)
    };

    let reopened = BiAnalyticsAdapter::open(dir.path(), valid_secret()).unwrap();
    let loaded = reopened.get("tenant-a", &created_id.0).unwrap();
    assert_eq!(loaded.dashboard_id, "exec_overview_q4");
    assert!(matches!(
        reopened.get("tenant-a", &created_id.1),
        Err(KernelError::NotFound(_))
    ));
    assert_eq!(reopened.usage_units("tenant-a"), 2);
}

#[test]
fn validates_widget_filters_cron_sla_degraded_mode_and_cyclic_dag() {
    let dir = TempDir::new().unwrap();
    let adapter = BiAnalyticsAdapter::open(dir.path(), valid_secret()).unwrap();

    let mut dup_widget = sample_req();
    dup_widget.allowed_widgets = vec!["kpi_1".into(), "kpi_1".into()];
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "k1", dup_widget),
        Err(KernelError::Validation(_))
    ));

    let mut bad_cron = sample_req();
    bad_cron.cron_schedule = "0 6 *".into();
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "k2", bad_cron),
        Err(KernelError::Validation(_))
    ));

    let mut cyclic_dag = sample_req();
    cyclic_dag.dag = Some(DagSpec {
        nodes: vec![
            DagNode {
                id: "a".into(),
                stage: "validate".into(),
            },
            DagNode {
                id: "b".into(),
                stage: "render".into(),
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
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "k3", cyclic_dag),
        Err(KernelError::Validation(_))
    ));

    adapter.set_tenant_degraded("tenant-deg", true);
    let (deg_resp, _) = adapter
        .create_or_replay("tenant-deg", "k4", sample_req())
        .unwrap();
    assert!(deg_resp.degraded_mode);
    assert_eq!(deg_resp.status, "degraded_cached_dashboard");
}
