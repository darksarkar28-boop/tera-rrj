use std::sync::Arc;
use tempfile::TempDir;
use tera_rrj_export_pdf::{
    DETERMINISTIC_CREATED_AT, EVENT_TYPE, ExportPdfAdapter, ExportPdfRequest,
    ExportPdfUpdateRequest, MAX_SECTIONS, PDF_A2B_STANDARD, PDF_RENDER_SLA_P95_MS, ReportSection,
    render_deterministic_pdf_a2b_manifest, sanitize_report_html,
};
use tera_rrj_kernel::{
    DagEdge, DagNode, DagSpec, KernelError, OtelRingBuffer, TenantResilienceController,
    WalUsageLedger,
};

fn setup_adapter(
    rate_capacity: f64,
) -> (
    TempDir,
    ExportPdfAdapter,
    Arc<WalUsageLedger>,
    Arc<TenantResilienceController>,
    Arc<OtelRingBuffer>,
) {
    let dir = TempDir::new().unwrap();
    let ledger = Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).unwrap());
    let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
    let otel = Arc::new(OtelRingBuffer::new(128));
    let adapter =
        ExportPdfAdapter::open(dir.path(), ledger.clone(), resilience.clone(), otel.clone())
            .unwrap();
    (dir, adapter, ledger, resilience, otel)
}

fn sample_req() -> ExportPdfRequest {
    ExportPdfRequest {
        id: None,
        template_id: "exec-quarterly-v1".into(),
        title: "Q4 Financial Compliance Report".into(),
        brand_hex: "#1a2b3c".into(),
        sections: vec![
            ReportSection {
                heading: "Executive Summary".into(),
                body: "Revenue grew 18% YoY with audited controls.".into(),
            },
            ReportSection {
                heading: "Risk Matrix".into(),
                body: "All critical mitigations verified.".into(),
            },
        ],
        dag: None,
        correlation_id: None,
    }
}

#[test]
fn create_produces_deterministic_bit_identical_pdf_a2b_checksum() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(20.0);
    let m1 = render_deterministic_pdf_a2b_manifest(
        "Q4 Report",
        "#1a2b3c",
        &[ReportSection {
            heading: "Overview".into(),
            body: "Stable metrics".into(),
        }],
    );
    let m2 = render_deterministic_pdf_a2b_manifest(
        "Q4 Report",
        "#1A2B3C",
        &[ReportSection {
            heading: "Overview".into(),
            body: "Stable metrics".into(),
        }],
    );
    assert_eq!(m1.standard, PDF_A2B_STANDARD);
    assert_eq!(m1.created_at_utc, DETERMINISTIC_CREATED_AT);
    assert_eq!(m1.canonical_html, m2.canonical_html);
    assert_eq!(m1.ast_json, m2.ast_json);
    assert_eq!(m1.artifact_checksum, m2.artifact_checksum);
    assert_eq!(m1.artifact_checksum.len(), 64);

    let (resp, replayed) = adapter
        .create_or_replay("tenant-a", "idem-1", sample_req())
        .unwrap();
    assert!(!replayed);
    assert_eq!(resp.manifest.standard, PDF_A2B_STANDARD);
    assert_eq!(resp.artifact_checksum, resp.manifest.artifact_checksum);
    assert_eq!(resp.brand_hex, "#1A2B3C");
    assert_eq!(resp.sla_p95_ms, PDF_RENDER_SLA_P95_MS);
    assert!(resp.sla_met);
    assert_eq!(adapter.usage_units("tenant-a"), 1);
    assert!(!adapter.otel_snapshot().is_empty());
}

#[test]
fn sanitizes_xss_script_tags_and_event_handlers() {
    let payload = "Hello <SCRIPT>alert('xss')</SCRIPT> <img src=\"x\" onerror=alert(1) \
                   onload=evil()> <a href=\"javascript:void(0)\">click</a> <script unclosed";
    let clean = sanitize_report_html(payload);
    let lower = clean.to_ascii_lowercase();
    assert!(!lower.contains("<script"));
    assert!(!lower.contains("javascript:"));
    assert!(!lower.contains("onerror="));
    assert!(!lower.contains("onload="));
    assert!(!clean.contains('<'));
    assert!(!clean.contains('>'));
    assert!(clean.contains("&lt;img"));
}

#[test]
fn rejects_invalid_brand_hex_and_schema_bounds() {
    let (_dir, adapter, _, _, _) = setup_adapter(20.0);

    for bad_hex in ["1a2b3c", "#12345", "#1234567", "#ZZZZZZ", ""] {
        let mut req = sample_req();
        req.brand_hex = bad_hex.into();
        assert!(matches!(
            adapter.create_or_replay("tenant-a", &format!("k-{bad_hex}"), req),
            Err(KernelError::Validation(_))
        ));
    }

    let mut empty_template = sample_req();
    empty_template.template_id = "   ".into();
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "k-tpl", empty_template),
        Err(KernelError::Validation(_))
    ));

    let mut empty_title = sample_req();
    empty_title.title = "".into();
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "k-title", empty_title),
        Err(KernelError::Validation(_))
    ));

    let mut empty_sections = sample_req();
    empty_sections.sections.clear();
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "k-sec-0", empty_sections),
        Err(KernelError::Validation(_))
    ));

    let mut too_many = sample_req();
    too_many.sections = (0..=MAX_SECTIONS)
        .map(|i| ReportSection {
            heading: format!("H{i}"),
            body: "Body".into(),
        })
        .collect();
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "k-sec-max", too_many),
        Err(KernelError::Validation(_))
    ));
}

#[test]
fn enforces_idempotent_replay_and_409_payload_conflict() {
    let (_dir, adapter, _, _, _) = setup_adapter(20.0);
    let (first, r1) = adapter
        .create_or_replay("tenant-a", "idem-x", sample_req())
        .unwrap();
    assert!(!r1);
    let (second, r2) = adapter
        .create_or_replay("tenant-a", "idem-x", sample_req())
        .unwrap();
    assert!(r2);
    assert_eq!(first.id, second.id);
    assert_eq!(first.artifact_checksum, second.artifact_checksum);
    assert_eq!(adapter.usage_units("tenant-a"), 1);

    let mut diff = sample_req();
    diff.title = "Different Title".into();
    assert!(matches!(
        adapter.create_or_replay("tenant-a", "idem-x", diff),
        Err(e) if e.status_code() == 409
    ));
}

#[test]
fn isolates_tenants_across_get_list_update_and_delete() {
    let (_dir, adapter, _, _, _) = setup_adapter(20.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-iso", sample_req())
        .unwrap();

    assert!(matches!(
        adapter.get("tenant-b", &created.id),
        Err(KernelError::NotFound(_))
    ));
    assert!(adapter.list("tenant-b").is_empty());
    assert_eq!(adapter.list("tenant-a").len(), 1);
    assert!(matches!(
        adapter.update_optimistic(
            "tenant-b",
            &created.id,
            ExportPdfUpdateRequest {
                expected_version: 1,
                title: Some("Hijack".into()),
                brand_hex: None,
                sections: None,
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
fn enforces_optimistic_locking_409_and_increments_version() {
    let (_dir, adapter, _, _, _) = setup_adapter(20.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-opt", sample_req())
        .unwrap();

    let stale = ExportPdfUpdateRequest {
        expected_version: 99,
        title: Some("Stale".into()),
        brand_hex: None,
        sections: None,
    };
    assert!(matches!(
        adapter.update_optimistic("tenant-a", &created.id, stale),
        Err(e) if e.status_code() == 409
    ));

    let valid = ExportPdfUpdateRequest {
        expected_version: 1,
        title: Some("Q4 Revised Report".into()),
        brand_hex: Some("#00ff88".into()),
        sections: Some(vec![ReportSection {
            heading: "Addendum".into(),
            body: "Updated figures.".into(),
        }]),
    };
    let updated = adapter
        .update_optimistic("tenant-a", &created.id, valid)
        .unwrap();
    assert_eq!(updated.version, 2);
    assert_eq!(updated.brand_hex, "#00FF88");
    assert_ne!(updated.artifact_checksum, created.artifact_checksum);
}

#[test]
fn soft_delete_prevents_resurrection_and_keeps_usage_ledger() {
    let (_dir, adapter, _, _, _) = setup_adapter(20.0);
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
        Err(e) if e.status_code() == 404 || e.status_code() == 409
    ));
    assert_eq!(adapter.usage_units("tenant-a"), 1);
}

#[test]
fn per_tenant_degraded_mode_and_rate_limit_429() {
    let (_dir, adapter, _, _, _) = setup_adapter(1.0);
    adapter.set_tenant_degraded("tenant-deg", true);

    let (resp, _) = adapter
        .create_or_replay("tenant-deg", "k-deg-1", sample_req())
        .unwrap();
    assert!(resp.degraded_mode);
    assert_eq!(resp.status, "degraded_pdf_queued");

    assert!(matches!(
        adapter.create_or_replay("tenant-deg", "k-deg-2", sample_req()),
        Err(KernelError::RateLimited(_))
    ));

    let (ok_resp, _) = adapter
        .create_or_replay("tenant-ok", "k-ok-1", sample_req())
        .unwrap();
    assert!(!ok_resp.degraded_mode);
    assert_eq!(ok_resp.status, "completed");
}

#[test]
fn wal_persists_records_and_tombstones_across_restart() {
    let dir = TempDir::new().unwrap();
    let id = {
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(128));
        let adapter = ExportPdfAdapter::open(dir.path(), ledger, resilience, otel).unwrap();
        let (active, _) = adapter
            .create_or_replay("tenant-a", "idem-keep", sample_req())
            .unwrap();
        let mut del_req = sample_req();
        del_req.title = "To Delete".into();
        let (to_del, _) = adapter
            .create_or_replay("tenant-a", "idem-drop", del_req)
            .unwrap();
        adapter.soft_delete("tenant-a", &to_del.id).unwrap();
        (active.id, active.artifact_checksum, to_del.id)
    };

    let ledger = Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).unwrap());
    let resilience = Arc::new(TenantResilienceController::new(20.0, 0.0));
    let otel = Arc::new(OtelRingBuffer::new(128));
    let reopened = ExportPdfAdapter::open(dir.path(), ledger, resilience, otel).unwrap();

    let fetched = reopened.get("tenant-a", &id.0).unwrap();
    assert_eq!(fetched.artifact_checksum, id.1);
    assert!(matches!(
        reopened.get("tenant-a", &id.2),
        Err(KernelError::NotFound(_))
    ));
    assert_eq!(reopened.usage_units("tenant-a"), 2);
}

#[test]
fn rejects_cyclic_dag_and_emits_cloudevents_1_0_sse() {
    let (_dir, adapter, _, _, _) = setup_adapter(20.0);
    let mut cyclic = sample_req();
    cyclic.dag = Some(DagSpec {
        nodes: vec![
            DagNode {
                id: "a".into(),
                stage: "sanitize".into(),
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
        adapter.create_or_replay("tenant-a", "k-dag", cyclic),
        Err(KernelError::Validation(_))
    ));

    let (created, _) = adapter
        .create_or_replay("tenant-a", "k-sse", sample_req())
        .unwrap();
    let events = adapter.build_sse_events("tenant-a", &created.id).unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].specversion, "1.0");
    assert_eq!(events[0].event_type, EVENT_TYPE);
}
