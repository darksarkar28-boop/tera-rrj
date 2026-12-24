use std::sync::Arc;
use tempfile::TempDir;
use tera_rrj_kernel::{
    DagEdge, DagNode, DagSpec, KernelError, OtelRingBuffer, TenantResilienceController,
    WalUsageLedger,
};
use tera_rrj_voice::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS, ROUTE_SHORT, VoiceMultimodalAdapter,
    VoiceSessionRequest, VoiceSessionUpdateRequest, parse_voice_command, segment_vad_speech_frames,
};

fn setup_adapter(
    rate_capacity: f64,
) -> (
    TempDir,
    VoiceMultimodalAdapter,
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
        VoiceMultimodalAdapter::open(dir.path(), ledger.clone(), resilience.clone(), otel.clone())
            .expect("adapter");
    (dir, adapter, ledger, resilience, otel)
}

fn sample_req() -> VoiceSessionRequest {
    VoiceSessionRequest {
        id: None,
        language_code: "hi-IN".into(),
        voice_profile: "neural-aria-hi".into(),
        sample_rate_hz: 24_000,
        vad_threshold: 0.35,
        frame_energies: vec![0.10, 0.42, 0.88, 0.25, 0.35],
        transcript: "read summary".into(),
        tts_text: "आपकी रिपोर्ट तैयार है।".into(),
        ttfa_ms: 190,
        correlation_id: Some("corr-f29-1".into()),
        dag: None,
    }
}

#[test]
fn create_vad_gating_blake3_digest_and_ttfa_sla() {
    assert_eq!(FEATURE_ID, "R34-F29");
    assert_eq!(ROUTE_SHORT, "/api/v2/tera_rrj/voice");
    assert_eq!(
        ROUTE_ALIAS,
        "/api/v2/tera_rrj/r02-multilingual-tts-r10-voice-command-mode"
    );
    assert_eq!(
        EVENT_TYPE,
        "com.signet.r34.r02_multilingual_tts_r10_voice_command_mode.v1"
    );
    assert_eq!(ENTITY_TABLE, "tera_rrj_audio_media_sessions_f29");

    let (speech, total) = segment_vad_speech_frames(&[0.10, 0.42, 0.88, 0.25, 0.35], 0.35);
    assert_eq!((speech, total), (3, 5));

    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, replayed) = adapter
        .create_or_replay("tenant-a", "idem-1", sample_req())
        .expect("create");
    assert!(!replayed);
    assert_eq!(created.speech_frames, 3);
    assert_eq!(created.total_frames, 5);
    assert_eq!(created.command_intent, "read_summary");
    assert!(created.sla_met);
    assert_eq!(created.audio_session_digest_blake3.len(), 64);
    assert_eq!(adapter.usage_units("tenant-a"), 1);
    assert_eq!(adapter.otel_snapshot().len(), 1);
}

#[test]
fn voice_command_intent_parsing_and_shell_injection_rejection() {
    assert_eq!(
        parse_voice_command("Read Summary").expect("read summary"),
        "read_summary"
    );
    assert_eq!(
        parse_voice_command("next page").expect("next page"),
        "next_page"
    );
    assert_eq!(
        parse_voice_command("export pdf").expect("export pdf"),
        "export_pdf"
    );
    assert_eq!(parse_voice_command("pause").expect("pause"), "pause");
    assert_eq!(parse_voice_command("resume").expect("resume"), "resume");
    assert_eq!(
        parse_voice_command("translate").expect("translate"),
        "translate"
    );
    assert_eq!(
        parse_voice_command("hello world from punjab").expect("dictate"),
        "dictate"
    );

    for malicious in [
        "read summary; rm -rf /",
        "pause | cat /etc/passwd",
        "export pdf `whoami`",
        "translate $HOME",
        "resume && reboot",
    ] {
        let err = parse_voice_command(malicious).unwrap_err();
        assert_eq!(err.status_code(), 400);
        assert!(matches!(err, KernelError::Validation(_)));
    }
}

#[test]
fn rejects_unsupported_locale_and_invalid_sample_rate() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);

    let mut bad_locale = sample_req();
    bad_locale.language_code = "xx-YY".into();
    let err = adapter
        .create_or_replay("tenant-a", "idem-loc", bad_locale)
        .unwrap_err();
    assert_eq!(err.status_code(), 400);

    let mut bad_rate = sample_req();
    bad_rate.sample_rate_hz = 22_050;
    let err = adapter
        .create_or_replay("tenant-a", "idem-rate", bad_rate)
        .unwrap_err();
    assert_eq!(err.status_code(), 400);

    let mut bad_vad = sample_req();
    bad_vad.vad_threshold = 0.99;
    let err = adapter
        .create_or_replay("tenant-a", "idem-vad", bad_vad)
        .unwrap_err();
    assert_eq!(err.status_code(), 400);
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
    modified.language_code = "pa-IN".into();
    let err = adapter
        .create_or_replay("tenant-a", "idem-rep", modified)
        .unwrap_err();
    assert_eq!(err.status_code(), 409);
    assert!(matches!(err, KernelError::IdempotencyConflict(_)));
}

#[test]
fn tenant_isolation_blocks_cross_tenant_read_and_list() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-iso", sample_req())
        .expect("create");
    assert!(adapter.get("tenant-b", &created.id).is_err());
    assert!(adapter.list("tenant-b").is_empty());
    assert_eq!(adapter.list("tenant-a").len(), 1);
}

#[test]
fn optimistic_locking_conflict_and_valid_update() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-opt", sample_req())
        .expect("create");

    let conflict = adapter
        .update_optimistic(
            "tenant-a",
            &created.id,
            VoiceSessionUpdateRequest {
                expected_version: 99,
                language_code: Some("ta-IN".into()),
                voice_profile: None,
                sample_rate_hz: None,
                vad_threshold: None,
                frame_energies: None,
                transcript: None,
                tts_text: None,
                ttfa_ms: None,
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
            VoiceSessionUpdateRequest {
                expected_version: 1,
                language_code: Some("ja-JP".into()),
                voice_profile: None,
                sample_rate_hz: Some(48_000),
                vad_threshold: Some(0.40),
                frame_energies: Some(vec![0.10, 0.50, 0.90]),
                transcript: Some("export pdf".into()),
                tts_text: None,
                ttfa_ms: Some(350),
                correlation_id: Some("corr-f29-upd".into()),
            },
        )
        .expect("update");
    assert_eq!(updated.version, 2);
    assert_eq!(updated.language_code, "ja-JP");
    assert_eq!(updated.sample_rate_hz, 48_000);
    assert_eq!(updated.speech_frames, 2);
    assert_eq!(updated.total_frames, 3);
    assert_eq!(updated.command_intent, "export_pdf");
    assert!(!updated.sla_met);
    assert_ne!(
        updated.audio_session_digest_blake3,
        created.audio_session_digest_blake3
    );
}

#[test]
fn soft_delete_prevents_resurrection() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-del", sample_req())
        .expect("create");
    adapter
        .soft_delete("tenant-a", &created.id)
        .expect("soft_delete");
    assert!(adapter.get("tenant-a", &created.id).is_err());
    assert!(adapter.list("tenant-a").is_empty());

    let resurrect = adapter
        .create_or_replay("tenant-a", "idem-del", sample_req())
        .unwrap_err();
    assert!(matches!(
        resurrect,
        KernelError::NotFound(_) | KernelError::IdempotencyConflict(_)
    ));
    assert_eq!(adapter.usage_units("tenant-a"), 1);
}

#[test]
fn per_tenant_degraded_mode_and_rate_limit() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(1.0);
    adapter.set_tenant_degraded("tenant-a", true);

    let (resp, _) = adapter
        .create_or_replay("tenant-a", "idem-deg", sample_req())
        .expect("degraded create");
    assert!(resp.degraded_mode);
    assert_eq!(resp.status, "degraded_safe_default");
    assert_eq!(resp.command_intent, "degraded_text_fallback");

    let err = adapter
        .create_or_replay("tenant-a", "idem-deg-2", sample_req())
        .unwrap_err();
    assert_eq!(err.status_code(), 429);
    assert!(matches!(err, KernelError::RateLimited(_)));

    let (other_tenant, _) = adapter
        .create_or_replay("tenant-b", "idem-b", sample_req())
        .expect("tenant-b unaffected");
    assert!(!other_tenant.degraded_mode);
}

#[test]
fn wal_persistence_across_restart_and_sse_envelopes() {
    let (dir, adapter, ledger, res, otel) = setup_adapter(10.0);
    let (created, _) = adapter
        .create_or_replay("tenant-a", "idem-wal", sample_req())
        .expect("create");
    let events = adapter
        .build_sse_events("tenant-a", &created.id)
        .expect("sse events");
    assert_eq!(events.len(), 2);
    assert_eq!(events[0].event_type, EVENT_TYPE);
    assert_eq!(events[0].source, ROUTE_SHORT);
    drop(adapter);

    let reopened = VoiceMultimodalAdapter::open(dir.path(), ledger, res, otel).expect("reopen");
    let loaded = reopened.get("tenant-a", &created.id).expect("reload");
    assert_eq!(loaded.id, created.id);
    assert_eq!(
        loaded.audio_session_digest_blake3,
        created.audio_session_digest_blake3
    );
    assert_eq!(loaded.speech_frames, created.speech_frames);
}

#[test]
fn rejects_cyclic_dag_and_accepts_valid_dag() {
    let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
    let mut cyclic = sample_req();
    cyclic.dag = Some(DagSpec {
        nodes: vec![
            DagNode {
                id: "vad".into(),
                stage: "gate".into(),
            },
            DagNode {
                id: "tts".into(),
                stage: "synth".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "vad".into(),
                to: "tts".into(),
            },
            DagEdge {
                from: "tts".into(),
                to: "vad".into(),
            },
        ],
    });
    let err = adapter
        .create_or_replay("tenant-a", "idem-cyc", cyclic)
        .unwrap_err();
    assert_eq!(err.status_code(), 400);

    let mut valid = sample_req();
    valid.dag = Some(DagSpec {
        nodes: vec![
            DagNode {
                id: "a_vad".into(),
                stage: "gate".into(),
            },
            DagNode {
                id: "b_tts".into(),
                stage: "synth".into(),
            },
        ],
        edges: vec![DagEdge {
            from: "a_vad".into(),
            to: "b_tts".into(),
        }],
    });
    let (resp, _) = adapter
        .create_or_replay("tenant-a", "idem-dag", valid)
        .expect("valid dag");
    assert_eq!(resp.execution_plan, vec!["a_vad", "b_tts"]);
}
