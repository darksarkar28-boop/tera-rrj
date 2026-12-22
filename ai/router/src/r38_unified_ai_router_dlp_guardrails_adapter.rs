//! Persistent adapter and unit tests for R34-F10 R38 Unified AI Router & DLP Guardrails.

use crate::r38_unified_ai_router_dlp_guardrails_schema::ENTITY_TABLE;
use crate::r38_unified_ai_router_dlp_guardrails_service::AiRouterService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    KernelError, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct AiRouterAdapter {
    pub service: AiRouterService,
}

impl AiRouterAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let wal_path = data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal"));
        let repo = Arc::new(WalEntityRepository::open(wal_path)?);
        Ok(Self {
            service: AiRouterService::new(repo, ledger, resilience, otel),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r38_unified_ai_router_dlp_guardrails_schema::{
        AiRouteRequest, AiRouteUpdateRequest, EVENT_TYPE, ParetoCandidate, ROUTE_ALIAS,
    };
    use crate::r38_unified_ai_router_dlp_guardrails_service::{
        FALLBACK_LOCAL_MODEL, compute_pareto_frontier,
    };
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, OTEL_RING_CAPACITY, verify_audit_chain};

    fn base_request(prompt: &str, dlp_mode: &str) -> AiRouteRequest {
        AiRouteRequest {
            id: None,
            prompt_summary: prompt.to_string(),
            prompt_length_tokens: 1000,
            max_cost_microusd: 400,
            max_latency_ms: 350,
            min_quality_score: 0.75,
            dlp_mode: dlp_mode.to_string(),
            candidate_models: Vec::new(),
            dag: None,
            correlation_id: Some("corr-f10-test".to_string()),
        }
    }

    fn build_adapter(
        dir: &Path,
        rate_capacity: f64,
        quota_units: u64,
    ) -> (
        AiRouterAdapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let ledger =
            Arc::new(WalUsageLedger::open(dir.join("usage.wal"), quota_units).expect("ledger"));
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter = AiRouterAdapter::open(
            dir,
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        )
        .expect("open adapter");
        (adapter, ledger, resilience, otel)
    }

    #[test]
    fn pareto_frontier_selection_under_cost_and_latency_caps() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, _) = build_adapter(dir.path(), 100.0, 100);

        // Under 400 microUSD and 350ms caps, gemini-2.5-flash (350 microUSD, 312ms, q=0.93) is optimal.
        let (resp, replay) = adapter
            .service
            .create(
                "tenant-a",
                "idem-pareto-1",
                base_request("Summarize Q4 invoice totals", "block"),
            )
            .expect("create");
        assert!(!replay);
        assert!(!resp.degraded_fallback);
        assert_eq!(resp.selected_model, "gemini-2.5-flash");
        assert_eq!(resp.pareto_frontier.len(), 5);
        assert_eq!(resp.status, "planned");
        assert!(verify_audit_chain(&resp.transitions));

        // Tighter cap selects the remaining eligible PaddleOCR estimate.
        let mut tight = base_request("Extract receipt line items", "audit");
        tight.max_cost_microusd = 80;
        tight.max_latency_ms = 160;
        let (tight_resp, _) = adapter
            .service
            .create("tenant-a", "idem-pareto-2", tight)
            .expect("tight route");
        assert!(!tight_resp.degraded_fallback);
        assert_eq!(tight_resp.selected_model, "paddleocr-v4");

        // Direct Pareto dominance check: dominated candidate is flagged.
        let frontier = compute_pareto_frontier(vec![
            ParetoCandidate {
                model_id: "fast-good".into(),
                est_cost_microusd: 100,
                est_latency_ms: 100,
                quality_score: 0.90,
                dominated: false,
            },
            ParetoCandidate {
                model_id: "slow-expensive-worse".into(),
                est_cost_microusd: 250,
                est_latency_ms: 300,
                quality_score: 0.85,
                dominated: false,
            },
        ]);
        assert!(!frontier[0].dominated);
        assert!(frontier[1].dominated);
    }

    #[test]
    fn dlp_block_mode_rejects_secret_tokens_and_pii_with_400() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, _) = build_adapter(dir.path(), 100.0, 100);

        let secret_samples = [
            (
                "idem-sk",
                "Use key sk-live-9988776655 for inference",
                "sk-live-9988776655",
            ),
            (
                "idem-ghp",
                "Token ghp_abc123XYZ789 attached",
                "ghp_abc123XYZ789",
            ),
            (
                "idem-aws",
                "Cred AKIAIOSFODNN7EXAMPLE in prompt",
                "AKIAIOSFODNN7EXAMPLE",
            ),
            (
                "idem-pem",
                "-----BEGIN PRIVATE KEY----- MIIEvAIBADANBgkqhkiG -----END PRIVATE KEY-----",
                "MIIEvAIBADANBgkqhkiG",
            ),
            ("idem-ssn", "Customer record ssn=123-45-6789", "123-45-6789"),
            (
                "idem-pw",
                "Login password=SuperSecretValue99",
                "SuperSecretValue99",
            ),
        ];

        for (idem, prompt, raw_secret) in secret_samples {
            let err = adapter
                .service
                .create("tenant-a", idem, base_request(prompt, "block"))
                .unwrap_err();
            assert_eq!(err.status_code(), 400);
            assert!(
                !err.to_string().contains(raw_secret),
                "DLP error message must never leak raw secret value"
            );
        }
    }

    #[test]
    fn dlp_redact_strips_secret_before_blake3_and_audit_logs_count_only() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, _) = build_adapter(dir.path(), 100.0, 100);

        let secret = "sk-prod-topsecret42";
        let raw_prompt = format!("Analyze bill with token {secret} and ssn=000-11-2222");
        let raw_hash = hex::encode(blake3::hash(raw_prompt.as_bytes()).as_bytes());
        let expected_redacted = "Analyze bill with token [REDACTED] and ssn=[REDACTED]";
        let expected_hash = hex::encode(blake3::hash(expected_redacted.as_bytes()).as_bytes());

        let (redacted_resp, _) = adapter
            .service
            .create(
                "tenant-a",
                "idem-redact-1",
                base_request(&raw_prompt, "redact"),
            )
            .expect("redact should succeed");
        assert_eq!(redacted_resp.prompt_blake3, expected_hash);
        assert_ne!(redacted_resp.prompt_blake3, raw_hash);
        assert_eq!(redacted_resp.dlp_blocked_patterns.len(), 2);
        assert!(
            redacted_resp
                .transitions
                .iter()
                .all(|t| !t.reason.contains(secret) && !t.reason.contains("000-11-2222"))
        );

        let (audit_resp, _) = adapter
            .service
            .create(
                "tenant-a",
                "idem-audit-1",
                base_request(&raw_prompt, "audit"),
            )
            .expect("audit should succeed");
        assert_eq!(audit_resp.dlp_blocked_patterns.len(), 2);
        assert!(
            audit_resp
                .transitions
                .iter()
                .any(|t| t.reason.contains("matched_patterns_count=2"))
        );
        assert!(
            audit_resp
                .transitions
                .iter()
                .all(|t| !t.reason.contains(secret) && !t.reason.contains("000-11-2222"))
        );
    }

    #[test]
    fn idempotency_replay_and_409_payload_mismatch() {
        let dir = tempdir().expect("tempdir");
        let (adapter, ledger, _, _) = build_adapter(dir.path(), 100.0, 100);

        let req = base_request("Classify shipping manifest", "block");
        let (created, replay1) = adapter
            .service
            .create("tenant-a", "idem-dup-1", req.clone())
            .expect("first create");
        assert!(!replay1);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let (replayed, replay2) = adapter
            .service
            .create("tenant-a", "idem-dup-1", req)
            .expect("idempotent replay");
        assert!(replay2);
        assert_eq!(replayed.id, created.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let conflict = adapter
            .service
            .create(
                "tenant-a",
                "idem-dup-1",
                base_request("Different payload for same key", "block"),
            )
            .unwrap_err();
        assert_eq!(conflict.status_code(), 409);
    }

    #[test]
    fn optimistic_lock_409_and_valid_version_update() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, _) = build_adapter(dir.path(), 100.0, 100);

        let (created, _) = adapter
            .service
            .create(
                "tenant-a",
                "idem-upd-1",
                base_request("Route legal contract review", "audit"),
            )
            .expect("create");
        assert_eq!(created.version, 1);

        let stale = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                AiRouteUpdateRequest {
                    expected_version: 9,
                    dlp_mode: Some("redact".into()),
                    max_cost_microusd: None,
                    status_note: None,
                },
            )
            .unwrap_err();
        assert_eq!(stale.status_code(), 409);

        let updated = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                AiRouteUpdateRequest {
                    expected_version: 1,
                    dlp_mode: None,
                    max_cost_microusd: Some(50),
                    status_note: Some("tightened cost budget".into()),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.dlp_mode, "audit");
        assert_eq!(updated.selected_model, "paddleocr-v4");
        assert!(verify_audit_chain(&updated.transitions));
    }

    #[test]
    fn cyclic_dag_rejected_with_400() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, _) = build_adapter(dir.path(), 100.0, 100);

        let mut req = base_request("Run custom cyclic pipeline", "block");
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "dlp".into(),
                    stage: "scan".into(),
                },
                DagNode {
                    id: "route".into(),
                    stage: "select".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "dlp".into(),
                    to: "route".into(),
                },
                DagEdge {
                    from: "route".into(),
                    to: "dlp".into(),
                },
            ],
        });

        let err = adapter
            .service
            .create("tenant-a", "idem-cycle", req)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn degraded_fallback_to_local_model_and_rate_limit_429() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, resilience, _) = build_adapter(dir.path(), 2.0, 100);

        resilience.set_tenant_degraded("tenant-a", true);
        let mut local = base_request("Process invoice during outage", "block");
        local.min_quality_score = 0.60;
        let (deg_resp, _) = adapter
            .service
            .create("tenant-a", "idem-deg-1", local.clone())
            .expect("degraded fallback");
        assert!(deg_resp.degraded_fallback);
        assert_eq!(deg_resp.selected_model, FALLBACK_LOCAL_MODEL);
        assert_eq!(deg_resp.status, "degraded_planned");

        // Second request consumes remaining token in capacity=2.0 bucket.
        adapter
            .service
            .create("tenant-a", "idem-deg-2", local)
            .expect("second request");

        // Third request hits per-tenant 429 rate limit.
        let limited = adapter
            .service
            .create(
                "tenant-a",
                "idem-deg-3",
                base_request("Third request exceeds rate limit", "block"),
            )
            .unwrap_err();
        assert_eq!(limited.status_code(), 429);

        // Tenant B remains unaffected by Tenant A's degraded mode and rate limit.
        let (other_tenant, _) = adapter
            .service
            .create(
                "tenant-b",
                "idem-b-1",
                base_request("Healthy tenant routing", "block"),
            )
            .expect("tenant-b healthy");
        assert!(!other_tenant.degraded_fallback);
        assert_eq!(other_tenant.selected_model, "gemini-2.5-flash");
    }

    #[test]
    fn soft_delete_non_resurrection_and_immutable_usage_ledger() {
        let dir = tempdir().expect("tempdir");
        let (adapter, ledger, _, _) = build_adapter(dir.path(), 100.0, 100);

        let mut req = base_request("Archive routing trace", "block");
        req.id = Some("route-fixed-01".to_string());
        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-del-1", req.clone())
            .expect("create");
        assert_eq!(created.id, "route-fixed-01");
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);
        assert_eq!(adapter.service.list("tenant-a").len(), 1);

        adapter
            .service
            .delete("tenant-a", &created.id)
            .expect("soft delete");
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);
        assert!(adapter.service.list("tenant-a").is_empty());
        assert_eq!(
            adapter
                .service
                .get("tenant-a", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );

        // Attempting to resurrect the deleted ID with a new idempotency key fails with 409.
        let resurrect_err = adapter
            .service
            .create("tenant-a", "idem-del-2", req)
            .unwrap_err();
        assert_eq!(resurrect_err.status_code(), 409);
    }

    #[test]
    fn cloudevents_sse_stream_and_otel_telemetry() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, otel) = build_adapter(dir.path(), 100.0, 100);

        let (created, _) = adapter
            .service
            .create(
                "tenant-a",
                "idem-sse-1",
                base_request("Stream CloudEvents for AI route", "block"),
            )
            .expect("create");

        let events = adapter
            .service
            .build_sse_events("tenant-a", &created.id)
            .expect("build sse");
        assert_eq!(events.len(), created.transitions.len());
        assert!(events.len() >= 3);
        for (evt, transition) in events.iter().zip(created.transitions.iter()) {
            assert_eq!(evt.specversion, "1.0");
            assert_eq!(evt.event_type, EVENT_TYPE);
            assert_eq!(evt.source, ROUTE_ALIAS);
            assert_eq!(evt.subject, created.id);
            assert_eq!(evt.tenant_id, "tenant-a");
            assert_eq!(evt.audit_checksum, transition.audit_checksum);
        }

        let telemetry = otel.snapshot();
        assert_eq!(telemetry.len(), 1);
        assert_eq!(telemetry[0].action, "create");
        assert_eq!(telemetry[0].tenant_id, "tenant-a");
    }
    #[test]
    fn quarantined_and_unknown_models_fail_even_in_mixed_allowlist() {
        let dir = tempdir().unwrap();
        let (adapter, ledger, _, _) = build_adapter(dir.path(), 100.0, 100);
        for (index, name) in [
            "Surya-layout-v2",
            "datalab/marker",
            "Chandra-OCR-2",
            "Tencent/HunyuanOCR",
            "not-in-catalog",
            "gemini-2.5-flash",
        ]
        .iter()
        .enumerate()
        {
            let mut req = base_request("Synthetic invoice", "block");
            req.candidate_models = vec!["gemini-2.5-flash".into(), (*name).into()];
            assert_eq!(
                adapter
                    .service
                    .create("tenant-a", &format!("bad-{index}"), req)
                    .unwrap_err()
                    .status_code(),
                400
            );
        }
        assert!(adapter.service.list("tenant-a").is_empty());
        assert_eq!(ledger.tenant_total_units("tenant-a"), 0);
    }

    #[test]
    fn no_feasible_route_does_not_bypass_limits_or_allowlist() {
        let dir = tempdir().unwrap();
        let (adapter, ledger, resilience, _) = build_adapter(dir.path(), 100.0, 100);
        for degraded in [false, true] {
            resilience.set_tenant_degraded("tenant-a", degraded);
            let mut base = base_request("Synthetic invoice", "block");
            base.min_quality_score = 0.60;
            for (index, req) in [
                AiRouteRequest {
                    max_cost_microusd: 9,
                    ..base.clone()
                },
                AiRouteRequest {
                    max_latency_ms: 46,
                    ..base.clone()
                },
                AiRouteRequest {
                    min_quality_score: 0.99,
                    ..base.clone()
                },
                AiRouteRequest {
                    candidate_models: vec!["gemini-2.5-pro".into()],
                    ..base.clone()
                },
            ]
            .into_iter()
            .enumerate()
            {
                assert_eq!(
                    adapter
                        .service
                        .create("tenant-a", &format!("{degraded}-{index}"), req)
                        .unwrap_err()
                        .status_code(),
                    400
                );
            }
        }
        assert!(adapter.service.list("tenant-a").is_empty());
        assert_eq!(ledger.tenant_total_units("tenant-a"), 0);
        let mut allowed = base_request("Synthetic invoice", "block");
        allowed.min_quality_score = 0.60;
        allowed.candidate_models = vec![FALLBACK_LOCAL_MODEL.into()];
        let (plan, _) = adapter
            .service
            .create("tenant-a", "allowed", allowed)
            .unwrap();
        assert_eq!(plan.selected_model, FALLBACK_LOCAL_MODEL);
        assert!(plan.degraded_fallback);
    }

    #[test]
    fn update_cannot_relax_policy_or_retroactively_apply_dlp() {
        let dir = tempdir().unwrap();
        let (adapter, ledger, resilience, _) = build_adapter(dir.path(), 100.0, 100);
        let request = base_request("Synthetic invoice", "audit");
        let (plan, _) = adapter
            .service
            .create("tenant-a", "original", request.clone())
            .unwrap();
        for (mode, cap) in [
            (Some("block".into()), None),
            (None, Some(401)),
            (None, Some(10)),
        ] {
            assert_eq!(
                adapter
                    .service
                    .update(
                        "tenant-a",
                        &plan.id,
                        AiRouteUpdateRequest {
                            expected_version: 1,
                            dlp_mode: mode,
                            max_cost_microusd: cap,
                            status_note: None,
                        }
                    )
                    .unwrap_err()
                    .status_code(),
                400
            );
        }
        resilience.set_tenant_degraded("tenant-a", true);
        assert!(
            adapter
                .service
                .update(
                    "tenant-a",
                    &plan.id,
                    AiRouteUpdateRequest {
                        expected_version: 1,
                        dlp_mode: None,
                        max_cost_microusd: None,
                        status_note: None,
                    }
                )
                .is_err()
        );
        assert!(
            adapter
                .service
                .create("tenant-a", "original", request)
                .is_err()
        );
        let unchanged = adapter.service.get("tenant-a", &plan.id).unwrap();
        assert_eq!(unchanged.version, 1);
        assert_eq!(unchanged.selected_model, plan.selected_model);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);
        assert_eq!(
            adapter
                .service
                .get("tenant-b", &plan.id)
                .unwrap_err()
                .status_code(),
            404
        );
    }

    #[test]
    fn replay_does_not_return_stale_remote_plan_in_degraded_mode() {
        let dir = tempdir().unwrap();
        let (adapter, ledger, resilience, _) = build_adapter(dir.path(), 100.0, 100);
        let mut req = base_request("Synthetic invoice", "block");
        req.min_quality_score = 0.60;
        let (original, _) = adapter
            .service
            .create("tenant-a", "original", req.clone())
            .unwrap();
        assert_eq!(original.selected_model, "gemini-2.5-flash");
        resilience.set_tenant_degraded("tenant-a", true);
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "original", req.clone())
                .unwrap_err()
                .status_code(),
            409
        );
        let (plan, _) = adapter.service.create("tenant-a", "new", req).unwrap();
        assert_eq!(plan.selected_model, FALLBACK_LOCAL_MODEL);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 2);
    }
    #[test]
    fn tightened_limits_survive_reopen_and_cannot_be_relaxed() {
        let dir = tempdir().unwrap();
        let (adapter, ledger, _, _) = build_adapter(dir.path(), 100.0, 100);
        let (plan, _) = adapter
            .service
            .create(
                "tenant-a",
                "persisted",
                base_request("Synthetic invoice", "block"),
            )
            .unwrap();
        let (tenant, id) = ("tenant-a", plan.id.as_str());
        let updated = adapter
            .service
            .update(
                tenant,
                id,
                AiRouteUpdateRequest {
                    expected_version: 1,
                    dlp_mode: None,
                    max_cost_microusd: Some(50),
                    status_note: None,
                },
            )
            .unwrap();
        assert_eq!(updated.selected_model, "paddleocr-v4");
        drop(adapter);
        drop(ledger);
        let (reopened, ledger, _, _) = build_adapter(dir.path(), 100.0, 100);
        let persisted = reopened.service.get(tenant, id).unwrap();
        assert_eq!(persisted.route_constraints.unwrap().max_cost_microusd, 50);
        for cap in [51, 10] {
            assert_eq!(
                reopened
                    .service
                    .update(
                        tenant,
                        id,
                        AiRouteUpdateRequest {
                            expected_version: 2,
                            dlp_mode: None,
                            max_cost_microusd: Some(cap),
                            status_note: None,
                        }
                    )
                    .unwrap_err()
                    .status_code(),
                400
            );
        }
        assert_eq!(reopened.service.get(tenant, id).unwrap().version, 2);
        assert_eq!(ledger.tenant_total_units(tenant), 1);
    }
}
