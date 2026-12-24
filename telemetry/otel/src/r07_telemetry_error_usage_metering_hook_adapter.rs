//! Persistent adapter and unit tests for R34-F11 R07 Telemetry, Error & Usage Metering Hook.

use crate::r07_telemetry_error_usage_metering_hook_schema::ENTITY_TABLE;
use crate::r07_telemetry_error_usage_metering_hook_service::TelemetryService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    KernelError, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct TelemetryAdapter {
    pub service: TelemetryService,
}

impl TelemetryAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let wal_path = data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal"));
        let repo = Arc::new(WalEntityRepository::open(wal_path)?);
        Ok(Self {
            service: TelemetryService::new(repo, ledger, resilience, otel),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r07_telemetry_error_usage_metering_hook_schema::{
        EVENT_TYPE, MAX_SPANS_PER_WINDOW, ROUTE_ALIAS, TelemetryRequest, TelemetrySpanInput,
        TelemetryUpdateRequest,
    };
    use crate::r07_telemetry_error_usage_metering_hook_service::blake3_sample_bucket;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, OTEL_RING_CAPACITY, verify_audit_chain};

    fn make_span(
        trace_id: &str,
        latency_ms: u64,
        is_error: bool,
        cost_microusd: u64,
    ) -> TelemetrySpanInput {
        TelemetrySpanInput {
            trace_id: trace_id.to_string(),
            latency_ms,
            is_error,
            cost_microusd,
            service: "ocr-pipeline".to_string(),
        }
    }

    fn sample_request(label: &str, base_sample_rate: f64) -> TelemetryRequest {
        TelemetryRequest {
            id: None,
            window_label: label.to_string(),
            base_sample_rate,
            latency_tail_threshold_ms: 500,
            cost_anomaly_microusd: 10_000,
            spans: vec![
                make_span("tr-err-1", 40, true, 100),
                make_span("tr-tail-1", 750, false, 100),
                make_span("tr-cost-1", 45, false, 25_000),
                make_span("tr-ok-1", 30, false, 100),
                make_span("tr-ok-2", 35, false, 120),
                make_span("tr-ok-3", 25, false, 90),
            ],
            dag: None,
            correlation_id: Some("corr-f11-test".to_string()),
        }
    }

    fn setup_adapter(
        rate_capacity: f64,
        max_units: u64,
    ) -> (
        tempfile::TempDir,
        TelemetryAdapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = tempdir().expect("tempdir");
        let ledger = Arc::new(
            WalUsageLedger::open(dir.path().join("usage.wal"), max_units).expect("ledger"),
        );
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter = TelemetryAdapter::open(
            dir.path(),
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        )
        .expect("open adapter");
        (dir, adapter, ledger, resilience, otel)
    }

    #[test]
    fn preserves_all_errors_tail_latency_and_cost_anomalies_with_deterministic_blake3_sampling() {
        let (_dir, adapter, _ledger, _resilience, _otel) = setup_adapter(100.0, 10_000);

        // At 0.0 base_sample_rate, 100% of error, tail-latency, and cost-anomaly spans are kept,
        // and 0 healthy spans are kept.
        let (resp_zero, replay) = adapter
            .service
            .create("tenant-a", "idem-zero", sample_request("win-zero", 0.0))
            .expect("create");
        assert!(!replay);
        assert_eq!(resp_zero.total_spans, 6);
        assert_eq!(resp_zero.error_spans_preserved, 1);
        assert_eq!(resp_zero.tail_latency_preserved, 1);
        assert_eq!(resp_zero.cost_anomalies_preserved, 1);
        assert_eq!(resp_zero.kept_spans, 3);
        assert_eq!(
            resp_zero.sampled_trace_ids,
            vec!["tr-err-1", "tr-tail-1", "tr-cost-1"]
        );
        assert!(verify_audit_chain(&resp_zero.transitions));
        assert_eq!(resp_zero.digest_blake3.len(), 64);

        // Deterministic BLAKE3 bucket check for healthy spans.
        let b1 = blake3_sample_bucket("tenant-a", "win-half", "tr-ok-1");
        let b2 = blake3_sample_bucket("tenant-a", "win-half", "tr-ok-1");
        assert!((0.0..1.0).contains(&b1));
        assert_eq!(b1.to_bits(), b2.to_bits());

        let (resp_full, _) = adapter
            .service
            .create("tenant-a", "idem-full", sample_request("win-full", 1.0))
            .expect("create full");
        assert_eq!(resp_full.kept_spans, 6);
    }

    #[test]
    fn rejects_invalid_telemetry_requests_with_400() {
        let (_dir, adapter, _ledger, _resilience, _otel) = setup_adapter(100.0, 10_000);

        // Out-of-range base_sample_rate
        for bad_rate in [-0.01, 1.01, f64::NAN, f64::INFINITY] {
            let err = adapter
                .service
                .create(
                    "tenant-a",
                    "idem-bad-rate",
                    sample_request("win-1", bad_rate),
                )
                .unwrap_err();
            assert_eq!(err.status_code(), 400);
        }

        // Empty window_label
        let err_label = adapter
            .service
            .create("tenant-a", "idem-empty-label", sample_request("   ", 0.5))
            .unwrap_err();
        assert_eq!(err_label.status_code(), 400);

        // Empty spans
        let mut empty_spans = sample_request("win-empty", 0.5);
        empty_spans.spans.clear();
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-empty-spans", empty_spans)
                .unwrap_err()
                .status_code(),
            400
        );

        // Exceeding MAX_SPANS_PER_WINDOW (1000)
        let mut huge = sample_request("win-huge", 0.1);
        huge.spans = (0..=MAX_SPANS_PER_WINDOW)
            .map(|i| make_span(&format!("tr-{i}"), 10, false, 10))
            .collect();
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-huge", huge)
                .unwrap_err()
                .status_code(),
            400
        );

        // Empty idempotency key
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "  ", sample_request("win-ok", 0.2))
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn enforces_idempotency_replay_and_409_payload_mismatch() {
        let (_dir, adapter, ledger, _resilience, _otel) = setup_adapter(100.0, 10_000);

        let (created, is_replay) = adapter
            .service
            .create("tenant-a", "idem-1", sample_request("win-1", 0.25))
            .expect("create");
        assert!(!is_replay);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 6);

        // Exact replay does not double-charge ledger
        let (replayed, is_replay_2) = adapter
            .service
            .create("tenant-a", "idem-1", sample_request("win-1", 0.25))
            .expect("replay");
        assert!(is_replay_2);
        assert_eq!(replayed.id, created.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 6);

        // Divergent payload with same idempotency key -> 409 Conflict
        let conflict = adapter
            .service
            .create("tenant-a", "idem-1", sample_request("win-different", 0.25))
            .unwrap_err();
        assert_eq!(conflict.status_code(), 409);
    }

    #[test]
    fn enforces_optimistic_lock_409_and_tenant_isolation() {
        let (_dir, adapter, _ledger, _resilience, _otel) = setup_adapter(100.0, 10_000);

        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-lock", sample_request("win-lock", 0.2))
            .expect("create");
        assert_eq!(created.version, 1);

        // Stale expected_version -> 409
        let stale = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                TelemetryUpdateRequest {
                    expected_version: 99,
                    base_sample_rate: Some(0.5),
                    status_note: Some("stale attempt".into()),
                },
            )
            .unwrap_err();
        assert_eq!(stale.status_code(), 409);

        // Valid update -> version 2 with intact audit chain
        let updated = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                TelemetryUpdateRequest {
                    expected_version: 1,
                    base_sample_rate: Some(0.75),
                    status_note: Some("raised sample rate for canary".into()),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert!((updated.base_sample_rate - 0.75).abs() < f64::EPSILON);
        assert!(verify_audit_chain(&updated.transitions));

        // Cross-tenant isolation: tenant-b cannot read or list tenant-a's window
        assert_eq!(
            adapter
                .service
                .get("tenant-b", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );
        assert!(adapter.service.list("tenant-b").is_empty());
        assert_eq!(adapter.service.list("tenant-a").len(), 1);
    }

    #[test]
    fn rejects_cyclic_dag_with_400() {
        let (_dir, adapter, _ledger, _resilience, _otel) = setup_adapter(100.0, 10_000);

        let mut req = sample_request("win-cycle", 0.3);
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "ingest".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "sample".into(),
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
        let err = adapter
            .service
            .create("tenant-a", "idem-cycle", req)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn executes_degraded_fallback_and_enforces_429_rate_limit() {
        let (_dir, adapter, _ledger, resilience, _otel) = setup_adapter(2.0, 10_000);

        resilience.set_tenant_degraded("tenant-deg", true);
        let (deg_resp, _) = adapter
            .service
            .create("tenant-deg", "idem-d1", sample_request("win-deg", 0.9))
            .expect("degraded create");
        assert!(deg_resp.degraded_fallback);
        assert_eq!(deg_resp.status, "degraded_completed");
        assert!(deg_resp.base_sample_rate <= 0.05);
        assert_eq!(deg_resp.error_spans_preserved, 1);
        assert_eq!(deg_resp.tail_latency_preserved, 1);
        assert_eq!(deg_resp.cost_anomalies_preserved, 1);

        // Second request consumes remaining token in capacity=2.0 bucket
        adapter
            .service
            .create("tenant-deg", "idem-d2", sample_request("win-deg-2", 0.5))
            .expect("second create");

        // Third request exceeds per-tenant rate limit -> 429
        let limited = adapter
            .service
            .create("tenant-deg", "idem-d3", sample_request("win-deg-3", 0.5))
            .unwrap_err();
        assert_eq!(limited.status_code(), 429);

        // Healthy tenant is unaffected by tenant-deg's degraded state or rate limit
        let (other, _) = adapter
            .service
            .create("tenant-ok", "idem-ok-1", sample_request("win-ok", 0.9))
            .expect("healthy tenant");
        assert!(!other.degraded_fallback);
        assert_eq!(other.status, "completed");
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_keeps_usage_ledger_immutable() {
        let (_dir, adapter, ledger, _resilience, _otel) = setup_adapter(100.0, 10_000);

        let mut req = sample_request("win-del", 0.2);
        req.id = Some("f11-window-fixed-01".to_string());

        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-del-1", req.clone())
            .expect("create");
        assert_eq!(created.id, "f11-window-fixed-01");
        assert_eq!(ledger.tenant_total_units("tenant-a"), 6);

        // Soft delete
        let deleted = adapter
            .service
            .delete("tenant-a", &created.id)
            .expect("delete");
        assert_eq!(deleted.status, "deleted");
        assert!(deleted.deleted_at_ms.is_some());

        // Ledger remains immutable (never refunded on DELETE)
        assert_eq!(ledger.tenant_total_units("tenant-a"), 6);

        // GET returns 404
        assert_eq!(
            adapter
                .service
                .get("tenant-a", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );

        // Cannot resurrect with same idempotency key or a new idempotency key
        let res_same = adapter
            .service
            .create("tenant-a", "idem-del-1", req.clone())
            .unwrap_err();
        assert!(res_same.status_code() == 404 || res_same.status_code() == 409);

        let res_new = adapter
            .service
            .create("tenant-a", "idem-del-2", req)
            .unwrap_err();
        assert_eq!(res_new.status_code(), 409);
    }

    #[test]
    fn builds_cloudevents_v1_sse_envelopes_and_records_otel_events() {
        let (_dir, adapter, _ledger, _resilience, otel) = setup_adapter(100.0, 10_000);

        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-sse", sample_request("win-sse", 0.4))
            .expect("create");

        let events = adapter
            .service
            .build_sse_events("tenant-a", &created.id)
            .expect("sse");
        assert_eq!(events.len(), created.transitions.len());
        assert_eq!(events.len(), 3);
        for (ev, tr) in events.iter().zip(created.transitions.iter()) {
            assert_eq!(ev.specversion, "1.0");
            assert_eq!(ev.event_type, EVENT_TYPE);
            assert_eq!(ev.source, ROUTE_ALIAS);
            assert_eq!(ev.subject, created.id);
            assert_eq!(ev.tenant_id, "tenant-a");
            assert_eq!(ev.audit_checksum, tr.audit_checksum);
            assert!(!ev.degraded_fallback_used);
        }

        let recorded = otel.snapshot();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].feature_id, "R34-F11");
        assert_eq!(recorded[0].action, "create");
    }
}
