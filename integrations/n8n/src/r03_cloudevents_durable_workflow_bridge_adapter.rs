//! Persistent adapter and unit tests for R34-F13 R03 CloudEvents & Durable Workflow Bridge.

use crate::r03_cloudevents_durable_workflow_bridge_schema::ENTITY_TABLE;
use crate::r03_cloudevents_durable_workflow_bridge_service::CloudEventsBridgeService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    KernelError, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct CloudEventsBridgeAdapter {
    pub service: CloudEventsBridgeService,
}

impl CloudEventsBridgeAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let wal_path = data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal"));
        let repo = Arc::new(WalEntityRepository::open(wal_path)?);
        Ok(Self {
            service: CloudEventsBridgeService::new(repo, ledger, resilience, otel),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r03_cloudevents_durable_workflow_bridge_schema::{
        EVENT_TYPE, ROUTE_ALIAS, WorkflowBridgeRequest, WorkflowBridgeUpdateRequest,
    };
    use crate::r03_cloudevents_durable_workflow_bridge_service::compute_backoff_ms;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, OTEL_RING_CAPACITY, verify_audit_chain};

    fn sample_req(workflow_id: &str, endpoint: &str) -> WorkflowBridgeRequest {
        WorkflowBridgeRequest {
            id: None,
            workflow_id: workflow_id.into(),
            target_endpoint: endpoint.into(),
            event_subject: "ocr.document.completed".into(),
            event_payload: serde_json::json!({
                "document_id": "inv-2026-001",
                "pages": 4,
                "confidence": 0.96
            }),
            max_retries: Some(5),
            dag: None,
            correlation_id: Some("corr-f13-test".into()),
        }
    }

    fn build_adapter(
        dir: &Path,
        quota: u64,
        rate_capacity: f64,
    ) -> (
        CloudEventsBridgeAdapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let ledger =
            Arc::new(WalUsageLedger::open(dir.join("usage.wal"), quota).expect("open ledger"));
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter =
            CloudEventsBridgeAdapter::open(dir, Arc::clone(&ledger), Arc::clone(&resilience), otel)
                .expect("open adapter");
        (adapter, ledger, resilience)
    }

    #[test]
    fn valid_enqueue_backoff_calculation_and_audit_chain() {
        assert_eq!(compute_backoff_ms(0), 250);
        assert_eq!(compute_backoff_ms(1), 500);
        assert_eq!(compute_backoff_ms(2), 1_000);
        assert_eq!(compute_backoff_ms(3), 2_000);
        assert_eq!(compute_backoff_ms(8), 60_000);
        assert_eq!(compute_backoff_ms(10), 60_000);

        let dir = tempdir().expect("tempdir");
        let (adapter, ledger, _) = build_adapter(dir.path(), 100, 100.0);

        let req = sample_req("wf-n8n-01", "https://hooks.n8n.example.com/webhook/ocr");
        let (created, replay) = adapter
            .service
            .create("tenant-alpha", "idem-01", req)
            .expect("create");
        assert!(!replay);
        assert_eq!(created.version, 1);
        assert_eq!(created.delivery_status, "queued");
        assert_eq!(created.retry_count, 0);
        assert_eq!(created.max_retries, 5);
        assert_eq!(created.next_backoff_ms, 250);
        assert!(!created.degraded_fallback);
        assert_eq!(created.event_blake3.len(), 64);
        assert!(created.outbox_id.starts_with("outbox-"));
        assert!(verify_audit_chain(&created.transitions));
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);

        let fetched = adapter
            .service
            .get("tenant-alpha", &created.id)
            .expect("get");
        assert_eq!(fetched.id, created.id);
        assert_eq!(adapter.service.list("tenant-alpha").len(), 1);
        assert!(adapter.service.list("tenant-beta").is_empty());
    }

    #[test]
    fn rejects_ssrf_non_https_and_invalid_retry_bounds() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _) = build_adapter(dir.path(), 100, 100.0);

        let bad_endpoints = [
            "http://hooks.n8n.example.com/webhook/ocr",
            "file:///etc/passwd",
            "https://localhost/webhook",
            "https://localhost:5678/webhook",
            "https://127.0.0.1/webhook",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/webhook",
            "https://10.0.0.5/internal",
            "https://metadata.google.internal/computeMetadata/v1/",
        ];

        for (idx, endpoint) in bad_endpoints.iter().enumerate() {
            let err = adapter
                .service
                .create(
                    "tenant-alpha",
                    &format!("idem-ssrf-{idx}"),
                    sample_req("wf-ssrf", endpoint),
                )
                .unwrap_err();
            assert_eq!(
                err.status_code(),
                400,
                "expected 400 validation error for endpoint {endpoint}"
            );
        }

        let mut bad_retries = sample_req("wf-retries", "https://hooks.n8n.example.com/webhook");
        bad_retries.max_retries = Some(11);
        assert_eq!(
            adapter
                .service
                .create("tenant-alpha", "idem-retries", bad_retries)
                .unwrap_err()
                .status_code(),
            400
        );

        let empty_wf = sample_req("   ", "https://hooks.n8n.example.com/webhook");
        assert_eq!(
            adapter
                .service
                .create("tenant-alpha", "idem-empty-wf", empty_wf)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn idempotency_replay_and_payload_mismatch_409() {
        let dir = tempdir().expect("tempdir");
        let (adapter, ledger, _) = build_adapter(dir.path(), 100, 100.0);

        let req = sample_req("wf-idem", "https://hooks.n8n.example.com/webhook/idem");
        let (first, is_replay_1) = adapter
            .service
            .create("tenant-alpha", "idem-key-1", req.clone())
            .expect("first create");
        assert!(!is_replay_1);
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);

        let (second, is_replay_2) = adapter
            .service
            .create("tenant-alpha", "idem-key-1", req)
            .expect("replay");
        assert!(is_replay_2);
        assert_eq!(second.id, first.id);
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);

        let divergent = sample_req(
            "wf-idem-changed",
            "https://hooks.n8n.example.com/webhook/idem",
        );
        let err = adapter
            .service
            .create("tenant-alpha", "idem-key-1", divergent)
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
    }

    #[test]
    fn optimistic_lock_update_and_version_conflict_409() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _) = build_adapter(dir.path(), 100, 100.0);

        let (created, _) = adapter
            .service
            .create(
                "tenant-alpha",
                "idem-lock",
                sample_req("wf-lock", "https://hooks.n8n.example.com/webhook/lock"),
            )
            .expect("create");

        let stale_err = adapter
            .service
            .update(
                "tenant-alpha",
                &created.id,
                WorkflowBridgeUpdateRequest {
                    expected_version: 9,
                    delivery_status: Some("retrying".into()),
                    retry_count: Some(2),
                    status_note: Some("stale write".into()),
                },
            )
            .unwrap_err();
        assert_eq!(stale_err.status_code(), 409);

        let updated = adapter
            .service
            .update(
                "tenant-alpha",
                &created.id,
                WorkflowBridgeUpdateRequest {
                    expected_version: 1,
                    delivery_status: Some("retrying".into()),
                    retry_count: Some(3),
                    status_note: Some("transient 503 from n8n webhook".into()),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.delivery_status, "retrying");
        assert_eq!(updated.retry_count, 3);
        assert_eq!(updated.next_backoff_ms, 2_000);
        assert!(verify_audit_chain(&updated.transitions));
    }

    #[test]
    fn rejects_cyclic_dag_with_400() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _) = build_adapter(dir.path(), 100, 100.0);

        let mut req = sample_req("wf-cycle", "https://hooks.n8n.example.com/webhook/cycle");
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "step_a".into(),
                    stage: "emit".into(),
                },
                DagNode {
                    id: "step_b".into(),
                    stage: "deliver".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "step_a".into(),
                    to: "step_b".into(),
                },
                DagEdge {
                    from: "step_b".into(),
                    to: "step_a".into(),
                },
            ],
        });

        let err = adapter
            .service
            .create("tenant-alpha", "idem-cycle", req)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn degraded_fallback_and_per_tenant_rate_limit_429() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, resilience) = build_adapter(dir.path(), 100, 2.0);

        resilience.set_tenant_degraded("tenant-degraded", true);

        let (deg_resp, _) = adapter
            .service
            .create(
                "tenant-degraded",
                "idem-deg-1",
                sample_req("wf-deg", "https://hooks.n8n.example.com/webhook/deg"),
            )
            .expect("degraded create 1");
        assert!(deg_resp.degraded_fallback);
        assert_eq!(deg_resp.delivery_status, "degraded_queued");

        let (healthy_resp, _) = adapter
            .service
            .create(
                "tenant-healthy",
                "idem-healthy-1",
                sample_req("wf-ok", "https://hooks.n8n.example.com/webhook/ok"),
            )
            .expect("healthy create");
        assert!(!healthy_resp.degraded_fallback);
        assert_eq!(healthy_resp.delivery_status, "queued");

        // Consume second token for tenant-degraded, then third call must return 429
        adapter
            .service
            .create(
                "tenant-degraded",
                "idem-deg-2",
                sample_req("wf-deg-2", "https://hooks.n8n.example.com/webhook/deg2"),
            )
            .expect("degraded create 2");

        let rate_err = adapter
            .service
            .create(
                "tenant-degraded",
                "idem-deg-3",
                sample_req("wf-deg-3", "https://hooks.n8n.example.com/webhook/deg3"),
            )
            .unwrap_err();
        assert_eq!(rate_err.status_code(), 429);
    }

    #[test]
    fn soft_delete_and_immutable_usage_ledger() {
        let dir = tempdir().expect("tempdir");
        let (adapter, ledger, _) = build_adapter(dir.path(), 100, 100.0);

        let req = sample_req("wf-del", "https://hooks.n8n.example.com/webhook/del");
        let (created, _) = adapter
            .service
            .create("tenant-alpha", "idem-del", req.clone())
            .expect("create");
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);

        adapter
            .service
            .delete("tenant-alpha", &created.id)
            .expect("soft delete");

        // Usage ledger remains immutable after DELETE
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);
        assert_eq!(
            adapter
                .service
                .get("tenant-alpha", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );

        // Cannot resurrect deleted record with same idempotency key
        let resurrect_err = adapter
            .service
            .create("tenant-alpha", "idem-del", req)
            .unwrap_err();
        assert!(resurrect_err.status_code() == 404 || resurrect_err.status_code() == 409);
    }

    #[test]
    fn builds_cloudevents_1_0_sse_stream() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _) = build_adapter(dir.path(), 100, 100.0);

        let (created, _) = adapter
            .service
            .create(
                "tenant-alpha",
                "idem-sse",
                sample_req("wf-sse", "https://hooks.n8n.example.com/webhook/sse"),
            )
            .expect("create");

        let events = adapter
            .service
            .build_sse_events("tenant-alpha", &created.id)
            .expect("sse events");
        assert_eq!(events.len(), created.transitions.len());
        assert!(!events.is_empty());

        for (evt, transition) in events.iter().zip(created.transitions.iter()) {
            assert_eq!(evt.specversion, "1.0");
            assert_eq!(evt.event_type, EVENT_TYPE);
            assert_eq!(evt.source, ROUTE_ALIAS);
            assert_eq!(evt.subject, "ocr.document.completed");
            assert_eq!(evt.tenant_id, "tenant-alpha");
            assert_eq!(evt.audit_checksum, transition.audit_checksum);
            assert_eq!(evt.data["outbox_id"], created.outbox_id);
            assert_eq!(evt.data["event_blake3"], created.event_blake3);
        }
    }
}
