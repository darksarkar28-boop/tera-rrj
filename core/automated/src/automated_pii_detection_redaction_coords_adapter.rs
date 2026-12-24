//! Persistent adapter and unit tests for R34-F07 Automated PII Detection & Redaction Coords.

use crate::automated_pii_detection_redaction_coords_schema::ENTITY_TABLE;
use crate::automated_pii_detection_redaction_coords_service::PiiRedactionService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    KernelError, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct PiiRedactionAdapter {
    pub service: PiiRedactionService,
}

impl PiiRedactionAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let wal_path = data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal"));
        let repo = Arc::new(WalEntityRepository::open(wal_path)?);
        Ok(Self {
            service: PiiRedactionService::new(repo, ledger, resilience, otel),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automated_pii_detection_redaction_coords_schema::{
        EVENT_TYPE, PiiRedactionRequest, PiiRedactionUpdateRequest, ROUTE_ALIAS, TextTokenBox,
    };
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, OTEL_RING_CAPACITY, verify_audit_chain};

    fn tok(text: &str, page: u32, x0: f32, y0: f32, x1: f32, y1: f32) -> TextTokenBox {
        TextTokenBox {
            token: text.to_string(),
            page,
            x0,
            y0,
            x1,
            y1,
        }
    }

    fn setup_adapter(
        rate_capacity: f64,
        refill_per_sec: f64,
    ) -> (
        tempfile::TempDir,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
        PiiRedactionAdapter,
    ) {
        let dir = tempdir().expect("tempdir");
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage.wal"), 100).expect("ledger"));
        let resilience = Arc::new(TenantResilienceController::new(
            rate_capacity,
            refill_per_sec,
        ));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter = PiiRedactionAdapter::open(
            dir.path(),
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        )
        .expect("open");
        (dir, ledger, resilience, otel, adapter)
    }

    fn sample_pii_request(doc_id: &str) -> PiiRedactionRequest {
        PiiRedactionRequest {
            id: None,
            document_id: doc_id.to_string(),
            policy: Some("standard".to_string()),
            tokens: vec![
                tok("Invoice", 1, 10.0, 10.0, 60.0, 24.0),
                tok("alice.smith@acme.example", 1, 70.0, 10.0, 220.0, 24.0),
                tok("+1-555-867-5309", 1, 10.0, 30.0, 140.0, 44.0),
                tok("123-45-6789", 1, 10.0, 50.0, 120.0, 64.0),
                tok("4532-0151-1283-0366", 2, 10.0, 70.0, 180.0, 84.0),
                tok("4532-0151-1283-0367", 2, 10.0, 90.0, 180.0, 104.0),
                tok("192.168.10.42", 2, 10.0, 110.0, 130.0, 124.0),
            ],
            dag: None,
            correlation_id: Some("corr-pii-1".to_string()),
        }
    }

    #[test]
    fn detects_email_phone_ssn_luhn_card_ipv4_without_leaking_raw_pii() {
        let (_dir, ledger, _resilience, _otel, adapter) = setup_adapter(100.0, 10.0);
        let (resp, replay) = adapter
            .service
            .create(
                "tenant-a",
                "idem-pii-1",
                sample_pii_request("claim-001.pdf"),
            )
            .expect("create");
        assert!(!replay);
        assert_eq!(resp.findings_count, 5);
        assert_eq!(resp.redactions.len(), 5);
        assert!(verify_audit_chain(&resp.transitions));
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let types: Vec<&str> = resp
            .redactions
            .iter()
            .map(|r| r.entity_type.as_str())
            .collect();
        assert_eq!(types, vec!["email", "phone", "ssn", "credit_card", "ipv4"]);
        assert_eq!(resp.redactions[0].masked_preview, "***@acme.example");
        assert!(resp.redactions.iter().all(|r| r.token_blake3.len() == 64));

        let serialized = serde_json::to_string(&resp).expect("serialize");
        for raw in [
            "alice.smith",
            "555-867-5309",
            "123-45-6789",
            "4532-0151-1283-0366",
            "192.168.10.42",
        ] {
            assert!(
                !serialized.contains(raw),
                "raw PII '{raw}' must never appear in response"
            );
        }
    }

    #[test]
    fn rejects_invalid_bbox_path_traversal_and_invalid_policy() {
        let (_dir, _ledger, _resilience, _otel, adapter) = setup_adapter(100.0, 10.0);

        let mut bad_bbox = sample_pii_request("doc-bbox.pdf");
        bad_bbox.tokens = vec![tok("a@b.co", 1, 50.0, 10.0, 20.0, 30.0)];
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-b1", bad_bbox)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut neg_bbox = sample_pii_request("doc-neg.pdf");
        neg_bbox.tokens = vec![tok("a@b.co", 1, -1.0, 0.0, 20.0, 30.0)];
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-b2", neg_bbox)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut nan_bbox = sample_pii_request("doc-nan.pdf");
        nan_bbox.tokens = vec![tok("a@b.co", 1, f32::NAN, 0.0, 20.0, 30.0)];
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-b3", nan_bbox)
                .unwrap_err()
                .status_code(),
            400
        );

        let traversal = sample_pii_request("../etc/passwd");
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-b4", traversal)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_policy = sample_pii_request("doc-pol.pdf");
        bad_policy.policy = Some("permissive".to_string());
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-b5", bad_policy)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn enforces_idempotency_replay_and_409_payload_mismatch() {
        let (_dir, ledger, _resilience, _otel, adapter) = setup_adapter(100.0, 10.0);

        let (first, replay1) = adapter
            .service
            .create("tenant-a", "idem-dup", sample_pii_request("doc-a.pdf"))
            .expect("first");
        assert!(!replay1);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let (second, replay2) = adapter
            .service
            .create("tenant-a", "idem-dup", sample_pii_request("doc-a.pdf"))
            .expect("replay");
        assert!(replay2);
        assert_eq!(second.id, first.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let conflict = adapter
            .service
            .create("tenant-a", "idem-dup", sample_pii_request("doc-b.pdf"))
            .unwrap_err();
        assert_eq!(conflict.status_code(), 409);
    }

    #[test]
    fn enforces_optimistic_lock_409_and_valid_update() {
        let (_dir, _ledger, _resilience, _otel, adapter) = setup_adapter(100.0, 10.0);
        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-upd", sample_pii_request("doc-upd.pdf"))
            .expect("create");

        let stale = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                PiiRedactionUpdateRequest {
                    expected_version: 9,
                    policy: Some("strict".to_string()),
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
                PiiRedactionUpdateRequest {
                    expected_version: 1,
                    policy: Some("strict".to_string()),
                    status_note: Some("escalated to strict redaction".to_string()),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.policy, "strict");
        assert!(verify_audit_chain(&updated.transitions));

        let fetched = adapter.service.get("tenant-a", &created.id).expect("get");
        assert_eq!(fetched.version, 2);
        assert_eq!(fetched.policy, "strict");
    }

    #[test]
    fn rejects_cyclic_dag_with_400() {
        let (_dir, _ledger, _resilience, _otel, adapter) = setup_adapter(100.0, 10.0);
        let mut req = sample_pii_request("doc-cycle.pdf");
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".to_string(),
                    stage: "scan".to_string(),
                },
                DagNode {
                    id: "b".to_string(),
                    stage: "mask".to_string(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "a".to_string(),
                    to: "b".to_string(),
                },
                DagEdge {
                    from: "b".to_string(),
                    to: "a".to_string(),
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
    fn executes_degraded_fallback_and_enforces_rate_limit_429() {
        let (_dir, _ledger, resilience, _otel, adapter) = setup_adapter(2.0, 0.0);
        resilience.set_tenant_degraded("tenant-a", true);

        let (deg_resp, _) = adapter
            .service
            .create("tenant-a", "idem-deg-1", sample_pii_request("doc-deg.pdf"))
            .expect("degraded");
        assert!(deg_resp.degraded_fallback);
        assert_eq!(deg_resp.status, "degraded_completed");
        assert_eq!(deg_resp.findings_count, 5);

        let (normal_b, _) = adapter
            .service
            .create("tenant-b", "idem-b-1", sample_pii_request("doc-b.pdf"))
            .expect("tenant-b unaffected");
        assert!(!normal_b.degraded_fallback);
        assert_eq!(normal_b.status, "completed");

        adapter
            .service
            .create("tenant-a", "idem-deg-2", sample_pii_request("doc-deg2.pdf"))
            .expect("second allowed");

        let limited = adapter
            .service
            .create("tenant-a", "idem-deg-3", sample_pii_request("doc-deg3.pdf"))
            .unwrap_err();
        assert_eq!(limited.status_code(), 429);
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_preserves_immutable_ledger() {
        let (_dir, ledger, _resilience, _otel, adapter) = setup_adapter(100.0, 10.0);
        let mut req = sample_pii_request("doc-del.pdf");
        req.id = Some("f07-fixed-del-1".to_string());

        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-del-1", req.clone())
            .expect("create");
        assert_eq!(created.id, "f07-fixed-del-1");
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        adapter
            .service
            .delete("tenant-a", &created.id)
            .expect("delete");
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

        let res_err = adapter
            .service
            .create("tenant-a", "idem-del-2", req)
            .unwrap_err();
        assert!(res_err.status_code() == 404 || res_err.status_code() == 409);
    }

    #[test]
    fn emits_cloudevents_1_0_sse_and_records_otel() {
        let (_dir, _ledger, _resilience, otel, adapter) = setup_adapter(100.0, 10.0);
        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-sse-1", sample_pii_request("doc-sse.pdf"))
            .expect("create");

        let events = adapter
            .service
            .build_sse_events("tenant-a", &created.id)
            .expect("sse");
        assert_eq!(events.len(), created.transitions.len());
        for ev in &events {
            assert_eq!(ev.specversion, "1.0");
            assert_eq!(ev.event_type, EVENT_TYPE);
            assert_eq!(ev.source, ROUTE_ALIAS);
            assert_eq!(ev.subject, created.id);
            assert_eq!(ev.tenant_id, "tenant-a");
            assert_eq!(ev.correlation_id, "corr-pii-1");
            let json = serde_json::to_string(ev).expect("serialize event");
            assert!(!json.contains("alice.smith"));
            assert!(!json.contains("123-45-6789"));
        }
        assert!(!otel.is_empty());
    }
}
