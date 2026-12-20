//! Persistent adapter and comprehensive unit tests for R34-F06 Schema-Validated Invoice/KYC Extractor.

use crate::schema_validated_invoice_kyc_extractor_schema::ENTITY_TABLE;
use crate::schema_validated_invoice_kyc_extractor_service::SchemaValidatedService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    KernelError, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct SchemaValidatedAdapter {
    pub service: SchemaValidatedService,
}

impl SchemaValidatedAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let wal_path = data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal"));
        let repo = Arc::new(WalEntityRepository::open(wal_path)?);
        Ok(Self {
            service: SchemaValidatedService::new(repo, ledger, resilience, otel),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_validated_invoice_kyc_extractor_schema::{
        EVENT_TYPE, ExtractionRequest, ExtractionUpdateRequest, LineItem, ROUTE_ALIAS,
        SCHEMA_VERSION_V2, blake3_digest_hex,
    };
    use std::collections::BTreeMap;
    use std::time::Instant;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, OTEL_RING_CAPACITY, verify_audit_chain};

    fn sample_invoice_req(doc_id: &str) -> ExtractionRequest {
        ExtractionRequest {
            id: None,
            doc_type: "invoice".into(),
            document_id: doc_id.into(),
            schema_version: Some(SCHEMA_VERSION_V2.into()),
            vendor_or_subject: "Acme Industrial Supplies Ltd".into(),
            currency: "USD".into(),
            total_cents: 11_800,
            tax_cents: 1_800,
            line_items: vec![
                LineItem {
                    description: "Thermal label rolls".into(),
                    quantity: 2,
                    unit_price_cents: 3_000,
                    amount_cents: 6_000,
                },
                LineItem {
                    description: "Barcode scanner dock".into(),
                    quantity: 1,
                    unit_price_cents: 4_000,
                    amount_cents: 4_000,
                },
            ],
            kyc_fields: BTreeMap::new(),
            dag: None,
            correlation_id: Some("corr-f06-test".into()),
        }
    }

    fn sample_kyc_req(doc_id: &str) -> ExtractionRequest {
        let mut kyc_fields = BTreeMap::new();
        kyc_fields.insert("full_name".into(), "Aarav Mehta".into());
        kyc_fields.insert(
            "id_number_hash".into(),
            blake3_digest_hex(b"masked-kyc-subject-001"),
        );
        kyc_fields.insert("issuing_country".into(), "IN".into());

        ExtractionRequest {
            id: None,
            doc_type: "kyc_id".into(),
            document_id: doc_id.into(),
            schema_version: Some(SCHEMA_VERSION_V2.into()),
            vendor_or_subject: "Aarav Mehta".into(),
            currency: "INR".into(),
            total_cents: 0,
            tax_cents: 0,
            line_items: Vec::new(),
            kyc_fields,
            dag: None,
            correlation_id: None,
        }
    }

    fn make_adapter(
        dir: &Path,
        rate_capacity: f64,
        max_units: u64,
    ) -> (
        SchemaValidatedAdapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let ledger =
            Arc::new(WalUsageLedger::open(dir.join("usage.wal"), max_units).expect("ledger"));
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter = SchemaValidatedAdapter::open(
            dir,
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        )
        .expect("open adapter");
        (adapter, ledger, resilience, otel)
    }

    #[test]
    fn crud_and_wal_persistence_across_reopen() {
        let dir = tempdir().expect("tempdir");
        let (adapter, ledger, _, _) = make_adapter(dir.path(), 50.0, 100);

        let (created, replay) = adapter
            .service
            .create(
                "tenant-alpha",
                "idem-inv-1",
                sample_invoice_req("inv-1001.pdf"),
            )
            .expect("create invoice");
        assert!(!replay);
        assert_eq!(created.version, 1);
        assert_eq!(created.status, "completed");
        assert_eq!(created.computed_subtotal_cents, 10_000);
        assert!(created.schema_valid);
        assert!(!created.degraded_fallback);
        assert_eq!(created.extracted_fields_digest.len(), 64);
        assert_eq!(created.execution_plan.len(), 6);
        assert!(verify_audit_chain(&created.transitions));
        // 1 document + 2 line items = 3 metered units
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 3);

        // Tenant isolation on get and list
        assert_eq!(
            adapter
                .service
                .get("tenant-beta", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );
        assert_eq!(adapter.service.list("tenant-alpha").len(), 1);
        assert!(adapter.service.list("tenant-beta").is_empty());

        // Reopen WAL from disk and confirm full state persistence
        let (reopened, _, _, _) = make_adapter(dir.path(), 50.0, 100);
        let loaded = reopened
            .service
            .get("tenant-alpha", &created.id)
            .expect("get after reopen");
        assert_eq!(loaded.id, created.id);
        assert_eq!(
            loaded.extracted_fields_digest,
            created.extracted_fields_digest
        );
        assert_eq!(loaded.computed_subtotal_cents, 10_000);
    }

    #[test]
    fn idempotency_replay_and_409_payload_conflict() {
        let dir = tempdir().expect("tempdir");
        let (adapter, ledger, _, _) = make_adapter(dir.path(), 50.0, 100);

        let req = sample_invoice_req("inv-2001.pdf");
        let (first, is_replay_1) = adapter
            .service
            .create("tenant-a", "idem-dup", req.clone())
            .expect("first create");
        assert!(!is_replay_1);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 3);

        // Identical payload replay returns original record without double-charging
        let (second, is_replay_2) = adapter
            .service
            .create("tenant-a", "idem-dup", req)
            .expect("idempotent replay");
        assert!(is_replay_2);
        assert_eq!(second.id, first.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 3);

        // Divergent payload with same Idempotency-Key -> 409 Conflict
        let mut divergent = sample_invoice_req("inv-2002.pdf");
        divergent.vendor_or_subject = "Different Vendor Corp".into();
        let err = adapter
            .service
            .create("tenant-a", "idem-dup", divergent)
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
    }

    #[test]
    fn optimistic_lock_409_and_valid_version_update() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, _) = make_adapter(dir.path(), 50.0, 100);

        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-upd", sample_invoice_req("inv-3001.pdf"))
            .expect("create");

        // Stale expected_version -> 409 Conflict
        let stale = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                ExtractionUpdateRequest {
                    expected_version: 99,
                    vendor_or_subject: Some("Updated Vendor".into()),
                    total_cents: None,
                    tax_cents: None,
                    status_note: None,
                },
            )
            .unwrap_err();
        assert_eq!(stale.status_code(), 409);

        // Valid update -> version 2, recomputed subtotal & valid audit chain
        let updated = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                ExtractionUpdateRequest {
                    expected_version: 1,
                    vendor_or_subject: Some("Acme Industrial Supplies LLC".into()),
                    total_cents: Some(12_500),
                    tax_cents: Some(2_000),
                    status_note: Some("verified tax adjustment".into()),
                },
            )
            .expect("valid update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.vendor_or_subject, "Acme Industrial Supplies LLC");
        assert_eq!(updated.computed_subtotal_cents, 10_500);
        assert_ne!(
            updated.extracted_fields_digest,
            created.extracted_fields_digest
        );
        assert!(verify_audit_chain(&updated.transitions));
    }

    #[test]
    fn cyclic_dag_rejected_with_400() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, _) = make_adapter(dir.path(), 50.0, 100);

        let mut req = sample_invoice_req("inv-cycle.pdf");
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "step_a".into(),
                    stage: "parse".into(),
                },
                DagNode {
                    id: "step_b".into(),
                    stage: "verify".into(),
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
            .create("tenant-a", "idem-cycle", req)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn validation_rejects_arithmetic_mismatch_path_traversal_and_kyc_violations() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, _) = make_adapter(dir.path(), 50.0, 100);

        // 1. Arithmetic mismatch -> 400
        let mut bad_math = sample_invoice_req("inv-math.pdf");
        bad_math.total_cents = 99_999;
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-v1", bad_math)
                .unwrap_err()
                .status_code(),
            400
        );

        // 2. Path traversal in document_id -> 400
        let bad_path = sample_invoice_req("../etc/passwd");
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-v2", bad_path)
                .unwrap_err()
                .status_code(),
            400
        );

        // 3. Invalid currency (must be 3-letter uppercase ISO-4217) -> 400
        let mut bad_currency = sample_invoice_req("inv-curr.pdf");
        bad_currency.currency = "usd".into();
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-v3", bad_currency)
                .unwrap_err()
                .status_code(),
            400
        );

        // 4. KYC missing required fields -> 400
        let mut missing_kyc = sample_kyc_req("kyc-missing.pdf");
        missing_kyc.kyc_fields.remove("id_number_hash");
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-v4", missing_kyc)
                .unwrap_err()
                .status_code(),
            400
        );

        // 5. KYC containing raw unmasked ID key -> 400
        let mut raw_kyc = sample_kyc_req("kyc-raw.pdf");
        raw_kyc
            .kyc_fields
            .insert("id_number".into(), "123-45-6789".into());
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-v5", raw_kyc)
                .unwrap_err()
                .status_code(),
            400
        );

        // 6. Valid KYC with full_name + hashed id_number_hash succeeds
        let (kyc_ok, _) = adapter
            .service
            .create("tenant-a", "idem-v6", sample_kyc_req("kyc-ok.pdf"))
            .expect("valid kyc");
        assert_eq!(kyc_ok.doc_type, "kyc_id");
        assert!(kyc_ok.schema_valid);
    }

    #[test]
    fn degraded_mode_deterministic_fallback_and_rate_limit_429() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, resilience, _) = make_adapter(dir.path(), 2.0, 100);

        resilience.set_tenant_degraded("tenant-deg", true);

        let started = Instant::now();
        let (resp, _) = adapter
            .service
            .create("tenant-deg", "idem-d1", sample_invoice_req("inv-deg-1.pdf"))
            .expect("degraded fallback");
        let elapsed_ms = started.elapsed().as_millis();
        assert!(resp.degraded_fallback);
        assert_eq!(resp.status, "degraded_completed");
        assert!(elapsed_ms < 500);

        // Second request consumes remaining token in bucket (capacity = 2.0)
        adapter
            .service
            .create("tenant-deg", "idem-d2", sample_invoice_req("inv-deg-2.pdf"))
            .expect("second request within bucket");

        // Third request exceeds per-tenant rate limit -> 429
        let limited = adapter
            .service
            .create("tenant-deg", "idem-d3", sample_invoice_req("inv-deg-3.pdf"))
            .unwrap_err();
        assert_eq!(limited.status_code(), 429);

        // Other tenant is unaffected by both degraded mode and rate limit
        let (healthy, _) = adapter
            .service
            .create("tenant-ok", "idem-h1", sample_invoice_req("inv-ok.pdf"))
            .expect("healthy tenant");
        assert!(!healthy.degraded_fallback);
        assert_eq!(healthy.status, "completed");
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_preserves_immutable_ledger() {
        let dir = tempdir().expect("tempdir");
        let (adapter, ledger, _, _) = make_adapter(dir.path(), 50.0, 100);

        let mut req = sample_invoice_req("inv-del.pdf");
        req.id = Some("inv-fixed-001".into());
        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-del-1", req.clone())
            .expect("create");
        assert_eq!(created.id, "inv-fixed-001");
        assert_eq!(ledger.tenant_total_units("tenant-a"), 3);

        // Soft delete must NOT refund usage ledger
        let deleted = adapter
            .service
            .delete("tenant-a", "inv-fixed-001")
            .expect("soft delete");
        assert!(deleted.deleted_at_ms.is_some());
        assert_eq!(ledger.tenant_total_units("tenant-a"), 3);
        assert_eq!(
            adapter
                .service
                .get("tenant-a", "inv-fixed-001")
                .unwrap_err()
                .status_code(),
            404
        );
        assert!(adapter.service.list("tenant-a").is_empty());

        // Attempting to resurrect via new idempotency key with same ID -> 409
        let res_err = adapter
            .service
            .create("tenant-a", "idem-del-2", req.clone())
            .unwrap_err();
        assert_eq!(res_err.status_code(), 409);

        // Tombstone survives WAL reopen
        let (reopened, _, _, _) = make_adapter(dir.path(), 50.0, 100);
        assert_eq!(
            reopened
                .service
                .get("tenant-a", "inv-fixed-001")
                .unwrap_err()
                .status_code(),
            404
        );
        let reopen_res = reopened
            .service
            .create("tenant-a", "idem-del-3", req)
            .unwrap_err();
        assert_eq!(reopen_res.status_code(), 409);
    }

    #[test]
    fn cloudevents_sse_envelope_and_otel_telemetry() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, otel) = make_adapter(dir.path(), 50.0, 100);

        let (created, _) = adapter
            .service
            .create(
                "tenant-sse",
                "idem-sse-1",
                sample_invoice_req("inv-sse.pdf"),
            )
            .expect("create");

        let events = adapter
            .service
            .build_sse_events("tenant-sse", &created.id)
            .expect("build sse events");
        assert_eq!(events.len(), created.transitions.len());
        assert_eq!(events.len(), 3);
        for evt in &events {
            assert_eq!(evt.specversion, "1.0");
            assert_eq!(evt.event_type, EVENT_TYPE);
            assert_eq!(evt.source, ROUTE_ALIAS);
            assert_eq!(evt.subject, created.id);
            assert_eq!(evt.tenant_id, "tenant-sse");
            assert!(!evt.audit_checksum.is_empty());
            assert_eq!(evt.data["schema_valid"], serde_json::json!(true));
            assert_eq!(evt.data["currency"], serde_json::json!("USD"));
        }

        let telemetry = otel.snapshot();
        assert_eq!(telemetry.len(), 1);
        assert_eq!(telemetry[0].feature_id, "R34-F06");
        assert_eq!(telemetry[0].action, "create");
    }
}
