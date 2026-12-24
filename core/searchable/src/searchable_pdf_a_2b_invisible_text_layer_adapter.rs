//! Persistence adapter and unit tests for Feature `R34-F05`
//! (Searchable PDF/A-2b Invisible Text Layer).

use crate::searchable_pdf_a_2b_invisible_text_layer_schema::{
    ENTITY_TABLE, SearchablePdfRequest, SearchablePdfResponse, SearchablePdfUpdateRequest,
};
use crate::searchable_pdf_a_2b_invisible_text_layer_service::SearchablePdfService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OTEL_RING_CAPACITY, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

const USAGE_WAL_FILENAME: &str = "tera_rrj_core_f05_usage.wal";

/// Adapter wiring `tera_rrj_core_f05_state_f05.wal` and usage ledger to [`SearchablePdfService`].
pub struct SearchablePdfAdapter {
    service: SearchablePdfService,
}

impl SearchablePdfAdapter {
    /// Opens `tera_rrj_core_f05_state_f05.wal` inside `data_dir` and constructs the service.
    pub fn open(
        data_dir: impl AsRef<Path>,
        signing_secret: Vec<u8>,
        max_quota_units: u64,
        rate_capacity: f64,
        refill_per_sec: f64,
    ) -> Result<Self, KernelError> {
        let dir = data_dir.as_ref();
        let state_wal = dir.join(format!("{ENTITY_TABLE}.wal"));
        let usage_wal = dir.join(USAGE_WAL_FILENAME);

        let repo = Arc::new(WalEntityRepository::open(state_wal)?);
        let ledger = Arc::new(WalUsageLedger::open(usage_wal, max_quota_units)?);
        let resilience = Arc::new(TenantResilienceController::new(
            rate_capacity,
            refill_per_sec,
        ));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));

        let service = SearchablePdfService::new(repo, ledger, resilience, otel, signing_secret)?;
        Ok(Self { service })
    }

    #[must_use]
    pub fn service(&self) -> &SearchablePdfService {
        &self.service
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: SearchablePdfRequest,
    ) -> Result<SearchablePdfResponse, KernelError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<SearchablePdfResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<SearchablePdfResponse>, KernelError> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: SearchablePdfUpdateRequest,
    ) -> Result<SearchablePdfResponse, KernelError> {
        self.service.update(tenant_id, id, req)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        self.service.delete(tenant_id, id)
    }

    #[must_use]
    pub fn build_sse_events(&self, response: &SearchablePdfResponse) -> Vec<CloudEventEnvelope> {
        self.service.build_sse_events(response)
    }

    #[must_use]
    pub fn verify_record_signature(&self, response: &SearchablePdfResponse) -> bool {
        self.service.verify_record_signature(response)
    }

    #[must_use]
    pub fn tenant_usage_units(&self, tenant_id: &str) -> u64 {
        self.service.tenant_usage_units(tenant_id)
    }

    #[must_use]
    pub fn otel_snapshot(&self) -> Vec<OtelEvent> {
        self.service.otel_snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::searchable_pdf_a_2b_invisible_text_layer_schema::{
        EVENT_TYPE, InvisibleTextSpan, PDFA_CONFORMANCE, SCHEMA_VERSION_V2,
    };
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, verify_audit_chain};

    fn test_secret() -> Vec<u8> {
        b"r34-f05-unit-test-signing-key-32b".to_vec()
    }

    fn sample_request(document_id: &str) -> SearchablePdfRequest {
        SearchablePdfRequest {
            schema_version: SCHEMA_VERSION_V2.to_string(),
            document_id: document_id.to_string(),
            title: "Invoice (Q4) \\ Archive".to_string(),
            spans: vec![
                InvisibleTextSpan {
                    page: 1,
                    x: 72.0,
                    y: 720.5,
                    font_size: 12.0,
                    text: "Total (USD) \\ $420.00".to_string(),
                },
                InvisibleTextSpan {
                    page: 2,
                    x: 48.25,
                    y: 640.0,
                    font_size: 10.5,
                    text: "Signed: Alice".to_string(),
                },
            ],
            embed_srgb_icc: true,
            dag: None,
            simulate_pool_degraded: None,
            correlation_id: Some("cor-test-f05".to_string()),
        }
    }

    #[test]
    fn pdf_invisible_text_operator_generation_and_escaping() {
        let dir = tempdir().expect("tempdir");
        let adapter =
            SearchablePdfAdapter::open(dir.path(), test_secret(), 100, 10.0, 1.0).expect("open");

        let resp = adapter
            .create("tenant-alpha", "idem-esc-1", sample_request("doc-001"))
            .expect("create");

        assert_eq!(resp.pdfa_conformance, PDFA_CONFORMANCE);
        assert!(resp.pdf_text_operator_stream.contains(
            "BT /F1 12.00 Tf 3 Tr 1 0 0 1 72.00 720.50 Tm (Total \\(USD\\) \\\\ $420.00) Tj ET"
        ));
        assert!(
            resp.pdf_text_operator_stream
                .contains("BT /F1 10.50 Tf 3 Tr 1 0 0 1 48.25 640.00 Tm (Signed: Alice) Tj ET")
        );
        assert!(
            resp.xmp_metadata_xml
                .contains("<pdfaid:part>2</pdfaid:part>")
        );
        assert!(
            resp.xmp_metadata_xml
                .contains("<pdfaid:conformance>B</pdfaid:conformance>")
        );
        assert!(verify_audit_chain(&resp.transitions));
        assert!(dir.path().join(format!("{ENTITY_TABLE}.wal")).exists());

        let events = adapter.build_sse_events(&resp);
        assert_eq!(events.len(), resp.transitions.len());
        assert_eq!(events[0].event_type, EVENT_TYPE);
    }

    #[test]
    fn pdfa_2b_fail_closed_rejects_missing_srgb_icc() {
        let dir = tempdir().expect("tempdir");
        let adapter =
            SearchablePdfAdapter::open(dir.path(), test_secret(), 100, 10.0, 1.0).expect("open");

        let mut req = sample_request("doc-no-icc");
        req.embed_srgb_icc = false;

        let err = adapter
            .create("tenant-alpha", "idem-icc-1", req)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
        assert!(err.to_string().contains("embed_srgb_icc"));
    }

    #[test]
    fn hmac_sha256_verification_and_tamper_detection() {
        let dir = tempdir().expect("tempdir");
        let adapter =
            SearchablePdfAdapter::open(dir.path(), test_secret(), 100, 10.0, 1.0).expect("open");

        let resp = adapter
            .create("tenant-alpha", "idem-hmac-1", sample_request("doc-hmac"))
            .expect("create");

        assert!(resp.signature_verified);
        assert!(adapter.verify_record_signature(&resp));

        let mut tampered_stream = resp.clone();
        tampered_stream.pdf_text_operator_stream.push_str(" TAMPER");
        assert!(!adapter.verify_record_signature(&tampered_stream));

        let mut tampered_xmp = resp.clone();
        tampered_xmp.xmp_metadata_xml = tampered_xmp.xmp_metadata_xml.replace(
            "<pdfaid:part>2</pdfaid:part>",
            "<pdfaid:part>1</pdfaid:part>",
        );
        assert!(!adapter.verify_record_signature(&tampered_xmp));

        let mut tampered_mac = resp;
        tampered_mac.integrity_hmac_sha256 = "0".repeat(64);
        assert!(!adapter.verify_record_signature(&tampered_mac));
    }

    #[test]
    fn cyclic_dag_rejected_with_400() {
        let dir = tempdir().expect("tempdir");
        let adapter =
            SearchablePdfAdapter::open(dir.path(), test_secret(), 100, 10.0, 1.0).expect("open");

        let mut req = sample_request("doc-dag");
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "ocr".to_string(),
                    stage: "extract".to_string(),
                },
                DagNode {
                    id: "embed".to_string(),
                    stage: "pdfa".to_string(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "ocr".to_string(),
                    to: "embed".to_string(),
                },
                DagEdge {
                    from: "embed".to_string(),
                    to: "ocr".to_string(),
                },
            ],
        });

        let err = adapter
            .create("tenant-alpha", "idem-dag-1", req)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn optimistic_lock_version_conflict_returns_409() {
        let dir = tempdir().expect("tempdir");
        let adapter =
            SearchablePdfAdapter::open(dir.path(), test_secret(), 100, 10.0, 1.0).expect("open");

        let created = adapter
            .create("tenant-alpha", "idem-opt-1", sample_request("doc-opt"))
            .expect("create");
        assert_eq!(created.version, 1);

        let stale = SearchablePdfUpdateRequest {
            expected_version: 99,
            title: "Stale Update".to_string(),
            spans: vec![InvisibleTextSpan {
                page: 1,
                x: 10.0,
                y: 20.0,
                font_size: 11.0,
                text: "Stale".to_string(),
            }],
            embed_srgb_icc: true,
        };
        let err = adapter
            .update("tenant-alpha", &created.id, stale)
            .unwrap_err();
        assert_eq!(err.status_code(), 409);

        let valid = SearchablePdfUpdateRequest {
            expected_version: 1,
            title: "Updated Archive".to_string(),
            spans: vec![InvisibleTextSpan {
                page: 1,
                x: 10.0,
                y: 20.0,
                font_size: 11.0,
                text: "Updated Span".to_string(),
            }],
            embed_srgb_icc: true,
        };
        let updated = adapter
            .update("tenant-alpha", &created.id, valid)
            .expect("update");
        assert_eq!(updated.version, 2);
        assert!(adapter.verify_record_signature(&updated));
        assert!(verify_audit_chain(&updated.transitions));
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_preserves_usage_ledger() {
        let dir = tempdir().expect("tempdir");
        let adapter =
            SearchablePdfAdapter::open(dir.path(), test_secret(), 100, 10.0, 1.0).expect("open");

        let req = sample_request("doc-del");
        let created = adapter
            .create("tenant-alpha", "idem-del-1", req.clone())
            .expect("create");
        let units_before = adapter.tenant_usage_units("tenant-alpha");
        assert_eq!(units_before, 2);

        adapter
            .delete("tenant-alpha", &created.id)
            .expect("soft delete");

        assert_eq!(
            adapter
                .get("tenant-alpha", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );
        assert!(adapter.list("tenant-alpha").expect("list").is_empty());
        assert_eq!(adapter.tenant_usage_units("tenant-alpha"), units_before);

        // Reopen from disk and verify tombstone prevents resurrection.
        let reopened =
            SearchablePdfAdapter::open(dir.path(), test_secret(), 100, 10.0, 1.0).expect("reopen");
        assert_eq!(
            reopened
                .get("tenant-alpha", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );
        let res_err = reopened
            .create("tenant-alpha", "idem-del-1", req)
            .unwrap_err();
        assert!(res_err.status_code() == 404 || res_err.status_code() == 409);
        assert_eq!(reopened.tenant_usage_units("tenant-alpha"), units_before);
    }

    #[test]
    fn rate_limit_429_and_degraded_fallback_under_500ms() {
        let dir = tempdir().expect("tempdir");
        let adapter =
            SearchablePdfAdapter::open(dir.path(), test_secret(), 100, 1.0, 0.0).expect("open");

        let mut degraded_req = sample_request("doc-deg");
        degraded_req.simulate_pool_degraded = Some(true);
        let resp = adapter
            .create("tenant-alpha", "idem-deg-1", degraded_req)
            .expect("degraded fallback");
        assert!(resp.degraded_fallback_used);
        assert_eq!(resp.status, "completed_degraded");
        assert!(resp.latency_ms < 500);
        assert!(resp.error_envelope.is_some());
        assert!(adapter.verify_record_signature(&resp));

        // Second request for the same tenant hits per-tenant rate limit (429).
        let err = adapter
            .create("tenant-alpha", "idem-deg-2", sample_request("doc-deg-2"))
            .unwrap_err();
        assert_eq!(err.status_code(), 429);

        // Independent tenant is not affected.
        let other = adapter
            .create("tenant-beta", "idem-beta-1", sample_request("doc-beta"))
            .expect("tenant-beta ok");
        assert!(!other.degraded_fallback_used);
        assert!(!adapter.otel_snapshot().is_empty());
    }
}
