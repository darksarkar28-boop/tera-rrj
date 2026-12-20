//! Thin adapter and unit test suite for `R34-F30` Neural OCR & Attachment Ingestion.

use crate::r34_neural_ocr_r43_attachment_ingestion_schema::{
    ENTITY_TABLE, IngestOcrRequest, IngestOcrResponse, IngestOcrUpdateRequest,
};
use crate::r34_neural_ocr_r43_attachment_ingestion_service::IngestOcrService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct IngestOcrAdapter {
    pub service: IngestOcrService,
}

impl IngestOcrAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let repo = Arc::new(WalEntityRepository::open(
            data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal")),
        )?);
        Ok(Self {
            service: IngestOcrService::new(repo, ledger, resilience, otel),
        })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: IngestOcrRequest,
    ) -> Result<(IngestOcrResponse, bool), KernelError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<IngestOcrResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<IngestOcrResponse> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: IngestOcrUpdateRequest,
    ) -> Result<IngestOcrResponse, KernelError> {
        self.service.update(tenant_id, id, req)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        self.service.soft_delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        self.service.build_sse_events(tenant_id, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r34_neural_ocr_r43_attachment_ingestion_schema::NeuralOcrEngine;
    use crate::r34_neural_ocr_r43_attachment_ingestion_service::select_neural_ocr_engine;
    use tempfile::TempDir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec};

    fn setup_adapter(
        rate_capacity: f64,
    ) -> (
        TempDir,
        IngestOcrAdapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = TempDir::new().unwrap();
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(128));
        let adapter =
            IngestOcrAdapter::open(dir.path(), ledger.clone(), resilience.clone(), otel.clone())
                .unwrap();
        (dir, adapter, ledger, resilience, otel)
    }

    fn sample_req() -> IngestOcrRequest {
        IngestOcrRequest {
            id: None,
            attachment_name: "invoice_2026_q4.pdf".into(),
            mime_type: "application/pdf".into(),
            size_bytes: 245_000,
            page_count: 4,
            baseline_confidence: 0.81,
            contains_complex_script: false,
            page_latency_ms: 480,
            content_preview: "Invoice #8841 Total USD 4200.00".into(),
            correlation_id: Some("corr-f30-1".into()),
            dag: None,
        }
    }

    #[test]
    fn confidence_cascade_routes_tesseract_paddle_and_surya() {
        assert_eq!(
            select_neural_ocr_engine(0.95, false, false),
            NeuralOcrEngine::Tesseract
        );
        assert_eq!(
            select_neural_ocr_engine(0.82, false, false),
            NeuralOcrEngine::PaddleOcr
        );
        assert_eq!(
            select_neural_ocr_engine(0.60, false, false),
            NeuralOcrEngine::Surya
        );
        assert_eq!(
            select_neural_ocr_engine(0.95, true, false),
            NeuralOcrEngine::Surya
        );
        assert_eq!(
            select_neural_ocr_engine(0.40, true, true),
            NeuralOcrEngine::Tesseract
        );
    }

    #[test]
    fn create_idempotent_replay_and_conflict() {
        let (_dir, adapter, ledger, _res, _otel) = setup_adapter(10.0);
        let (created, replayed) = adapter.create("tenant-a", "idem-1", sample_req()).unwrap();
        assert!(!replayed);
        assert_eq!(created.selected_engine, NeuralOcrEngine::PaddleOcr);
        assert!(created.sla_met);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let (again, replayed2) = adapter.create("tenant-a", "idem-1", sample_req()).unwrap();
        assert!(replayed2);
        assert_eq!(again.id, created.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let mut modified = sample_req();
        modified.page_count = 9;
        let err = adapter.create("tenant-a", "idem-1", modified).unwrap_err();
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn rejects_path_traversal_and_unsupported_mime() {
        let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
        let mut trav = sample_req();
        trav.attachment_name = "../etc/passwd".into();
        assert!(matches!(
            adapter.create("tenant-a", "idem-t", trav).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut bad_mime = sample_req();
        bad_mime.mime_type = "application/x-executable".into();
        assert!(matches!(
            adapter.create("tenant-a", "idem-m", bad_mime).unwrap_err(),
            KernelError::Validation(_)
        ));
    }

    #[test]
    fn tenant_isolation_and_optimistic_locking() {
        let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
        let (created, _) = adapter
            .create("tenant-a", "idem-iso", sample_req())
            .unwrap();
        assert!(adapter.get("tenant-b", &created.id).is_err());

        let conflict = adapter
            .update(
                "tenant-a",
                &created.id,
                IngestOcrUpdateRequest {
                    expected_version: 99,
                    baseline_confidence: Some(0.55),
                    contains_complex_script: None,
                    page_latency_ms: None,
                    correlation_id: None,
                },
            )
            .unwrap_err();
        assert!(matches!(conflict, KernelError::VersionConflict { .. }));

        let updated = adapter
            .update(
                "tenant-a",
                &created.id,
                IngestOcrUpdateRequest {
                    expected_version: 1,
                    baseline_confidence: Some(0.55),
                    contains_complex_script: Some(true),
                    page_latency_ms: Some(720),
                    correlation_id: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.selected_engine, NeuralOcrEngine::Surya);
    }

    #[test]
    fn soft_delete_does_not_resurrect() {
        let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
        let (created, _) = adapter
            .create("tenant-a", "idem-del", sample_req())
            .unwrap();
        adapter.soft_delete("tenant-a", &created.id).unwrap();
        assert!(adapter.get("tenant-a", &created.id).is_err());
        assert!(adapter.list("tenant-a").is_empty());
    }

    #[test]
    fn per_tenant_degraded_mode_and_rate_limit() {
        let (_dir, adapter, _ledger, res, _otel) = setup_adapter(1.0);
        res.set_tenant_degraded("tenant-a", true);
        let (resp, _) = adapter
            .create("tenant-a", "idem-deg", sample_req())
            .unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.selected_engine, NeuralOcrEngine::Tesseract);

        let err = adapter
            .create("tenant-a", "idem-deg-2", sample_req())
            .unwrap_err();
        assert!(matches!(err, KernelError::RateLimited(_)));
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, adapter, _ledger, _res, _otel) = setup_adapter(10.0);
        let mut cyc = sample_req();
        cyc.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "s1".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "s2".into(),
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
            adapter.create("tenant-a", "idem-cyc", cyc).unwrap_err(),
            KernelError::Validation(_)
        ));
    }

    #[test]
    fn wal_persistence_across_restart_and_sse_envelopes() {
        let (dir, adapter, ledger, res, otel) = setup_adapter(10.0);
        let (created, _) = adapter
            .create("tenant-a", "idem-wal", sample_req())
            .unwrap();
        let events = adapter.build_sse_events("tenant-a", &created.id).unwrap();
        assert_eq!(events.len(), 2);
        drop(adapter);

        let reopened = IngestOcrAdapter::open(dir.path(), ledger, res, otel).unwrap();
        let loaded = reopened.get("tenant-a", &created.id).unwrap();
        assert_eq!(loaded.id, created.id);
        assert_eq!(loaded.content_blake3, created.content_blake3);
    }
}
