//! Persistent adapter and unit tests for R34-F01 Adaptive Multi-Engine Confidence Router.

use crate::adaptive_multi_engine_confidence_router_schema::ENTITY_TABLE;
use crate::adaptive_multi_engine_confidence_router_service::AdaptiveRouterService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    KernelError, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct AdaptiveRouterAdapter {
    pub service: AdaptiveRouterService,
}

impl AdaptiveRouterAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let wal_path = data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal"));
        let repo = Arc::new(WalEntityRepository::open(wal_path)?);
        Ok(Self {
            service: AdaptiveRouterService::new(repo, ledger, resilience, otel),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adaptive_multi_engine_confidence_router_schema::{
        AdaptiveRouterRequest, AdaptiveRouterUpdateRequest, OcrEngineKind,
    };
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, OTEL_RING_CAPACITY, verify_audit_chain};

    fn sample_req(doc: &str, conf: f64) -> AdaptiveRouterRequest {
        AdaptiveRouterRequest {
            schema_version: "v2".into(),
            document_id: doc.into(),
            mime_type: "application/pdf".into(),
            page_count: 2,
            native_text_confidence: conf,
            native_text_sample: Some("Invoice #1001".into()),
            confidence_threshold: 0.85,
            preferred_engines: vec![OcrEngineKind::Surya],
            dag: None,
            simulate_pool_degraded: Some(false),
            correlation_id: Some("corr-test-1".into()),
        }
    }

    #[test]
    fn adaptive_full_crud_idempotency_optimistic_lock_and_immutable_ledger() {
        let dir = tempdir().expect("tempdir");
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage.wal"), 100).expect("ledger"));
        let resilience = Arc::new(TenantResilienceController::new(100.0, 10.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter =
            AdaptiveRouterAdapter::open(dir.path(), Arc::clone(&ledger), resilience, otel)
                .expect("open");

        let (created, replay) = adapter
            .service
            .create("tenant-a", "idem-1", sample_req("doc1.pdf", 0.92))
            .expect("create");
        assert!(!replay);
        assert_eq!(created.selected_engine, OcrEngineKind::NativePdfium);
        assert!(verify_audit_chain(&created.transitions));
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        // Idempotent replay does not double-charge ledger
        let (replayed, is_replay) = adapter
            .service
            .create("tenant-a", "idem-1", sample_req("doc1.pdf", 0.92))
            .expect("replay");
        assert!(is_replay);
        assert_eq!(replayed.id, created.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        // Divergent payload with same key -> 409
        let conflict = adapter
            .service
            .create("tenant-a", "idem-1", sample_req("doc2.pdf", 0.92))
            .unwrap_err();
        assert_eq!(conflict.status_code(), 409);

        // Optimistic lock mismatch -> 409, valid update -> v2
        let stale = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                AdaptiveRouterUpdateRequest {
                    expected_version: 5,
                    confidence_threshold: 0.8,
                    preferred_engines: vec![OcrEngineKind::PaddleOcr],
                    native_text_sample: None,
                },
            )
            .unwrap_err();
        assert_eq!(stale.status_code(), 409);

        let updated = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                AdaptiveRouterUpdateRequest {
                    expected_version: 1,
                    confidence_threshold: 0.8,
                    preferred_engines: vec![OcrEngineKind::PaddleOcr],
                    native_text_sample: Some("Updated text".into()),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);

        // Soft delete keeps usage ledger immutable
        adapter
            .service
            .delete("tenant-a", &created.id)
            .expect("delete");
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);
        assert_eq!(
            adapter
                .service
                .get("tenant-a", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );
    }

    #[test]
    fn rejects_cyclic_dag_and_executes_degraded_fallback_under_500ms() {
        let dir = tempdir().expect("tempdir");
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage.wal"), 100).expect("ledger"));
        let resilience = Arc::new(TenantResilienceController::new(100.0, 10.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter =
            AdaptiveRouterAdapter::open(dir.path(), ledger, resilience, otel).expect("open");

        let mut cyclic = sample_req("cycle.pdf", 0.9);
        cyclic.dag = Some(DagSpec {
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
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-c", cyclic)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut deg = sample_req("scan.pdf", 0.30);
        deg.simulate_pool_degraded = Some(true);
        let (resp, _) = adapter
            .service
            .create("tenant-a", "idem-d", deg)
            .expect("degraded");
        assert!(resp.degraded_fallback_used);
        assert_eq!(resp.selected_engine, OcrEngineKind::Tesseract);
        assert!(resp.latency_ms < 500);
        assert_eq!(
            resp.error_envelope.as_ref().map(|e| e.code.as_str()),
            Some("OWN02_PROVIDER_UNAVAILABLE")
        );
    }
}
