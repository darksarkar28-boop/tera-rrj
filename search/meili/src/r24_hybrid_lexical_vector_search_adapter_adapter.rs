//! Persistent adapter and unit tests for R34-F14 R24 Hybrid Lexical-Vector Search Adapter.

use crate::r24_hybrid_lexical_vector_search_adapter_schema::ENTITY_TABLE;
use crate::r24_hybrid_lexical_vector_search_adapter_service::HybridSearchService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    KernelError, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct HybridSearchAdapter {
    pub service: HybridSearchService,
}

impl HybridSearchAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let wal_path = data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal"));
        let repo = Arc::new(WalEntityRepository::open(wal_path)?);
        Ok(Self {
            service: HybridSearchService::new(repo, ledger, resilience, otel),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r24_hybrid_lexical_vector_search_adapter_schema::{
        EVENT_TYPE, ROUTE_ALIAS, SearchDocumentInput, SearchRequest, SearchUpdateRequest,
    };
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, OTEL_RING_CAPACITY, verify_audit_chain};

    fn sample_docs() -> Vec<SearchDocumentInput> {
        vec![
            SearchDocumentInput {
                doc_id: "doc-lexical-only".into(),
                text: "quarterly invoice audit ledger invoice summary".into(),
                embedding: vec![0.0, 1.0, 0.0],
            },
            SearchDocumentInput {
                doc_id: "doc-hybrid-best".into(),
                text: "quarterly invoice reconciliation and hybrid search checkpoint".into(),
                embedding: vec![0.98, 0.19, 0.0],
            },
            SearchDocumentInput {
                doc_id: "doc-vector-only".into(),
                text: "unrelated weather forecast sunny afternoon".into(),
                embedding: vec![0.95, 0.31, 0.0],
            },
        ]
    }

    fn sample_req(query: &str) -> SearchRequest {
        SearchRequest {
            id: None,
            index_name: "invoices_v2".into(),
            query_text: query.into(),
            query_embedding: vec![1.0, 0.0, 0.0],
            top_k: 3,
            rrf_k: Some(60.0),
            documents: sample_docs(),
            dag: None,
            correlation_id: Some("corr-f14-test".into()),
        }
    }

    fn make_adapter(
        dir: &Path,
        rate_capacity: f64,
        refill_per_sec: f64,
    ) -> (
        HybridSearchAdapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let ledger = Arc::new(WalUsageLedger::open(dir.join("usage.wal"), 100).expect("ledger"));
        let resilience = Arc::new(TenantResilienceController::new(
            rate_capacity,
            refill_per_sec,
        ));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter = HybridSearchAdapter::open(
            dir,
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        )
        .expect("open adapter");
        (adapter, ledger, resilience, otel)
    }

    #[test]
    fn rrf_fusion_ranks_best_lexical_and_vector_match_first() {
        let dir = tempdir().expect("tempdir");
        let (adapter, ledger, _, otel) = make_adapter(dir.path(), 100.0, 10.0);

        let (resp, is_replay) = adapter
            .service
            .create("tenant-a", "idem-rrf-1", sample_req("quarterly invoice"))
            .expect("create");
        assert!(!is_replay);
        assert_eq!(resp.status, "completed");
        assert!(!resp.degraded_fallback);
        assert_eq!(resp.hits.len(), 3);
        assert_eq!(resp.hits[0].doc_id, "doc-hybrid-best");
        assert!(resp.hits[0].cosine_similarity > 0.95);
        assert!(resp.hits[0].rrf_score > resp.hits[1].rrf_score);
        assert_eq!(resp.checkpoint_blake3.len(), 64);
        assert!(verify_audit_chain(&resp.transitions));
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);
        assert_eq!(otel.len(), 1);

        // Tenant isolation on get/list
        assert_eq!(adapter.service.list("tenant-a").len(), 1);
        assert!(adapter.service.list("tenant-b").is_empty());
        assert_eq!(
            adapter
                .service
                .get("tenant-b", &resp.id)
                .unwrap_err()
                .status_code(),
            404
        );
    }

    #[test]
    fn rejects_mismatched_and_empty_embedding_dimensions_with_400() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, _) = make_adapter(dir.path(), 100.0, 10.0);

        let mut mismatch = sample_req("quarterly invoice");
        mismatch.documents[1].embedding = vec![0.5, 0.5];
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-dim-1", mismatch)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut empty_query_vec = sample_req("quarterly invoice");
        empty_query_vec.query_embedding = Vec::new();
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-dim-2", empty_query_vec)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_top_k = sample_req("quarterly invoice");
        bad_top_k.top_k = 101;
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-topk", bad_top_k)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn idempotency_replay_and_divergent_payload_409() {
        let dir = tempdir().expect("tempdir");
        let (adapter, ledger, _, _) = make_adapter(dir.path(), 100.0, 10.0);

        let (first, replay1) = adapter
            .service
            .create("tenant-a", "idem-same", sample_req("quarterly invoice"))
            .expect("first create");
        assert!(!replay1);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let (second, replay2) = adapter
            .service
            .create("tenant-a", "idem-same", sample_req("quarterly invoice"))
            .expect("idempotent replay");
        assert!(replay2);
        assert_eq!(second.id, first.id);
        assert_eq!(second.checkpoint_blake3, first.checkpoint_blake3);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let err = adapter
            .service
            .create("tenant-a", "idem-same", sample_req("different query"))
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
    }

    #[test]
    fn optimistic_lock_conflict_409_and_versioned_update() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, _) = make_adapter(dir.path(), 100.0, 10.0);

        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-upd", sample_req("quarterly invoice"))
            .expect("create");
        assert_eq!(created.version, 1);

        let stale = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                SearchUpdateRequest {
                    expected_version: 9,
                    query_text: Some("weather forecast".into()),
                    top_k: Some(2),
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
                SearchUpdateRequest {
                    expected_version: 1,
                    query_text: Some("weather forecast".into()),
                    top_k: Some(2),
                    status_note: Some("retuned query".into()),
                },
            )
            .expect("update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.hits.len(), 2);
        assert_eq!(updated.hits[0].doc_id, "doc-vector-only");
        assert_ne!(updated.checkpoint_blake3, created.checkpoint_blake3);
        assert!(verify_audit_chain(&updated.transitions));
    }

    #[test]
    fn rejects_cyclic_dag_with_400() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, _) = make_adapter(dir.path(), 100.0, 10.0);

        let mut req = sample_req("quarterly invoice");
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "lex".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "vec".into(),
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
    fn degraded_lexical_only_fallback_and_rate_limit_429() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, resilience, _) = make_adapter(dir.path(), 1.0, 0.0);

        resilience.set_tenant_degraded("tenant-deg", true);

        let mut req = sample_req("invoice ledger summary");
        req.query_embedding = Vec::new();
        for doc in &mut req.documents {
            doc.embedding = Vec::new();
        }

        let (resp, _) = adapter
            .service
            .create("tenant-deg", "idem-deg-1", req)
            .expect("degraded lexical fallback");
        assert!(resp.degraded_fallback);
        assert_eq!(resp.status, "degraded_completed");
        assert_eq!(resp.hits[0].doc_id, "doc-lexical-only");
        assert_eq!(resp.hits[0].vector_rank, 0);
        assert_eq!(resp.hits[0].cosine_similarity, 0.0);

        // Second request for same tenant exceeds token bucket -> 429
        let rate_err = adapter
            .service
            .create("tenant-deg", "idem-deg-2", sample_req("invoice"))
            .unwrap_err();
        assert_eq!(rate_err.status_code(), 429);

        // Unrelated tenant is neither degraded nor rate-limited
        let (other, _) = adapter
            .service
            .create(
                "tenant-healthy",
                "idem-ok-1",
                sample_req("quarterly invoice"),
            )
            .expect("healthy tenant");
        assert!(!other.degraded_fallback);
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_keeps_ledger_immutable() {
        let dir = tempdir().expect("tempdir");
        let (adapter, ledger, _, _) = make_adapter(dir.path(), 100.0, 10.0);

        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-del", sample_req("quarterly invoice"))
            .expect("create");
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        adapter
            .service
            .delete("tenant-a", &created.id)
            .expect("soft delete");
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);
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
            .create("tenant-a", "idem-del", sample_req("quarterly invoice"))
            .unwrap_err();
        assert!(res_err.status_code() == 404 || res_err.status_code() == 409);
    }

    #[test]
    fn cloudevents_sse_stream_emits_valid_v1_envelopes() {
        let dir = tempdir().expect("tempdir");
        let (adapter, _, _, _) = make_adapter(dir.path(), 100.0, 10.0);

        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-sse", sample_req("quarterly invoice"))
            .expect("create");

        let events = adapter
            .service
            .build_sse_events("tenant-a", &created.id)
            .expect("sse events");
        assert_eq!(events.len(), created.transitions.len());
        assert_eq!(events.len(), 3);
        for (ev, tr) in events.iter().zip(created.transitions.iter()) {
            assert_eq!(ev.specversion, "1.0");
            assert_eq!(ev.event_type, EVENT_TYPE);
            assert_eq!(ev.source, ROUTE_ALIAS);
            assert_eq!(ev.subject, created.id);
            assert_eq!(ev.tenant_id, "tenant-a");
            assert_eq!(ev.correlation_id, "corr-f14-test");
            assert_eq!(ev.audit_checksum, tr.audit_checksum);
            assert!(!ev.degraded_fallback_used);
        }
    }
}
