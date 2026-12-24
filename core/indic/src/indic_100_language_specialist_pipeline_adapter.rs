//! Storage and lifecycle adapter for Feature `R34-F03` (`tera_rrj_core_f03_state_f03.wal`).

use crate::indic_100_language_specialist_pipeline_schema::{
    ENTITY_TABLE, IndicPipelineRequest, IndicPipelineResponse, IndicUpdateRequest,
};
use crate::indic_100_language_specialist_pipeline_service::IndicPipelineService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, KernelError, OTEL_RING_CAPACITY, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

const DEFAULT_RATE_CAPACITY: f64 = 100.0;
const DEFAULT_REFILL_PER_SEC: f64 = 20.0;

/// High-level adapter wiring `tera_rrj_core_f03_state_f03.wal`, usage ledger,
/// per-tenant resilience controls, and OTel telemetry into [`IndicPipelineService`].
pub struct IndicPipelineAdapter {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
    service: IndicPipelineService,
}

impl IndicPipelineAdapter {
    /// Opens `tera_rrj_core_f03_state_f03.wal` and its companion usage ledger inside `data_dir`.
    pub fn open(
        data_dir: impl AsRef<Path>,
        max_units_per_tenant: u64,
    ) -> Result<Self, KernelError> {
        Self::open_with_rate_limit(
            data_dir,
            max_units_per_tenant,
            DEFAULT_RATE_CAPACITY,
            DEFAULT_REFILL_PER_SEC,
        )
    }

    /// Opens the adapter with explicit per-tenant token-bucket rate limit parameters.
    pub fn open_with_rate_limit(
        data_dir: impl AsRef<Path>,
        max_units_per_tenant: u64,
        rate_capacity: f64,
        refill_per_sec: f64,
    ) -> Result<Self, KernelError> {
        let dir = data_dir.as_ref();
        let state_wal = dir.join(format!("{ENTITY_TABLE}.wal"));
        let usage_wal = dir.join(format!("{ENTITY_TABLE}_usage.wal"));

        let repo = Arc::new(WalEntityRepository::open(&state_wal)?);
        let ledger = Arc::new(WalUsageLedger::open(&usage_wal, max_units_per_tenant)?);
        let resilience = Arc::new(TenantResilienceController::new(
            rate_capacity,
            refill_per_sec,
        ));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let service = IndicPipelineService::new(
            Arc::clone(&repo),
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        );

        Ok(Self {
            repo,
            ledger,
            resilience,
            otel,
            service,
        })
    }

    #[must_use]
    pub fn service(&self) -> &IndicPipelineService {
        &self.service
    }

    #[must_use]
    pub fn repo(&self) -> &Arc<WalEntityRepository> {
        &self.repo
    }

    #[must_use]
    pub fn ledger(&self) -> &Arc<WalUsageLedger> {
        &self.ledger
    }

    #[must_use]
    pub fn resilience(&self) -> &Arc<TenantResilienceController> {
        &self.resilience
    }

    #[must_use]
    pub fn otel(&self) -> &Arc<OtelRingBuffer> {
        &self.otel
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: &IndicPipelineRequest,
    ) -> Result<IndicPipelineResponse, KernelError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<IndicPipelineResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<IndicPipelineResponse>, KernelError> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: &IndicUpdateRequest,
    ) -> Result<IndicPipelineResponse, KernelError> {
        self.service.update(tenant_id, id, req)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<IndicPipelineResponse, KernelError> {
        self.service.delete(tenant_id, id)
    }

    #[must_use]
    pub fn build_sse_events(&self, response: &IndicPipelineResponse) -> Vec<CloudEventEnvelope> {
        self.service.build_sse_events(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::indic_100_language_specialist_pipeline_schema::{
        EVENT_TYPE, IndicDeltaOp, ROUTE_SHORT,
    };
    use crate::indic_100_language_specialist_pipeline_service::{detect_scripts, reconcile_deltas};
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, verify_audit_chain};

    fn sample_request(source_text: &str, deltas: Vec<IndicDeltaOp>) -> IndicPipelineRequest {
        IndicPipelineRequest {
            schema_version: "v2".to_string(),
            document_id: "doc-indic-001".to_string(),
            source_text: source_text.to_string(),
            language_hints: vec![],
            deltas,
            dag: None,
            simulate_pool_degraded: None,
            correlation_id: Some("corr-test-001".to_string()),
        }
    }

    #[test]
    fn detects_devanagari_gurmukhi_tamil_and_global_scripts() {
        let deva = detect_scripts("नमस्ते भारत");
        assert_eq!(deva, vec!["Devanagari"]);

        let gurmukhi = detect_scripts("ਸਤ ਸ੍ਰੀ ਅਕਾਲ ਪੰਜਾਬ");
        assert_eq!(gurmukhi, vec!["Gurmukhi"]);

        let tamil = detect_scripts("வணக்கம் தமிழ்நாடு");
        assert_eq!(tamil, vec!["Tamil"]);

        let multi = detect_scripts(
            "नमस्ते ਪੰਜਾਬ வணக்கம் বাংলা ગુજરાતી ଓଡ଼ିଆ తెలుగు ಕನ್ನಡ മലയാളം مرحبا 中文 Привет Hello",
        );
        for expected in [
            "Devanagari",
            "Gurmukhi",
            "Tamil",
            "Bengali",
            "Gujarati",
            "Oriya",
            "Telugu",
            "Kannada",
            "Malayalam",
            "Arabic",
            "CJK",
            "Cyrillic",
            "Latin",
        ] {
            assert!(
                multi.iter().any(|s| s == expected),
                "expected script {expected} in {multi:?}"
            );
        }

        let dir = tempdir().expect("tempdir");
        let adapter = IndicPipelineAdapter::open(dir.path(), 10_000).expect("open adapter");
        let resp = adapter
            .create(
                "tenant-a",
                "idem-pa-1",
                &sample_request("ਸਤ ਸ੍ਰੀ ਅਕਾਲ", vec![]),
            )
            .expect("create");
        assert_eq!(resp.detected_scripts, vec!["Gurmukhi"]);
        assert_eq!(resp.primary_language, "pa");
        assert_eq!(resp.recommended_engine, "indra_ocr");
        assert!(verify_audit_chain(&resp.transitions));
    }

    #[test]
    fn reconciles_lamport_deltas_commutatively_regardless_of_order() {
        let op1 = IndicDeltaOp {
            replica_id: "replica-a".to_string(),
            lamport_ts: 5,
            segment_id: "seg-1".to_string(),
            text: "नमस्ते".to_string(),
        };
        let op2 = IndicDeltaOp {
            replica_id: "replica-b".to_string(),
            lamport_ts: 5,
            segment_id: "seg-1".to_string(),
            text: "नमस्कार".to_string(),
        };
        let op3 = IndicDeltaOp {
            replica_id: "replica-a".to_string(),
            lamport_ts: 8,
            segment_id: "seg-2".to_string(),
            text: "வணக்கம்".to_string(),
        };
        let op4 = IndicDeltaOp {
            replica_id: "replica-c".to_string(),
            lamport_ts: 3,
            segment_id: "seg-2".to_string(),
            text: "stale".to_string(),
        };

        let forward = vec![op1.clone(), op2.clone(), op3.clone(), op4.clone()];
        let reverse = vec![op4.clone(), op3.clone(), op2.clone(), op1.clone()];
        let interleaved = vec![op2, op4, op1, op3];

        let (seg_f, clk_f, hash_f) = reconcile_deltas(&forward);
        let (seg_r, clk_r, hash_r) = reconcile_deltas(&reverse);
        let (seg_i, clk_i, hash_i) = reconcile_deltas(&interleaved);

        assert_eq!(seg_f, seg_r);
        assert_eq!(seg_f, seg_i);
        assert_eq!(clk_f, 8);
        assert_eq!(clk_r, 8);
        assert_eq!(clk_i, 8);
        assert_eq!(hash_f, hash_r);
        assert_eq!(hash_f, hash_i);
        // Tie at lamport_ts=5 broken deterministically by lexicographical replica_id ("replica-b" > "replica-a")
        assert_eq!(seg_f.get("seg-1").map(String::as_str), Some("नमस्कार"));
        // Higher lamport_ts=8 beats lamport_ts=3
        assert_eq!(seg_f.get("seg-2").map(String::as_str), Some("வணக்கம்"));
    }

    #[test]
    fn enforces_optimistic_lock_409_on_stale_version() {
        let dir = tempdir().expect("tempdir");
        let adapter = IndicPipelineAdapter::open(dir.path(), 10_000).expect("open adapter");

        let created = adapter
            .create("tenant-a", "idem-opt-1", &sample_request("नमस्ते", vec![]))
            .expect("create");
        assert_eq!(created.version, 1);

        let stale_err = adapter
            .update(
                "tenant-a",
                &created.id,
                &IndicUpdateRequest {
                    expected_version: 99,
                    deltas: vec![IndicDeltaOp {
                        replica_id: "r1".to_string(),
                        lamport_ts: 2,
                        segment_id: "seg-1".to_string(),
                        text: "updated".to_string(),
                    }],
                    language_hints: vec![],
                },
            )
            .unwrap_err();
        assert_eq!(stale_err.status_code(), 409);

        let updated = adapter
            .update(
                "tenant-a",
                &created.id,
                &IndicUpdateRequest {
                    expected_version: 1,
                    deltas: vec![IndicDeltaOp {
                        replica_id: "r1".to_string(),
                        lamport_ts: 2,
                        segment_id: "seg-1".to_string(),
                        text: "सत श्री अकाल".to_string(),
                    }],
                    language_hints: vec!["hi".to_string()],
                },
            )
            .expect("valid update");
        assert_eq!(updated.version, 2);
        assert!(verify_audit_chain(&updated.transitions));

        let replay_stale = adapter
            .update(
                "tenant-a",
                &created.id,
                &IndicUpdateRequest {
                    expected_version: 1,
                    deltas: vec![IndicDeltaOp {
                        replica_id: "r2".to_string(),
                        lamport_ts: 3,
                        segment_id: "seg-1".to_string(),
                        text: "conflict".to_string(),
                    }],
                    language_hints: vec![],
                },
            )
            .unwrap_err();
        assert_eq!(replay_stale.status_code(), 409);
    }

    #[test]
    fn enforces_idempotency_replay_and_409_conflict() {
        let dir = tempdir().expect("tempdir");
        let adapter = IndicPipelineAdapter::open(dir.path(), 10_000).expect("open adapter");

        let req = sample_request("வணக்கம்", vec![]);
        let first = adapter
            .create("tenant-a", "idem-dup-1", &req)
            .expect("first create");
        assert!(!first.idempotent_replay);
        let units_after_first = adapter.ledger().tenant_total_units("tenant-a");
        assert!(units_after_first > 0);

        let replay = adapter
            .create("tenant-a", "idem-dup-1", &req)
            .expect("idempotent replay");
        assert!(replay.idempotent_replay);
        assert_eq!(replay.id, first.id);
        assert_eq!(
            adapter.ledger().tenant_total_units("tenant-a"),
            units_after_first
        );

        let different_req = sample_request("नमस्ते अलग पाठ", vec![]);
        let conflict = adapter
            .create("tenant-a", "idem-dup-1", &different_req)
            .unwrap_err();
        assert_eq!(conflict.status_code(), 409);
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_keeps_usage_ledger_immutable() {
        let dir = tempdir().expect("tempdir");
        let adapter = IndicPipelineAdapter::open(dir.path(), 10_000).expect("open adapter");

        let req = sample_request("ਸਤ ਸ੍ਰੀ ਅਕਾਲ", vec![]);
        let created = adapter
            .create("tenant-a", "idem-del-1", &req)
            .expect("create");
        let units_before_delete = adapter.ledger().tenant_total_units("tenant-a");
        assert!(units_before_delete > 0);

        let deleted = adapter
            .delete("tenant-a", &created.id)
            .expect("soft delete");
        assert_eq!(deleted.status, "deleted");
        assert_eq!(
            adapter.ledger().tenant_total_units("tenant-a"),
            units_before_delete
        );

        let get_err = adapter.get("tenant-a", &created.id).unwrap_err();
        assert_eq!(get_err.status_code(), 404);

        // Reopen WAL from disk to verify persistence of tombstone and non-resurrection
        let reopened = IndicPipelineAdapter::open(dir.path(), 10_000).expect("reopen");
        assert_eq!(
            reopened.ledger().tenant_total_units("tenant-a"),
            units_before_delete
        );
        let resurrect_err = reopened.create("tenant-a", "idem-del-1", &req).unwrap_err();
        assert!(resurrect_err.status_code() == 404 || resurrect_err.status_code() == 409);
    }

    #[test]
    fn degraded_offline_fallback_completes_under_500ms() {
        let dir = tempdir().expect("tempdir");
        let adapter = IndicPipelineAdapter::open(dir.path(), 10_000).expect("open adapter");

        let mut req = sample_request("नमस्ते भारत", vec![]);
        req.simulate_pool_degraded = Some(true);

        let resp = adapter
            .create("tenant-degraded", "idem-deg-1", &req)
            .expect("degraded create");
        assert!(resp.degraded_fallback_used);
        assert_eq!(resp.recommended_engine, "tesseract_indic_offline");
        assert_eq!(resp.status, "completed_degraded");
        assert!(
            resp.latency_ms < 500,
            "degraded fallback took {}ms (>= 500ms)",
            resp.latency_ms
        );

        // Other tenants remain completely isolated and unaffected
        let healthy = adapter
            .create(
                "tenant-healthy",
                "idem-ok-1",
                &sample_request("नमस्ते", vec![]),
            )
            .expect("healthy create");
        assert!(!healthy.degraded_fallback_used);
        assert_eq!(healthy.recommended_engine, "indra_ocr");
    }

    #[test]
    fn rejects_cyclic_dag_400_enforces_rate_limit_429_and_emits_sse_events() {
        let dir = tempdir().expect("tempdir");
        let adapter =
            IndicPipelineAdapter::open_with_rate_limit(dir.path(), 10_000, 1.0, 0.0).expect("open");

        let mut cyclic_req = sample_request("नमस्ते", vec![]);
        cyclic_req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".to_string(),
                    stage: "detect".to_string(),
                },
                DagNode {
                    id: "b".to_string(),
                    stage: "ocr".to_string(),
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
        let dag_err = adapter
            .create("tenant-rate", "idem-dag-1", &cyclic_req)
            .unwrap_err();
        assert_eq!(dag_err.status_code(), 400);

        let ok = adapter
            .create(
                "tenant-rate",
                "idem-rate-1",
                &sample_request("नमस्ते", vec![]),
            )
            .expect("first allowed");
        let events = adapter.build_sse_events(&ok);
        assert!(events.len() >= 2);
        assert!(
            events
                .iter()
                .all(|e| e.event_type == EVENT_TYPE && e.source == ROUTE_SHORT)
        );

        let rate_err = adapter
            .create(
                "tenant-rate",
                "idem-rate-2",
                &sample_request("नमस्ते", vec![]),
            )
            .unwrap_err();
        assert_eq!(rate_err.status_code(), 429);
    }
}
