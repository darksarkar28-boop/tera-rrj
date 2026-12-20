//! Persistent adapter and unit tests for R34-F08 Browser WASM+WebGPU Zero-Upload OCR.

use crate::browser_wasm_webgpu_zero_upload_ocr_schema::ENTITY_TABLE;
use crate::browser_wasm_webgpu_zero_upload_ocr_service::BrowserOcrService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    KernelError, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct BrowserOcrAdapter {
    pub service: BrowserOcrService,
}

impl BrowserOcrAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let wal_path = data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal"));
        let repo = Arc::new(WalEntityRepository::open(wal_path)?);
        Ok(Self {
            service: BrowserOcrService::new(repo, ledger, resilience, otel),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::browser_wasm_webgpu_zero_upload_ocr_schema::{
        BrowserOcrSessionRequest, BrowserOcrUpdateRequest, CapabilityGrant, EVENT_TYPE,
        MAX_RAM_QUOTA_MB, ROUTE_ALIAS,
    };
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, OTEL_RING_CAPACITY, verify_audit_chain};

    const VALID_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn sample_req(label: &str) -> BrowserOcrSessionRequest {
        BrowserOcrSessionRequest {
            id: None,
            session_label: label.into(),
            backend: "webgpu".into(),
            ram_quota_mb: 512,
            cpu_budget_ms: 4_000,
            capabilities: vec![
                "ocr_read".into(),
                "webgpu_compute".into(),
                "local_cache_only".into(),
            ],
            wasm_module_sha256: VALID_SHA256.into(),
            zero_upload_enforced: true,
            dag: None,
            correlation_id: Some("corr-browser-test-1".into()),
        }
    }

    fn setup_adapter(
        rate_capacity: f64,
    ) -> (
        tempfile::TempDir,
        BrowserOcrAdapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = tempdir().expect("tempdir");
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage.wal"), 100).expect("ledger"));
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter = BrowserOcrAdapter::open(
            dir.path(),
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        )
        .expect("open adapter");
        (dir, adapter, ledger, resilience, otel)
    }

    #[test]
    fn creates_valid_zero_upload_webgpu_session_and_records_audit_and_otel() {
        let (_dir, adapter, ledger, _resilience, otel) = setup_adapter(100.0);

        let (created, is_replay) = adapter
            .service
            .create("tenant-a", "idem-valid-1", sample_req("invoice-scanner"))
            .expect("create session");

        assert!(!is_replay);
        assert_eq!(created.tenant_id, "tenant-a");
        assert_eq!(created.version, 1);
        assert_eq!(created.status, "ready");
        assert_eq!(created.backend, "webgpu");
        assert!(created.zero_upload_enforced);
        assert!(!created.degraded_fallback);
        assert_eq!(created.ram_quota_mb, 512);
        assert_eq!(created.cpu_budget_ms, 4_000);
        assert_eq!(created.wasm_module_sha256, VALID_SHA256);
        assert!(created.capabilities.contains(&CapabilityGrant::OcrRead));
        assert!(
            created
                .capabilities
                .contains(&CapabilityGrant::WebgpuCompute)
        );
        assert!(verify_audit_chain(&created.transitions));
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);
        assert_eq!(otel.len(), 1);

        let fetched = adapter
            .service
            .get("tenant-a", &created.id)
            .expect("get session");
        assert_eq!(fetched.id, created.id);
        assert_eq!(adapter.service.list("tenant-a").len(), 1);
        assert!(adapter.service.list("tenant-b").is_empty());
    }

    #[test]
    fn rejects_zero_upload_enforced_false() {
        let (_dir, adapter, _ledger, _resilience, _otel) = setup_adapter(100.0);
        let mut req = sample_req("unsafe-upload");
        req.zero_upload_enforced = false;

        let err = adapter
            .service
            .create("tenant-a", "idem-zero-upload-fail", req)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn rejects_privileged_and_unknown_capabilities() {
        let (_dir, adapter, _ledger, _resilience, _otel) = setup_adapter(100.0);

        let mut net_req = sample_req("net-egress-attempt");
        net_req.capabilities.push("net_egress".into());
        let net_err = adapter
            .service
            .create("tenant-a", "idem-net-egress", net_req)
            .unwrap_err();
        assert_eq!(net_err.status_code(), 400);

        let mut fs_req = sample_req("fs-write-attempt");
        fs_req.capabilities.push("fs_write".into());
        let fs_err = adapter
            .service
            .create("tenant-a", "idem-fs-write", fs_req)
            .unwrap_err();
        assert_eq!(fs_err.status_code(), 400);
    }

    #[test]
    fn rejects_invalid_module_sha256_and_quota_overflow() {
        let (_dir, adapter, _ledger, _resilience, _otel) = setup_adapter(100.0);

        let mut bad_sha_len = sample_req("bad-sha-len");
        bad_sha_len.wasm_module_sha256 = "deadbeef".into();
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-sha-len", bad_sha_len)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_sha_hex = sample_req("bad-sha-hex");
        bad_sha_hex.wasm_module_sha256 = "z".repeat(64);
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-sha-hex", bad_sha_hex)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut ram_overflow = sample_req("ram-overflow");
        ram_overflow.ram_quota_mb = MAX_RAM_QUOTA_MB + 1;
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-ram-overflow", ram_overflow)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut cpu_overflow = sample_req("cpu-overflow");
        cpu_overflow.cpu_budget_ms = 30_001;
        assert_eq!(
            adapter
                .service
                .create("tenant-a", "idem-cpu-overflow", cpu_overflow)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn enforces_idempotency_replay_and_409_conflict() {
        let (_dir, adapter, ledger, _resilience, _otel) = setup_adapter(100.0);

        let (created, first_replay) = adapter
            .service
            .create("tenant-a", "idem-dup-1", sample_req("receipt-batch"))
            .expect("first create");
        assert!(!first_replay);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let (replayed, second_replay) = adapter
            .service
            .create("tenant-a", "idem-dup-1", sample_req("receipt-batch"))
            .expect("idempotent replay");
        assert!(second_replay);
        assert_eq!(replayed.id, created.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let conflict = adapter
            .service
            .create("tenant-a", "idem-dup-1", sample_req("different-batch"))
            .unwrap_err();
        assert_eq!(conflict.status_code(), 409);
    }

    #[test]
    fn enforces_optimistic_locking_409_and_valid_version_increment() {
        let (_dir, adapter, _ledger, _resilience, _otel) = setup_adapter(100.0);

        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-opt-1", sample_req("passport-scan"))
            .expect("create");
        assert_eq!(created.version, 1);

        let stale = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                BrowserOcrUpdateRequest {
                    expected_version: 9,
                    ram_quota_mb: Some(1024),
                    cpu_budget_ms: None,
                    status_note: Some("stale write".into()),
                },
            )
            .unwrap_err();
        assert_eq!(stale.status_code(), 409);

        let updated = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                BrowserOcrUpdateRequest {
                    expected_version: 1,
                    ram_quota_mb: Some(1024),
                    cpu_budget_ms: Some(8_000),
                    status_note: Some("increased budget for multi-page pdf".into()),
                },
            )
            .expect("valid update");
        assert_eq!(updated.version, 2);
        assert_eq!(updated.ram_quota_mb, 1024);
        assert_eq!(updated.cpu_budget_ms, 8_000);
        assert!(verify_audit_chain(&updated.transitions));
    }

    #[test]
    fn rejects_cyclic_dag_with_400() {
        let (_dir, adapter, _ledger, _resilience, _otel) = setup_adapter(100.0);

        let mut req = sample_req("cyclic-pipeline");
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "stage_a".into(),
                    stage: "preprocess".into(),
                },
                DagNode {
                    id: "stage_b".into(),
                    stage: "infer".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "stage_a".into(),
                    to: "stage_b".into(),
                },
                DagEdge {
                    from: "stage_b".into(),
                    to: "stage_a".into(),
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
    fn degrades_deterministically_to_wasm_scalar_and_enforces_rate_limit_429() {
        let (_dir, adapter, _ledger, resilience, _otel) = setup_adapter(2.0);
        resilience.set_tenant_degraded("tenant-a", true);

        let (degraded, _) = adapter
            .service
            .create("tenant-a", "idem-deg-1", sample_req("webgpu-fallback"))
            .expect("degraded create");
        assert!(degraded.degraded_fallback);
        assert_eq!(degraded.backend, "wasm-scalar");
        assert_eq!(degraded.status, "degraded_ready");

        // Second request consumes remaining token in tenant-a bucket
        adapter
            .service
            .create("tenant-a", "idem-deg-2", sample_req("webgpu-fallback-2"))
            .expect("second create");

        // Third request exceeds rate limit -> 429
        let limited = adapter
            .service
            .create("tenant-a", "idem-deg-3", sample_req("webgpu-fallback-3"))
            .unwrap_err();
        assert_eq!(limited.status_code(), 429);

        // Tenant isolation: tenant-b is neither degraded nor rate-limited
        let (other, _) = adapter
            .service
            .create("tenant-b", "idem-other-1", sample_req("tenant-b-webgpu"))
            .expect("tenant-b unaffected");
        assert!(!other.degraded_fallback);
        assert_eq!(other.backend, "webgpu");
    }

    #[test]
    fn soft_delete_prevents_resurrection_keeps_ledger_immutable_and_emits_cloudevents_sse() {
        let (_dir, adapter, ledger, _resilience, _otel) = setup_adapter(100.0);

        let mut req = sample_req("ephemeral-doc");
        req.id = Some("f08-fixed-session-1".into());
        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-del-1", req.clone())
            .expect("create");
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let events = adapter
            .service
            .build_sse_events("tenant-a", &created.id)
            .expect("build sse");
        assert_eq!(events.len(), created.transitions.len());
        assert!(events.iter().all(|e| e.specversion == "1.0"
            && e.event_type == EVENT_TYPE
            && e.source == ROUTE_ALIAS
            && e.tenant_id == "tenant-a"));

        adapter
            .service
            .delete("tenant-a", &created.id)
            .expect("soft delete");

        // Usage ledger remains immutable after delete
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);
        assert_eq!(
            adapter
                .service
                .get("tenant-a", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );

        // Attempting to resurrect the same id fails with 404 or 409
        let res_same_idem = adapter
            .service
            .create("tenant-a", "idem-del-1", req.clone())
            .unwrap_err();
        assert!(res_same_idem.status_code() == 404 || res_same_idem.status_code() == 409);

        let res_new_idem = adapter
            .service
            .create("tenant-a", "idem-del-2", req)
            .unwrap_err();
        assert_eq!(res_new_idem.status_code(), 409);
    }
}
