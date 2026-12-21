//! Feature `R34-F39`: Standalone Desktop Application (`apps/desktop`).

pub mod offline_store;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagEdge, DagNode, DagSpec, FeatureStateRecord, KernelError,
    OtelEvent, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F39";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/desktop-app";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/standalone-desktop-application";
pub const EVENT_TYPE: &str = "com.signet.r34.standalone_desktop_application.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_desktop_sync_state_f39";

const IPC_PREFIX: &str = "invoke://local/standalone_desktop_app_pdfocr_local_offline_batc/";
const ALLOWED_KEYCHAIN_BACKENDS: &[&str] = &[
    "macos_keychain",
    "windows_credential_manager",
    "linux_libsecret",
];
const RUNTIME_MODE_OFFLINE: &str = "offline_air_gapped_local";
const RUNTIME_MODE_HYBRID: &str = "hybrid_delta_sync";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesktopSyncStateRequest {
    #[serde(default)]
    pub idempotency_key: String,
    pub device_id: String,
    pub keychain_backend: String,
    pub ipc_command: String,
    pub last_seq: u64,
    pub pending_ops_count: u32,
    pub sqlcipher_enabled: bool,
    pub tls13_pinned: bool,
    pub air_gapped_mode: bool,
    #[serde(default)]
    pub workflow_edges: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesktopSyncStateUpdateRequest {
    pub expected_version: u64,
    pub last_seq: Option<u64>,
    pub pending_ops_count: Option<u32>,
    pub air_gapped_mode: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesktopSyncStateRecord {
    pub id: String,
    pub tenant_id: String,
    pub device_id: String,
    pub keychain_backend: String,
    pub ipc_command: String,
    pub last_seq: u64,
    pub pending_ops_count: u32,
    pub sqlcipher_enabled: bool,
    pub tls13_pinned: bool,
    pub air_gapped_mode: bool,
    pub sync_digest_blake3: String,
    pub runtime_mode: String,
    pub degraded: bool,
    pub version: u64,
    pub status: String,
    pub deleted: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

fn compute_sync_digest(record: &DesktopSyncStateRecord) -> String {
    let material = format!(
        "{}:{}:{}:{}:{}:{}:{}:{}",
        record.tenant_id,
        record.device_id,
        record.keychain_backend,
        record.ipc_command,
        record.last_seq,
        record.pending_ops_count,
        record.air_gapped_mode,
        record.runtime_mode
    );
    blake3_hex(material.as_bytes())
}

fn validate_request(req: &DesktopSyncStateRequest) -> Result<(), KernelError> {
    if req.idempotency_key.trim().is_empty() {
        return Err(KernelError::Validation(
            "idempotency_key must be non-empty".into(),
        ));
    }
    if req.device_id.is_empty()
        || !req
            .device_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(KernelError::Validation(
            "device_id must be non-empty and contain only alphanumeric, '-', or '_' characters"
                .into(),
        ));
    }
    if !ALLOWED_KEYCHAIN_BACKENDS.contains(&req.keychain_backend.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported keychain_backend '{}'; must be one of {:?}",
            req.keychain_backend, ALLOWED_KEYCHAIN_BACKENDS
        )));
    }
    if !req.ipc_command.starts_with(IPC_PREFIX) {
        return Err(KernelError::Validation(format!(
            "ipc_command must start with '{IPC_PREFIX}'"
        )));
    }
    if req.ipc_command.contains("..")
        || req.ipc_command.contains(';')
        || req.ipc_command.contains('|')
        || req.ipc_command.contains("$(")
        || req.ipc_command.chars().any(char::is_whitespace)
    {
        return Err(KernelError::Validation(
            "ipc_command contains forbidden traversal, injection, or whitespace characters".into(),
        ));
    }
    if !req.sqlcipher_enabled {
        return Err(KernelError::Validation(
            "sqlcipher_enabled must be true (fail-closed policy)".into(),
        ));
    }
    if !req.tls13_pinned {
        return Err(KernelError::Validation(
            "tls13_pinned must be true (fail-closed policy)".into(),
        ));
    }
    validate_workflow_dag(&req.workflow_edges)?;
    Ok(())
}

fn validate_workflow_dag(edges: &[(String, String)]) -> Result<(), KernelError> {
    if edges.is_empty() {
        return Ok(());
    }
    let mut node_ids = BTreeSet::new();
    let mut dag_edges = Vec::with_capacity(edges.len());
    for (from, to) in edges {
        if from.trim().is_empty() || to.trim().is_empty() {
            return Err(KernelError::Validation(
                "workflow_edges node IDs must be non-empty".into(),
            ));
        }
        node_ids.insert(from.clone());
        node_ids.insert(to.clone());
        dag_edges.push(DagEdge {
            from: from.clone(),
            to: to.clone(),
        });
    }
    let nodes = node_ids
        .into_iter()
        .map(|id| DagNode {
            id,
            stage: "desktop_sync".into(),
        })
        .collect();
    let spec = DagSpec {
        nodes,
        edges: dag_edges,
    };
    compile_bounded_dag(&spec)?;
    Ok(())
}

fn resolve_runtime_mode(degraded: bool, air_gapped_mode: bool) -> &'static str {
    if degraded || air_gapped_mode {
        RUNTIME_MODE_OFFLINE
    } else {
        RUNTIME_MODE_HYBRID
    }
}

fn resolve_status(degraded: bool, air_gapped_mode: bool) -> String {
    if degraded {
        "degraded_offline".into()
    } else if air_gapped_mode {
        "offline".into()
    } else {
        "active".into()
    }
}

pub struct DesktopAppService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl DesktopAppService {
    pub fn new(
        repo: Arc<WalEntityRepository>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Self {
        Self {
            repo,
            ledger,
            resilience,
            otel,
        }
    }

    pub fn create(
        &self,
        tenant_id: &str,
        req: DesktopSyncStateRequest,
    ) -> Result<(DesktopSyncStateRecord, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = format!("f39-{}", &request_digest[..12]);

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let runtime_mode = resolve_runtime_mode(degraded, req.air_gapped_mode).to_string();
        let status = resolve_status(degraded, req.air_gapped_mode);
        let mut record_payload = DesktopSyncStateRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            device_id: req.device_id,
            keychain_backend: req.keychain_backend,
            ipc_command: req.ipc_command,
            last_seq: req.last_seq,
            pending_ops_count: req.pending_ops_count,
            sqlcipher_enabled: req.sqlcipher_enabled,
            tls13_pinned: req.tls13_pinned,
            air_gapped_mode: req.air_gapped_mode,
            sync_digest_blake3: String::new(),
            runtime_mode,
            degraded,
            version: 1,
            status: status.clone(),
            deleted: false,
            created_at_ms: ts,
            updated_at_ms: ts,
        };
        record_payload.sync_digest_blake3 = compute_sync_digest(&record_payload);

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, &req.idempotency_key);
        chain.push(
            "VALIDATED",
            &record_payload.runtime_mode,
            "desktop_sync_state_verified",
        );
        let audit_checksum = chain.head().to_string();

        let payload_json = serde_json::to_string(&record_payload)?;
        let (stored, replayed) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: req.idempotency_key,
            request_fingerprint: request_digest,
            status,
            payload_json,
            audit_checksum,
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        })?;

        if !replayed {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &stored.id, 1)?;
        }

        let latency_ms = start.elapsed().as_millis() as u64;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: stored.id.clone(),
            action: "create".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: DesktopSyncStateRecord = serde_json::from_str(&stored.payload_json)?;
        out.version = stored.version;
        out.status = stored.status;
        out.deleted = stored.deleted_at_ms.is_some();
        out.updated_at_ms = stored.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<DesktopSyncStateRecord, KernelError> {
        let stored = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("desktop sync state {id} not found")))?;
        let mut out: DesktopSyncStateRecord = serde_json::from_str(&stored.payload_json)?;
        out.version = stored.version;
        out.status = stored.status;
        out.deleted = stored.deleted_at_ms.is_some();
        out.updated_at_ms = stored.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<DesktopSyncStateRecord> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|stored| {
                let mut out: DesktopSyncStateRecord =
                    serde_json::from_str(&stored.payload_json).ok()?;
                out.version = stored.version;
                out.status = stored.status;
                out.deleted = stored.deleted_at_ms.is_some();
                out.updated_at_ms = stored.updated_at_ms;
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: DesktopSyncStateUpdateRequest,
    ) -> Result<DesktopSyncStateRecord, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(new_last_seq) = req.last_seq {
            if new_last_seq < current.last_seq {
                return Err(KernelError::Validation(format!(
                    "last_seq must be monotonic: {new_last_seq} < {}",
                    current.last_seq
                )));
            }
            current.last_seq = new_last_seq;
        }
        if let Some(pending) = req.pending_ops_count {
            current.pending_ops_count = pending;
        }
        if let Some(air_gapped) = req.air_gapped_mode {
            current.air_gapped_mode = air_gapped;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded = degraded;
        current.runtime_mode = resolve_runtime_mode(degraded, current.air_gapped_mode).to_string();
        current.status = resolve_status(degraded, current.air_gapped_mode);
        current.sync_digest_blake3 = compute_sync_digest(&current);
        current.updated_at_ms = ts;

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("UPDATED", &current.runtime_mode, "sync_state_updated");
        let audit_checksum = chain.head().to_string();

        let payload_json = serde_json::to_string(&current)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            current.status.clone(),
            payload_json,
            audit_checksum,
        )?;

        let latency_ms = start.elapsed().as_millis() as u64;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: id.to_string(),
            action: "update".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        current.version = updated.version;
        current.deleted = updated.deleted_at_ms.is_some();
        current.updated_at_ms = updated.updated_at_ms;
        Ok(current)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        let ts = now_ms();
        let rec = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: id.to_string(),
            action: "delete".to_string(),
            latency_ms: 0,
            degraded: self.resilience.is_tenant_degraded(tenant_id),
            timestamp_ms: ts,
        });
        Ok(rec)
    }

    #[must_use]
    pub fn emit_event(
        &self,
        tenant_id: &str,
        record: &DesktopSyncStateRecord,
    ) -> CloudEventEnvelope {
        CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &record.id,
            tenant_id,
            &record.id,
            &record.sync_digest_blake3,
            record.degraded,
            serde_json::json!({
                "device_id": record.device_id,
                "keychain_backend": record.keychain_backend,
                "last_seq": record.last_seq,
                "pending_ops_count": record.pending_ops_count,
                "runtime_mode": record.runtime_mode,
                "sync_digest_blake3": record.sync_digest_blake3,
                "version": record.version,
                "status": record.status,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn setup_service(
        rate_capacity: f64,
    ) -> (
        TempDir,
        DesktopAppService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = TempDir::new().unwrap();
        let repo = Arc::new(
            WalEntityRepository::open(dir.path().join(format!("{ENTITY_TABLE}.wal"))).unwrap(),
        );
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(128));
        let service =
            DesktopAppService::new(repo, ledger.clone(), resilience.clone(), otel.clone());
        (dir, service, ledger, resilience, otel)
    }

    fn sample_req() -> DesktopSyncStateRequest {
        DesktopSyncStateRequest {
            idempotency_key: "idem-f39-1".into(),
            device_id: "macbook-pro_01".into(),
            keychain_backend: "macos_keychain".into(),
            ipc_command: format!("{IPC_PREFIX}ocr_batch"),
            last_seq: 10,
            pending_ops_count: 3,
            sqlcipher_enabled: true,
            tls13_pinned: true,
            air_gapped_mode: false,
            workflow_edges: vec![
                ("capture".into(), "encrypt".into()),
                ("encrypt".into(), "sync".into()),
            ],
        }
    }

    #[test]
    fn create_get_list_and_emit_event_valid() {
        let (_dir, service, ledger, _res, _otel) = setup_service(10.0);
        let (record, replayed) = service.create("tenant-a", sample_req()).unwrap();
        assert!(!replayed);
        assert_eq!(record.runtime_mode, RUNTIME_MODE_HYBRID);
        assert_eq!(record.sync_digest_blake3.len(), 64);
        assert_eq!(record.version, 1);
        assert!(!record.deleted);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let loaded = service.get("tenant-a", &record.id).unwrap();
        assert_eq!(loaded, record);
        assert_eq!(service.list("tenant-a").len(), 1);

        let event = service.emit_event("tenant-a", &record);
        assert_eq!(event.event_type, EVENT_TYPE);
    }

    #[test]
    fn rejects_unknown_or_plaintext_keychain_backend() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        let mut req = sample_req();
        req.keychain_backend = "plaintext_file".into();
        let err = service.create("tenant-a", req).unwrap_err();
        assert!(matches!(err, KernelError::Validation(_)));

        for backend in ALLOWED_KEYCHAIN_BACKENDS {
            let mut ok_req = sample_req();
            ok_req.idempotency_key = format!("idem-kc-{backend}");
            ok_req.keychain_backend = (*backend).to_string();
            assert!(service.create("tenant-a", ok_req).is_ok());
        }
    }

    #[test]
    fn rejects_bad_ipc_prefix_and_injection() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        let bad_cmds = [
            "invoke://remote/other/cmd",
            "invoke://local/standalone_desktop_app_pdfocr_local_offline_batc/../etc/passwd",
            "invoke://local/standalone_desktop_app_pdfocr_local_offline_batc/run;id",
            "invoke://local/standalone_desktop_app_pdfocr_local_offline_batc/run|sh",
            "invoke://local/standalone_desktop_app_pdfocr_local_offline_batc/$(whoami)",
            "invoke://local/standalone_desktop_app_pdfocr_local_offline_batc/run now",
        ];
        for (idx, cmd) in bad_cmds.iter().enumerate() {
            let mut req = sample_req();
            req.idempotency_key = format!("idem-ipc-{idx}");
            req.ipc_command = (*cmd).to_string();
            assert!(
                matches!(
                    service.create("tenant-a", req).unwrap_err(),
                    KernelError::Validation(_)
                ),
                "expected validation error for ipc_command: {cmd}"
            );
        }
    }

    #[test]
    fn fail_closed_requires_sqlcipher_and_tls13_pinning() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        let mut no_sqlcipher = sample_req();
        no_sqlcipher.sqlcipher_enabled = false;
        assert!(matches!(
            service.create("tenant-a", no_sqlcipher).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut no_tls = sample_req();
        no_tls.idempotency_key = "idem-no-tls".into();
        no_tls.tls13_pinned = false;
        assert!(matches!(
            service.create("tenant-a", no_tls).unwrap_err(),
            KernelError::Validation(_)
        ));
    }

    #[test]
    fn rejects_invalid_device_id() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        for bad_id in ["", "dev id", "dev/01", "dev;drop"] {
            let mut req = sample_req();
            req.idempotency_key = format!("idem-dev-{bad_id}");
            req.device_id = bad_id.to_string();
            assert!(matches!(
                service.create("tenant-a", req).unwrap_err(),
                KernelError::Validation(_)
            ));
        }
    }

    #[test]
    fn rejects_cyclic_workflow_dag() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        let mut req = sample_req();
        req.workflow_edges = vec![
            ("stage_a".into(), "stage_b".into()),
            ("stage_b".into(), "stage_a".into()),
        ];
        assert!(matches!(
            service.create("tenant-a", req).unwrap_err(),
            KernelError::Validation(_)
        ));
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, service, ledger, _res, _otel) = setup_service(10.0);
        let (created, replayed1) = service.create("tenant-a", sample_req()).unwrap();
        assert!(!replayed1);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let (again, replayed2) = service.create("tenant-a", sample_req()).unwrap();
        assert!(replayed2);
        assert_eq!(again.id, created.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let mut modified = sample_req();
        modified.last_seq = 99;
        let err = service.create("tenant-a", modified).unwrap_err();
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn optimistic_lock_and_monotonic_last_seq_regression() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        let (created, _) = service.create("tenant-a", sample_req()).unwrap();

        let regression = service
            .update(
                "tenant-a",
                &created.id,
                DesktopSyncStateUpdateRequest {
                    expected_version: 1,
                    last_seq: Some(5),
                    pending_ops_count: None,
                    air_gapped_mode: None,
                },
            )
            .unwrap_err();
        assert!(matches!(regression, KernelError::Validation(_)));

        let version_conflict = service
            .update(
                "tenant-a",
                &created.id,
                DesktopSyncStateUpdateRequest {
                    expected_version: 99,
                    last_seq: Some(15),
                    pending_ops_count: Some(1),
                    air_gapped_mode: None,
                },
            )
            .unwrap_err();
        assert!(matches!(
            version_conflict,
            KernelError::VersionConflict { .. }
        ));

        let updated = service
            .update(
                "tenant-a",
                &created.id,
                DesktopSyncStateUpdateRequest {
                    expected_version: 1,
                    last_seq: Some(15),
                    pending_ops_count: Some(0),
                    air_gapped_mode: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.last_seq, 15);
        assert_eq!(updated.pending_ops_count, 0);
        assert_ne!(updated.sync_digest_blake3, created.sync_digest_blake3);
    }

    #[test]
    fn degraded_and_air_gapped_modes_and_rate_limit() {
        let (_dir, service, _ledger, res, _otel) = setup_service(2.0);
        let mut air_req = sample_req();
        air_req.idempotency_key = "idem-air".into();
        air_req.air_gapped_mode = true;
        let (air_rec, _) = service.create("tenant-a", air_req).unwrap();
        assert_eq!(air_rec.runtime_mode, RUNTIME_MODE_OFFLINE);
        assert!(!air_rec.degraded);

        res.set_tenant_degraded("tenant-a", true);
        let mut deg_req = sample_req();
        deg_req.idempotency_key = "idem-deg".into();
        let (deg_rec, _) = service.create("tenant-a", deg_req).unwrap();
        assert!(deg_rec.degraded);
        assert_eq!(deg_rec.runtime_mode, RUNTIME_MODE_OFFLINE);

        let mut rl_req = sample_req();
        rl_req.idempotency_key = "idem-rl".into();
        let err = service.create("tenant-a", rl_req).unwrap_err();
        assert!(matches!(err, KernelError::RateLimited(_)));
    }

    #[test]
    fn soft_delete_does_not_resurrect_and_tenant_isolation() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        let (created, _) = service.create("tenant-a", sample_req()).unwrap();
        assert!(service.get("tenant-b", &created.id).is_err());

        service.delete("tenant-a", &created.id).unwrap();
        assert!(service.get("tenant-a", &created.id).is_err());
        assert!(service.list("tenant-a").is_empty());
    }
}
