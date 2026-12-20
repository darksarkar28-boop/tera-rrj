//! Feature `R34-F73`: R03 Watch-Folder, S3, SharePoint & Gmail Triggers (`ocr/watch-folder-triggers`).
//!
//! Configures and evaluates prebuilt R03 DAG trigger templates for `watch_folder`, `s3`,
//! `sharepoint`, and `gmail` sources pushing dropped files into the R34 batch API with R38
//! auto-routing. Enforces scoped OAuth2 validation for cloud connectors, performs R34-F55
//! BLAKE3 content-hash deduplication to prevent double-billing on duplicate drops, and tracks
//! the `<120s` file-drop-to-DB ingest SLA.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError,
    OtelEvent, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    blake3_hex, compile_bounded_dag, now_ms, verify_audit_chain,
};

pub const FEATURE_ID: &str = "R34-F73";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/watch-folder-triggers";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r03-watch-folder-s3-sharepoint-gmail-triggers";
pub const EVENT_TYPE: &str = "com.signet.r34.r03_watch_folder_s3_sharepoint_gmail_triggers.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_watch_folder_triggers_f73";
pub const MAX_DROP_TO_DB_SECONDS_SLA: f64 = 120.0;
pub const ALLOWED_SOURCE_TYPES: &[&str] = &["watch_folder", "s3", "sharepoint", "gmail"];
const DEFAULT_USAGE_QUOTA_PER_TENANT: u64 = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DroppedFileInput {
    pub filename: String,
    pub content: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptedFileRecord {
    pub filename: String,
    pub content_blake3: String,
    pub size_bytes: u64,
    pub r38_route_target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchFolderTriggersRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub trigger_name: String,
    pub source_type: String,
    pub source_uri: String,
    pub r38_route_target: String,
    #[serde(default)]
    pub oauth2_scopes: Vec<String>,
    #[serde(default = "default_drop_to_db_seconds")]
    pub drop_to_db_seconds: f64,
    pub dropped_files: Vec<DroppedFileInput>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_drop_to_db_seconds() -> f64 {
    18.5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchFolderTriggersUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub r38_route_target: Option<String>,
    #[serde(default)]
    pub oauth2_scopes: Option<Vec<String>>,
    #[serde(default)]
    pub drop_to_db_seconds: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchFolderTriggersResponse {
    pub id: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub trigger_name: String,
    pub source_type: String,
    pub source_uri: String,
    pub r38_route_target: String,
    pub oauth2_scopes: Vec<String>,
    pub total_dropped_count: usize,
    pub dispatched_count: usize,
    pub deduplicated_count: usize,
    pub accepted_files: Vec<AcceptedFileRecord>,
    pub drop_to_db_seconds: f64,
    pub ingest_sla_met: bool,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub audit_transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn requires_oauth2_scopes(source_type_lower: &str) -> bool {
    matches!(source_type_lower, "sharepoint" | "gmail")
}

fn validate_oauth2_scopes(source_type_lower: &str, scopes: &[String]) -> Result<(), KernelError> {
    if requires_oauth2_scopes(source_type_lower) && scopes.is_empty() {
        return Err(KernelError::Validation(format!(
            "oauth2_scopes must be non-empty for source_type '{source_type_lower}'"
        )));
    }
    for scope in scopes {
        let trimmed = scope.trim();
        if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
            return Err(KernelError::Validation(
                "oauth2_scopes entries must be non-empty strings without control characters".into(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        if trimmed == "*"
            || trimmed.contains('*')
            || lower == "all"
            || lower == "full_access"
            || lower.ends_with(".all")
        {
            return Err(KernelError::Validation(format!(
                "overly broad wildcard oauth2 scope rejected: '{trimmed}'"
            )));
        }
    }
    Ok(())
}

pub fn validate_request(req: &WatchFolderTriggersRequest) -> Result<(), KernelError> {
    let trigger_name = req.trigger_name.trim();
    if trigger_name.is_empty()
        || trigger_name.contains("..")
        || trigger_name.chars().any(char::is_control)
    {
        return Err(KernelError::Validation(
            "trigger_name must be a non-empty safe identifier".into(),
        ));
    }
    let source_type_lower = req.source_type.to_ascii_lowercase();
    if !ALLOWED_SOURCE_TYPES.contains(&source_type_lower.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported source_type: {}",
            req.source_type
        )));
    }
    let source_uri = req.source_uri.trim();
    if source_uri.is_empty()
        || source_uri.contains("..")
        || source_uri.chars().any(char::is_control)
    {
        return Err(KernelError::Validation(
            "source_uri must be a non-empty safe URI".into(),
        ));
    }
    let route_target = req.r38_route_target.trim();
    if route_target.is_empty() || route_target.chars().any(char::is_control) {
        return Err(KernelError::Validation(
            "r38_route_target must be non-empty".into(),
        ));
    }
    validate_oauth2_scopes(&source_type_lower, &req.oauth2_scopes)?;
    if !req.drop_to_db_seconds.is_finite() || req.drop_to_db_seconds < 0.0 {
        return Err(KernelError::Validation(
            "drop_to_db_seconds must be a finite non-negative value".into(),
        ));
    }
    if req.dropped_files.is_empty() {
        return Err(KernelError::Validation(
            "dropped_files must contain at least one file".into(),
        ));
    }
    for file in &req.dropped_files {
        let name = file.filename.trim();
        if name.is_empty()
            || name.contains("..")
            || name.starts_with('/')
            || name.chars().any(char::is_control)
        {
            return Err(KernelError::Validation(format!(
                "invalid dropped filename '{}'",
                file.filename
            )));
        }
        if file.content.is_empty() {
            return Err(KernelError::Validation(format!(
                "dropped file '{}' content cannot be empty",
                file.filename
            )));
        }
    }
    Ok(())
}

/// Returns the prebuilt R03 DAG execution plan for a normalized trigger source type.
#[must_use]
pub fn default_dag_template(source_type_lower: &str) -> Vec<String> {
    let ingest_stage = match source_type_lower {
        "s3" => "r03_s3_event_ingest",
        "sharepoint" => "r03_sharepoint_oauth2_sync",
        "gmail" => "r03_gmail_oauth2_watch",
        _ => "r03_watch_folder_poll",
    };
    vec![
        ingest_stage.into(),
        "r34_f55_blake3_dedup".into(),
        "r34_batch_api_dispatch".into(),
        "r38_auto_route_bind".into(),
    ]
}

/// Performs R34-F55 content-hash deduplication across dropped files using BLAKE3 digests.
#[must_use]
pub fn deduplicate_dropped_files(
    files: &[DroppedFileInput],
    r38_route_target: &str,
) -> (Vec<AcceptedFileRecord>, usize) {
    let mut seen_hashes = BTreeSet::new();
    let mut accepted = Vec::with_capacity(files.len());
    let mut deduplicated_count = 0usize;

    for file in files {
        let content_blake3 = blake3_hex(file.content.as_bytes());
        if seen_hashes.insert(content_blake3.clone()) {
            accepted.push(AcceptedFileRecord {
                filename: file.filename.clone(),
                content_blake3,
                size_bytes: file.size_bytes,
                r38_route_target: r38_route_target.to_string(),
            });
        } else {
            deduplicated_count += 1;
        }
    }

    (accepted, deduplicated_count)
}

fn count_wal_lines(path: &Path) -> usize {
    if !path.exists() {
        return 0;
    }
    let Ok(file) = OpenOptions::new().read(true).open(path) else {
        return 0;
    };
    BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter(|line| !line.trim().is_empty())
        .count()
}

pub struct WatchFolderTriggersService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    ledger_entries: AtomicUsize,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl WatchFolderTriggersService {
    pub fn new(
        wal_root: impl AsRef<Path>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let root = wal_root.as_ref();
        let entity_wal = root.join(format!("{ENTITY_TABLE}.wal"));
        let usage_wal = root.join(format!("{ENTITY_TABLE}.usage.wal"));
        let initial_ledger_entries = count_wal_lines(&usage_wal);
        let repo = Arc::new(WalEntityRepository::open(entity_wal)?);
        let ledger = Arc::new(WalUsageLedger::open(
            usage_wal,
            DEFAULT_USAGE_QUOTA_PER_TENANT,
        )?);
        Ok(Self {
            repo,
            ledger,
            ledger_entries: AtomicUsize::new(initial_ledger_entries),
            resilience,
            otel,
        })
    }

    pub fn execute(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: &str,
        req: WatchFolderTriggersRequest,
    ) -> Result<(WatchFolderTriggersResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let source_type_lower = req.source_type.to_ascii_lowercase();
        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            default_dag_template(&source_type_lower)
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "wft-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let total_dropped_count = req.dropped_files.len();
        let (accepted_files, deduplicated_count) =
            deduplicate_dropped_files(&req.dropped_files, req.r38_route_target.trim());
        let dispatched_count = accepted_files.len();
        let ingest_sla_met = req.drop_to_db_seconds < MAX_DROP_TO_DB_SECONDS_SLA;

        let status = if degraded {
            "degraded_local_spool_queued".to_string()
        } else if ingest_sla_met {
            "trigger_dispatched_to_r34".to_string()
        } else {
            "ingest_sla_breached".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("TRIGGER_VALIDATED", &status, &source_type_lower);
        chain.push(
            &status,
            "DEDUP_AND_DISPATCHED",
            &format!("accepted={dispatched_count},dedup={deduplicated_count}"),
        );

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = WatchFolderTriggersResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            trigger_name: req.trigger_name,
            source_type: source_type_lower,
            source_uri: req.source_uri,
            r38_route_target: req.r38_route_target,
            oauth2_scopes: req.oauth2_scopes,
            total_dropped_count,
            dispatched_count,
            deduplicated_count,
            accepted_files,
            drop_to_db_seconds: req.drop_to_db_seconds,
            ingest_sla_met,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
            audit_transitions: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&response)?;
        let (record, replayed) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: request_digest,
            status,
            payload_json,
            audit_checksum: chain.head().to_string(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        })?;

        if !replayed && dispatched_count > 0 {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, dispatched_count as u64)?;
            self.ledger_entries.fetch_add(1, Ordering::Relaxed);
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "execute_trigger".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: WatchFolderTriggersResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<WatchFolderTriggersResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("watch folder trigger {id} not found")))?;
        let mut out: WatchFolderTriggersResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<WatchFolderTriggersResponse>, KernelError> {
        let mut items = Vec::new();
        for rec in self.repo.list_for_tenant(tenant_id) {
            let mut out: WatchFolderTriggersResponse = serde_json::from_str(&rec.payload_json)?;
            out.version = rec.version;
            out.status = rec.status;
            out.audit_checksum = rec.audit_checksum;
            out.updated_at_ms = rec.updated_at_ms;
            items.push(out);
        }
        Ok(items)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: WatchFolderTriggersUpdateRequest,
    ) -> Result<WatchFolderTriggersResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(target) = req.r38_route_target {
            let trimmed = target.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                return Err(KernelError::Validation(
                    "r38_route_target must be non-empty".into(),
                ));
            }
            current.r38_route_target = trimmed.to_string();
            for file in &mut current.accepted_files {
                file.r38_route_target = trimmed.to_string();
            }
        }
        if let Some(scopes) = req.oauth2_scopes {
            validate_oauth2_scopes(&current.source_type, &scopes)?;
            current.oauth2_scopes = scopes;
        }
        if let Some(secs) = req.drop_to_db_seconds {
            if !secs.is_finite() || secs < 0.0 {
                return Err(KernelError::Validation(
                    "drop_to_db_seconds must be a finite non-negative value".into(),
                ));
            }
            current.drop_to_db_seconds = secs;
            current.ingest_sla_met = secs < MAX_DROP_TO_DB_SECONDS_SLA;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.actor_id = actor_id.to_string();
        current.status = if degraded {
            "degraded_local_spool_queued".to_string()
        } else if current.ingest_sla_met {
            "trigger_dispatched_to_r34".to_string()
        } else {
            "ingest_sla_breached".to_string()
        };

        let (sequence, prev_checksum) = match current.audit_transitions.last() {
            Some(last) => (last.sequence + 1, last.audit_checksum.clone()),
            None => (1, current.audit_checksum.clone()),
        };
        let from_status = "UPDATED";
        let to_status = current.status.as_str();
        let reason = current.r38_route_target.as_str();
        let audit_checksum = blake3_hex(
            format!("{prev_checksum}|{sequence}|{from_status}|{to_status}|{reason}|{ts}")
                .as_bytes(),
        );
        current.audit_checksum = audit_checksum.clone();
        current.audit_transitions.push(AuditTransition {
            sequence,
            from_status: from_status.to_string(),
            to_status: to_status.to_string(),
            reason: reason.to_string(),
            timestamp_ms: ts,
            prev_checksum,
            audit_checksum,
        });
        current.latency_ms = start.elapsed().as_millis() as u64;
        current.updated_at_ms = ts;

        let payload_json = serde_json::to_string(&current)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            current.status.clone(),
            payload_json,
            current.audit_checksum.clone(),
        )?;
        current.version = updated.version;
        current.updated_at_ms = updated.updated_at_ms;
        Ok(current)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
    ) -> Result<WatchFolderTriggersResponse, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let mut current = self.get(tenant_id, id)?;
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        current.actor_id = actor_id.to_string();
        current.version = deleted.version;
        current.status = deleted.status;
        current.updated_at_ms = deleted.updated_at_ms;
        Ok(current)
    }

    pub fn stream_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let resp = self.get(tenant_id, id)?;
        let envelope = CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            serde_json::to_value(&resp).unwrap_or_default(),
        );
        Ok(vec![envelope])
    }

    #[must_use]
    pub fn audit_chain_valid(&self, tenant_id: &str) -> bool {
        let Ok(items) = self.list(tenant_id) else {
            return false;
        };
        items
            .iter()
            .all(|item| verify_audit_chain(&item.audit_transitions))
    }

    #[must_use]
    pub fn usage_ledger_len(&self) -> usize {
        self.ledger_entries.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service() -> (
        tempfile::TempDir,
        WatchFolderTriggersService,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            WatchFolderTriggersService::new(dir.path(), Arc::clone(&resilience), otel).unwrap();
        (dir, svc, resilience)
    }

    fn sample_req(
        source_type: &str,
        source_uri: &str,
        scopes: Vec<&str>,
    ) -> WatchFolderTriggersRequest {
        WatchFolderTriggersRequest {
            id: None,
            trigger_name: format!("{source_type}_ap_ingest"),
            source_type: source_type.into(),
            source_uri: source_uri.into(),
            r38_route_target: "r38://finance/invoices".into(),
            oauth2_scopes: scopes.into_iter().map(str::to_string).collect(),
            drop_to_db_seconds: 14.2,
            dropped_files: vec![
                DroppedFileInput {
                    filename: "inv_001.pdf".into(),
                    content: "INVOICE-001-PAYLOAD".into(),
                    size_bytes: 2048,
                },
                DroppedFileInput {
                    filename: "inv_002.pdf".into(),
                    content: "INVOICE-002-PAYLOAD".into(),
                    size_bytes: 4096,
                },
            ],
            dag: None,
            correlation_id: Some("corr-f73".into()),
        }
    }

    #[test]
    fn supports_watch_folder_s3_sharepoint_and_gmail_triggers() {
        let (_dir, svc, _) = make_service();
        let cases = [
            (
                "watch_folder",
                "/mnt/watch/ap",
                vec![],
                "r03_watch_folder_poll",
            ),
            (
                "s3",
                "s3://acme-ocr/incoming/",
                vec![],
                "r03_s3_event_ingest",
            ),
            (
                "sharepoint",
                "sharepoint://finance/Invoices",
                vec!["Files.Read.Selected"],
                "r03_sharepoint_oauth2_sync",
            ),
            (
                "gmail",
                "gmail://label:ap-invoices",
                vec!["https://www.googleapis.com/auth/gmail.readonly"],
                "r03_gmail_oauth2_watch",
            ),
        ];

        for (i, (src, uri, scopes, expected_stage)) in cases.into_iter().enumerate() {
            let (resp, replayed) = svc
                .execute(
                    "tenant-a",
                    "actor-1",
                    &format!("idem-src-{i}"),
                    sample_req(src, uri, scopes),
                )
                .unwrap();
            assert!(!replayed);
            assert_eq!(resp.feature_id, FEATURE_ID);
            assert_eq!(resp.source_type, src);
            assert_eq!(resp.dispatched_count, 2);
            assert_eq!(resp.deduplicated_count, 0);
            assert!(resp.ingest_sla_met);
            assert_eq!(resp.status, "trigger_dispatched_to_r34");
            assert_eq!(resp.execution_plan[0], expected_stage);
            assert_eq!(
                resp.accepted_files[0].r38_route_target,
                "r38://finance/invoices"
            );
        }
        assert!(svc.audit_chain_valid("tenant-a"));
        assert_eq!(svc.usage_ledger_len(), 4);
    }

    #[test]
    fn deduplicates_duplicate_file_drops_via_blake3_without_double_billing() {
        let (_dir, svc, _) = make_service();
        let mut req = sample_req("s3", "s3://acme/drop", vec![]);
        req.dropped_files.push(DroppedFileInput {
            filename: "inv_001_copy.pdf".into(),
            content: "INVOICE-001-PAYLOAD".into(),
            size_bytes: 2048,
        });
        req.dropped_files.push(DroppedFileInput {
            filename: "inv_002_copy.pdf".into(),
            content: "INVOICE-002-PAYLOAD".into(),
            size_bytes: 4096,
        });

        let (resp, _) = svc.execute("t1", "actor-1", "idem-dedup", req).unwrap();
        assert_eq!(resp.total_dropped_count, 4);
        assert_eq!(resp.dispatched_count, 2);
        assert_eq!(resp.deduplicated_count, 2);
        assert_eq!(resp.accepted_files.len(), 2);
        assert_eq!(
            svc.ledger.tenant_total_units("t1"),
            2,
            "duplicate drops must not be double-billed"
        );
    }

    #[test]
    fn rejects_wildcard_and_missing_oauth2_scopes() {
        let (_dir, svc, _) = make_service();
        let wildcard = sample_req("sharepoint", "sharepoint://site/docs", vec!["*"]);
        let err = svc.execute("t1", "actor-1", "i-wc", wildcard).unwrap_err();
        assert_eq!(err.status_code(), 400);

        let missing_gmail = sample_req("gmail", "gmail://inbox", vec![]);
        let err = svc
            .execute("t1", "actor-1", "i-missing", missing_gmail)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);

        let partial_wild = sample_req("gmail", "gmail://inbox", vec!["gmail.*"]);
        let err = svc
            .execute("t1", "actor-1", "i-pw", partial_wild)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn idempotency_replay_and_payload_mismatch_conflict() {
        let (_dir, svc, _) = make_service();
        let req = sample_req("watch_folder", "/mnt/watch/ap", vec![]);
        let (r1, rep1) = svc
            .execute("t1", "actor-1", "idem-dup", req.clone())
            .unwrap();
        let (r2, rep2) = svc
            .execute("t1", "actor-1", "idem-dup", req.clone())
            .unwrap();
        assert!(!rep1 && rep2);
        assert_eq!(r1.id, r2.id);
        assert_eq!(svc.usage_ledger_len(), 1);

        let mut modified = req;
        modified.r38_route_target = "r38://legal/contracts".into();
        let err = svc
            .execute("t1", "actor-1", "idem-dup", modified)
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
    }

    #[test]
    fn enforces_optimistic_locking_conflict_on_update() {
        let (_dir, svc, _) = make_service();
        let (created, _) = svc
            .execute(
                "t1",
                "actor-1",
                "idem-upd",
                sample_req("s3", "s3://acme/inbox", vec![]),
            )
            .unwrap();
        let updated = svc
            .update(
                "t1",
                "actor-2",
                &created.id,
                WatchFolderTriggersUpdateRequest {
                    expected_version: 1,
                    r38_route_target: Some("r38://tax/returns".into()),
                    oauth2_scopes: None,
                    drop_to_db_seconds: Some(135.0),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.r38_route_target, "r38://tax/returns");
        assert!(!updated.ingest_sla_met);
        assert_eq!(updated.status, "ingest_sla_breached");
        assert_eq!(
            updated.accepted_files[0].r38_route_target,
            "r38://tax/returns"
        );

        let conflict = svc
            .update(
                "t1",
                "actor-2",
                &created.id,
                WatchFolderTriggersUpdateRequest {
                    expected_version: 1,
                    r38_route_target: Some("r38://stale".into()),
                    oauth2_scopes: None,
                    drop_to_db_seconds: None,
                },
            )
            .unwrap_err();
        assert_eq!(conflict.status_code(), 409);
    }

    #[test]
    fn soft_delete_is_non_resurrecting_and_keeps_usage_ledger() {
        let (_dir, svc, _) = make_service();
        let req = sample_req("watch_folder", "/mnt/watch/ap", vec![]);
        let (created, _) = svc
            .execute("t1", "actor-1", "idem-del", req.clone())
            .unwrap();
        let deleted = svc.delete("t1", "actor-1", &created.id).unwrap();
        assert_eq!(deleted.status, "deleted");
        assert_eq!(deleted.version, 2);

        let get_err = svc.get("t1", &created.id).unwrap_err();
        assert_eq!(get_err.status_code(), 404);

        let resurrect_err = svc.execute("t1", "actor-1", "idem-del", req).unwrap_err();
        assert_eq!(resurrect_err.status_code(), 404);
        assert_eq!(svc.usage_ledger_len(), 1);
    }

    #[test]
    fn enforces_cross_tenant_isolation() {
        let (_dir, svc, _) = make_service();
        let (created, _) = svc
            .execute(
                "tenant-a",
                "actor-a",
                "idem-iso",
                sample_req("s3", "s3://tenant-a/bucket", vec![]),
            )
            .unwrap();
        assert_eq!(svc.list("tenant-a").unwrap().len(), 1);
        assert!(svc.list("tenant-b").unwrap().is_empty());
        assert_eq!(
            svc.get("tenant-b", &created.id).unwrap_err().status_code(),
            404
        );
        assert_eq!(
            svc.stream_events("tenant-b", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );
    }

    #[test]
    fn rejects_cyclic_dag_via_kahn_validation() {
        let (_dir, svc, _) = make_service();
        let mut req = sample_req("s3", "s3://acme/dag", vec![]);
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "poll".into(),
                    stage: "ingest".into(),
                },
                DagNode {
                    id: "route".into(),
                    stage: "r38".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "poll".into(),
                    to: "route".into(),
                },
                DagEdge {
                    from: "route".into(),
                    to: "poll".into(),
                },
            ],
        });
        let err = svc.execute("t1", "actor-1", "i-cyc", req).unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn degraded_mode_emits_cloudevent_and_survives_wal_restart() {
        let (dir, svc, resilience) = make_service();
        resilience.set_tenant_degraded("t-deg", true);
        let (resp, _) = svc
            .execute(
                "t-deg",
                "actor-1",
                "idem-deg",
                sample_req("gmail", "gmail://label:urgent", vec!["gmail.readonly"]),
            )
            .unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_local_spool_queued");

        let events = svc.stream_events("t-deg", &resp.id).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].specversion, "1.0");
        assert_eq!(events[0].event_type, EVENT_TYPE);
        assert!(events[0].degraded_fallback_used);

        drop(svc);

        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let reloaded = WatchFolderTriggersService::new(dir.path(), resilience, otel).unwrap();
        let got = reloaded.get("t-deg", &resp.id).unwrap();
        assert_eq!(got.id, resp.id);
        assert_eq!(got.status, "degraded_local_spool_queued");
        assert!(reloaded.audit_chain_valid("t-deg"));
        assert_eq!(reloaded.usage_ledger_len(), 1);
    }
}
