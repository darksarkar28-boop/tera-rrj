//! Feature `R34-F50`: High-Throughput gRPC & Async Batch Queue API (`ocr/grpc-batch`).
//!
//! Legacy WAL request metadata only. The opt-in local Tonic/Redis Streams
//! execution path is separate; this service does not fetch URLs, dispatch
//! work, verify worker isolation or establish measured throughput or billing.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F50";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/grpc-batch";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/high-throughput-grpc-async-batch-queue-api";
pub const EVENT_TYPE: &str = "com.signet.r34.high_throughput_grpc_async_batch_queue_api.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_grpc_batch_jobs_f50";
pub const BATCH_SLA_1000P_SECS: f64 = 18.0;
pub const ALLOWED_BROKERS: &[&str] = &["redis_streams", "nats_jetstream"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrpcBatchRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub batch_name: String,
    pub queue_broker: String,
    pub presigned_source_url: String,
    pub total_pages: u32,
    pub worker_concurrency: u16,
    pub throughput_pages_per_sec: f64,
    #[serde(default = "default_true")]
    pub per_page_isolation: bool,
    #[serde(default = "default_true")]
    pub zero_copy_s3_stream: bool,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrpcBatchUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub worker_concurrency: Option<u16>,
    #[serde(default)]
    pub throughput_pages_per_sec: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrpcBatchResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub batch_name: String,
    pub queue_broker: String,
    pub transport_mode: String,
    pub total_pages: u32,
    pub worker_concurrency: u16,
    pub throughput_pages_per_sec: f64,
    pub estimated_1000p_secs: f64,
    pub batch_discount_pct: u8,
    pub per_page_isolation: bool,
    pub zero_copy_s3_stream: bool,
    pub sla_met: bool,
    pub batch_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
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

fn validate_presigned_https_url(input: &str) -> Result<(), KernelError> {
    let bad = || {
        KernelError::Validation("invalid HTTPS source metadata; not a fetch authorization".into())
    };
    if input.len() > 4096 || input.trim() != input || input.chars().any(char::is_control) {
        return Err(bad());
    }
    let parsed = url::Url::parse(input).map_err(|_| bad())?;
    let Some(url::Host::Domain(host)) = parsed.host() else {
        return Err(bad());
    };
    let host = host.trim_end_matches('.');
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
        || parsed.port_or_known_default() != Some(443)
        || !host.contains('.')
        || [".local", ".internal", ".localhost"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
    {
        return Err(bad());
    }
    // This is structural validation only. No network access is made here,
    // and the execution API accepts only operator-registered object handles.
    Ok(())
}

fn throughput_ok(value: f64) -> bool {
    value.is_finite() && (0.001..=1_000_000.0).contains(&value)
}

fn metadata_only(response: &mut GrpcBatchResponse) {
    response.status = if response.degraded_mode {
        "metadata_only_degraded".into()
    } else {
        "metadata_only".into()
    };
    response.transport_mode = "metadata_only".into();
    response.sla_met = false;
    response.batch_discount_pct = 0;
    response.per_page_isolation = false;
    response.zero_copy_s3_stream = false;
}

pub fn validate_request(req: &GrpcBatchRequest) -> Result<(), KernelError> {
    if req.batch_name.trim().is_empty() {
        return Err(KernelError::Validation("batch_name is required".into()));
    }
    if !ALLOWED_BROKERS.contains(&req.queue_broker.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported queue_broker: {}",
            req.queue_broker
        )));
    }
    validate_presigned_https_url(&req.presigned_source_url)?;
    if req.total_pages == 0 || req.total_pages > 1_000_000 {
        return Err(KernelError::Validation(
            "total_pages must be within 1..=1_000_000".into(),
        ));
    }
    if req.worker_concurrency == 0 || req.worker_concurrency > 4096 {
        return Err(KernelError::Validation(
            "worker_concurrency must be within 1..=4096".into(),
        ));
    }
    if !throughput_ok(req.throughput_pages_per_sec) {
        return Err(KernelError::Validation(
            "throughput_pages_per_sec metadata must be within 0.001..=1000000".into(),
        ));
    }
    if !req.per_page_isolation {
        return Err(KernelError::Validation(
            "per_page_isolation must be true to contain poison PDFs".into(),
        ));
    }
    if !req.zero_copy_s3_stream {
        return Err(KernelError::Validation(
            "zero_copy_s3_stream must be true for R34-F50".into(),
        ));
    }
    Ok(())
}

pub struct GrpcBatchService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl GrpcBatchService {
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
        idempotency_key: &str,
        req: GrpcBatchRequest,
    ) -> Result<(GrpcBatchResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec!["validate_metadata".into(), "record_metadata".into()]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f50-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let transport_mode = "metadata_only".to_string();
        let status = if degraded {
            "metadata_only_degraded".to_string()
        } else {
            "metadata_only".to_string()
        };

        let estimated_1000p_secs =
            ((1000.0 / req.throughput_pages_per_sec) * 100.0).round() / 100.0;
        let sla_met = false;

        let batch_digest_blake3 = blake3_hex(
            &serde_json::to_vec(&(
                tenant_id,
                &req.batch_name,
                &req.queue_broker,
                req.total_pages,
                req.worker_concurrency,
                &request_digest,
            ))
            .unwrap_or_default(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("REQUESTED", "METADATA_RECORDED", &transport_mode);
        chain.push("METADATA_RECORDED", &status, "not_dispatched");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = GrpcBatchResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            batch_name: req.batch_name,
            queue_broker: req.queue_broker,
            transport_mode,
            total_pages: req.total_pages,
            worker_concurrency: req.worker_concurrency,
            throughput_pages_per_sec: req.throughput_pages_per_sec,
            estimated_1000p_secs,
            batch_discount_pct: 0,
            per_page_isolation: false,
            zero_copy_s3_stream: false,
            sla_met,
            batch_digest_blake3,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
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

        if !replayed {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, 1)?;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "create".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: GrpcBatchResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        metadata_only(&mut out);
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<GrpcBatchResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("grpc batch job {id} not found")))?;
        let mut out: GrpcBatchResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        metadata_only(&mut out);
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<GrpcBatchResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: GrpcBatchResponse = serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                out.status = rec.status;
                out.audit_checksum = rec.audit_checksum;
                out.updated_at_ms = rec.updated_at_ms;
                metadata_only(&mut out);
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: GrpcBatchUpdateRequest,
    ) -> Result<GrpcBatchResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(conc) = req.worker_concurrency {
            if conc == 0 || conc > 4096 {
                return Err(KernelError::Validation(
                    "worker_concurrency must be within 1..=4096".into(),
                ));
            }
            current.worker_concurrency = conc;
        }
        if let Some(tps) = req.throughput_pages_per_sec {
            if !throughput_ok(tps) {
                return Err(KernelError::Validation(
                    "throughput_pages_per_sec metadata must be within 0.001..=1000000".into(),
                ));
            }
            current.throughput_pages_per_sec = tps;
            current.estimated_1000p_secs = ((1000.0 / tps) * 100.0).round() / 100.0;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        metadata_only(&mut current);

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "metadata_updated");
        current.audit_checksum = chain.head().to_string();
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
        Ok(current)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<bool, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        self.repo.soft_delete(tenant_id, id)?;
        Ok(true)
    }

    #[must_use]
    pub fn build_cloudevent(&self, resp: &GrpcBatchResponse) -> CloudEventEnvelope {
        CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            serde_json::to_value(resp).unwrap_or_default(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service() -> (
        tempfile::TempDir,
        GrpcBatchService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f50.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = GrpcBatchService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> GrpcBatchRequest {
        GrpcBatchRequest {
            id: None,
            batch_name: "sec-10k-batch-q2".into(),
            queue_broker: "nats_jetstream".into(),
            presigned_source_url: "https://r2-bucket.signet.example/filings/10k-1000p.pdf".into(),
            total_pages: 1000,
            worker_concurrency: 64,
            throughput_pages_per_sec: 120.0,
            per_page_isolation: true,
            zero_copy_s3_stream: true,
            dag: None,
            correlation_id: Some("corr-f50".into()),
        }
    }

    #[test]
    fn metadata_estimate_cannot_certify_sla_or_discount() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert!(!resp.sla_met);
        assert!(!resp.per_page_isolation);
        assert!(!resp.zero_copy_s3_stream);
        assert_eq!(resp.status, "metadata_only");
        assert_eq!(resp.batch_discount_pct, 0);
        assert!(resp.estimated_1000p_secs < 18.0);
        assert_eq!(resp.batch_digest_blake3.len(), 64);
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn rejects_ssrf_http_and_disabled_isolation() {
        let (_dir, svc, _, _) = make_service();
        let mut ssrf = valid_req();
        ssrf.presigned_source_url = "https://169.254.169.254/latest/meta-data".into();
        assert!(matches!(
            svc.create("t1", "i-ssrf", ssrf),
            Err(KernelError::Validation(_))
        ));

        for url in [
            "https://user@public.example/a",
            "https://127.0.0.2/a",
            "https://2130706433/a",
            "https://[::1]/a",
            "https://x.internal/a",
            "https://public.example:444/a",
            "http://public.example/a",
        ] {
            let mut bad = valid_req();
            bad.presigned_source_url = url.into();
            assert!(validate_request(&bad).is_err());
        }
        let mut tiny = valid_req();
        tiny.throughput_pages_per_sec = f64::MIN_POSITIVE;
        assert!(validate_request(&tiny).is_err());

        let mut no_iso = valid_req();
        no_iso.per_page_isolation = false;
        assert!(matches!(
            svc.create("t1", "i-iso", no_iso),
            Err(KernelError::Validation(_))
        ));

        let mut bad_broker = valid_req();
        bad_broker.queue_broker = "kafka_unlisted".into();
        assert!(matches!(
            svc.create("t1", "i-brk", bad_broker),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (a, r1) = svc.create("t1", "idem-x", valid_req()).unwrap();
        let (b, r2) = svc.create("t1", "idem-x", valid_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(a.id, b.id);
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let mut mod_req = valid_req();
        mod_req.total_pages = 2000;
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "i-lock", valid_req()).unwrap();
        assert!(matches!(
            svc.get("t2", &created.id),
            Err(KernelError::NotFound(_))
        ));

        let upd = svc
            .update(
                "t1",
                &created.id,
                GrpcBatchUpdateRequest {
                    expected_version: 1,
                    worker_concurrency: Some(128),
                    throughput_pages_per_sec: Some(200.0),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);

        let stale = svc.update(
            "t1",
            &created.id,
            GrpcBatchUpdateRequest {
                expected_version: 1,
                worker_concurrency: Some(32),
                throughput_pages_per_sec: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn degraded_mode_is_metadata_only() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.transport_mode, "metadata_only");
        assert_eq!(resp.status, "metadata_only_degraded");
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "ingest".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "fanout".into(),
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
            svc.create("t1", "i-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn soft_delete_and_cloudevent() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", valid_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}

#[cfg(feature = "transport")]
pub mod transport;
