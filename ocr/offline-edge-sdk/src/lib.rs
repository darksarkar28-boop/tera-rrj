//! Feature `R34-F74`: Edge/Desktop Local WASM+ONNX Offline OCR SDK (`ocr/offline-edge-sdk`).
//!
//! Builds and verifies lightweight on-device Rust+ONNX Runtime Mobile/Desktop/WASM OCR bundles
//! (`wasm`, `desktop_cpu`, `mobile_arm64`) with INT8/FP16 quantization. Enforces 100% on-device
//! privacy (`zero_cloud_egress: true`, rejecting `allow_cloud_fallback: true` or outbound
//! endpoints with 400), tracks the INT8 model footprint budget (`<= 45.0 MB`) and laptop CPU
//! latency SLA (`<= 1500 ms/page`), and emits a deterministic BLAKE3 bundle manifest hash for
//! R39/R41/R19 offline verification.

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError,
    OtelEvent, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    blake3_hex, compile_bounded_dag, now_ms, verify_audit_chain,
};

pub const FEATURE_ID: &str = "R34-F74";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/offline-edge-sdk";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/edge-desktop-local-wasm-onnx-offline-ocr-sdk";
pub const EVENT_TYPE: &str = "com.signet.r34.edge_desktop_local_wasm_onnx_offline_ocr_sdk.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_offline_edge_sdk_f74";

pub const MAX_INT8_FOOTPRINT_MB: f64 = 45.0;
pub const MAX_CPU_LATENCY_MS_PER_PAGE: u64 = 1500;
pub const ALLOWED_RUNTIMES: &[&str] = &["wasm", "desktop_cpu", "mobile_arm64"];
pub const ALLOWED_QUANTIZATIONS: &[&str] = &["int8", "fp16"];
pub const DEFAULT_MAX_USAGE_UNITS_PER_TENANT: u64 = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineEdgeSdkRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub bundle_name: String,
    pub target_runtime: String,
    #[serde(default = "default_quantization")]
    pub quantization: String,
    pub model_size_mb: f64,
    pub estimated_cpu_latency_ms_per_page: u64,
    #[serde(default)]
    pub allow_cloud_fallback: bool,
    #[serde(default)]
    pub outbound_endpoint: Option<String>,
    #[serde(default)]
    pub model_artifacts: Vec<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_quantization() -> String {
    "int8".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineEdgeSdkUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub target_runtime: Option<String>,
    #[serde(default)]
    pub quantization: Option<String>,
    #[serde(default)]
    pub model_size_mb: Option<f64>,
    #[serde(default)]
    pub estimated_cpu_latency_ms_per_page: Option<u64>,
    #[serde(default)]
    pub allow_cloud_fallback: Option<bool>,
    #[serde(default)]
    pub outbound_endpoint: Option<String>,
    #[serde(default)]
    pub model_artifacts: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineEdgeSdkResponse {
    pub id: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub bundle_name: String,
    pub target_runtime: String,
    pub quantization: String,
    pub model_size_mb: f64,
    pub estimated_cpu_latency_ms_per_page: u64,
    pub zero_cloud_egress: bool,
    pub footprint_budget_met: bool,
    pub latency_sla_met: bool,
    pub bundle_manifest_blake3: String,
    pub model_artifacts: Vec<String>,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub audit_chain: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn validate_runtime(runtime: &str) -> Result<String, KernelError> {
    let lower = runtime.trim().to_ascii_lowercase();
    if !ALLOWED_RUNTIMES.contains(&lower.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported target_runtime: {runtime}"
        )));
    }
    Ok(lower)
}

fn validate_quantization(quantization: &str) -> Result<String, KernelError> {
    let lower = quantization.trim().to_ascii_lowercase();
    if !ALLOWED_QUANTIZATIONS.contains(&lower.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported quantization: {quantization}"
        )));
    }
    Ok(lower)
}

fn validate_privacy(
    allow_cloud_fallback: bool,
    outbound_endpoint: Option<&str>,
) -> Result<(), KernelError> {
    if allow_cloud_fallback {
        return Err(KernelError::Validation(
            "allow_cloud_fallback must be false for 100% on-device offline SDK".into(),
        ));
    }
    if let Some(ep) = outbound_endpoint
        && !ep.trim().is_empty()
    {
        return Err(KernelError::Validation(format!(
            "outbound_endpoint rejected to enforce zero_cloud_egress: {ep}"
        )));
    }
    Ok(())
}

fn validate_artifacts(artifacts: &[String]) -> Result<(), KernelError> {
    for artifact in artifacts {
        let trimmed = artifact.trim();
        if trimmed.is_empty() || trimmed.contains("..") || trimmed.starts_with('/') {
            return Err(KernelError::Validation(format!(
                "invalid model artifact identifier: {artifact}"
            )));
        }
    }
    Ok(())
}

pub fn validate_request(req: &OfflineEdgeSdkRequest) -> Result<(), KernelError> {
    let name = req.bundle_name.trim();
    if name.is_empty() || name.contains("..") || name.starts_with('/') {
        return Err(KernelError::Validation(
            "bundle_name must be a non-empty safe identifier".into(),
        ));
    }
    validate_runtime(&req.target_runtime)?;
    validate_quantization(&req.quantization)?;
    validate_privacy(req.allow_cloud_fallback, req.outbound_endpoint.as_deref())?;
    if !req.model_size_mb.is_finite() || req.model_size_mb <= 0.0 {
        return Err(KernelError::Validation(
            "model_size_mb must be a finite positive value".into(),
        ));
    }
    if req.estimated_cpu_latency_ms_per_page == 0 {
        return Err(KernelError::Validation(
            "estimated_cpu_latency_ms_per_page must be >= 1".into(),
        ));
    }
    validate_artifacts(&req.model_artifacts)?;
    Ok(())
}

/// Computes deterministic BLAKE3 manifest hash for R39/R41/R19 offline verification.
#[must_use]
pub fn compute_bundle_manifest_blake3(
    bundle_name: &str,
    target_runtime: &str,
    quantization: &str,
    model_size_mb: f64,
    estimated_cpu_latency_ms_per_page: u64,
    artifacts: &[String],
) -> String {
    let mut sorted_artifacts = artifacts.to_vec();
    sorted_artifacts.sort();
    let canonical = format!(
        "{FEATURE_ID}|{bundle_name}|{target_runtime}|{quantization}|{model_size_mb:.3}|{estimated_cpu_latency_ms_per_page}|zero_cloud_egress:true|{}",
        sorted_artifacts.join(",")
    );
    blake3_hex(canonical.as_bytes())
}

fn evaluate_status(degraded: bool, footprint_budget_met: bool, latency_sla_met: bool) -> String {
    if degraded {
        "degraded_minimal_cpu_bundle".to_string()
    } else if !footprint_budget_met {
        "footprint_budget_breached".to_string()
    } else if !latency_sla_met {
        "latency_sla_breached".to_string()
    } else {
        "offline_bundle_verified".to_string()
    }
}

fn append_transition(
    chain: &mut Vec<AuditTransition>,
    from_status: &str,
    to_status: &str,
    reason: &str,
    timestamp_ms: u64,
) -> String {
    let sequence = (chain.len() as u32) + 1;
    let prev_checksum = chain
        .last()
        .map(|t| t.audit_checksum.clone())
        .unwrap_or_default();
    let audit_checksum = blake3_hex(
        format!("{prev_checksum}|{sequence}|{from_status}|{to_status}|{reason}|{timestamp_ms}")
            .as_bytes(),
    );
    chain.push(AuditTransition {
        sequence,
        from_status: from_status.to_string(),
        to_status: to_status.to_string(),
        reason: reason.to_string(),
        timestamp_ms,
        prev_checksum,
        audit_checksum: audit_checksum.clone(),
    });
    audit_checksum
}

fn count_wal_lines(path: &Path) -> usize {
    let Ok(file) = File::open(path) else {
        return 0;
    };
    BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter(|line| !line.trim().is_empty())
        .count()
}

pub struct OfflineEdgeSdkService {
    repo: WalEntityRepository,
    ledger: WalUsageLedger,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
    usage_entries: RwLock<usize>,
}

impl OfflineEdgeSdkService {
    pub fn new(
        wal_root: impl AsRef<Path>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let root = wal_root.as_ref();
        let repo_path = root.join(format!("{ENTITY_TABLE}.wal"));
        let ledger_path = root.join(format!("{ENTITY_TABLE}_usage.wal"));
        let repo = WalEntityRepository::open(repo_path)?;
        let ledger = WalUsageLedger::open(&ledger_path, DEFAULT_MAX_USAGE_UNITS_PER_TENANT)?;
        let initial_count = count_wal_lines(&ledger_path);
        Ok(Self {
            repo,
            ledger,
            resilience,
            otel,
            usage_entries: RwLock::new(initial_count),
        })
    }

    pub fn execute(
        &self,
        tenant_id: &str,
        actor_id: &str,
        idempotency_key: &str,
        req: OfflineEdgeSdkRequest,
    ) -> Result<(OfflineEdgeSdkResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "privacy_egress_gate".to_string(),
                "onnx_quantization_pack".to_string(),
                "blake3_manifest_seal".to_string(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "sdk-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let runtime = validate_runtime(&req.target_runtime)?;
        let quantization = validate_quantization(&req.quantization)?;
        let footprint_budget_met = req.model_size_mb <= MAX_INT8_FOOTPRINT_MB;
        let latency_sla_met = req.estimated_cpu_latency_ms_per_page <= MAX_CPU_LATENCY_MS_PER_PAGE;
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = evaluate_status(degraded, footprint_budget_met, latency_sla_met);

        let bundle_manifest_blake3 = compute_bundle_manifest_blake3(
            &req.bundle_name,
            &runtime,
            &quantization,
            req.model_size_mb,
            req.estimated_cpu_latency_ms_per_page,
            &req.model_artifacts,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("PRIVACY_VERIFIED", "ZERO_CLOUD_EGRESS", actor_id);
        chain.push("ZERO_CLOUD_EGRESS", &status, &bundle_manifest_blake3[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = OfflineEdgeSdkResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            bundle_name: req.bundle_name,
            target_runtime: runtime,
            quantization,
            model_size_mb: req.model_size_mb,
            estimated_cpu_latency_ms_per_page: req.estimated_cpu_latency_ms_per_page,
            zero_cloud_egress: true,
            footprint_budget_met,
            latency_sla_met,
            bundle_manifest_blake3,
            model_artifacts: req.model_artifacts,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
            audit_chain: chain.transitions().to_vec(),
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
            audit_checksum: response.audit_checksum.clone(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        })?;

        if !replayed {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, 1)?;
            let mut count = self
                .usage_entries
                .write()
                .expect("usage_entries lock poisoned");
            *count += 1;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "build_offline_bundle".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: OfflineEdgeSdkResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<OfflineEdgeSdkResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("offline edge sdk {id} not found")))?;
        let mut out: OfflineEdgeSdkResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<OfflineEdgeSdkResponse>, KernelError> {
        let mut results = Vec::new();
        for rec in self.repo.list_for_tenant(tenant_id) {
            let mut out: OfflineEdgeSdkResponse = serde_json::from_str(&rec.payload_json)?;
            out.version = rec.version;
            out.status = rec.status;
            out.audit_checksum = rec.audit_checksum;
            out.updated_at_ms = rec.updated_at_ms;
            results.push(out);
        }
        Ok(results)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        actor_id: &str,
        id: &str,
        req: OfflineEdgeSdkUpdateRequest,
    ) -> Result<OfflineEdgeSdkResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        let prev_status = current.status.clone();

        if let Some(allow_cloud) = req.allow_cloud_fallback {
            validate_privacy(allow_cloud, None)?;
        }
        if let Some(ep) = req.outbound_endpoint.as_deref() {
            validate_privacy(false, Some(ep))?;
        }
        if let Some(rt) = req.target_runtime {
            current.target_runtime = validate_runtime(&rt)?;
        }
        if let Some(q) = req.quantization {
            current.quantization = validate_quantization(&q)?;
        }
        if let Some(size_mb) = req.model_size_mb {
            if !size_mb.is_finite() || size_mb <= 0.0 {
                return Err(KernelError::Validation(
                    "model_size_mb must be a finite positive value".into(),
                ));
            }
            current.model_size_mb = size_mb;
            current.footprint_budget_met = size_mb <= MAX_INT8_FOOTPRINT_MB;
        }
        if let Some(lat) = req.estimated_cpu_latency_ms_per_page {
            if lat == 0 {
                return Err(KernelError::Validation(
                    "estimated_cpu_latency_ms_per_page must be >= 1".into(),
                ));
            }
            current.estimated_cpu_latency_ms_per_page = lat;
            current.latency_sla_met = lat <= MAX_CPU_LATENCY_MS_PER_PAGE;
        }
        if let Some(artifacts) = req.model_artifacts {
            validate_artifacts(&artifacts)?;
            current.model_artifacts = artifacts;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.zero_cloud_egress = true;
        current.actor_id = actor_id.to_string();
        current.status = evaluate_status(
            degraded,
            current.footprint_budget_met,
            current.latency_sla_met,
        );
        current.bundle_manifest_blake3 = compute_bundle_manifest_blake3(
            &current.bundle_name,
            &current.target_runtime,
            &current.quantization,
            current.model_size_mb,
            current.estimated_cpu_latency_ms_per_page,
            &current.model_artifacts,
        );

        let new_checksum = append_transition(
            &mut current.audit_chain,
            &prev_status,
            &current.status,
            &format!("{actor_id}:{}", &current.bundle_manifest_blake3[..16]),
            ts,
        );
        current.audit_checksum = new_checksum;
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
    ) -> Result<OfflineEdgeSdkResponse, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let mut current = self.get(tenant_id, id)?;
        let prev_status = current.status.clone();
        let new_checksum = append_transition(
            &mut current.audit_chain,
            &prev_status,
            "deleted",
            &format!("soft_delete:{actor_id}"),
            ts,
        );
        current.audit_checksum = new_checksum;
        current.status = "deleted".to_string();
        current.updated_at_ms = ts;

        let deleted = self.repo.soft_delete(tenant_id, id)?;
        current.version = deleted.version;
        current.updated_at_ms = deleted.updated_at_ms;
        Ok(current)
    }

    pub fn stream_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let resp = self.get(tenant_id, id)?;
        let events = resp
            .audit_chain
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_SHORT,
                    &resp.id,
                    &resp.tenant_id,
                    &resp.id,
                    &t.audit_checksum,
                    resp.degraded_mode,
                    serde_json::json!({
                        "sequence": t.sequence,
                        "from_status": t.from_status,
                        "to_status": t.to_status,
                        "bundle_name": resp.bundle_name,
                        "target_runtime": resp.target_runtime,
                        "quantization": resp.quantization,
                        "zero_cloud_egress": resp.zero_cloud_egress,
                        "footprint_budget_met": resp.footprint_budget_met,
                        "latency_sla_met": resp.latency_sla_met,
                        "bundle_manifest_blake3": resp.bundle_manifest_blake3,
                    }),
                )
            })
            .collect();
        Ok(events)
    }

    #[must_use]
    pub fn audit_chain_valid(&self, tenant_id: &str) -> bool {
        self.repo.list_for_tenant(tenant_id).into_iter().all(|rec| {
            let Ok(resp) = serde_json::from_str::<OfflineEdgeSdkResponse>(&rec.payload_json) else {
                return false;
            };
            verify_audit_chain(&resp.audit_chain)
                && resp
                    .audit_chain
                    .last()
                    .is_some_and(|t| t.audit_checksum == resp.audit_checksum)
        })
    }

    #[must_use]
    pub fn usage_ledger_len(&self) -> usize {
        self.usage_entries.read().map(|g| *g).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service() -> (
        tempfile::TempDir,
        OfflineEdgeSdkService,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().expect("tempdir");
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = OfflineEdgeSdkService::new(dir.path(), Arc::clone(&resilience), otel)
            .expect("create service");
        (dir, svc, resilience)
    }

    fn sample_req() -> OfflineEdgeSdkRequest {
        OfflineEdgeSdkRequest {
            id: None,
            bundle_name: "signet-ocr-edge-v1".into(),
            target_runtime: "wasm".into(),
            quantization: "int8".into(),
            model_size_mb: 38.5,
            estimated_cpu_latency_ms_per_page: 1120,
            allow_cloud_fallback: false,
            outbound_endpoint: None,
            model_artifacts: vec!["det_int8.onnx".into(), "rec_int8.onnx".into()],
            dag: None,
            correlation_id: Some("corr-f74".into()),
        }
    }

    #[test]
    fn builds_int8_bundle_within_footprint_and_latency_sla() {
        let (_dir, svc, _) = make_service();
        let (resp, replayed) = svc
            .execute("t1", "actor-1", "idem-1", sample_req())
            .unwrap();
        assert!(!replayed);
        assert!(resp.zero_cloud_egress);
        assert!(resp.footprint_budget_met);
        assert!(resp.latency_sla_met);
        assert_eq!(resp.status, "offline_bundle_verified");
        assert_eq!(resp.bundle_manifest_blake3.len(), 64);
        assert!(svc.audit_chain_valid("t1"));
        assert_eq!(svc.usage_ledger_len(), 1);

        let events = svc.stream_events("t1", &resp.id).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].specversion, "1.0");
        assert_eq!(events[0].event_type, EVENT_TYPE);
    }

    #[test]
    fn rejects_cloud_fallback_and_outbound_endpoints() {
        let (_dir, svc, _) = make_service();

        let mut fallback = sample_req();
        fallback.allow_cloud_fallback = true;
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-fb", fallback)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut endpoint = sample_req();
        endpoint.outbound_endpoint = Some("https://cloud.example.com/ocr".into());
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-ep", endpoint)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_runtime = sample_req();
        bad_runtime.target_runtime = "cloud_gpu".into();
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-rt", bad_runtime)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn flags_footprint_budget_and_latency_sla_breaches() {
        let (_dir, svc, _) = make_service();

        let mut oversized = sample_req();
        oversized.model_size_mb = 52.0;
        let (resp, _) = svc.execute("t1", "actor-1", "idem-big", oversized).unwrap();
        assert!(!resp.footprint_budget_met);
        assert!(resp.latency_sla_met);
        assert_eq!(resp.status, "footprint_budget_breached");

        let mut slow = sample_req();
        slow.estimated_cpu_latency_ms_per_page = 1850;
        let (resp_slow, _) = svc.execute("t1", "actor-1", "idem-slow", slow).unwrap();
        assert!(resp_slow.footprint_budget_met);
        assert!(!resp_slow.latency_sla_met);
        assert_eq!(resp_slow.status, "latency_sla_breached");
    }

    #[test]
    fn idempotency_replay_and_payload_mismatch_conflict() {
        let (_dir, svc, _) = make_service();
        let (r1, rep1) = svc
            .execute("t1", "actor-1", "idem-dup", sample_req())
            .unwrap();
        let (r2, rep2) = svc
            .execute("t1", "actor-1", "idem-dup", sample_req())
            .unwrap();
        assert!(!rep1 && rep2);
        assert_eq!(r1.id, r2.id);
        assert_eq!(svc.usage_ledger_len(), 1);

        let mut modified = sample_req();
        modified.target_runtime = "desktop_cpu".into();
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-dup", modified)
                .unwrap_err()
                .status_code(),
            409
        );
    }

    #[test]
    fn optimistic_locking_conflict_and_valid_update() {
        let (_dir, svc, _) = make_service();
        let (created, _) = svc
            .execute("t1", "actor-1", "idem-u", sample_req())
            .unwrap();

        let updated = svc
            .update(
                "t1",
                "actor-2",
                &created.id,
                OfflineEdgeSdkUpdateRequest {
                    expected_version: 1,
                    target_runtime: Some("mobile_arm64".into()),
                    quantization: Some("fp16".into()),
                    model_size_mb: Some(41.0),
                    estimated_cpu_latency_ms_per_page: Some(980),
                    allow_cloud_fallback: Some(false),
                    outbound_endpoint: None,
                    model_artifacts: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.target_runtime, "mobile_arm64");
        assert_eq!(updated.quantization, "fp16");
        assert_eq!(updated.audit_chain.len(), 3);
        assert!(svc.audit_chain_valid("t1"));

        let err = svc
            .update(
                "t1",
                "actor-2",
                &created.id,
                OfflineEdgeSdkUpdateRequest {
                    expected_version: 1,
                    target_runtime: Some("wasm".into()),
                    quantization: None,
                    model_size_mb: None,
                    estimated_cpu_latency_ms_per_page: None,
                    allow_cloud_fallback: None,
                    outbound_endpoint: None,
                    model_artifacts: None,
                },
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
    }

    #[test]
    fn soft_delete_is_non_resurrecting_and_returns_404() {
        let (_dir, svc, _) = make_service();
        let (created, _) = svc
            .execute("t1", "actor-1", "idem-del", sample_req())
            .unwrap();
        let deleted = svc.delete("t1", "actor-admin", &created.id).unwrap();
        assert_eq!(deleted.status, "deleted");
        assert_eq!(deleted.version, 2);

        assert_eq!(svc.get("t1", &created.id).unwrap_err().status_code(), 404);
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-del", sample_req())
                .unwrap_err()
                .status_code(),
            404
        );
        assert_eq!(svc.usage_ledger_len(), 1);
    }

    #[test]
    fn enforces_cross_tenant_isolation() {
        let (_dir, svc, _) = make_service();
        let (created, _) = svc
            .execute("tenant-a", "actor-a", "idem-ta", sample_req())
            .unwrap();
        assert_eq!(
            svc.get("tenant-b", &created.id).unwrap_err().status_code(),
            404
        );
        assert!(svc.list("tenant-b").unwrap().is_empty());
        assert_eq!(svc.list("tenant-a").unwrap().len(), 1);
    }

    #[test]
    fn rejects_cyclic_kahn_dag() {
        let (_dir, svc, _) = make_service();
        let mut req = sample_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "pack".into(),
                    stage: "pack".into(),
                },
                DagNode {
                    id: "seal".into(),
                    stage: "seal".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "pack".into(),
                    to: "seal".into(),
                },
                DagEdge {
                    from: "seal".into(),
                    to: "pack".into(),
                },
            ],
        });
        assert_eq!(
            svc.execute("t1", "actor-1", "idem-cyc", req)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn degraded_mode_sets_flag_and_status_per_tenant() {
        let (_dir, svc, resilience) = make_service();
        resilience.set_tenant_degraded("t-deg", true);
        let (deg, _) = svc
            .execute("t-deg", "actor-d", "idem-deg", sample_req())
            .unwrap();
        assert!(deg.degraded_mode);
        assert_eq!(deg.status, "degraded_minimal_cpu_bundle");

        let (norm, _) = svc
            .execute("t-ok", "actor-o", "idem-ok", sample_req())
            .unwrap();
        assert!(!norm.degraded_mode);
        assert_eq!(norm.status, "offline_bundle_verified");
    }

    #[test]
    fn wal_reload_preserves_state_and_usage_count_across_restart() {
        let dir = tempdir().expect("tempdir");
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));

        let created_id = {
            let svc =
                OfflineEdgeSdkService::new(dir.path(), Arc::clone(&resilience), Arc::clone(&otel))
                    .expect("open 1");
            let (resp, _) = svc
                .execute("t1", "actor-1", "idem-r", sample_req())
                .unwrap();
            assert_eq!(svc.usage_ledger_len(), 1);
            resp.id
        };

        let reloaded = OfflineEdgeSdkService::new(dir.path(), resilience, otel).expect("open 2");
        let fetched = reloaded.get("t1", &created_id).unwrap();
        assert_eq!(fetched.id, created_id);
        assert_eq!(fetched.status, "offline_bundle_verified");
        assert!(reloaded.audit_chain_valid("t1"));
        assert_eq!(reloaded.usage_ledger_len(), 1);
    }
}
