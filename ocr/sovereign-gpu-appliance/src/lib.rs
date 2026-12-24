//! Feature `R34-F62`: On-Premise / Sovereign Air-Gapped GPU Appliance (`ocr/sovereign-gpu-appliance`).
//!
//! Metadata planning only; actual isolated CPU deployment probe lives in appliance/.
//! Caller configuration is not evidence of FIPS, packet measurements or accelerator execution.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F62";
pub const ENTITY_TABLE: &str = "tera_rrj_sovereign_gpu_appliances_f62";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/sovereign-gpu-appliance";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/on-premise-sovereign-air-gapped-gpu-appliance";
pub const EVENT_TYPE: &str = "com.signet.r34.on_premise_sovereign_air_gapped_gpu_appliance.v1";

pub const ALLOWED_BACKENDS: &[&str] = &["tensorrt", "onnx", "cpu_fallback"];
pub const ALLOWED_BUNDLE_FORMATS: &[&str] = &["helm", "docker_compose"];
pub const DEFAULT_LOCAL_VLM_MODEL: &str = "granite-docling-v2";
const DISALLOWED_ENDPOINT_MARKERS: &[&str] = &[
    "://",
    "http:",
    "https:",
    "openai",
    "anthropic",
    "bedrock",
    "azure",
    "vertex",
    "huggingface",
    "cohere",
    "groq",
    "together",
    "fireworks",
    ".com",
    ".io",
    ".net",
    ".org",
    ".dev",
    ".cloud",
];

fn default_true() -> bool {
    true
}

fn default_components() -> Vec<String> {
    vec![
        "pdfium".into(),
        "onnx".into(),
        "vllm".into(),
        "postgres".into(),
    ]
}

fn default_local_vlm_model() -> String {
    DEFAULT_LOCAL_VLM_MODEL.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SovereignGpuApplianceRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub appliance_name: String,
    pub accelerator_backend: String,
    pub bundle_format: String,
    #[serde(default = "default_true")]
    pub fips_140_3_enabled: bool,
    #[serde(default = "default_true")]
    pub air_gapped_mode: bool,
    #[serde(default)]
    pub outbound_packet_count: u64,
    #[serde(default = "default_components")]
    pub components: Vec<String>,
    #[serde(default = "default_local_vlm_model")]
    pub local_vlm_model: String,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SovereignGpuApplianceUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub appliance_name: Option<String>,
    #[serde(default)]
    pub accelerator_backend: Option<String>,
    #[serde(default)]
    pub bundle_format: Option<String>,
    #[serde(default)]
    pub outbound_packet_count: Option<u64>,
    #[serde(default)]
    pub components: Option<Vec<String>>,
    #[serde(default)]
    pub local_vlm_model: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SovereignGpuApplianceResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub appliance_name: String,
    pub accelerator_backend: String,
    pub effective_backend: String,
    pub bundle_format: String,
    pub fips_140_3_enabled: bool,
    pub air_gapped_mode: bool,
    pub outbound_packet_count: u64,
    pub air_gap_sla_met: bool,
    pub zero_egress_verified: bool,
    pub components: Vec<String>,
    pub local_vlm_model: String,
    pub fallback_chain: Vec<String>,
    pub bundle_sha256: String,
    #[serde(default)]
    pub configuration_sha256: String,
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

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn validate_appliance_name(name: &str) -> Result<String, KernelError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(KernelError::Validation(
            "appliance_name must not be empty".into(),
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_backend(backend: &str) -> Result<String, KernelError> {
    let normalized = backend.trim().to_ascii_lowercase();
    if !ALLOWED_BACKENDS.contains(&normalized.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported accelerator_backend: {backend} (expected one of tensorrt, onnx, cpu_fallback)"
        )));
    }
    Ok(normalized)
}

fn validate_bundle_format(bundle_format: &str) -> Result<String, KernelError> {
    let normalized = bundle_format.trim().to_ascii_lowercase();
    if !ALLOWED_BUNDLE_FORMATS.contains(&normalized.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported bundle_format: {bundle_format} (expected one of helm, docker_compose)"
        )));
    }
    Ok(normalized)
}

fn validate_local_vlm_model(model: &str) -> Result<String, KernelError> {
    let trimmed = model.trim();
    if trimmed.is_empty() {
        return Err(KernelError::Validation(
            "local_vlm_model must not be empty".into(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    for marker in DISALLOWED_ENDPOINT_MARKERS {
        if lower.contains(marker) {
            return Err(KernelError::Validation(format!(
                "cloud or external VLM endpoint disallowed in sovereign air-gapped mode: {model}"
            )));
        }
    }
    Ok(trimmed.to_string())
}

fn validate_components(components: &[String]) -> Result<Vec<String>, KernelError> {
    let cleaned: Vec<String> = components
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty())
        .collect();
    if cleaned.is_empty() {
        return Err(KernelError::Validation(
            "components must contain at least one sovereign appliance component".into(),
        ));
    }
    Ok(cleaned)
}

fn validate_sovereign_policy(
    fips_140_3_enabled: bool,
    air_gapped_mode: bool,
    outbound_packet_count: u64,
) -> Result<(), KernelError> {
    if !fips_140_3_enabled {
        return Err(KernelError::Validation(
            "fips_140_3_enabled must be true for sovereign GPU appliances".into(),
        ));
    }
    if !air_gapped_mode {
        return Err(KernelError::Validation(
            "air_gapped_mode must be true for sovereign GPU appliances".into(),
        ));
    }
    if outbound_packet_count > 0 {
        return Err(KernelError::Validation(format!(
            "outbound_packet_count must be 0 when air_gapped_mode is true (got {outbound_packet_count})"
        )));
    }
    Ok(())
}

fn compute_fallback_chain(backend: &str, degraded: bool) -> (String, Vec<String>) {
    if degraded || backend == "cpu_fallback" {
        return ("cpu_fallback".to_string(), vec!["cpu_fallback".into()]);
    }
    match backend {
        "tensorrt" => (
            "tensorrt".to_string(),
            vec!["tensorrt".into(), "onnx".into(), "cpu_fallback".into()],
        ),
        "onnx" => (
            "onnx".to_string(),
            vec!["onnx".into(), "cpu_fallback".into()],
        ),
        _ => ("cpu_fallback".to_string(), vec!["cpu_fallback".into()]),
    }
}

#[derive(Serialize)]
struct BundleManifest<'a> {
    feature_id: &'static str,
    entity_table: &'static str,
    appliance_name: &'a str,
    accelerator_backend: &'a str,
    effective_backend: &'a str,
    bundle_format: &'a str,
    fips_140_3_enabled: bool,
    air_gapped_mode: bool,
    components: &'a [String],
    local_vlm_model: &'a str,
    fallback_chain: &'a [String],
}

fn compute_bundle_sha256(manifest: &BundleManifest<'_>) -> Result<String, KernelError> {
    let bytes = serde_json::to_vec(manifest)?;
    Ok(sha256_hex(&bytes))
}

fn redact_unverified(resp: &mut SovereignGpuApplianceResponse) {
    // Historical metadata digests were never image/archive digests.
    if resp.configuration_sha256.is_empty() {
        resp.configuration_sha256 = std::mem::take(&mut resp.bundle_sha256);
    }
    resp.bundle_sha256.clear();
    resp.effective_backend = "unverified".into();
    resp.fips_140_3_enabled = false;
    resp.air_gap_sla_met = false;
    resp.zero_egress_verified = false;
    resp.execution_plan = vec!["metadata_only_not_provisioned".into()];
    resp.status = if resp.degraded_mode {
        "degraded_metadata_only".into()
    } else {
        "metadata_only_not_provisioned".into()
    };
}

pub struct SovereignGpuApplianceService {
    repo: Arc<WalEntityRepository>,
    _ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl SovereignGpuApplianceService {
    pub fn new(
        repo: Arc<WalEntityRepository>,
        _ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Self {
        Self {
            repo,
            _ledger,
            resilience,
            otel,
        }
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: SovereignGpuApplianceRequest,
    ) -> Result<(SovereignGpuApplianceResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let appliance_name = validate_appliance_name(&req.appliance_name)?;
        let accelerator_backend = validate_backend(&req.accelerator_backend)?;
        let bundle_format = validate_bundle_format(&req.bundle_format)?;
        let local_vlm_model = validate_local_vlm_model(&req.local_vlm_model)?;
        let components = validate_components(&req.components)?;
        validate_sovereign_policy(
            req.fips_140_3_enabled,
            req.air_gapped_mode,
            req.outbound_packet_count,
        )?;

        if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?;
        }
        let execution_plan = vec!["metadata_only_not_provisioned".into()];

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "f62-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let (_, fallback_chain) = compute_fallback_chain(&accelerator_backend, degraded);
        let effective_backend = "unverified".to_string();
        let status = if degraded {
            "degraded_metadata_only".to_string()
        } else {
            "metadata_only_not_provisioned".to_string()
        };
        let air_gap_sla_met = false;
        let zero_egress_verified = false;
        let configuration_sha256 = compute_bundle_sha256(&BundleManifest {
            feature_id: FEATURE_ID,
            entity_table: ENTITY_TABLE,
            appliance_name: &appliance_name,
            accelerator_backend: &accelerator_backend,
            effective_backend: &effective_backend,
            bundle_format: &bundle_format,
            fips_140_3_enabled: req.fips_140_3_enabled,
            air_gapped_mode: req.air_gapped_mode,
            components: &components,
            local_vlm_model: &local_vlm_model,
            fallback_chain: &fallback_chain,
        })?;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("CONFIGURATION_ONLY", &status, &bundle_format);
        chain.push(&status, "CONFIGURATION_HASHED", &configuration_sha256[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = SovereignGpuApplianceResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            appliance_name,
            accelerator_backend,
            effective_backend,
            bundle_format,
            fips_140_3_enabled: false,
            air_gapped_mode: req.air_gapped_mode,
            outbound_packet_count: req.outbound_packet_count,
            air_gap_sla_met,
            zero_egress_verified,
            components,
            local_vlm_model,
            fallback_chain,
            bundle_sha256: String::new(),
            configuration_sha256,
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

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "plan_appliance_configuration".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: SovereignGpuApplianceResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        redact_unverified(&mut out);
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<SovereignGpuApplianceResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("appliance {id} not found")))?;
        let mut out: SovereignGpuApplianceResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        redact_unverified(&mut out);
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<SovereignGpuApplianceResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: SovereignGpuApplianceResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                redact_unverified(&mut out);
                out.audit_checksum = rec.audit_checksum;
                out.updated_at_ms = rec.updated_at_ms;
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: SovereignGpuApplianceUpdateRequest,
    ) -> Result<SovereignGpuApplianceResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(name) = req.appliance_name {
            current.appliance_name = validate_appliance_name(&name)?;
        }
        if let Some(backend) = req.accelerator_backend {
            current.accelerator_backend = validate_backend(&backend)?;
        }
        if let Some(fmt) = req.bundle_format {
            current.bundle_format = validate_bundle_format(&fmt)?;
        }
        if let Some(packets) = req.outbound_packet_count {
            current.outbound_packet_count = packets;
        }
        if let Some(components) = req.components {
            current.components = validate_components(&components)?;
        }
        if let Some(model) = req.local_vlm_model {
            current.local_vlm_model = validate_local_vlm_model(&model)?;
        }

        if !current.air_gapped_mode || current.outbound_packet_count != 0 {
            return Err(KernelError::Validation(
                "invalid air-gap configuration intent".into(),
            ));
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let (_, fallback_chain) = compute_fallback_chain(&current.accelerator_backend, degraded);
        current.effective_backend = "unverified".into();
        current.fallback_chain = fallback_chain;
        current.degraded_mode = degraded;
        redact_unverified(&mut current);
        current.configuration_sha256 = compute_bundle_sha256(&BundleManifest {
            feature_id: FEATURE_ID,
            entity_table: ENTITY_TABLE,
            appliance_name: &current.appliance_name,
            accelerator_backend: &current.accelerator_backend,
            effective_backend: &current.effective_backend,
            bundle_format: &current.bundle_format,
            fips_140_3_enabled: current.fips_140_3_enabled,
            air_gapped_mode: current.air_gapped_mode,
            components: &current.components,
            local_vlm_model: &current.local_vlm_model,
            fallback_chain: &current.fallback_chain,
        })?;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push(
            "UPDATED",
            &current.status,
            &current.configuration_sha256[..16],
        );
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
    pub fn build_cloudevent(&self, resp: &SovereignGpuApplianceResponse) -> CloudEventEnvelope {
        CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            {
                let mut sanitized = resp.clone();
                redact_unverified(&mut sanitized);
                serde_json::to_value(sanitized).unwrap_or_default()
            },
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
        SovereignGpuApplianceService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f62.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = SovereignGpuApplianceService::new(
            repo,
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            otel,
        );
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> SovereignGpuApplianceRequest {
        SovereignGpuApplianceRequest {
            id: None,
            appliance_name: "gov-west-h100-pod-01".into(),
            accelerator_backend: "tensorrt".into(),
            bundle_format: "helm".into(),
            fips_140_3_enabled: true,
            air_gapped_mode: true,
            outbound_packet_count: 0,
            components: default_components(),
            local_vlm_model: default_local_vlm_model(),
            dag: None,
            correlation_id: Some("corr-f62".into()),
        }
    }

    #[test]
    fn creates_appliance_with_sha256_bundle_and_zero_egress() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.status, "metadata_only_not_provisioned");
        assert_eq!(resp.effective_backend, "unverified");
        assert_eq!(
            resp.fallback_chain,
            vec!["tensorrt", "onnx", "cpu_fallback"]
        );
        assert!(!resp.air_gap_sla_met);
        assert!(!resp.zero_egress_verified);
        assert!(!resp.fips_140_3_enabled);
        assert_eq!(resp.local_vlm_model, "granite-docling-v2");
        assert_eq!(resp.components, vec!["pdfium", "onnx", "vllm", "postgres"]);
        assert!(resp.bundle_sha256.is_empty());
        assert_eq!(resp.configuration_sha256.len(), 64);
        assert!(
            resp.configuration_sha256
                .chars()
                .all(|c| c.is_ascii_hexdigit())
        );
        assert_eq!(ledger.tenant_total_units("t1"), 0);

        let fetched = svc.get("t1", &resp.id).unwrap();
        assert_eq!(fetched.configuration_sha256, resp.configuration_sha256);
        assert_eq!(svc.list("t1").len(), 1);
    }

    #[test]
    fn rejects_outbound_packets_when_air_gapped() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.outbound_packet_count = 3;
        assert!(matches!(
            svc.create("t1", "idem-egress", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_disabled_fips_or_air_gap_mode() {
        let (_dir, svc, _, _) = make_service();

        let mut no_fips = valid_req();
        no_fips.fips_140_3_enabled = false;
        assert!(matches!(
            svc.create("t1", "idem-no-fips", no_fips),
            Err(KernelError::Validation(_))
        ));

        let mut no_airgap = valid_req();
        no_airgap.air_gapped_mode = false;
        assert!(matches!(
            svc.create("t1", "idem-no-airgap", no_airgap),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_invalid_backend_bundle_empty_name_and_cloud_vlm_endpoints() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_backend = valid_req();
        bad_backend.accelerator_backend = "rocm_beta".into();
        assert!(matches!(
            svc.create("t1", "i-be", bad_backend),
            Err(KernelError::Validation(_))
        ));

        let mut bad_bundle = valid_req();
        bad_bundle.bundle_format = "terraform".into();
        assert!(matches!(
            svc.create("t1", "i-bf", bad_bundle),
            Err(KernelError::Validation(_))
        ));

        let mut empty_name = valid_req();
        empty_name.appliance_name = "   ".into();
        assert!(matches!(
            svc.create("t1", "i-en", empty_name),
            Err(KernelError::Validation(_))
        ));

        for external in [
            "https://api.openai.com/v1/chat/completions",
            "openai/gpt-4o",
            "bedrock/anthropic.claude",
            "   ",
        ] {
            let mut bad_vlm = valid_req();
            bad_vlm.local_vlm_model = external.into();
            assert!(matches!(
                svc.create("t1", &format!("i-vlm-{external}"), bad_vlm),
                Err(KernelError::Validation(_))
            ));
        }
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (a, r1) = svc.create("t1", "idem-x", valid_req()).unwrap();
        let (b, r2) = svc.create("t1", "idem-x", valid_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(a.id, b.id);
        assert_eq!(ledger.tenant_total_units("t1"), 0);

        let mut mod_req = valid_req();
        mod_req.bundle_format = "docker_compose".into();
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_update_recomputes_bundle_hash() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "i-upd", valid_req()).unwrap();

        let updated = svc
            .update(
                "t1",
                &created.id,
                SovereignGpuApplianceUpdateRequest {
                    expected_version: 1,
                    appliance_name: Some("gov-west-h100-pod-02".into()),
                    accelerator_backend: Some("onnx".into()),
                    bundle_format: Some("docker_compose".into()),
                    outbound_packet_count: Some(0),
                    components: None,
                    local_vlm_model: None,
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.accelerator_backend, "onnx");
        assert_eq!(updated.bundle_format, "docker_compose");
        assert_eq!(updated.fallback_chain, vec!["onnx", "cpu_fallback"]);
        assert_ne!(updated.configuration_sha256, created.configuration_sha256);

        let stale = svc.update(
            "t1",
            &created.id,
            SovereignGpuApplianceUpdateRequest {
                expected_version: 1,
                appliance_name: None,
                accelerator_backend: None,
                bundle_format: None,
                outbound_packet_count: None,
                components: None,
                local_vlm_model: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn cross_tenant_isolation_and_hashed_default_ids() {
        let (_dir, svc, _, _) = make_service();
        let (t1_rec, _) = svc.create("t1", "i-t1", valid_req()).unwrap();
        let (t2_rec, _) = svc.create("t2", "i-t2", valid_req()).unwrap();
        assert_ne!(t1_rec.id, t2_rec.id);
        assert!(t1_rec.id.starts_with("f62-"));
        assert!(t2_rec.id.starts_with("f62-"));
        assert!(matches!(
            svc.get("t2", &t1_rec.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(matches!(
            svc.delete("t2", &t1_rec.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(svc.list("t1").len(), 1);
        assert_eq!(svc.list("t2").len(), 1);
    }

    #[test]
    fn degraded_mode_falls_back_to_cpu() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_metadata_only");
        assert_eq!(resp.effective_backend, "unverified");
        assert_eq!(resp.fallback_chain, vec!["cpu_fallback"]);
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "fips".into(),
                    stage: "verify_fips".into(),
                },
                DagNode {
                    id: "bundle".into(),
                    stage: "package_bundle".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "fips".into(),
                    to: "bundle".into(),
                },
                DagEdge {
                    from: "bundle".into(),
                    to: "fips".into(),
                },
            ],
        });
        assert!(matches!(
            svc.create("t1", "i-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_builds_cloudevent() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", valid_req()).unwrap();

        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);
        assert_eq!(ev.source, ROUTE_SHORT);
        assert_eq!(ev.tenant_id, "t1");

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("t1").is_empty());
        assert!(matches!(
            svc.update(
                "t1",
                &created.id,
                SovereignGpuApplianceUpdateRequest {
                    expected_version: 1,
                    appliance_name: Some("resurrect-attempt".into()),
                    accelerator_backend: None,
                    bundle_format: None,
                    outbound_packet_count: None,
                    components: None,
                    local_vlm_model: None,
                },
            ),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 0);
    }
}
