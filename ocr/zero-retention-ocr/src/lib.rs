//! Feature `R34-F53`: Zero-Retention R08 E2EE Memory-Only OCR Mode (`ocr/zero-retention-ocr`).
//!
//! The legacy service is metadata-only; plaintext admission and fabricated
//! compliance/wipe receipts are disabled. A separate Linux worker admits an
//! authenticated encrypted buffer under OS process controls; it is not OCR.
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::ptr::write_volatile;
use std::sync::Arc;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};
use zeroize::Zeroize;

pub const FEATURE_ID: &str = "R34-F53";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/zero-retention-ocr";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/zero-retention-r08-e2ee-memory-only-ocr-mode";
pub const EVENT_TYPE: &str = "com.signet.r34.zero_retention_r08_e2ee_memory_only_ocr_mode.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_zero_retention_ocr_f53";
pub const ALLOWED_VLLM_MODES: &[&str] = &["local", "vpc", "airgapped"];
pub const ALLOWED_COMPLIANCE_FRAMEWORKS: &[&str] = &["HIPAA", "SOC2", "GDPR"];

/// Ephemeral memory buffer that explicitly zeroizes its contents via volatile writes on wipe and drop.
pub struct EphemeralBuffer {
    bytes: Vec<u8>,
    wiped: bool,
}

impl EphemeralBuffer {
    #[must_use]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            wiped: false,
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[must_use]
    pub fn is_wiped(&self) -> bool {
        self.wiped
    }

    /// Explicitly overwrites every byte in the buffer with `0u8` using volatile writes
    /// and a compiler fence so the optimizer cannot elide zeroization.
    pub fn wipe_now(&mut self) {
        if !self.wiped {
            for b in &mut self.bytes {
                // SAFETY: `b` is a valid, aligned, exclusively borrowed mutable reference.
                unsafe {
                    write_volatile(b, 0u8);
                }
            }
            compiler_fence(Ordering::SeqCst);
            self.bytes.clear();
            self.bytes.shrink_to_fit();
            self.wiped = true;
        }
    }
}

impl Drop for EphemeralBuffer {
    fn drop(&mut self) {
        self.wipe_now();
    }
}

/// Unverified legacy flags. Only all-false is admitted by the metadata route.
#[derive(Debug, Default, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct SecurityPosture {
    #[serde(default)]
    pub mlock_enabled: bool,
    #[serde(default)]
    pub core_dumps_disabled: bool,
    #[serde(default)]
    pub swap_disabled: bool,
    #[serde(default)]
    pub memory_only_mode: bool,
    #[serde(default)]
    pub zdr_enforced: bool,
}

fn default_compliance() -> Vec<String> {
    Vec::new()
}

fn default_vllm_mode() -> String {
    "local".to_string()
}

/// Historical serialization schema only. Legacy proofs were not verified
/// process evidence and are never issued or exposed by the metadata service.
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct WipeProof {
    pub session_id: String,
    pub buffer_sha256: String,
    pub buffer_blake3: String,
    pub bytes_processed: usize,
    pub bytes_written_to_disk: u64,
    pub zeroization_passes: u8,
    pub wiped_at_rfc3339: String,
    pub wipe_proof_signature: String,
}

#[derive(Serialize, Deserialize)]
pub struct ZeroRetentionOcrRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub session_label: String,
    pub vllm_endpoint: String,
    #[serde(default = "default_vllm_mode")]
    pub vllm_mode: String,
    /// Deprecated compatibility input. Nonempty plaintext is rejected and
    /// wiped from this owned String; ingress copies are not protected.
    #[serde(default, skip_serializing)]
    pub raw_document_payload: String,
    pub e2ee_key_id: String,
    #[serde(default = "default_compliance")]
    pub compliance_frameworks: Vec<String>,
    #[serde(default)]
    pub security_posture: SecurityPosture,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroRetentionOcrUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub session_label: Option<String>,
    #[serde(default)]
    pub vllm_endpoint: Option<String>,
    #[serde(default)]
    pub compliance_frameworks: Option<Vec<String>>,
}

/// Metadata-only response; no process attestation or OCR result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroRetentionOcrResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub session_label: String,
    pub vllm_endpoint: String,
    pub vllm_mode: String,
    pub e2ee_key_id: String,
    pub compliance_frameworks: Vec<String>,
    pub security_posture: SecurityPosture,
    pub bytes_written_to_disk: Option<u64>,
    pub wipe_proof: Option<WipeProof>,
    pub ocr_metadata_digest_blake3: String,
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

/// Syntactic metadata validation only; no endpoint is contacted. Accept
/// numeric loopback/private IPs and reject ambiguous authorities/userinfo.
pub fn validate_vllm_endpoint(endpoint: &str) -> Result<(), KernelError> {
    let invalid = || {
        KernelError::Validation("endpoint must be numeric private/loopback HTTP(S) metadata".into())
    };
    if endpoint.len() > 512
        || endpoint
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(invalid());
    }
    let rest = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .ok_or_else(invalid)?;
    let authority = rest.split(['/', '?', '#']).next().ok_or_else(invalid)?;
    let (host, port) = if let Some(a) = authority.strip_prefix('[') {
        let (host, suffix) = a.split_once(']').ok_or_else(invalid)?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').ok_or_else(invalid)?)
        };
        (host, port)
    } else if let Some((host, port)) = authority.split_once(':') {
        (host, Some(port))
    } else {
        (authority, None)
    };
    if let Some(port) = port
        && (port.parse::<u16>().ok().filter(|n| *n > 0).is_none()
            || !port.bytes().all(|v| v.is_ascii_digit()))
    {
        return Err(invalid());
    }
    let ip = host.parse::<IpAddr>().map_err(|_| invalid())?;
    let allowed = match ip {
        IpAddr::V4(v) => v.is_loopback() || v.is_private(),
        IpAddr::V6(v) => v.is_loopback() || (v.segments()[0] & 0xfe00) == 0xfc00,
    };
    if !allowed {
        return Err(invalid());
    }
    Ok(())
}

pub fn validate_compliance_frameworks(frameworks: &[String]) -> Result<(), KernelError> {
    if frameworks.len() > 3 {
        return Err(KernelError::Validation(
            "too many requested frameworks".into(),
        ));
    }
    for fw in frameworks {
        let upper = fw.trim().to_ascii_uppercase();
        if !ALLOWED_COMPLIANCE_FRAMEWORKS.contains(&upper.as_str()) {
            return Err(KernelError::Validation(format!(
                "unsupported compliance framework: {fw}"
            )));
        }
    }
    Ok(())
}

pub fn validate_security_posture(posture: &SecurityPosture) -> Result<(), KernelError> {
    if posture != &SecurityPosture::default() {
        return Err(KernelError::Validation(
            "caller flags cannot attest process security; use encrypted worker".into(),
        ));
    }
    Ok(())
}

fn opaque_meta(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

pub fn validate_request(req: &ZeroRetentionOcrRequest) -> Result<(), KernelError> {
    if !opaque_meta(&req.session_label)
        || req.id.as_deref().is_some_and(|s| !opaque_meta(s))
        || req
            .correlation_id
            .as_deref()
            .is_some_and(|s| !opaque_meta(s))
    {
        return Err(KernelError::Validation("session_label is required".into()));
    }
    if !opaque_meta(&req.e2ee_key_id) {
        return Err(KernelError::Validation("e2ee_key_id is required".into()));
    }
    if !req.raw_document_payload.is_empty() {
        return Err(KernelError::Validation(
            "plaintext admission disabled; use encrypted worker".into(),
        ));
    }
    if !ALLOWED_VLLM_MODES.contains(&req.vllm_mode.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported vllm_mode: {}",
            req.vllm_mode
        )));
    }
    validate_vllm_endpoint(&req.vllm_endpoint)?;
    validate_compliance_frameworks(&req.compliance_frameworks)?;
    validate_security_posture(&req.security_posture)?;
    Ok(())
}

pub struct ZeroRetentionOcrService {
    repo: Arc<WalEntityRepository>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

fn mark_unverified(out: &mut ZeroRetentionOcrResponse) {
    out.status = if out.degraded_mode {
        "metadata_only_degraded"
    } else {
        "metadata_only"
    }
    .into();
    out.security_posture = SecurityPosture::default();
    out.bytes_written_to_disk = None;
    if out.wipe_proof.is_some() {
        out.ocr_metadata_digest_blake3.clear();
    }
    out.wipe_proof = None;
    out.execution_plan = vec!["metadata_only".into()];
}

impl ZeroRetentionOcrService {
    pub fn new(
        repo: Arc<WalEntityRepository>,
        _ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Self {
        Self {
            repo,
            resilience,
            otel,
        }
    }

    /// Metadata-only admission. Never accept plaintext, sign a proof, or bill
    /// OCR from this compatibility route.
    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        mut req: ZeroRetentionOcrRequest,
    ) -> Result<(ZeroRetentionOcrResponse, bool), KernelError> {
        if !req.raw_document_payload.is_empty() {
            req.raw_document_payload.zeroize();
            return Err(KernelError::Validation(
                "plaintext admission disabled; use encrypted worker".into(),
            ));
        }
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;
        if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?;
        }
        let execution_plan = vec!["metadata_only".into()];

        let normalized_frameworks: Vec<String> = req
            .compliance_frameworks
            .iter()
            .map(|f| f.trim().to_ascii_uppercase())
            .collect();

        // Fingerprint strictly from hashes + non-sensitive metadata (never raw text).
        let fingerprint_input = serde_json::json!({
            "id": req.id,
            "session_label": req.session_label,
            "vllm_endpoint": req.vllm_endpoint,
            "vllm_mode": req.vllm_mode,
            "e2ee_key_id": req.e2ee_key_id,
            "compliance_frameworks": normalized_frameworks,
            "security_posture": SecurityPosture::default(),
        });
        let request_digest = blake3_hex(&serde_json::to_vec(&fingerprint_input)?);

        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f53-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = if degraded {
            "metadata_only_degraded".to_string()
        } else {
            "metadata_only".to_string()
        };

        let ocr_metadata_digest_blake3 = request_digest.clone();
        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("ADMITTED", &status, "metadata_only_no_ocr");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = ZeroRetentionOcrResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            session_label: req.session_label,
            vllm_endpoint: req.vllm_endpoint,
            vllm_mode: req.vllm_mode,
            e2ee_key_id: req.e2ee_key_id,
            compliance_frameworks: normalized_frameworks,
            security_posture: SecurityPosture::default(),
            bytes_written_to_disk: None,
            wipe_proof: None,
            ocr_metadata_digest_blake3,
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
            action: "create".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: ZeroRetentionOcrResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        mark_unverified(&mut out);
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<ZeroRetentionOcrResponse, KernelError> {
        let record = self.repo.get_for_tenant(tenant_id, id).ok_or_else(|| {
            KernelError::NotFound(format!("zero-retention OCR session {id} not found"))
        })?;
        let mut out: ZeroRetentionOcrResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        mark_unverified(&mut out);
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<ZeroRetentionOcrResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: ZeroRetentionOcrResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                out.status = rec.status;
                out.audit_checksum = rec.audit_checksum;
                out.updated_at_ms = rec.updated_at_ms;
                mark_unverified(&mut out);
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: ZeroRetentionOcrUpdateRequest,
    ) -> Result<ZeroRetentionOcrResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(label) = req.session_label {
            if !opaque_meta(&label) {
                return Err(KernelError::Validation("session_label is required".into()));
            }
            current.session_label = label;
        }
        if let Some(endpoint) = req.vllm_endpoint {
            validate_vllm_endpoint(&endpoint)?;
            current.vllm_endpoint = endpoint;
        }
        if let Some(frameworks) = req.compliance_frameworks {
            validate_compliance_frameworks(&frameworks)?;
            current.compliance_frameworks = frameworks
                .iter()
                .map(|f| f.trim().to_ascii_uppercase())
                .collect();
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "metadata_only_degraded".to_string()
        } else {
            "metadata_only".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "zdr_metadata_updated");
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
    pub fn build_cloudevent(&self, resp: &ZeroRetentionOcrResponse) -> CloudEventEnvelope {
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
    use std::fs;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service() -> (
        tempfile::TempDir,
        std::path::PathBuf,
        ZeroRetentionOcrService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let wal_path = dir.path().join("f53.wal");
        let repo = Arc::new(WalEntityRepository::open(&wal_path).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            ZeroRetentionOcrService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, wal_path, svc, ledger, resilience)
    }

    fn valid_req(payload: &str) -> ZeroRetentionOcrRequest {
        ZeroRetentionOcrRequest {
            id: None,
            session_label: payload.into(),
            vllm_endpoint: "http://127.0.0.1:8000/v1/chat/completions".into(),
            vllm_mode: "local".into(),
            raw_document_payload: String::new(),
            e2ee_key_id: "r08-e2ee-key-2026-01".into(),
            compliance_frameworks: vec!["HIPAA".into(), "SOC2".into(), "GDPR".into()],
            security_posture: SecurityPosture::default(),
            dag: None,
            correlation_id: Some("corr-f53".into()),
        }
    }

    #[test]
    fn metadata_rejects_plaintext_and_never_signs_or_bills() {
        let (_dir, wal_path, svc, ledger, _) = make_service();
        let canary = "SYNTHETIC-PLAINTEXT-CANARY";
        let mut raw = valid_req("metadata-label");
        raw.raw_document_payload = canary.into();
        assert!(svc.create("t1", "idem-raw", raw).is_err());
        let (resp, replayed) = svc
            .create("t1", "idem-meta", valid_req("metadata-label"))
            .unwrap();
        assert!(!replayed);
        assert_eq!(resp.status, "metadata_only");
        assert_eq!(resp.bytes_written_to_disk, None);
        assert!(resp.wipe_proof.is_none());
        assert_eq!(resp.security_posture, SecurityPosture::default());
        assert_eq!(ledger.tenant_total_units("t1"), 0);
        let contents = fs::read_to_string(&wal_path).unwrap();
        assert!(!contents.contains(canary));
    }

    #[test]
    fn ephemeral_buffer_explicitly_zeroizes_memory() {
        let mut buf = EphemeralBuffer::from_vec(b"TOP-SECRET-R08-PAYLOAD".to_vec());
        assert!(!buf.is_wiped());
        assert_eq!(buf.len(), 22);
        buf.wipe_now();
        assert!(buf.is_wiped());
        assert!(buf.is_empty());
    }

    #[test]
    fn rejects_external_public_cloud_and_metadata_vllm_endpoints() {
        let (_dir, _, svc, _, _) = make_service();
        for bad_url in [
            "https://api.openai.com/v1/chat/completions",
            "https://generativelanguage.googleapis.com/v1beta",
            "https://169.254.169.254/latest/meta-data",
            "ftp://127.0.0.1:8000/model",
        ] {
            let mut req = valid_req("phi-data");
            req.vllm_endpoint = bad_url.into();
            assert!(matches!(
                svc.create("t1", &format!("idem-{bad_url}"), req),
                Err(KernelError::Validation(_))
            ));
        }

        // Valid VPC private IP must succeed.
        let mut vpc_req = valid_req("phi-data-vpc");
        vpc_req.vllm_endpoint = "https://10.42.0.15:8443/v1/ocr".into();
        vpc_req.vllm_mode = "vpc".into();
        assert!(svc.create("t1", "idem-vpc-ok", vpc_req).is_ok());
    }

    #[test]
    fn rejects_caller_security_attestations() {
        let (_dir, _, svc, _, _) = make_service();

        let mut no_mlock = valid_req("phi");
        no_mlock.security_posture.mlock_enabled = true;
        assert!(matches!(
            svc.create("t1", "i-mlock", no_mlock),
            Err(KernelError::Validation(_))
        ));

        let mut dumps_on = valid_req("phi");
        dumps_on.security_posture.core_dumps_disabled = true;
        assert!(matches!(
            svc.create("t1", "i-dump", dumps_on),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, _, svc, ledger, _) = make_service();
        let (a, r1) = svc
            .create("t1", "idem-dup", valid_req("same-payload"))
            .unwrap();
        let (b, r2) = svc
            .create("t1", "idem-dup", valid_req("same-payload"))
            .unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(a.id, b.id);
        assert_eq!(ledger.tenant_total_units("t1"), 0);

        let err = svc
            .create("t1", "idem-dup", valid_req("DIFFERENT-payload"))
            .unwrap_err();
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn optimistic_lock_and_cross_tenant_isolation() {
        let (_dir, _, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "i-lock", valid_req("data")).unwrap();
        assert!(matches!(
            svc.get("t2", &created.id),
            Err(KernelError::NotFound(_))
        ));

        let upd = svc
            .update(
                "t1",
                &created.id,
                ZeroRetentionOcrUpdateRequest {
                    expected_version: 1,
                    session_label: Some("hipaa-updated".into()),
                    vllm_endpoint: Some("https://10.42.0.15:8443/v1".into()),
                    compliance_frameworks: Some(vec!["HIPAA".into()]),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);

        let stale = svc.update(
            "t1",
            &created.id,
            ZeroRetentionOcrUpdateRequest {
                expected_version: 1,
                session_label: Some("stale".into()),
                vllm_endpoint: None,
                compliance_frameworks: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn degraded_mode_and_circuit_breaker() {
        let (_dir, _, svc, _, resilience) = make_service();
        let ts = now_ms();
        for _ in 0..5 {
            resilience.record_pool_failure("t-cb", ts);
        }
        assert!(resilience.is_circuit_open("t-cb", ts));
        let (resp, _) = svc.create("t-cb", "i-cb", valid_req("phi")).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "metadata_only_degraded");

        resilience.set_tenant_degraded("t-deg", true);
        let (deg, _) = svc.create("t-deg", "i-deg", valid_req("phi")).unwrap();
        assert!(deg.degraded_mode);
    }

    #[test]
    fn rate_limiter_returns_429_when_exhausted() {
        let (_dir, _, svc, _, _) = make_service();
        let mut saw_429 = false;
        for i in 0..25 {
            if let Err(err) = svc.create("t-rate", &format!("r-{i}"), valid_req("rate-phi"))
                && err.status_code() == 429
            {
                saw_429 = true;
                break;
            }
        }
        assert!(saw_429, "expected 429 rate limit response");
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, _, svc, _, _) = make_service();
        let mut req = valid_req("dag-payload");
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "admit".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "wipe".into(),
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
    fn soft_delete_prevents_resurrection_and_emits_cloudevent() {
        let (_dir, _, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", valid_req("ephemeral")).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 0);
        assert!(svc.create("t1", "i-del", valid_req("ephemeral")).is_err());
    }
}
