//! Feature `R34-F79`: Open-Weight AI Model Research & Commercial-Safe License Registry
//! (`ocr/open-weight-model-matrix`).
//!
//! Audits and registers commercial-safe open-weight OCR/VLM model candidates (e.g.,
//! `Granite Docling V2`, `PaddleOCR-VL`, `PP-OCRv6`, `olmOCR-2-7B`, `dots.ocr`) with modality,
//! parameter count, VRAM requirement (`vram_gb`), throughput (`pages_per_sec`), and
//! `weight_license`. Strictly rejects copyleft/restricted licenses outside
//! `ALLOWED_LICENSES` (`apache-2.0`, `mit`, `bsd-3-clause`) and blocked model families
//! (`surya`, `chandra`) with `KernelError::Validation` (400). Computes the optimal model
//! recommendation within `max_vram_gb` and `min_pages_per_sec` constraints and seals a
//! deterministic BLAKE3 digest (`matrix_digest_blake3`).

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

pub const FEATURE_ID: &str = "R34-F79";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/open-weight-model-matrix";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/open-weight-ai-model-research";
pub const EVENT_TYPE: &str = "com.signet.r34.open_weight_ai_model_research.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_open_weight_model_matrix_f79";
pub const ALLOWED_LICENSES: &[&str] = &["apache-2.0", "mit", "bsd-3-clause"];
pub const BLOCKED_MODELS: &[&str] = &["surya", "chandra"];
pub const DEFAULT_MAX_USAGE_UNITS_PER_TENANT: u64 = 1_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelCandidate {
    pub model_name: String,
    pub modality: String,
    pub parameter_count_billions: f64,
    pub vram_gb: f64,
    pub pages_per_sec: f64,
    pub weight_license: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenWeightModelMatrixRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub matrix_name: String,
    pub max_vram_gb: f64,
    pub min_pages_per_sec: f64,
    pub candidates: Vec<ModelCandidate>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenWeightModelMatrixUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub max_vram_gb: Option<f64>,
    #[serde(default)]
    pub min_pages_per_sec: Option<f64>,
    #[serde(default)]
    pub candidates: Option<Vec<ModelCandidate>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenWeightModelMatrixResponse {
    pub id: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub matrix_name: String,
    pub max_vram_gb: f64,
    pub min_pages_per_sec: f64,
    pub candidates: Vec<ModelCandidate>,
    pub recommended_model: Option<String>,
    pub constraint_satisfied: bool,
    pub matrix_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub audit_chain: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn validate_license(license: &str) -> Result<String, KernelError> {
    let normalized = license.trim().to_ascii_lowercase();
    if !ALLOWED_LICENSES.contains(&normalized.as_str()) {
        return Err(KernelError::Validation(format!(
            "disallowed weight_license (commercial-safe only): {license}"
        )));
    }
    Ok(normalized)
}

fn validate_model_name(model_name: &str) -> Result<String, KernelError> {
    let trimmed = model_name.trim();
    if trimmed.is_empty() {
        return Err(KernelError::Validation(
            "model_name must be non-empty".into(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    for blocked in BLOCKED_MODELS {
        if lower.contains(blocked) {
            return Err(KernelError::Validation(format!(
                "blocked model family rejected: {model_name}"
            )));
        }
    }
    Ok(trimmed.to_string())
}

fn validate_candidates(candidates: &[ModelCandidate]) -> Result<Vec<ModelCandidate>, KernelError> {
    if candidates.is_empty() {
        return Err(KernelError::Validation(
            "candidates must contain at least one model".into(),
        ));
    }
    let mut normalized = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let model_name = validate_model_name(&candidate.model_name)?;
        let modality = candidate.modality.trim().to_ascii_lowercase();
        if modality.is_empty() {
            return Err(KernelError::Validation(format!(
                "modality must be non-empty for model: {model_name}"
            )));
        }
        if !candidate.parameter_count_billions.is_finite()
            || candidate.parameter_count_billions <= 0.0
        {
            return Err(KernelError::Validation(format!(
                "parameter_count_billions must be finite and > 0 for model: {model_name}"
            )));
        }
        if !candidate.vram_gb.is_finite() || candidate.vram_gb <= 0.0 {
            return Err(KernelError::Validation(format!(
                "vram_gb must be finite and > 0 for model: {model_name}"
            )));
        }
        if !candidate.pages_per_sec.is_finite() || candidate.pages_per_sec <= 0.0 {
            return Err(KernelError::Validation(format!(
                "pages_per_sec must be finite and > 0 for model: {model_name}"
            )));
        }
        let weight_license = validate_license(&candidate.weight_license)?;
        normalized.push(ModelCandidate {
            model_name,
            modality,
            parameter_count_billions: candidate.parameter_count_billions,
            vram_gb: candidate.vram_gb,
            pages_per_sec: candidate.pages_per_sec,
            weight_license,
        });
    }
    Ok(normalized)
}

fn validate_constraints(max_vram_gb: f64, min_pages_per_sec: f64) -> Result<(), KernelError> {
    if !max_vram_gb.is_finite() || max_vram_gb <= 0.0 {
        return Err(KernelError::Validation(
            "max_vram_gb must be a finite positive value".into(),
        ));
    }
    if !min_pages_per_sec.is_finite() || min_pages_per_sec <= 0.0 {
        return Err(KernelError::Validation(
            "min_pages_per_sec must be a finite positive value".into(),
        ));
    }
    Ok(())
}

pub fn validate_request(
    req: &OpenWeightModelMatrixRequest,
) -> Result<Vec<ModelCandidate>, KernelError> {
    let name = req.matrix_name.trim();
    if name.is_empty() || name.contains("..") || name.starts_with('/') {
        return Err(KernelError::Validation(
            "matrix_name must be a non-empty safe identifier".into(),
        ));
    }
    validate_constraints(req.max_vram_gb, req.min_pages_per_sec)?;
    validate_candidates(&req.candidates)
}

/// Selects the optimal model satisfying `vram_gb <= max_vram_gb` and
/// `pages_per_sec >= min_pages_per_sec`. Prefers highest throughput (`pages_per_sec`),
/// tie-breaking by lowest `vram_gb`, then lexicographical `model_name`.
#[must_use]
pub fn recommend_model(
    candidates: &[ModelCandidate],
    max_vram_gb: f64,
    min_pages_per_sec: f64,
) -> Option<String> {
    candidates
        .iter()
        .filter(|c| c.vram_gb <= max_vram_gb && c.pages_per_sec >= min_pages_per_sec)
        .max_by(|a, b| {
            a.pages_per_sec
                .total_cmp(&b.pages_per_sec)
                .then_with(|| b.vram_gb.total_cmp(&a.vram_gb))
                .then_with(|| b.model_name.cmp(&a.model_name))
        })
        .map(|c| c.model_name.clone())
}

/// Computes a deterministic BLAKE3 digest for the audited model matrix.
#[must_use]
pub fn compute_matrix_digest_blake3(
    matrix_name: &str,
    max_vram_gb: f64,
    min_pages_per_sec: f64,
    recommended_model: Option<&str>,
    candidates: &[ModelCandidate],
) -> String {
    let mut entries: Vec<String> = candidates
        .iter()
        .map(|c| {
            format!(
                "{}:{}:{:.3}:{:.3}:{:.3}:{}",
                c.model_name,
                c.modality,
                c.parameter_count_billions,
                c.vram_gb,
                c.pages_per_sec,
                c.weight_license
            )
        })
        .collect();
    entries.sort();
    let rec = recommended_model.unwrap_or("none");
    let canonical = format!(
        "{FEATURE_ID}|{matrix_name}|{max_vram_gb:.3}|{min_pages_per_sec:.3}|rec:{rec}|{}",
        entries.join(",")
    );
    blake3_hex(canonical.as_bytes())
}

fn evaluate_status(degraded: bool, constraint_satisfied: bool) -> String {
    if degraded {
        "degraded_cpu_fallback_matrix".to_string()
    } else if constraint_satisfied {
        "matrix_verified".to_string()
    } else {
        "no_candidate_meets_constraints".to_string()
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

pub struct OpenWeightModelMatrixService {
    repo: WalEntityRepository,
    ledger: WalUsageLedger,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
    usage_entries: RwLock<usize>,
}

impl OpenWeightModelMatrixService {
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
        req: OpenWeightModelMatrixRequest,
    ) -> Result<(OpenWeightModelMatrixResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let normalized_candidates = validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "license_and_blocklist_gate".to_string(),
                "constraint_model_rank".to_string(),
                "blake3_matrix_seal".to_string(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "owm-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let recommended_model = recommend_model(
            &normalized_candidates,
            req.max_vram_gb,
            req.min_pages_per_sec,
        );
        let constraint_satisfied = recommended_model.is_some();
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = evaluate_status(degraded, constraint_satisfied);

        let matrix_digest_blake3 = compute_matrix_digest_blake3(
            req.matrix_name.trim(),
            req.max_vram_gb,
            req.min_pages_per_sec,
            recommended_model.as_deref(),
            &normalized_candidates,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("LICENSES_AUDITED", "COMMERCIAL_SAFE", actor_id);
        chain.push("COMMERCIAL_SAFE", &status, &matrix_digest_blake3[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = OpenWeightModelMatrixResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            actor_id: actor_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            matrix_name: req.matrix_name.trim().to_string(),
            max_vram_gb: req.max_vram_gb,
            min_pages_per_sec: req.min_pages_per_sec,
            candidates: normalized_candidates,
            recommended_model,
            constraint_satisfied,
            matrix_digest_blake3,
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
            action: "register_open_weight_model_matrix".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: OpenWeightModelMatrixResponse = serde_json::from_str(&record.payload_json)?;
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
    ) -> Result<OpenWeightModelMatrixResponse, KernelError> {
        let record = self.repo.get_for_tenant(tenant_id, id).ok_or_else(|| {
            KernelError::NotFound(format!("open weight model matrix {id} not found"))
        })?;
        let mut out: OpenWeightModelMatrixResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    pub fn list(&self, tenant_id: &str) -> Result<Vec<OpenWeightModelMatrixResponse>, KernelError> {
        let mut results = Vec::new();
        for rec in self.repo.list_for_tenant(tenant_id) {
            let mut out: OpenWeightModelMatrixResponse = serde_json::from_str(&rec.payload_json)?;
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
        req: OpenWeightModelMatrixUpdateRequest,
    ) -> Result<OpenWeightModelMatrixResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        let prev_status = current.status.clone();

        if let Some(max_vram_gb) = req.max_vram_gb {
            validate_constraints(max_vram_gb, current.min_pages_per_sec)?;
            current.max_vram_gb = max_vram_gb;
        }
        if let Some(min_pages_per_sec) = req.min_pages_per_sec {
            validate_constraints(current.max_vram_gb, min_pages_per_sec)?;
            current.min_pages_per_sec = min_pages_per_sec;
        }
        if let Some(candidates) = req.candidates {
            current.candidates = validate_candidates(&candidates)?;
        }

        current.recommended_model = recommend_model(
            &current.candidates,
            current.max_vram_gb,
            current.min_pages_per_sec,
        );
        current.constraint_satisfied = current.recommended_model.is_some();

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.actor_id = actor_id.to_string();
        current.status = evaluate_status(degraded, current.constraint_satisfied);
        current.matrix_digest_blake3 = compute_matrix_digest_blake3(
            &current.matrix_name,
            current.max_vram_gb,
            current.min_pages_per_sec,
            current.recommended_model.as_deref(),
            &current.candidates,
        );

        let new_checksum = append_transition(
            &mut current.audit_chain,
            &prev_status,
            &current.status,
            &format!("{actor_id}:{}", &current.matrix_digest_blake3[..16]),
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
    ) -> Result<OpenWeightModelMatrixResponse, KernelError> {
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
                        "matrix_name": resp.matrix_name,
                        "max_vram_gb": resp.max_vram_gb,
                        "min_pages_per_sec": resp.min_pages_per_sec,
                        "recommended_model": resp.recommended_model,
                        "constraint_satisfied": resp.constraint_satisfied,
                        "matrix_digest_blake3": resp.matrix_digest_blake3,
                    }),
                )
            })
            .collect();
        Ok(events)
    }

    #[must_use]
    pub fn audit_chain_valid(&self, tenant_id: &str) -> bool {
        self.repo.list_for_tenant(tenant_id).into_iter().all(|rec| {
            let Ok(resp) = serde_json::from_str::<OpenWeightModelMatrixResponse>(&rec.payload_json)
            else {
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
        OpenWeightModelMatrixService,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().expect("tempdir");
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = OpenWeightModelMatrixService::new(dir.path(), Arc::clone(&resilience), otel)
            .expect("create service");
        (dir, svc, resilience)
    }

    fn candidate(
        name: &str,
        modality: &str,
        params_b: f64,
        vram_gb: f64,
        pages_per_sec: f64,
        license: &str,
    ) -> ModelCandidate {
        ModelCandidate {
            model_name: name.into(),
            modality: modality.into(),
            parameter_count_billions: params_b,
            vram_gb,
            pages_per_sec,
            weight_license: license.into(),
        }
    }

    fn sample_req() -> OpenWeightModelMatrixRequest {
        OpenWeightModelMatrixRequest {
            id: None,
            matrix_name: "r34-open-weight-ocr-matrix".into(),
            max_vram_gb: 8.0,
            min_pages_per_sec: 5.0,
            candidates: vec![
                candidate("Granite Docling V2", "vlm", 0.258, 4.0, 12.5, "Apache-2.0"),
                candidate("PaddleOCR-VL", "vlm", 0.9, 6.5, 9.2, "apache-2.0"),
                candidate("PP-OCRv6", "ocr_pipeline", 0.12, 2.0, 18.0, "apache-2.0"),
                candidate("olmOCR-2-7B", "vlm", 7.0, 16.0, 4.5, "apache-2.0"),
                candidate("dots.ocr", "multimodal_doc", 1.7, 7.5, 7.8, "mit"),
            ],
            dag: None,
            correlation_id: Some("corr-f79".into()),
        }
    }

    #[test]
    fn selects_apache_candidate_within_vram_and_throughput_budget() {
        let (_dir, svc, _) = make_service();
        let (resp, replayed) = svc
            .execute("t1", "actor-1", "idem-1", sample_req())
            .unwrap();
        assert!(!replayed);
        assert!(resp.constraint_satisfied);
        assert_eq!(resp.recommended_model.as_deref(), Some("PP-OCRv6"));
        assert_eq!(resp.status, "matrix_verified");
        assert_eq!(resp.matrix_digest_blake3.len(), 64);
        assert!(svc.audit_chain_valid("t1"));
        assert_eq!(svc.usage_ledger_len(), 1);

        let events = svc.stream_events("t1", &resp.id).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].specversion, "1.0");
        assert_eq!(events[0].event_type, EVENT_TYPE);

        // VLM-only subset selects Granite Docling V2 over PaddleOCR-VL within 8 GB VRAM.
        let mut vlm_only = sample_req();
        vlm_only.candidates = vec![
            candidate("Granite Docling V2", "vlm", 0.258, 4.0, 12.5, "Apache-2.0"),
            candidate("PaddleOCR-VL", "vlm", 0.9, 6.5, 9.2, "apache-2.0"),
            candidate("olmOCR-2-7B", "vlm", 7.0, 16.0, 4.5, "apache-2.0"),
        ];
        let (vlm_resp, _) = svc.execute("t1", "actor-1", "idem-vlm", vlm_only).unwrap();
        assert_eq!(
            vlm_resp.recommended_model.as_deref(),
            Some("Granite Docling V2")
        );

        // Unsatisfiable constraints report no_candidate_meets_constraints cleanly.
        let mut tight = sample_req();
        tight.max_vram_gb = 1.0;
        let (tight_resp, _) = svc.execute("t1", "actor-1", "idem-tight", tight).unwrap();
        assert!(!tight_resp.constraint_satisfied);
        assert!(tight_resp.recommended_model.is_none());
        assert_eq!(tight_resp.status, "no_candidate_meets_constraints");
    }

    #[test]
    fn rejects_copyleft_and_restricted_licenses() {
        let (_dir, svc, _) = make_service();

        for bad_license in ["GPL-3.0", "AGPL-3.0", "CC-BY-NC-4.0", "Proprietary"] {
            let mut req = sample_req();
            req.candidates.push(candidate(
                "RestrictedOCR",
                "vlm",
                3.0,
                6.0,
                8.0,
                bad_license,
            ));
            let err = svc
                .execute("t1", "actor-1", &format!("idem-{bad_license}"), req)
                .unwrap_err();
            assert_eq!(err.status_code(), 400);
        }
    }

    #[test]
    fn rejects_blocked_surya_and_chandra_models() {
        let (_dir, svc, _) = make_service();

        for blocked in ["Surya-OCR-2", "chandra-vlm-base"] {
            let mut req = sample_req();
            req.candidates
                .push(candidate(blocked, "vlm", 1.5, 5.0, 10.0, "apache-2.0"));
            let err = svc
                .execute("t1", "actor-1", &format!("idem-{blocked}"), req)
                .unwrap_err();
            assert_eq!(err.status_code(), 400);
        }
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
        modified.max_vram_gb = 24.0;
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
                OpenWeightModelMatrixUpdateRequest {
                    expected_version: 1,
                    max_vram_gb: Some(16.0),
                    min_pages_per_sec: Some(4.0),
                    candidates: Some(vec![
                        candidate("olmOCR-2-7B", "vlm", 7.0, 16.0, 4.5, "apache-2.0"),
                        candidate("PaddleOCR-VL", "vlm", 0.9, 6.5, 9.2, "bsd-3-clause"),
                    ]),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.recommended_model.as_deref(), Some("PaddleOCR-VL"));
        assert_eq!(updated.audit_chain.len(), 3);
        assert!(svc.audit_chain_valid("t1"));

        let err = svc
            .update(
                "t1",
                "actor-2",
                &created.id,
                OpenWeightModelMatrixUpdateRequest {
                    expected_version: 1,
                    max_vram_gb: Some(12.0),
                    min_pages_per_sec: None,
                    candidates: None,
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
                    id: "audit".into(),
                    stage: "audit".into(),
                },
                DagNode {
                    id: "seal".into(),
                    stage: "seal".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "audit".into(),
                    to: "seal".into(),
                },
                DagEdge {
                    from: "seal".into(),
                    to: "audit".into(),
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
        assert_eq!(deg.status, "degraded_cpu_fallback_matrix");

        let (norm, _) = svc
            .execute("t-ok", "actor-o", "idem-ok", sample_req())
            .unwrap();
        assert!(!norm.degraded_mode);
        assert_eq!(norm.status, "matrix_verified");
    }

    #[test]
    fn wal_reload_preserves_state_and_usage_count_across_restart() {
        let dir = tempdir().expect("tempdir");
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));

        let created_id = {
            let svc = OpenWeightModelMatrixService::new(
                dir.path(),
                Arc::clone(&resilience),
                Arc::clone(&otel),
            )
            .expect("open 1");
            let (resp, _) = svc
                .execute("t1", "actor-1", "idem-r", sample_req())
                .unwrap();
            assert_eq!(svc.usage_ledger_len(), 1);
            resp.id
        };

        let reloaded =
            OpenWeightModelMatrixService::new(dir.path(), resilience, otel).expect("open 2");
        let fetched = reloaded.get("t1", &created_id).unwrap();
        assert_eq!(fetched.id, created_id);
        assert_eq!(fetched.status, "matrix_verified");
        assert!(reloaded.audit_chain_valid("t1"));
        assert_eq!(reloaded.usage_ledger_len(), 1);
    }
}
