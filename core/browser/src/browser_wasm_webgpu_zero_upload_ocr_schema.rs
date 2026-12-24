//! Schema and strict validation for R34-F08 Browser WASM+WebGPU Zero-Upload OCR.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use tera_rrj_kernel::{AuditTransition, CompiledDag, DagEdge, DagNode, DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F08";
pub const ENTITY_TABLE: &str = "tera_rrj_core_f08_state_f08";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/browser-ocr";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/browser-wasm-webgpu-zero-upload-ocr";
pub const EVENT_TYPE: &str = "com.signet.r34.browser_wasm_webgpu_zero_upload_ocr.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";
pub const MIN_RAM_QUOTA_MB: u32 = 16;
pub const MAX_RAM_QUOTA_MB: u32 = 2048;
pub const MIN_CPU_BUDGET_MS: u32 = 10;
pub const MAX_CPU_BUDGET_MS: u32 = 30_000;

pub const ABI_WEBGPU_V2: &str = "webgpu-wasm-abi-v2";
pub const ABI_WASM_SIMD_V2: &str = "wasm-simd128-abi-v2";
pub const ABI_WASM_SCALAR_V2: &str = "wasm-scalar-abi-v2";

/// Strict allowlisted sandbox capabilities for zero-upload browser OCR isolates.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityGrant {
    OcrRead,
    WebgpuCompute,
    WasmSimd,
    LocalCacheOnly,
}

impl CapabilityGrant {
    /// Parses a capability string against the strict zero-upload allowlist.
    pub fn parse_str(raw: &str) -> Result<Self, KernelError> {
        match raw.trim() {
            "ocr_read" => Ok(Self::OcrRead),
            "webgpu_compute" => Ok(Self::WebgpuCompute),
            "wasm_simd" => Ok(Self::WasmSimd),
            "local_cache_only" => Ok(Self::LocalCacheOnly),
            other => Err(KernelError::Validation(format!(
                "disallowed or unknown capability '{other}'"
            ))),
        }
    }

    /// Returns the canonical snake_case capability name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OcrRead => "ocr_read",
            Self::WebgpuCompute => "webgpu_compute",
            Self::WasmSimd => "wasm_simd",
            Self::LocalCacheOnly => "local_cache_only",
        }
    }
}

/// Request payload to create a Browser WASM+WebGPU Zero-Upload OCR session.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserOcrSessionRequest {
    pub id: Option<String>,
    pub session_label: String,
    pub backend: String,
    pub ram_quota_mb: u32,
    pub cpu_budget_ms: u32,
    pub capabilities: Vec<String>,
    pub wasm_module_sha256: String,
    pub zero_upload_enforced: bool,
    pub dag: Option<DagSpec>,
    pub correlation_id: Option<String>,
}

/// Request payload to update an existing Browser OCR session with optimistic locking.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserOcrUpdateRequest {
    pub expected_version: u64,
    pub ram_quota_mb: Option<u32>,
    pub cpu_budget_ms: Option<u32>,
    pub status_note: Option<String>,
}

/// Response payload describing a persisted Browser WASM+WebGPU Zero-Upload OCR session.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserOcrSessionResponse {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub session_label: String,
    pub backend: String,
    pub selected_abi_version: String,
    pub ram_quota_mb: u32,
    pub cpu_budget_ms: u32,
    pub capabilities: Vec<CapabilityGrant>,
    pub wasm_module_sha256: String,
    pub zero_upload_enforced: bool,
    pub isolate_cold_start_ms: u64,
    pub degraded_fallback: bool,
    pub execution_plan: CompiledDag,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl BrowserOcrSessionRequest {
    /// Validates all zero-upload, backend, module digest, quota, and capability constraints.
    pub fn validate(&self) -> Result<Vec<CapabilityGrant>, KernelError> {
        if !self.zero_upload_enforced {
            return Err(KernelError::Validation(
                "zero_upload_enforced must be true to satisfy zero-upload privacy guarantee".into(),
            ));
        }

        if let Some(custom_id) = &self.id {
            let trimmed = custom_id.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || !trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(KernelError::Validation(
                    "invalid session id: must be 1..=128 ASCII alphanumeric, '-', or '_' chars"
                        .into(),
                ));
            }
        }

        let label = self.session_label.trim();
        if label.is_empty()
            || label.len() > 160
            || label.chars().any(char::is_control)
            || label.contains("..")
            || label.contains('/')
            || label.contains('\\')
        {
            return Err(KernelError::Validation("invalid session_label".into()));
        }

        if !matches!(
            self.backend.as_str(),
            "webgpu" | "wasm-simd" | "wasm-scalar"
        ) {
            return Err(KernelError::Validation(format!(
                "unsupported backend '{}', expected one of webgpu, wasm-simd, wasm-scalar",
                self.backend
            )));
        }

        if self.wasm_module_sha256.len() != 64 || hex::decode(&self.wasm_module_sha256).is_err() {
            return Err(KernelError::Validation(
                "wasm_module_sha256 must be exactly 64 hexadecimal characters".into(),
            ));
        }

        if !(MIN_RAM_QUOTA_MB..=MAX_RAM_QUOTA_MB).contains(&self.ram_quota_mb) {
            return Err(KernelError::Validation(format!(
                "ram_quota_mb must be between {MIN_RAM_QUOTA_MB} and {MAX_RAM_QUOTA_MB}"
            )));
        }

        if !(MIN_CPU_BUDGET_MS..=MAX_CPU_BUDGET_MS).contains(&self.cpu_budget_ms) {
            return Err(KernelError::Validation(format!(
                "cpu_budget_ms must be between {MIN_CPU_BUDGET_MS} and {MAX_CPU_BUDGET_MS}"
            )));
        }

        if self.capabilities.is_empty() {
            return Err(KernelError::Validation(
                "capabilities must contain at least one allowlisted grant".into(),
            ));
        }

        let mut deduped = BTreeSet::new();
        for cap in &self.capabilities {
            deduped.insert(CapabilityGrant::parse_str(cap)?);
        }

        Ok(deduped.into_iter().collect())
    }

    /// Computes a deterministic BLAKE3 fingerprint for idempotency conflict detection.
    #[must_use]
    pub fn canonical_fingerprint(&self) -> String {
        let mut sorted_caps = self.capabilities.clone();
        sorted_caps.sort();
        sorted_caps.dedup();
        let payload = serde_json::json!({
            "schema_version": SCHEMA_VERSION_V2,
            "id": self.id.as_deref().map(str::trim),
            "session_label": self.session_label.trim(),
            "backend": self.backend,
            "ram_quota_mb": self.ram_quota_mb,
            "cpu_budget_ms": self.cpu_budget_ms,
            "capabilities": sorted_caps,
            "wasm_module_sha256": self.wasm_module_sha256.to_ascii_lowercase(),
            "zero_upload_enforced": self.zero_upload_enforced,
            "dag": self.dag,
        });
        blake3::hash(payload.to_string().as_bytes())
            .to_hex()
            .to_string()
    }
}

impl BrowserOcrUpdateRequest {
    /// Validates update request bounds before acquiring optimistic lock.
    pub fn validate(&self) -> Result<(), KernelError> {
        if self.expected_version == 0 {
            return Err(KernelError::Validation(
                "expected_version must be >= 1".into(),
            ));
        }
        if let Some(ram) = self.ram_quota_mb
            && !(MIN_RAM_QUOTA_MB..=MAX_RAM_QUOTA_MB).contains(&ram)
        {
            return Err(KernelError::Validation(format!(
                "ram_quota_mb must be between {MIN_RAM_QUOTA_MB} and {MAX_RAM_QUOTA_MB}"
            )));
        }
        if let Some(cpu) = self.cpu_budget_ms
            && !(MIN_CPU_BUDGET_MS..=MAX_CPU_BUDGET_MS).contains(&cpu)
        {
            return Err(KernelError::Validation(format!(
                "cpu_budget_ms must be between {MIN_CPU_BUDGET_MS} and {MAX_CPU_BUDGET_MS}"
            )));
        }
        if let Some(note) = &self.status_note
            && (note.len() > 256 || note.chars().any(char::is_control))
        {
            return Err(KernelError::Validation(
                "status_note must be <= 256 printable characters".into(),
            ));
        }
        Ok(())
    }
}

/// Default deterministic 6-stage Browser WASM+WebGPU Zero-Upload OCR DAG.
#[must_use]
pub fn default_browser_ocr_dag() -> DagSpec {
    DagSpec {
        nodes: vec![
            DagNode {
                id: "n1_verify_wasm".into(),
                stage: "verify_wasm_sha256_integrity".into(),
            },
            DagNode {
                id: "n2_init_isolate".into(),
                stage: "init_zero_upload_sandbox".into(),
            },
            DagNode {
                id: "n3_probe_backend".into(),
                stage: "probe_webgpu_wasm_backend".into(),
            },
            DagNode {
                id: "n4_preprocess".into(),
                stage: "canvas_preprocess_local".into(),
            },
            DagNode {
                id: "n5_infer_ocr".into(),
                stage: "run_local_ocr_inference".into(),
            },
            DagNode {
                id: "n6_postprocess".into(),
                stage: "assemble_ocr_layout_and_audit".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "n1_verify_wasm".into(),
                to: "n2_init_isolate".into(),
            },
            DagEdge {
                from: "n2_init_isolate".into(),
                to: "n3_probe_backend".into(),
            },
            DagEdge {
                from: "n3_probe_backend".into(),
                to: "n4_preprocess".into(),
            },
            DagEdge {
                from: "n4_preprocess".into(),
                to: "n5_infer_ocr".into(),
            },
            DagEdge {
                from: "n5_infer_ocr".into(),
                to: "n6_postprocess".into(),
            },
        ],
    }
}
