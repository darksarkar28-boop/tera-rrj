//! Schema, progressive-disclosure state machine, and validation contracts for Feature `R34-F19`
//! (Zero-Friction Importer & Interactive Templates).

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{AuditTransition, DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F19";
pub const ENTITY_TABLE: &str = "tera_rrj_onboarding_progress_f19";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/onboarding";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/zero-friction-importer-interactive-templates";
pub const EVENT_TYPE: &str = "com.signet.r34.zero_friction_importer_interactive_templates.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";

pub const STARTER_DEMO_SOURCE: &str = "starter_demo";
pub const IMPORT_SOURCE_ALLOWLIST: &[&str] = &[
    STARTER_DEMO_SOURCE,
    "pdf_upload",
    "google_drive",
    "s3_bucket",
    "notion_export",
    "csv_bundle",
];

pub const TEMPLATE_ID_ALLOWLIST: &[&str] = &[
    "invoice_ap",
    "kyc_onboarding",
    "legal_redline",
    "academic_rag",
    "clinical_htr",
];

pub const MIN_SAMPLE_DOC_COUNT: u32 = 1;
pub const MAX_SAMPLE_DOC_COUNT: u32 = 500;
pub const MAX_LCP_TARGET_MS: u32 = 1200;
pub const OFFLINE_STARTER_TEMPLATE_PACK: &str = "starter_offline_pack_v1";

pub type OnboardingError = KernelError;

/// Progressive-disclosure onboarding stages enforcing forward-only transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingStage {
    Welcome,
    SourceConnected,
    TemplateSelected,
    FirstImportVerified,
    Completed,
}

impl OnboardingStage {
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Welcome => 0,
            Self::SourceConnected => 1,
            Self::TemplateSelected => 2,
            Self::FirstImportVerified => 3,
            Self::Completed => 4,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Welcome => "welcome",
            Self::SourceConnected => "source_connected",
            Self::TemplateSelected => "template_selected",
            Self::FirstImportVerified => "first_import_verified",
            Self::Completed => "completed",
        }
    }

    /// Requires the next milestone; clients cannot skip a prerequisite.
    pub fn validate_transition(self, next: Self) -> Result<(), OnboardingError> {
        if next.rank() != self.rank() + 1 {
            return Err(KernelError::Validation(format!(
                "invalid onboarding stage transition '{}' -> '{}': only the next stage is permitted",
                self.as_str(),
                next.as_str()
            )));
        }
        Ok(())
    }
}

/// Request payload to initialize a zero-friction onboarding & template import session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardingRequest {
    pub id: Option<String>,
    pub workspace_name: String,
    pub import_source: String,
    pub template_id: String,
    pub sample_doc_count: u32,
    pub lcp_target_ms: u32,
    pub dag: Option<DagSpec>,
    pub correlation_id: Option<String>,
}

/// Request payload to advance an onboarding session with optimistic locking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardingUpdateRequest {
    pub expected_version: u64,
    pub next_stage: OnboardingStage,
    pub completed_steps: Vec<String>,
}

/// Synthetic preview parsed from the single bundled starter document for this template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarterPreview {
    pub template_id: String,
    pub title: String,
    pub fields: std::collections::BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StarterImportReceipt {
    pub pack: String,
    pub document_count: u32,
    pub preview: StarterPreview,
}

/// Select the bundled (synthetic) fixture. No connector network or user files are involved.
pub fn starter_template(template_id: &str) -> Result<StarterPreview, OnboardingError> {
    let catalog: Vec<StarterPreview> =
        serde_json::from_str(include_str!("../assets/starter_templates.v1.json"))?;
    catalog
        .into_iter()
        .find(|item| item.template_id == template_id)
        .ok_or_else(|| KernelError::Validation("Unknown starter template".into()))
}

/// Persisted domain record stored inside the WAL repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingRecord {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub workspace_name: String,
    pub import_source: String,
    pub template_id: String,
    pub template_checksum: String,
    pub stage: OnboardingStage,
    pub completed_steps: Vec<String>,
    pub sample_doc_count: u32,
    pub lcp_target_ms: u32,
    pub degraded_fallback: bool,
    pub offline_template_pack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starter_import: Option<StarterImportReceipt>,
    pub execution_plan: Vec<String>,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Public API response representation for an onboarding session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnboardingResponse {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub workspace_name: String,
    pub import_source: String,
    pub template_id: String,
    pub template_checksum: String,
    pub stage: OnboardingStage,
    pub completed_steps: Vec<String>,
    pub sample_doc_count: u32,
    pub lcp_target_ms: u32,
    pub degraded_fallback: bool,
    pub offline_template_pack: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starter_import: Option<StarterImportReceipt>,
    pub execution_plan: Vec<String>,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl From<OnboardingRecord> for OnboardingResponse {
    fn from(rec: OnboardingRecord) -> Self {
        Self {
            id: rec.id,
            tenant_id: rec.tenant_id,
            version: rec.version,
            status: rec.status,
            workspace_name: rec.workspace_name,
            import_source: rec.import_source,
            template_id: rec.template_id,
            template_checksum: rec.template_checksum,
            stage: rec.stage,
            completed_steps: rec.completed_steps,
            sample_doc_count: rec.sample_doc_count,
            lcp_target_ms: rec.lcp_target_ms,
            degraded_fallback: rec.degraded_fallback,
            offline_template_pack: rec.offline_template_pack,
            starter_import: rec.starter_import,
            execution_plan: rec.execution_plan,
            audit_checksum: rec.audit_checksum,
            transitions: rec.transitions,
            created_at_ms: rec.created_at_ms,
            updated_at_ms: rec.updated_at_ms,
        }
    }
}

/// Computes a deterministic lowercase hex BLAKE3 checksum for the selected template configuration.
#[must_use]
pub fn compute_template_checksum(
    workspace_name: &str,
    import_source: &str,
    template_id: &str,
    sample_doc_count: u32,
    lcp_target_ms: u32,
    offline_pack: Option<&str>,
) -> String {
    let canonical = format!(
        "{FEATURE_ID}|{SCHEMA_VERSION_V2}|{}|{import_source}|{template_id}|{sample_doc_count}|{lcp_target_ms}|{}",
        workspace_name.trim(),
        offline_pack.unwrap_or("live_catalog"),
    );
    hex::encode(blake3::hash(canonical.as_bytes()).as_bytes())
}

/// Validates an incoming [`OnboardingRequest`] against allowlists and SLA/range bounds.
pub fn validate_request(req: &OnboardingRequest) -> Result<(), OnboardingError> {
    let ws = req.workspace_name.trim();
    if ws.is_empty() || ws.len() > 128 || ws.contains("..") || ws.chars().any(char::is_control) {
        return Err(KernelError::Validation(
            "workspace_name must be 1..=128 printable characters without path traversal".into(),
        ));
    }
    if !IMPORT_SOURCE_ALLOWLIST.contains(&req.import_source.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported import_source '{}'; allowed: {}",
            req.import_source,
            IMPORT_SOURCE_ALLOWLIST.join(", ")
        )));
    }
    if !TEMPLATE_ID_ALLOWLIST.contains(&req.template_id.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported template_id '{}'; allowed: {}",
            req.template_id,
            TEMPLATE_ID_ALLOWLIST.join(", ")
        )));
    }
    if !(MIN_SAMPLE_DOC_COUNT..=MAX_SAMPLE_DOC_COUNT).contains(&req.sample_doc_count) {
        return Err(KernelError::Validation(format!(
            "sample_doc_count {} must be within {}..={}",
            req.sample_doc_count, MIN_SAMPLE_DOC_COUNT, MAX_SAMPLE_DOC_COUNT
        )));
    }
    if req.import_source == STARTER_DEMO_SOURCE && req.sample_doc_count != 1 {
        return Err(KernelError::Validation(
            "starter_demo imports exactly one bundled document".into(),
        ));
    }
    if req.lcp_target_ms == 0 || req.lcp_target_ms > MAX_LCP_TARGET_MS {
        return Err(KernelError::Validation(format!(
            "lcp_target_ms {} must be within 1..={MAX_LCP_TARGET_MS}",
            req.lcp_target_ms
        )));
    }
    Ok(())
}

/// Validates an [`OnboardingUpdateRequest`] against the current stage and step invariants.
pub fn validate_update_request(
    current_stage: OnboardingStage,
    req: &OnboardingUpdateRequest,
) -> Result<(), OnboardingError> {
    current_stage.validate_transition(req.next_stage)?;
    if req.completed_steps.len() > 32 {
        return Err(KernelError::Validation(
            "Too many reported client steps".into(),
        ));
    }
    for step in &req.completed_steps {
        let trimmed = step.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || trimmed.contains("..")
            || trimmed.chars().any(char::is_control)
        {
            return Err(KernelError::Validation(
                "completed_steps entries must be 1..=128 printable characters without path traversal"
                    .into(),
            ));
        }
    }
    Ok(())
}
