//! Schema and strict validation for R34-F06 Schema-Validated Invoice/KYC Extractor.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use tera_rrj_kernel::{AuditTransition, DagEdge, DagNode, DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F06";
pub const ENTITY_TABLE: &str = "tera_rrj_core_f06_state_f06";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/invoices";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/schema-validated-invoice-kyc-extractor";
pub const EVENT_TYPE: &str = "com.signet.r34.schema_validated_invoice_kyc_extractor.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";

const FORBIDDEN_RAW_KYC_KEYS: &[&str] = &[
    "id_number",
    "raw_id_number",
    "ssn",
    "passport_number",
    "national_id",
    "drivers_license",
    "tax_id_raw",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractionDocumentType {
    Invoice,
    KycId,
    Receipt,
    TaxForm,
}

impl ExtractionDocumentType {
    pub fn parse(raw: &str) -> Result<Self, KernelError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "invoice" => Ok(Self::Invoice),
            "kyc_id" => Ok(Self::KycId),
            "receipt" => Ok(Self::Receipt),
            "tax_form" => Ok(Self::TaxForm),
            other => Err(KernelError::Validation(format!(
                "unsupported doc_type '{other}'; expected invoice, kyc_id, receipt, or tax_form"
            ))),
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Invoice => "invoice",
            Self::KycId => "kyc_id",
            Self::Receipt => "receipt",
            Self::TaxForm => "tax_form",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LineItem {
    pub description: String,
    pub quantity: u64,
    pub unit_price_cents: u64,
    pub amount_cents: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExtractionRequest {
    pub id: Option<String>,
    pub doc_type: String,
    pub document_id: String,
    pub schema_version: Option<String>,
    pub vendor_or_subject: String,
    pub currency: String,
    pub total_cents: u64,
    pub tax_cents: u64,
    pub line_items: Vec<LineItem>,
    pub kyc_fields: BTreeMap<String, String>,
    pub dag: Option<DagSpec>,
    pub correlation_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExtractionUpdateRequest {
    pub expected_version: u64,
    pub vendor_or_subject: Option<String>,
    pub total_cents: Option<u64>,
    pub tax_cents: Option<u64>,
    pub status_note: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExtractionResponse {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub doc_type: String,
    pub document_id: String,
    pub vendor_or_subject: String,
    pub currency: String,
    pub total_cents: u64,
    pub tax_cents: u64,
    pub computed_subtotal_cents: u64,
    pub schema_valid: bool,
    pub extracted_fields_digest: String,
    pub degraded_fallback: bool,
    pub execution_plan: Vec<String>,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Validates an [`ExtractionRequest`] against strict R34-F06 schema, security,
/// arithmetic, and KYC privacy invariants.
pub fn validate_request(req: &ExtractionRequest) -> Result<ExtractionDocumentType, KernelError> {
    if let Some(ref version) = req.schema_version
        && version != SCHEMA_VERSION_V2
    {
        return Err(KernelError::Validation(format!(
            "unsupported schema_version '{version}', expected '{SCHEMA_VERSION_V2}'"
        )));
    }

    if let Some(ref id) = req.id {
        let trimmed = id.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || trimmed.contains("..")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.chars().any(char::is_control)
        {
            return Err(KernelError::Validation("invalid extraction id".into()));
        }
    }

    let doc_id = req.document_id.trim();
    if doc_id.is_empty()
        || doc_id.len() > 160
        || doc_id.contains("..")
        || doc_id.contains('/')
        || doc_id.contains('\\')
        || doc_id.chars().any(char::is_control)
    {
        return Err(KernelError::Validation(
            "invalid document_id: must be non-empty without path traversal or control characters"
                .into(),
        ));
    }

    let parsed_doc_type = ExtractionDocumentType::parse(&req.doc_type)?;

    let vendor = req.vendor_or_subject.trim();
    if vendor.is_empty() || vendor.len() > 256 || vendor.chars().any(char::is_control) {
        return Err(KernelError::Validation(
            "vendor_or_subject must be non-empty and <= 256 printable characters".into(),
        ));
    }

    if req.currency.len() != 3 || !req.currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(KernelError::Validation(format!(
            "invalid currency '{}': must be a 3-letter uppercase ISO-4217 code",
            req.currency
        )));
    }

    if !req.line_items.is_empty() {
        let mut subtotal: u64 = 0;
        for (idx, item) in req.line_items.iter().enumerate() {
            if item.description.trim().is_empty() || item.description.len() > 512 {
                return Err(KernelError::Validation(format!(
                    "line_items[{idx}].description must be non-empty and <= 512 characters"
                )));
            }
            if item.quantity == 0 {
                return Err(KernelError::Validation(format!(
                    "line_items[{idx}].quantity must be greater than zero"
                )));
            }
            subtotal = subtotal.checked_add(item.amount_cents).ok_or_else(|| {
                KernelError::Validation("line_items amount_cents sum overflowed u64".into())
            })?;
        }
        let expected_total = subtotal
            .checked_add(req.tax_cents)
            .ok_or_else(|| KernelError::Validation("subtotal + tax_cents overflowed u64".into()))?;
        if expected_total != req.total_cents {
            return Err(KernelError::Validation(format!(
                "arithmetic mismatch: line_items sum ({subtotal}) + tax_cents ({}) != total_cents ({})",
                req.tax_cents, req.total_cents
            )));
        }
    } else if req.tax_cents > req.total_cents {
        return Err(KernelError::Validation(format!(
            "tax_cents ({}) cannot exceed total_cents ({})",
            req.tax_cents, req.total_cents
        )));
    }

    for key in req.kyc_fields.keys() {
        let lower = key.trim().to_ascii_lowercase();
        if FORBIDDEN_RAW_KYC_KEYS.contains(&lower.as_str()) {
            return Err(KernelError::Validation(format!(
                "raw unmasked KYC field '{key}' is prohibited; provide a hashed digest in 'id_number_hash'"
            )));
        }
    }

    if parsed_doc_type == ExtractionDocumentType::KycId {
        let full_name = req
            .kyc_fields
            .get("full_name")
            .map(|s| s.trim())
            .unwrap_or("");
        if full_name.is_empty() || full_name.chars().any(char::is_control) {
            return Err(KernelError::Validation(
                "kyc_id extraction requires non-empty kyc_fields['full_name']".into(),
            ));
        }

        let id_hash = req
            .kyc_fields
            .get("id_number_hash")
            .map(|s| s.trim())
            .unwrap_or("");
        let stripped_hash = id_hash
            .strip_prefix("blake3:")
            .or_else(|| id_hash.strip_prefix("sha256:"))
            .unwrap_or(id_hash);
        if stripped_hash.len() < 16 || !stripped_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(KernelError::Validation(
                "kyc_id extraction requires hex-encoded hashed kyc_fields['id_number_hash'] (>= 16 hex chars); never store raw unmasked IDs".into(),
            ));
        }
    }

    Ok(parsed_doc_type)
}

/// Computes a lowercase hex BLAKE3 digest using `blake3` and `hex`.
#[must_use]
pub fn blake3_digest_hex(bytes: &[u8]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize().as_bytes())
}

/// Computes a deterministic BLAKE3 fingerprint for idempotency conflict detection.
#[must_use]
pub fn canonical_request_fingerprint(req: &ExtractionRequest) -> String {
    let payload = serde_json::json!({
        "id": req.id,
        "doc_type": req.doc_type.trim().to_ascii_lowercase(),
        "document_id": req.document_id.trim(),
        "schema_version": req.schema_version.as_deref().unwrap_or(SCHEMA_VERSION_V2),
        "vendor_or_subject": req.vendor_or_subject.trim(),
        "currency": req.currency,
        "total_cents": req.total_cents,
        "tax_cents": req.tax_cents,
        "line_items": req.line_items,
        "kyc_fields": req.kyc_fields,
        "dag": req.dag,
    });
    blake3_digest_hex(payload.to_string().as_bytes())
}

/// Computes a real BLAKE3 digest over the canonical extracted fields.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_extracted_fields_digest(
    doc_type: &str,
    document_id: &str,
    vendor_or_subject: &str,
    currency: &str,
    total_cents: u64,
    tax_cents: u64,
    computed_subtotal_cents: u64,
    line_items: &[LineItem],
    kyc_fields: &BTreeMap<String, String>,
    degraded_fallback: bool,
) -> String {
    let canonical = serde_json::json!({
        "schema_version": SCHEMA_VERSION_V2,
        "doc_type": doc_type,
        "document_id": document_id,
        "vendor_or_subject": vendor_or_subject,
        "currency": currency,
        "total_cents": total_cents,
        "tax_cents": tax_cents,
        "computed_subtotal_cents": computed_subtotal_cents,
        "line_items": line_items,
        "kyc_fields": kyc_fields,
        "degraded_fallback": degraded_fallback,
    });
    blake3_digest_hex(canonical.to_string().as_bytes())
}

/// Default bounded extraction DAG for R34-F06.
#[must_use]
pub fn default_extraction_dag() -> DagSpec {
    DagSpec {
        nodes: vec![
            DagNode {
                id: "n1_ingest".into(),
                stage: "ingest_document".into(),
            },
            DagNode {
                id: "n2_schema".into(),
                stage: "validate_schema_v2".into(),
            },
            DagNode {
                id: "n3_arithmetic".into(),
                stage: "verify_totals_and_tax".into(),
            },
            DagNode {
                id: "n4_kyc_guard".into(),
                stage: "enforce_kyc_masking".into(),
            },
            DagNode {
                id: "n5_digest".into(),
                stage: "compute_blake3_digest".into(),
            },
            DagNode {
                id: "n6_checkpoint".into(),
                stage: "persist_wal_checkpoint".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "n1_ingest".into(),
                to: "n2_schema".into(),
            },
            DagEdge {
                from: "n2_schema".into(),
                to: "n3_arithmetic".into(),
            },
            DagEdge {
                from: "n3_arithmetic".into(),
                to: "n4_kyc_guard".into(),
            },
            DagEdge {
                from: "n4_kyc_guard".into(),
                to: "n5_digest".into(),
            },
            DagEdge {
                from: "n5_digest".into(),
                to: "n6_checkpoint".into(),
            },
        ],
    }
}
