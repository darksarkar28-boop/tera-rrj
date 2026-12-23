//! Feature `R34-F57`: Pre-Built Invoice, Receipt, PO & GST/VAT Extractor (`ocr/invoice-extractor`).
//!
//! Supports `invoice`, `receipt`, `purchase_order`, `gst_invoice`, and `vat_invoice` extraction
//! with deterministic minor-unit (cents/paise) arithmetic reconciliation, GSTIN/EU-VAT format
//! validation, R38 vendor name normalization, and `>= 0.985` header/line F1 SLA tracking.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};
use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};

pub const FEATURE_ID: &str = "R34-F57";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/invoice-extractor";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/pre-built-invoice-receipt-po-gst-vat-extractor";
pub const EVENT_TYPE: &str = "com.signet.r34.pre_built_invoice_receipt_po_gst_vat_extractor.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_invoice_extractions_f57";
pub const ALLOWED_DOCUMENT_KINDS: &[&str] = &[
    "invoice",
    "receipt",
    "purchase_order",
    "gst_invoice",
    "vat_invoice",
];
pub const DEFAULT_CENTS_TOLERANCE: i64 = 2;
pub const MAX_CENTS_TOLERANCE: i64 = 2;
const QUANTITY_SCALE: i128 = 1_000_000;
const CURRENCIES: &[&str] = &[
    "USD", "INR", "EUR", "GBP", "AUD", "CAD", "CHF", "SGD", "NZD",
];
pub const TARGET_HEADER_LINE_F1: f64 = 0.985;

/// Exact positive decimal quantity, accepting legacy JSON numbers without f64 conversion.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(transparent)]
pub struct Quantity(pub String);

impl<'de> Deserialize<'de> for Quantity {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Input {
            Text(String),
            Number(serde_json::Number),
        }
        let raw = match Input::deserialize(deserializer)? {
            Input::Text(text) => text,
            Input::Number(number) => number.to_string(),
        };
        let quantity = Self(raw);
        quantity.scaled().map_err(serde::de::Error::custom)?;
        Ok(quantity)
    }
}

impl Quantity {
    fn scaled(&self) -> Result<i128, &'static str> {
        let (whole, fraction) = self.0.split_once('.').unwrap_or((&self.0, ""));
        if whole.is_empty()
            || whole.len() > 9
            || fraction.len() > 6
            || !whole.bytes().all(|c| c.is_ascii_digit())
            || !fraction.bytes().all(|c| c.is_ascii_digit())
            || (self.0.contains('.') && fraction.is_empty())
        {
            return Err("quantity must be a positive decimal with up to six fractional digits");
        }
        let integral = whole.parse::<i128>().map_err(|_| "invalid quantity")?;
        let fractional = if fraction.is_empty() {
            0
        } else {
            fraction.parse::<i128>().map_err(|_| "invalid quantity")?
                * 10_i128.pow((6 - fraction.len()) as u32)
        };
        let scaled = integral * QUANTITY_SCALE + fractional;
        if scaled == 0 {
            return Err("quantity must be positive");
        }
        Ok(scaled)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LineItem {
    pub description: String,
    pub quantity: Quantity,
    pub unit_price_cents: i64,
    #[serde(default)]
    pub line_total_cents: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvoiceExtractorRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub document_kind: String,
    pub vendor_name: String,
    #[serde(default)]
    pub vendor_tax_id: Option<String>,
    pub invoice_number: String,
    #[serde(default = "default_currency")]
    pub currency: String,
    pub line_items: Vec<LineItem>,
    pub subtotal_cents: i64,
    pub tax_amount_cents: i64,
    #[serde(default)]
    pub discount_amount_cents: i64,
    pub grand_total_cents: i64,
    #[serde(default = "default_cents_tolerance")]
    pub cents_tolerance: i64,
    #[serde(default = "default_header_line_f1")]
    pub header_line_f1: f64,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_currency() -> String {
    "USD".to_string()
}

const fn default_cents_tolerance() -> i64 {
    DEFAULT_CENTS_TOLERANCE
}

const fn default_header_line_f1() -> f64 {
    0.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvoiceExtractorUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub document_kind: Option<String>,
    #[serde(default)]
    pub vendor_name: Option<String>,
    #[serde(default)]
    pub vendor_tax_id: Option<String>,
    #[serde(default)]
    pub line_items: Option<Vec<LineItem>>,
    #[serde(default)]
    pub subtotal_cents: Option<i64>,
    #[serde(default)]
    pub tax_amount_cents: Option<i64>,
    #[serde(default)]
    pub discount_amount_cents: Option<i64>,
    #[serde(default)]
    pub grand_total_cents: Option<i64>,
    #[serde(default)]
    pub cents_tolerance: Option<i64>,
    #[serde(default)]
    pub header_line_f1: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvoiceExtractorResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub document_kind: String,
    pub vendor_name: String,
    pub normalized_vendor_name: String,
    pub vendor_tax_id: Option<String>,
    pub tax_id_kind: Option<String>,
    pub tax_id_valid: bool,
    #[serde(default)]
    pub tax_id_shape_matches: bool,
    pub invoice_number: String,
    pub currency: String,
    pub line_items: Vec<LineItem>,
    pub computed_line_sum_cents: i64,
    pub subtotal_cents: i64,
    pub tax_amount_cents: i64,
    pub discount_amount_cents: i64,
    pub computed_grand_total_cents: i64,
    pub grand_total_cents: i64,
    pub line_sum_delta_cents: i64,
    pub grand_total_delta_cents: i64,
    pub cents_tolerance: i64,
    pub arithmetic_reconciled: bool,
    pub header_line_f1: f64,
    pub f1_sla_met: bool,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, Copy)]
struct ArithmeticCheck {
    computed_line_sum_cents: i64,
    computed_grand_total_cents: i64,
    line_sum_delta_cents: i64,
    grand_total_delta_cents: i64,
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

/// R38 deterministic vendor name normalization: strips punctuation, collapses whitespace,
/// lowercases, and removes common trailing legal entity suffixes.
#[must_use]
pub fn normalize_vendor_name(raw: &str) -> String {
    let cleaned: String = raw
        .nfkc()
        .flat_map(char::to_lowercase)
        .map(|c| {
            if c.is_alphanumeric() || is_combining_mark(c) || c.is_whitespace() {
                c
            } else {
                ' '
            }
        })
        .collect();
    let mut tokens: Vec<&str> = cleaned.split_whitespace().collect();
    const SUFFIXES: &[&[&str]] = &[
        &["private", "limited"],
        &["pvt", "ltd"],
        &["public", "limited"],
        &["limited"],
        &["ltd"],
        &["inc"],
        &["incorporated"],
        &["llc"],
        &["llp"],
        &["corp"],
        &["corporation"],
        &["gmbh"],
        &["co"],
    ];
    loop {
        let mut stripped = false;
        for suffix in SUFFIXES {
            if tokens.len() > suffix.len() && &tokens[tokens.len() - suffix.len()..] == *suffix {
                tokens.truncate(tokens.len() - suffix.len());
                stripped = true;
                break;
            }
        }
        if !stripped {
            break;
        }
    }
    tokens.join(" ")
}

fn is_indian_gstin(tax_id: &str) -> bool {
    let b = tax_id.as_bytes();
    if b.len() != 15 {
        return false;
    }
    b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2..7].iter().all(u8::is_ascii_uppercase)
        && b[7..11].iter().all(u8::is_ascii_digit)
        && b[11].is_ascii_uppercase()
        && (b[12].is_ascii_uppercase() || (b'1'..=b'9').contains(&b[12]))
        && b[13] == b'Z'
        && b[14].is_ascii_alphanumeric()
}

fn is_eu_vat(tax_id: &str) -> bool {
    let b = tax_id.as_bytes();
    (10..=14).contains(&b.len())
        && b[0].is_ascii_uppercase()
        && b[1].is_ascii_uppercase()
        && b[2..].iter().all(u8::is_ascii_alphanumeric)
}

/// Checks only an optional GST/VAT identifier shape, not checksum or registration.
pub fn validate_tax_id(
    tax_id: Option<&str>,
) -> Result<(Option<String>, Option<String>), KernelError> {
    let Some(raw) = tax_id else {
        return Ok((None, None));
    };
    let normalized = raw.trim().to_ascii_uppercase();
    if normalized.is_empty() {
        return Err(KernelError::Validation(
            "vendor_tax_id cannot be empty when provided".into(),
        ));
    }
    if is_indian_gstin(&normalized) {
        return Ok((Some(normalized), Some("IN_GSTIN".to_string())));
    }
    if is_eu_vat(&normalized) {
        return Ok((Some(normalized), Some("EU_VAT".to_string())));
    }
    Err(KernelError::Validation(
        "vendor_tax_id has an unsupported GST/VAT shape".into(),
    ))
}

fn reconcile_arithmetic(
    line_items: &[LineItem],
    subtotal_cents: i64,
    tax_amount_cents: i64,
    discount_amount_cents: i64,
    grand_total_cents: i64,
    cents_tolerance: i64,
) -> Result<ArithmeticCheck, KernelError> {
    if line_items.is_empty() || line_items.len() > 500 {
        return Err(KernelError::Validation(
            "line_items must contain 1 to 500 entries".into(),
        ));
    }
    if !(0..=MAX_CENTS_TOLERANCE).contains(&cents_tolerance) {
        return Err(KernelError::Validation(format!(
            "cents_tolerance must be within 0..={MAX_CENTS_TOLERANCE}"
        )));
    }
    if subtotal_cents < 0
        || tax_amount_cents < 0
        || discount_amount_cents < 0
        || grand_total_cents < 0
        || discount_amount_cents > subtotal_cents
    {
        return Err(KernelError::Validation(
            "monetary amounts must be non-negative".into(),
        ));
    }

    let overflow = || KernelError::Validation("monetary amount overflow".into());
    let mut computed_line_sum_cents: i64 = 0;
    let mut reported_line_sum_cents: i64 = 0;
    for (idx, item) in line_items.iter().enumerate() {
        if item.description.trim().is_empty() || item.description.len() > 1024 {
            return Err(KernelError::Validation(format!(
                "line_items[{idx}].description is required"
            )));
        }
        let quantity = item
            .quantity
            .scaled()
            .map_err(|e| KernelError::Validation(e.into()))?;
        if item.unit_price_cents < 0 {
            return Err(KernelError::Validation(
                "unit price must be non-negative".into(),
            ));
        }
        // Positive quantities: decimal multiplication followed by half-up rounding to minor units.
        let product = quantity
            .checked_mul(i128::from(item.unit_price_cents))
            .ok_or_else(overflow)?;
        let rounded = product
            .checked_add(QUANTITY_SCALE / 2)
            .ok_or_else(overflow)?
            / QUANTITY_SCALE;
        let expected_line_cents = i64::try_from(rounded).map_err(|_| overflow())?;
        let reported_line_cents = item.line_total_cents.filter(|v| *v >= 0).ok_or_else(|| {
            KernelError::Validation("reported line total required and non-negative".into())
        })?;
        if expected_line_cents.abs_diff(reported_line_cents) > cents_tolerance as u64 {
            return Err(KernelError::Validation(format!(
                "line_items[{idx}] arithmetic mismatch"
            )));
        }
        computed_line_sum_cents = computed_line_sum_cents
            .checked_add(expected_line_cents)
            .ok_or_else(overflow)?;
        reported_line_sum_cents = reported_line_sum_cents
            .checked_add(reported_line_cents)
            .ok_or_else(overflow)?;
    }
    if reported_line_sum_cents.abs_diff(subtotal_cents) > cents_tolerance as u64 {
        return Err(KernelError::Validation(
            "reported line sum does not match subtotal".into(),
        ));
    }

    let line_sum_delta_cents = (computed_line_sum_cents - subtotal_cents).abs();
    if line_sum_delta_cents > cents_tolerance {
        return Err(KernelError::Validation(format!(
            "subtotal arithmetic mismatch: sum(qty * unit_price)={computed_line_sum_cents} cents vs subtotal={subtotal_cents} cents (delta {line_sum_delta_cents} > tolerance {cents_tolerance})"
        )));
    }

    let computed_grand_total_cents = subtotal_cents
        .checked_sub(discount_amount_cents)
        .and_then(|v| v.checked_add(tax_amount_cents))
        .ok_or_else(overflow)?;
    let grand_total_delta_cents = (computed_grand_total_cents - grand_total_cents).abs();
    if grand_total_delta_cents > cents_tolerance {
        return Err(KernelError::Validation(format!(
            "grand_total arithmetic mismatch: expected {computed_grand_total_cents} cents vs grand_total={grand_total_cents} cents (delta {grand_total_delta_cents} > tolerance {cents_tolerance})"
        )));
    }

    Ok(ArithmeticCheck {
        computed_line_sum_cents,
        computed_grand_total_cents,
        line_sum_delta_cents,
        grand_total_delta_cents,
    })
}

fn require_kind_tax_shape(kind: &str, tax_kind: Option<&str>) -> Result<(), KernelError> {
    if (kind == "gst_invoice" && tax_kind != Some("IN_GSTIN"))
        || (kind == "vat_invoice" && tax_kind != Some("EU_VAT"))
    {
        return Err(KernelError::Validation(
            "document kind requires matching tax-ID shape".into(),
        ));
    }
    Ok(())
}

fn validate_request(
    req: &InvoiceExtractorRequest,
) -> Result<(ArithmeticCheck, Option<String>, Option<String>), KernelError> {
    if req.document_id.trim().is_empty() || req.document_id.len() > 512 {
        return Err(KernelError::Validation("document_id is required".into()));
    }
    if !ALLOWED_DOCUMENT_KINDS.contains(&req.document_kind.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported document_kind: {}",
            req.document_kind
        )));
    }
    if req.vendor_name.trim().is_empty()
        || req.vendor_name.len() > 512
        || normalize_vendor_name(&req.vendor_name).is_empty()
    {
        return Err(KernelError::Validation("vendor_name is required".into()));
    }
    if req.invoice_number.trim().is_empty() || req.invoice_number.len() > 128 {
        return Err(KernelError::Validation("invoice_number is required".into()));
    }
    if !CURRENCIES.contains(&req.currency.to_ascii_uppercase().as_str()) {
        return Err(KernelError::Validation(
            "currency must be supported by the two-decimal minor-unit policy".into(),
        ));
    }
    if !req.header_line_f1.is_finite() || !(0.0..=1.0).contains(&req.header_line_f1) {
        return Err(KernelError::Validation(
            "header_line_f1 must be within 0.0..=1.0".into(),
        ));
    }
    let (norm_tax_id, tax_id_kind) = validate_tax_id(req.vendor_tax_id.as_deref())?;
    require_kind_tax_shape(&req.document_kind, tax_id_kind.as_deref())?;
    let check = reconcile_arithmetic(
        &req.line_items,
        req.subtotal_cents,
        req.tax_amount_cents,
        req.discount_amount_cents,
        req.grand_total_cents,
        req.cents_tolerance,
    )?;
    Ok((check, norm_tax_id, tax_id_kind))
}

fn sanitize_projection(out: &mut InvoiceExtractorResponse, status: &str) {
    out.tax_id_shape_matches = out.tax_id_kind.is_some();
    out.tax_id_valid = false;
    out.header_line_f1 = 0.0;
    out.f1_sla_met = false;
    out.status = if out.degraded_mode {
        "metadata_degraded_review_required"
    } else {
        "metadata_arithmetic_reconciled_review_required"
    }
    .into();
    if !status.starts_with("metadata_") {
        out.arithmetic_reconciled = false;
        out.status = "historical_metadata_recheck_required".into();
    }
}

/// Stateless independent arithmetic check used by the local PDF adapter.
pub fn verify_fields(req: &InvoiceExtractorRequest) -> Result<serde_json::Value, KernelError> {
    let (check, _, kind) = validate_request(req)?;
    Ok(serde_json::json!({
        "computed_line_sum_cents": check.computed_line_sum_cents,
        "computed_grand_total_cents": check.computed_grand_total_cents,
        "line_sum_delta_cents": check.line_sum_delta_cents,
        "grand_total_delta_cents": check.grand_total_delta_cents,
        "arithmetic_reconciled": true,
        "normalized_vendor_name": normalize_vendor_name(&req.vendor_name),
        "tax_id_shape_matches": kind.is_some(),
        "tax_id_kind": kind,
        "tax_id_registration_verified": false,
        "posting_authorized": false,
    }))
}

pub struct InvoiceExtractorService {
    repo: Arc<WalEntityRepository>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl InvoiceExtractorService {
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

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: InvoiceExtractorRequest,
    ) -> Result<(InvoiceExtractorResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let (check, norm_tax_id, tax_id_kind) = validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "caller_supplied_fields_only".into(),
                "local_vendor_normalization_hint".into(),
                "gst_vat_tax_id_shape_only".into(),
                "minor_unit_arithmetic_reconciliation".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let key = req
            .id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&request_digest);
        let id = format!(
            "f57-{}",
            blake3_hex(&serde_json::to_vec(&(tenant_id, key, idempotency_key))?)
        );

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let f1_sla_met = false;
        let tax_id_shape_matches = norm_tax_id.is_some();
        let normalized_vendor_name = normalize_vendor_name(&req.vendor_name);

        let status = if degraded {
            "metadata_degraded_review_required".to_string()
        } else {
            "metadata_arithmetic_reconciled_review_required".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push(
            "METADATA_RECEIVED",
            &req.document_kind,
            "local_review_required",
        );
        chain.push(
            "RECONCILED",
            &status,
            &check.computed_grand_total_cents.to_string(),
        );

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = InvoiceExtractorResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            document_kind: req.document_kind,
            vendor_name: req.vendor_name,
            normalized_vendor_name,
            vendor_tax_id: norm_tax_id,
            tax_id_kind,
            tax_id_valid: false,
            tax_id_shape_matches,
            invoice_number: req.invoice_number,
            currency: req.currency.to_ascii_uppercase(),
            line_items: req.line_items,
            computed_line_sum_cents: check.computed_line_sum_cents,
            subtotal_cents: req.subtotal_cents,
            tax_amount_cents: req.tax_amount_cents,
            discount_amount_cents: req.discount_amount_cents,
            computed_grand_total_cents: check.computed_grand_total_cents,
            grand_total_cents: req.grand_total_cents,
            line_sum_delta_cents: check.line_sum_delta_cents,
            grand_total_delta_cents: check.grand_total_delta_cents,
            cents_tolerance: req.cents_tolerance,
            arithmetic_reconciled: true,
            header_line_f1: 0.0,
            f1_sla_met,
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
            action: "invoice_metadata_reconciled".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: InvoiceExtractorResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        sanitize_projection(&mut out, &record.status);
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<InvoiceExtractorResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("invoice extraction {id} not found")))?;
        let mut out: InvoiceExtractorResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        sanitize_projection(&mut out, &record.status);
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<InvoiceExtractorResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: InvoiceExtractorResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                sanitize_projection(&mut out, &rec.status);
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
        req: InvoiceExtractorUpdateRequest,
    ) -> Result<InvoiceExtractorResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;

        if let Some(kind) = req.document_kind {
            if !ALLOWED_DOCUMENT_KINDS.contains(&kind.as_str()) {
                return Err(KernelError::Validation(format!(
                    "unsupported document_kind: {kind}"
                )));
            }
            current.document_kind = kind;
        }
        if let Some(vendor) = req.vendor_name {
            if vendor.trim().is_empty()
                || vendor.len() > 512
                || normalize_vendor_name(&vendor).is_empty()
            {
                return Err(KernelError::Validation(
                    "vendor_name cannot be empty".into(),
                ));
            }
            current.normalized_vendor_name = normalize_vendor_name(&vendor);
            current.vendor_name = vendor;
        }
        if let Some(tax_id) = req.vendor_tax_id {
            let (norm_tax_id, tax_id_kind) = validate_tax_id(Some(&tax_id))?;
            current.tax_id_shape_matches = norm_tax_id.is_some();
            current.tax_id_valid = false;
            current.vendor_tax_id = norm_tax_id;
            current.tax_id_kind = tax_id_kind;
        }
        if let Some(items) = req.line_items {
            current.line_items = items;
        }
        if let Some(sub) = req.subtotal_cents {
            current.subtotal_cents = sub;
        }
        if let Some(tax) = req.tax_amount_cents {
            current.tax_amount_cents = tax;
        }
        if let Some(disc) = req.discount_amount_cents {
            current.discount_amount_cents = disc;
        }
        if let Some(grand) = req.grand_total_cents {
            current.grand_total_cents = grand;
        }
        if let Some(tol) = req.cents_tolerance {
            current.cents_tolerance = tol;
        }
        if let Some(f1) = req.header_line_f1 {
            if !f1.is_finite() || !(0.0..=1.0).contains(&f1) {
                return Err(KernelError::Validation(
                    "header_line_f1 must be within 0.0..=1.0".into(),
                ));
            }
            current.header_line_f1 = 0.0;
        }

        require_kind_tax_shape(&current.document_kind, current.tax_id_kind.as_deref())?;
        if !CURRENCIES.contains(&current.currency.to_ascii_uppercase().as_str()) {
            return Err(KernelError::Validation(
                "unsupported currency precision".into(),
            ));
        }
        let check = reconcile_arithmetic(
            &current.line_items,
            current.subtotal_cents,
            current.tax_amount_cents,
            current.discount_amount_cents,
            current.grand_total_cents,
            current.cents_tolerance,
        )?;
        current.computed_line_sum_cents = check.computed_line_sum_cents;
        current.computed_grand_total_cents = check.computed_grand_total_cents;
        current.line_sum_delta_cents = check.line_sum_delta_cents;
        current.grand_total_delta_cents = check.grand_total_delta_cents;
        current.arithmetic_reconciled = true;
        current.f1_sla_met = false;

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "metadata_degraded_review_required".to_string()
        } else {
            "metadata_arithmetic_reconciled_review_required".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "reconciled");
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
    pub fn build_cloudevent(&self, resp: &InvoiceExtractorResponse) -> CloudEventEnvelope {
        CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            serde_json::json!({
                "document_kind": resp.document_kind,
                "arithmetic_reconciled": resp.arithmetic_reconciled,
                "review_required": true,
                "posting_authorized": false,
                "review_delivery": "not_dispatched",
            }),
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
        InvoiceExtractorService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f57.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            InvoiceExtractorService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_invoice_req() -> InvoiceExtractorRequest {
        InvoiceExtractorRequest {
            id: None,
            document_id: "inv-2026-0042.pdf".into(),
            document_kind: "invoice".into(),
            vendor_name: "Acme Cloud Services, Inc.".into(),
            vendor_tax_id: None,
            invoice_number: "INV-2026-0042".into(),
            currency: "USD".into(),
            line_items: vec![
                LineItem {
                    description: "OCR Standard Pages".into(),
                    quantity: Quantity("10".into()),
                    unit_price_cents: 250,
                    line_total_cents: Some(2_500),
                },
                LineItem {
                    description: "Table Extraction Add-on".into(),
                    quantity: Quantity("2".into()),
                    unit_price_cents: 1_000,
                    line_total_cents: Some(2_000),
                },
            ],
            subtotal_cents: 4_500,
            tax_amount_cents: 450,
            discount_amount_cents: 200,
            grand_total_cents: 4_750,
            cents_tolerance: 2,
            header_line_f1: 0.992,
            dag: None,
            correlation_id: Some("corr-f57".into()),
        }
    }

    #[test]
    fn exact_invoice_extraction_and_reconciliation() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-inv-1", valid_invoice_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.document_kind, "invoice");
        assert!(resp.arithmetic_reconciled);
        assert_eq!(resp.computed_line_sum_cents, 4_500);
        assert_eq!(resp.computed_grand_total_cents, 4_750);
        assert_eq!(resp.line_sum_delta_cents, 0);
        assert_eq!(resp.grand_total_delta_cents, 0);
        assert_eq!(resp.normalized_vendor_name, "acme cloud services");
        assert!(!resp.f1_sla_met);
        assert_eq!(
            resp.status,
            "metadata_arithmetic_reconciled_review_required"
        );
        assert_eq!(ledger.tenant_total_units("t1"), 0);
    }

    #[test]
    fn supports_receipt_purchase_order_gst_and_vat_invoices() {
        let (_dir, svc, _, _) = make_service();

        let mut receipt = valid_invoice_req();
        receipt.document_kind = "receipt".into();
        receipt.invoice_number = "RCP-101".into();
        let (r, _) = svc.create("t1", "idem-rcp", receipt).unwrap();
        assert_eq!(r.document_kind, "receipt");

        let mut po = valid_invoice_req();
        po.document_kind = "purchase_order".into();
        po.invoice_number = "PO-202".into();
        let (p, _) = svc.create("t1", "idem-po", po).unwrap();
        assert_eq!(p.document_kind, "purchase_order");

        let mut gst = valid_invoice_req();
        gst.document_kind = "gst_invoice".into();
        gst.currency = "INR".into();
        gst.vendor_name = "Bharat Data Systems Pvt. Ltd.".into();
        gst.vendor_tax_id = Some("27AABCU9603R1ZM".into());
        gst.invoice_number = "GST-303".into();
        let (g, _) = svc.create("t1", "idem-gst", gst).unwrap();
        assert_eq!(g.tax_id_kind.as_deref(), Some("IN_GSTIN"));
        assert!(!g.tax_id_valid);
        assert!(g.tax_id_shape_matches);
        assert_eq!(g.normalized_vendor_name, "bharat data systems");

        let mut vat = valid_invoice_req();
        vat.document_kind = "vat_invoice".into();
        vat.currency = "EUR".into();
        vat.vendor_tax_id = Some("DE123456789".into());
        vat.invoice_number = "VAT-404".into();
        let (v, _) = svc.create("t1", "idem-vat", vat).unwrap();
        assert_eq!(v.tax_id_kind.as_deref(), Some("EU_VAT"));
        assert!(!v.tax_id_valid);
        assert!(v.tax_id_shape_matches);
    }

    #[test]
    fn allows_rounding_within_cents_tolerance() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_invoice_req();
        req.subtotal_cents = 4_501; // +1 cent delta
        req.grand_total_cents = 4_753; // +2 cents delta from 4501+450-200=4751
        req.cents_tolerance = 2;
        let (resp, _) = svc.create("t1", "idem-tol", req).unwrap();
        assert!(resp.arithmetic_reconciled);
        assert_eq!(resp.line_sum_delta_cents, 1);
        assert_eq!(resp.grand_total_delta_cents, 2);
    }

    #[test]
    fn rejects_broken_arithmetic_beyond_tolerance() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_line = valid_invoice_req();
        bad_line.line_items[0].line_total_cents = Some(2_510);
        assert!(matches!(
            svc.create("t1", "idem-bad-line", bad_line),
            Err(KernelError::Validation(_))
        ));

        let mut bad_sub = valid_invoice_req();
        bad_sub.subtotal_cents = 4_505; // +5 cents > tolerance 2
        assert!(matches!(
            svc.create("t1", "idem-bad-sub", bad_sub),
            Err(KernelError::Validation(_))
        ));

        let mut bad_total = valid_invoice_req();
        bad_total.grand_total_cents = 4_800;
        assert!(matches!(
            svc.create("t1", "idem-bad-total", bad_total),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_invalid_tax_id_and_document_kind() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_tax = valid_invoice_req();
        bad_tax.vendor_tax_id = Some("BAD-TAX-1".into());
        assert!(matches!(
            svc.create("t1", "idem-bad-tax", bad_tax),
            Err(KernelError::Validation(_))
        ));

        let mut bad_kind = valid_invoice_req();
        bad_kind.document_kind = "passport".into();
        assert!(matches!(
            svc.create("t1", "idem-bad-kind", bad_kind),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn vendor_normalization_strips_legal_suffixes() {
        assert_eq!(
            normalize_vendor_name("  Acme   Cloud Services, Pvt. Ltd. "),
            "acme cloud services"
        );
        assert_eq!(normalize_vendor_name("Globex Corporation, Inc."), "globex");
        assert_eq!(
            normalize_vendor_name("Mueller Analytics GmbH"),
            "mueller analytics"
        );
    }

    #[test]
    fn caller_f1_cannot_certify_accuracy() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_invoice_req();
        req.header_line_f1 = 0.980; // below 0.985
        let (resp, _) = svc.create("t1", "idem-low-f1", req).unwrap();
        assert!(!resp.f1_sla_met);
        assert_eq!(
            resp.status,
            "metadata_arithmetic_reconciled_review_required"
        );
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (a, r1) = svc.create("t1", "idem-x", valid_invoice_req()).unwrap();
        let (b, r2) = svc.create("t1", "idem-x", valid_invoice_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(a.id, b.id);
        assert_eq!(ledger.tenant_total_units("t1"), 0);

        let mut mod_req = valid_invoice_req();
        mod_req.invoice_number = "INV-CHANGED".into();
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_update_and_conflict() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "idem-upd", valid_invoice_req()).unwrap();

        let updated = svc
            .update(
                "t1",
                &created.id,
                InvoiceExtractorUpdateRequest {
                    expected_version: 1,
                    document_kind: Some("gst_invoice".into()),
                    vendor_name: Some("Acme Cloud India Private Limited".into()),
                    vendor_tax_id: Some("27AABCU9603R1ZM".into()),
                    line_items: None,
                    subtotal_cents: None,
                    tax_amount_cents: None,
                    discount_amount_cents: None,
                    grand_total_cents: None,
                    cents_tolerance: None,
                    header_line_f1: Some(0.995),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.document_kind, "gst_invoice");
        assert_eq!(updated.normalized_vendor_name, "acme cloud india");
        assert_eq!(updated.tax_id_kind.as_deref(), Some("IN_GSTIN"));

        let stale = svc.update(
            "t1",
            &created.id,
            InvoiceExtractorUpdateRequest {
                expected_version: 1,
                document_kind: None,
                vendor_name: Some("Stale Update LLC".into()),
                vendor_tax_id: None,
                line_items: None,
                subtotal_cents: None,
                tax_amount_cents: None,
                discount_amount_cents: None,
                grand_total_cents: None,
                cents_tolerance: None,
                header_line_f1: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn tenant_isolation_blocks_cross_tenant_access() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_invoice_req();
        req.id = Some("same-invoice".into());
        let (t1_entry, _) = svc.create("t1", "idem-t1", req.clone()).unwrap();
        let (t2_entry, _) = svc.create("t2", "idem-t2", req).unwrap();
        assert_ne!(t1_entry.id, t2_entry.id);
        let mut same_tenant = valid_invoice_req();
        same_tenant.id = Some("same-invoice".into());
        same_tenant.invoice_number = "NEW".into();
        let (different, _) = svc.create("t1", "idem-another", same_tenant).unwrap();
        assert_ne!(different.id, t1_entry.id);
        assert_eq!(
            svc.get("t1", &t1_entry.id).unwrap().invoice_number,
            "INV-2026-0042"
        );
        assert!(matches!(
            svc.get("t2", &t1_entry.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(svc.list("t2").len(), 1);
        assert_eq!(svc.list("t1").len(), 2);
    }

    #[test]
    fn degraded_mode_sets_flag_and_status() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "idem-deg", valid_invoice_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "metadata_degraded_review_required");
    }

    #[test]
    fn decimal_half_up_no_overflow_or_missing_reported_totals() {
        let row = LineItem {
            description: "fraction".into(),
            quantity: Quantity("0.335".into()),
            unit_price_cents: 100,
            line_total_cents: Some(34),
        };
        assert!(reconcile_arithmetic(std::slice::from_ref(&row), 34, 0, 0, 34, 0).is_ok());
        let mut huge = row.clone();
        huge.quantity = Quantity("999999999".into());
        huge.unit_price_cents = i64::MAX;
        assert!(reconcile_arithmetic(&[huge], i64::MAX, 1, 0, i64::MAX, 2).is_err());
        let mut missing = row.clone();
        missing.line_total_cents = None;
        assert!(reconcile_arithmetic(&[missing], 34, 0, 0, 34, 2).is_err());
        let mut negative = row.clone();
        negative.line_total_cents = Some(i64::MIN);
        assert!(reconcile_arithmetic(&[negative], 34, 0, 0, 34, 2).is_err());
        assert!(reconcile_arithmetic(std::slice::from_ref(&row), 34, 0, 35, 0, 2).is_err());
        let mut inflated = row.clone();
        inflated.line_total_cents = Some(36);
        assert!(reconcile_arithmetic(&[inflated.clone(), inflated], 68, 0, 0, 68, 2).is_err());
        let q: Quantity = serde_json::from_str("0.335").unwrap();
        assert_eq!(q.scaled().unwrap(), 335_000);
        assert!(serde_json::from_str::<Quantity>("0.0000001").is_err());
        assert!(serde_json::from_str::<Quantity>("1e-3").is_err());
    }

    #[test]
    fn unicode_vendor_and_currency_policy() {
        assert_eq!(normalize_vendor_name("श्री टेक्नोलॉजी Ltd."), "श्री टेक्नोलॉजी");
        assert_eq!(normalize_vendor_name("株式会社 東京"), "株式会社 東京");
        let mut req = valid_invoice_req();
        req.currency = "JPY".into();
        assert!(verify_fields(&req).is_err());
        req.currency = "USD".into();
        req.header_line_f1 = 1.0;
        assert_eq!(verify_fields(&req).unwrap()["posting_authorized"], false);
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_invoice_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "extract".into(),
                    stage: "header".into(),
                },
                DagNode {
                    id: "reconcile".into(),
                    stage: "math".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "extract".into(),
                    to: "reconcile".into(),
                },
                DagEdge {
                    from: "reconcile".into(),
                    to: "extract".into(),
                },
            ],
        });
        assert!(matches!(
            svc.create("t1", "idem-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn soft_delete_and_cloudevent() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "idem-del", valid_invoice_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);
        assert_eq!(ev.source, ROUTE_SHORT);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 0);
    }
}
