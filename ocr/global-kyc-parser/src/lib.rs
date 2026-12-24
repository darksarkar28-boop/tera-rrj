//! Feature `R34-F58`: Global ID, Passport, Aadhaar & KYC Document Parser (`ocr/global-kyc-parser`).
//!
//! The persisted legacy service accepts supplied metadata only and never
//! certifies identity, transport redaction, quality, or decode accuracy.
//! A separate local crop worker performs actual TD3 checksum and QR decoding.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};
use zeroize::{Zeroize, Zeroizing};

pub const FEATURE_ID: &str = "R34-F58";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/global-kyc-parser";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/global-id-passport-aadhaar-kyc-document-parser";
pub const EVENT_TYPE: &str = "com.signet.r34.global_id_passport_aadhaar_kyc_document_parser.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_global_kyc_parses_f58";

pub const ALLOWED_ID_TYPES: &[&str] = &[
    "passport_mrz",
    "aadhaar_qr",
    "pan_card",
    "national_id",
    "drivers_license",
    "emirates_id",
];

pub const TARGET_MRZ_QR_ACCURACY: f64 = 0.99;
pub const MAX_GLARE_SCORE: f64 = 0.65;
pub const MAX_BLUR_SCORE: f64 = 0.65;
pub const MAX_TAMPER_SCORE: f64 = 0.50;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalKycParserRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub id_type: String,
    pub issuing_country: String,
    pub raw_id_number: String,
    #[serde(default)]
    pub mrz_line: Option<String>,
    #[serde(default)]
    pub holder_name_initial: Option<String>,
    #[serde(default)]
    pub expiry_date: Option<String>,
    #[serde(default)]
    pub glare_score: f64,
    #[serde(default)]
    pub blur_score: f64,
    #[serde(default)]
    pub tamper_score: f64,
    #[serde(default = "default_decode_accuracy")]
    pub mrz_qr_decode_accuracy: f64,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_decode_accuracy() -> f64 {
    0.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalKycParserUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub expiry_date: Option<String>,
    #[serde(default)]
    pub glare_score: Option<f64>,
    #[serde(default)]
    pub blur_score: Option<f64>,
    #[serde(default)]
    pub tamper_score: Option<f64>,
    #[serde(default)]
    pub mrz_qr_decode_accuracy: Option<f64>,
    #[serde(default)]
    pub status_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalKycParserResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub id_type: String,
    pub issuing_country: String,
    pub redacted_id_preview: String,
    pub id_number_sha256: String,
    pub mrz_line_sha256: Option<String>,
    pub mrz_checksum_valid: bool,
    pub pii_redacted_in_transit: bool,
    pub holder_name_initial: Option<String>,
    pub expiry_date: Option<String>,
    pub expiry_valid: bool,
    pub glare_score: f64,
    pub blur_score: f64,
    pub quality_rejected: bool,
    pub tamper_score: f64,
    pub tamper_detected: bool,
    pub mrz_qr_decode_accuracy: f64,
    pub sla_accuracy_met: bool,
    pub degraded_mode: bool,
    pub status_note: Option<String>,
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

/// Converts unix timestamp in milliseconds to `(year, month, day)` in UTC using
/// Howard Hinnant's civil-from-days algorithm.
fn current_utc_ymd(ts_ms: u64) -> (i32, u32, u32) {
    let z = (ts_ms / 86_400_000) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year as i32, m as u32, d as u32)
}

fn valid_date(year: i32, month: u32, day: u32) -> bool {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    };
    (1..=9999).contains(&year) && day >= 1 && day <= max
}

fn short_date(value: &str) -> Option<(i32, u32, u32)> {
    if value.len() != 6 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let y: i32 = value[..2].parse().ok()?;
    let m: u32 = value[2..4].parse().ok()?;
    let d: u32 = value[4..].parse().ok()?;
    if valid_date(1900 + y, m, d) || valid_date(2000 + y, m, d) {
        Some((y, m, d))
    } else {
        None
    }
}

fn parse_iso_ymd(date_str: &str) -> Result<(i32, u32, u32), KernelError> {
    let trimmed = date_str.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 10
        || !trimmed.is_ascii()
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[..4]
            .iter()
            .chain(&bytes[5..7])
            .chain(&bytes[8..])
            .all(u8::is_ascii_digit)
    {
        return Err(KernelError::Validation(
            "expiry_date must be formatted as YYYY-MM-DD".into(),
        ));
    }
    let year: i32 = trimmed[0..4]
        .parse()
        .map_err(|_| KernelError::Validation("expiry_date year is invalid".into()))?;
    let month: u32 = trimmed[5..7]
        .parse()
        .map_err(|_| KernelError::Validation("expiry_date month is invalid".into()))?;
    let day: u32 = trimmed[8..10]
        .parse()
        .map_err(|_| KernelError::Validation("expiry_date day is invalid".into()))?;
    if !valid_date(year, month, day) {
        return Err(KernelError::Validation(
            "expiry_date month or day out of range".into(),
        ));
    }
    Ok((year, month, day))
}

fn is_expiry_valid(expiry_date: Option<&str>, ts_ms: u64) -> Result<bool, KernelError> {
    match expiry_date {
        Some(raw) if !raw.trim().is_empty() => {
            let exp = parse_iso_ymd(raw)?;
            let today = current_utc_ymd(ts_ms);
            Ok(exp >= today)
        }
        _ => Ok(false),
    }
}

fn icao_char_value(ch: char) -> Result<u32, KernelError> {
    match ch {
        '0'..='9' => Ok(ch as u32 - '0' as u32),
        'A'..='Z' => Ok(ch as u32 - 'A' as u32 + 10),
        '<' => Ok(0),
        _ => Err(KernelError::Validation("invalid ICAO MRZ character".into())),
    }
}

/// Computes the ICAO Doc 9303 check digit using repeating weights `7, 3, 1` modulo 10.
pub fn icao_9303_check_digit(input: &str) -> Result<u8, KernelError> {
    const WEIGHTS: [u32; 3] = [7, 3, 1];
    if input.len() > 88 || !input.is_ascii() {
        return Err(KernelError::Validation(
            "MRZ input outside supported bound".into(),
        ));
    }
    let mut sum: u32 = 0;
    for (idx, ch) in input.chars().enumerate() {
        let val = icao_char_value(ch)?;
        sum += val * WEIGHTS[idx % 3];
    }
    Ok((sum % 10) as u8)
}

fn check_digit_matches(data: &str, check_char: char) -> bool {
    let expected = match icao_9303_check_digit(data) {
        Ok(d) => d,
        Err(_) => return false,
    };
    if check_char == '<' && data.bytes().all(|b| b == b'<') {
        return true;
    }
    check_char.to_digit(10) == Some(u32::from(expected))
}

/// Strict lower TD3 line subset, based on ICAO Doc 9303 Part 4 sections 4.2.2.2/4.2.4.
#[must_use]
pub fn verify_icao_9303_mrz_line(line: &str) -> bool {
    if line.len() != 44
        || !line
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'<')
    {
        return false;
    }
    let b = line.as_bytes();
    if !b[..9].iter().any(|x| x.is_ascii_alphanumeric())
        || !b[9].is_ascii_digit()
        || !b[10..13].iter().all(u8::is_ascii_uppercase)
        || !b[19].is_ascii_digit()
        || !b[27].is_ascii_digit()
        || !b[43].is_ascii_digit()
        || !matches!(b[20], b'M' | b'F' | b'<')
        || short_date(&line[13..19]).is_none()
        || short_date(&line[21..27]).is_none()
    {
        return false;
    }
    let composite_material = Zeroizing::new(format!(
        "{}{}{}",
        &line[0..10],
        &line[13..20],
        &line[21..43]
    ));
    check_digit_matches(&line[0..9], char::from(b[9]))
        && check_digit_matches(&line[13..19], char::from(b[19]))
        && check_digit_matches(&line[21..27], char::from(b[27]))
        && check_digit_matches(&line[28..42], char::from(b[42]))
        && check_digit_matches(&composite_material, char::from(b[43]))
}

/// A two-line syntactic/checksum check, not authenticity or identity verification.
/// Expiry uses an explicit conservative ±20-year policy around current UTC; other years are uncertain.
pub fn td3_review(upper: &str, lower: &str, ts_ms: u64) -> serde_json::Value {
    let upper_valid = upper.len() == 44
        && upper.bytes().all(|b| b.is_ascii_uppercase() || b == b'<')
        && upper.starts_with('P')
        && upper.as_bytes()[2..5].iter().all(u8::is_ascii_uppercase)
        && upper[5..].contains("<<")
        && upper.as_bytes()[5].is_ascii_uppercase();
    let checksum = verify_icao_9303_mrz_line(lower);
    let expiry = if upper_valid && checksum {
        let today = current_utc_ymd(ts_ms);
        let (yy, m, d) = short_date(&lower[21..27]).expect("validated date");
        let years: Vec<_> = (today.0 - 20..=today.0 + 20)
            .filter(|year| year % 100 == yy && valid_date(*year, m, d))
            .collect();
        if years.len() == 1 {
            if (years[0], m, d) >= today {
                "not_expired_by_window"
            } else {
                "expired_by_window"
            }
        } else {
            "uncertain"
        }
    } else {
        "uncertain"
    };
    serde_json::json!({"td3_grammar_and_checksums_match": upper_valid && checksum,
        "expiry_review": expiry, "authenticity_verified": false, "kyc_approved": false, "review_required": true})
}

pub fn current_time_ms() -> u64 {
    now_ms()
}

/// Compatibility display helper only; do not persist its output or claim R08 redaction.
/// Aadhaar 12-digit values are strictly masked to `XXXX-XXXX-<last4>`.
#[must_use]
pub fn redact_id_number(id_type: &str, raw_id_number: &str) -> String {
    let compact: String = raw_id_number
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_uppercase();

    if id_type == "aadhaar_qr" && compact.len() == 12 {
        return format!("XXXX-XXXX-{}", &compact[8..12]);
    }

    if compact.len() <= 2 {
        return "*".repeat(compact.len().max(2));
    }
    if compact.len() <= 4 {
        let visible = &compact[compact.len() - 2..];
        return format!("{}{}", "*".repeat(compact.len() - 2), visible);
    }

    let visible = &compact[compact.len() - 4..];
    if id_type == "pan_card" {
        format!("XXXXXX{visible}")
    } else {
        format!("{}{}", "*".repeat(compact.len() - 4), visible)
    }
}

fn validate_unit_score(name: &str, value: f64) -> Result<(), KernelError> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(KernelError::Validation(format!(
            "{name} must be a finite number within 0.0..=1.0"
        )));
    }
    Ok(())
}

pub fn validate_request(req: &GlobalKycParserRequest, ts_ms: u64) -> Result<bool, KernelError> {
    if req.document_id.trim().is_empty()
        || req.document_id.len() > 512
        || req.id.as_ref().is_some_and(|s| s.len() > 512)
        || req
            .holder_name_initial
            .as_ref()
            .is_some_and(|s| s.len() > 128)
        || req.correlation_id.as_ref().is_some_and(|s| s.len() > 512)
    {
        return Err(KernelError::Validation("document_id is required".into()));
    }
    if !ALLOWED_ID_TYPES.contains(&req.id_type.as_str()) {
        return Err(KernelError::Validation("unsupported id_type".into()));
    }
    let country = req.issuing_country.trim();
    if country.len() < 2 || country.len() > 3 || !country.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(KernelError::Validation(
            "issuing_country must be a 2- or 3-letter ISO country code".into(),
        ));
    }
    if req.raw_id_number.trim().is_empty()
        || req.raw_id_number.len() > 128
        || req.mrz_line.as_ref().is_some_and(|s| s.len() > 90)
    {
        return Err(KernelError::Validation("raw_id_number is required".into()));
    }
    if req.id_type == "aadhaar_qr" {
        let digits = req.raw_id_number.bytes().filter(u8::is_ascii_digit).count();
        if digits != 12
            || !req
                .raw_id_number
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b' ' | b'-'))
        {
            return Err(KernelError::Validation(
                "aadhaar_qr raw_id_number must contain exactly 12 digits".into(),
            ));
        }
    }
    validate_unit_score("glare_score", req.glare_score)?;
    validate_unit_score("blur_score", req.blur_score)?;
    validate_unit_score("tamper_score", req.tamper_score)?;
    validate_unit_score("mrz_qr_decode_accuracy", req.mrz_qr_decode_accuracy)?;

    if req.glare_score > MAX_GLARE_SCORE {
        return Err(KernelError::Validation(format!(
            "image quality rejected: glare_score {:.2} exceeds threshold {:.2}",
            req.glare_score, MAX_GLARE_SCORE
        )));
    }
    if req.blur_score > MAX_BLUR_SCORE {
        return Err(KernelError::Validation(format!(
            "image quality rejected: blur_score {:.2} exceeds threshold {:.2}",
            req.blur_score, MAX_BLUR_SCORE
        )));
    }

    is_expiry_valid(req.expiry_date.as_deref(), ts_ms)
}

fn sanitize(out: &mut GlobalKycParserResponse, status: &str) {
    if !status.starts_with("metadata_") {
        out.id.clear();
        out.document_id.clear();
        out.mrz_checksum_valid = false;
    }
    out.issuing_country.clear();
    out.redacted_id_preview = "[redacted]".into();
    out.id_number_sha256.clear();
    out.mrz_line_sha256 = None;
    out.holder_name_initial = None;
    out.expiry_date = None;
    out.status_note = None;
    out.pii_redacted_in_transit = false;
    out.expiry_valid = false;
    out.glare_score = 0.0;
    out.blur_score = 0.0;
    out.quality_rejected = true;
    out.tamper_score = 0.0;
    out.tamper_detected = false;
    out.mrz_qr_decode_accuracy = 0.0;
    out.sla_accuracy_met = false;
    out.execution_plan = vec!["metadata_review_only".into()];
    out.status = if out.degraded_mode {
        "metadata_degraded_review_required"
    } else {
        "metadata_review_required"
    }
    .into();
}

pub struct GlobalKycParserService {
    repo: Arc<WalEntityRepository>,
    fingerprint_key: Option<Zeroizing<[u8; 32]>>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl GlobalKycParserService {
    pub fn new(
        repo: Arc<WalEntityRepository>,
        _ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Self {
        // Compatibility constructor is read-only until an operator supplies a stable secret.
        Self {
            repo,
            fingerprint_key: None,
            resilience,
            otel,
        }
    }

    /// Deployment must provide stable secret key material for replay across restart.
    pub fn new_with_key(
        repo: Arc<WalEntityRepository>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
        key: [u8; 32],
    ) -> Self {
        let fingerprint_key = if key == [0; 32] {
            None
        } else {
            Some(Zeroizing::new(key))
        };
        Self {
            repo,
            fingerprint_key,
            resilience,
            otel,
        }
    }

    fn token<T: Serialize>(&self, domain: &str, value: &T) -> Result<String, KernelError> {
        let key = self
            .fingerprint_key
            .as_ref()
            .ok_or_else(|| KernelError::Validation("metadata secret unavailable".into()))?;
        let bytes = Zeroizing::new(serde_json::to_vec(&(domain, value))?);
        Ok(blake3::keyed_hash(key, &bytes).to_hex().to_string())
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        mut req: GlobalKycParserRequest,
    ) -> Result<(GlobalKycParserResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let supplied_expiry_valid = validate_request(&req, ts)?;
        if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?;
        }
        let idem = self.token("idem", &(tenant_id, idempotency_key))?;
        let request_digest = self.token("request", &(tenant_id, &req))?;
        let id = format!("f58-{idem}");
        let document_id = self.token("document", &(tenant_id, &req.document_id))?;
        let mrz_checksum_valid = req.id_type == "passport_mrz"
            && req.mrz_line.as_deref().is_some_and(|mrz| {
                verify_icao_9303_mrz_line(mrz)
                    && mrz[..9].trim_end_matches('<') == req.raw_id_number
                    && req
                        .expiry_date
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|date| {
                            parse_iso_ymd(date).is_ok()
                                && format!("{}{}{}", &date[2..4], &date[5..7], &date[8..10])
                                    == mrz[21..27]
                        })
            });
        // Caller metadata can only request review; never certify quality, expiry, authenticity or KYC.
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = if degraded {
            "metadata_degraded_review_required"
        } else if !supplied_expiry_valid {
            "metadata_expiry_review_required"
        } else {
            "metadata_review_required"
        }
        .to_string();
        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, &idem);
        chain.push("METADATA_RECEIVED", &status, "review_only");
        req.raw_id_number.zeroize();
        req.mrz_line.zeroize();
        req.holder_name_initial.zeroize();
        req.expiry_date.zeroize();
        let latency_ms = start.elapsed().as_millis() as u64;
        let response = GlobalKycParserResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id,
            id_type: req.id_type,
            issuing_country: String::new(),
            redacted_id_preview: "[redacted]".into(),
            id_number_sha256: String::new(),
            mrz_line_sha256: None,
            mrz_checksum_valid,
            pii_redacted_in_transit: false,
            holder_name_initial: None,
            expiry_date: None,
            expiry_valid: false,
            glare_score: 0.0,
            blur_score: 0.0,
            quality_rejected: true,
            tamper_score: 0.0,
            tamper_detected: false,
            mrz_qr_decode_accuracy: 0.0,
            sla_accuracy_met: false,
            degraded_mode: degraded,
            status_note: None,
            execution_plan: vec!["metadata_review_only".into()],
            latency_ms,
            audit_checksum: chain.head().to_string(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&response)?;
        let (record, replayed) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idem,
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
            correlation_id: record.id.clone(),
            action: "kyc_parse_create".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: GlobalKycParserResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        sanitize(&mut out, &record.status);
        out.audit_checksum = if out.id.is_empty() {
            String::new()
        } else {
            record.audit_checksum
        };
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<GlobalKycParserResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("global kyc parse {id} not found")))?;
        let mut out: GlobalKycParserResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        sanitize(&mut out, &record.status);
        out.audit_checksum = if out.id.is_empty() {
            String::new()
        } else {
            record.audit_checksum
        };
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<GlobalKycParserResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: GlobalKycParserResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                sanitize(&mut out, &rec.status);
                out.audit_checksum = if out.id.is_empty() {
                    String::new()
                } else {
                    rec.audit_checksum
                };
                out.updated_at_ms = rec.updated_at_ms;
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: GlobalKycParserUpdateRequest,
    ) -> Result<GlobalKycParserResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        if self.fingerprint_key.is_none() {
            return Err(KernelError::Validation(
                "metadata secret unavailable".into(),
            ));
        }
        let mut current = self.get(tenant_id, id)?;
        if current.id.is_empty() {
            return Err(KernelError::Validation(
                "historical identity record requires authorized migration".into(),
            ));
        }

        for (name, value) in [
            ("glare", req.glare_score),
            ("blur", req.blur_score),
            ("tamper", req.tamper_score),
            ("accuracy", req.mrz_qr_decode_accuracy),
        ] {
            if let Some(value) = value {
                validate_unit_score(name, value)?;
            }
        }
        if let Some(date) = req.expiry_date.as_deref().filter(|s| !s.is_empty()) {
            parse_iso_ymd(date)?;
        }
        current.degraded_mode = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.status = if current.degraded_mode {
            "metadata_degraded_review_required"
        } else {
            "metadata_review_required"
        }
        .into();
        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "metadata_review_only");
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
        if self.fingerprint_key.is_none() {
            return Err(KernelError::Validation(
                "metadata secret unavailable".into(),
            ));
        }
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        self.repo.soft_delete(tenant_id, id)?;
        Ok(true)
    }

    #[must_use]
    pub fn build_cloudevent(&self, resp: &GlobalKycParserResponse) -> CloudEventEnvelope {
        CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            serde_json::json!({"review_required": true, "kyc_approved": false,
                "authenticity_verified": false, "metadata_only": true}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    const VALID_TD3_LINE2: &str = "L898902C36UTO7408122F1204159ZE184226B<<<<<10";

    fn make_service() -> (
        tempfile::TempDir,
        GlobalKycParserService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f58.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            GlobalKycParserService::new_with_key(repo, Arc::clone(&resilience), otel, [7; 32]);
        (dir, svc, ledger, resilience)
    }

    fn valid_passport_req() -> GlobalKycParserRequest {
        GlobalKycParserRequest {
            id: None,
            document_id: "passport-scan-001.pdf".into(),
            id_type: "passport_mrz".into(),
            issuing_country: "IND".into(),
            raw_id_number: "L898902C3".into(),
            mrz_line: Some(VALID_TD3_LINE2.into()),
            holder_name_initial: Some("A.K.".into()),
            expiry_date: Some("2012-04-15".into()),
            glare_score: 0.12,
            blur_score: 0.08,
            tamper_score: 0.05,
            mrz_qr_decode_accuracy: 0.996,
            dag: None,
            correlation_id: Some("corr-f58".into()),
        }
    }

    #[test]
    fn verifies_icao_9303_td3_mrz_check_digits() {
        assert_eq!(icao_9303_check_digit("L898902C3").unwrap(), 6);
        assert_eq!(icao_9303_check_digit("740812").unwrap(), 2);
        assert_eq!(icao_9303_check_digit("120415").unwrap(), 9);
        assert!(verify_icao_9303_mrz_line(VALID_TD3_LINE2));

        let mut corrupted = VALID_TD3_LINE2.to_string();
        corrupted.replace_range(9..10, "7");
        assert!(!verify_icao_9303_mrz_line(&corrupted));
    }

    #[test]
    fn supplied_mrz_checksum_is_not_identity_approval() {
        let (dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-p1", valid_passport_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.status, "metadata_review_required");
        assert!(resp.mrz_checksum_valid);
        assert!(!resp.pii_redacted_in_transit);
        assert!(!resp.expiry_valid);
        assert!(!resp.tamper_detected);
        assert!(!resp.sla_accuracy_met);
        assert_eq!(resp.redacted_id_preview, "[redacted]");
        assert!(resp.id_number_sha256.is_empty());
        assert!(resp.mrz_line_sha256.is_none());
        assert_eq!(ledger.tenant_total_units("t1"), 0);

        let serialized_resp = serde_json::to_string(&resp).unwrap();
        assert!(!serialized_resp.contains("L898902C3"));
        assert!(!serialized_resp.contains(VALID_TD3_LINE2));

        let wal_bytes = fs::read_to_string(dir.path().join("f58.wal")).unwrap();
        assert!(!wal_bytes.contains("L898902C3"));
        assert!(!wal_bytes.contains(VALID_TD3_LINE2));
    }

    #[test]
    fn metadata_drops_synthetic_id_numbers_from_wal() {
        let (dir, svc, _, _) = make_service();

        let raw_aadhaar = "0000 0000 0000";
        let aadhaar_req = GlobalKycParserRequest {
            id: None,
            document_id: "aadhaar-front.jpg".into(),
            id_type: "aadhaar_qr".into(),
            issuing_country: "IN".into(),
            raw_id_number: raw_aadhaar.into(),
            mrz_line: None,
            holder_name_initial: Some("R.S.".into()),
            expiry_date: None,
            glare_score: 0.10,
            blur_score: 0.10,
            tamper_score: 0.02,
            mrz_qr_decode_accuracy: 0.995,
            dag: None,
            correlation_id: None,
        };
        let (aadhaar_resp, _) = svc.create("t1", "idem-aadhaar", aadhaar_req).unwrap();
        assert_eq!(aadhaar_resp.redacted_id_preview, "[redacted]");

        let raw_pan = "ABCDE1234F";
        let pan_req = GlobalKycParserRequest {
            id: None,
            document_id: "pan-card.png".into(),
            id_type: "pan_card".into(),
            issuing_country: "IND".into(),
            raw_id_number: raw_pan.into(),
            mrz_line: None,
            holder_name_initial: Some("R.S.".into()),
            expiry_date: None,
            glare_score: 0.15,
            blur_score: 0.05,
            tamper_score: 0.01,
            mrz_qr_decode_accuracy: 0.992,
            dag: None,
            correlation_id: None,
        };
        let (pan_resp, _) = svc.create("t1", "idem-pan", pan_req).unwrap();
        assert_eq!(pan_resp.redacted_id_preview, "[redacted]");

        let wal_bytes = fs::read_to_string(dir.path().join("f58.wal")).unwrap();
        assert!(!wal_bytes.contains("000000000000"));
        assert!(!wal_bytes.contains(raw_aadhaar));
        assert!(!wal_bytes.contains(raw_pan));
    }

    #[test]
    fn rejects_severe_glare_and_blur_above_threshold() {
        let (_dir, svc, _, _) = make_service();

        let mut glare_req = valid_passport_req();
        glare_req.glare_score = 0.85;
        assert!(matches!(
            svc.create("t1", "idem-glare", glare_req),
            Err(KernelError::Validation(_))
        ));

        let mut blur_req = valid_passport_req();
        blur_req.blur_score = 0.90;
        assert!(matches!(
            svc.create("t1", "idem-blur", blur_req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_unsupported_id_type_and_bad_aadhaar_length() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_type = valid_passport_req();
        bad_type.id_type = "library_card".into();
        assert!(matches!(
            svc.create("t1", "idem-type", bad_type),
            Err(KernelError::Validation(_))
        ));

        let mut bad_aadhaar = valid_passport_req();
        bad_aadhaar.id_type = "aadhaar_qr".into();
        bad_aadhaar.raw_id_number = "12345".into();
        assert!(matches!(
            svc.create("t1", "idem-bad-aadh", bad_aadhaar),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn caller_tamper_expiry_scores_do_not_certify_identity() {
        let (_dir, svc, _, _) = make_service();

        let mut tampered = valid_passport_req();
        tampered.tamper_score = 0.72;
        let (t_resp, _) = svc.create("t1", "idem-tamper", tampered).unwrap();
        assert!(!t_resp.tamper_detected);
        assert_eq!(t_resp.status, "metadata_review_required");

        let mut expired = valid_passport_req();
        expired.expiry_date = Some("2020-01-01".into());
        let (e_resp, _) = svc.create("t1", "idem-exp", expired).unwrap();
        assert!(!e_resp.expiry_valid);
        assert_eq!(e_resp.status, "metadata_review_required");

        let mut bad_mrz = valid_passport_req();
        bad_mrz.mrz_line = Some("L898902C39UTO7408122F1204159ZE184226B<<<<<10".into());
        let (m_resp, _) = svc.create("t1", "idem-mrz-bad", bad_mrz).unwrap();
        assert!(!m_resp.mrz_checksum_valid);
        assert_eq!(m_resp.status, "metadata_review_required");
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (a, r1) = svc.create("t1", "idem-x", valid_passport_req()).unwrap();
        let (b, r2) = svc.create("t1", "idem-x", valid_passport_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(a.id, b.id);
        assert_eq!(ledger.tenant_total_units("t1"), 0);

        let mut mod_req = valid_passport_req();
        mod_req.document_id = "passport-scan-002.pdf".into();
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_update_and_conflict() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "idem-upd", valid_passport_req()).unwrap();

        let updated = svc
            .update(
                "t1",
                &created.id,
                GlobalKycParserUpdateRequest {
                    expected_version: 1,
                    expiry_date: Some("2035-06-30".into()),
                    glare_score: Some(0.18),
                    blur_score: None,
                    tamper_score: Some(0.60),
                    mrz_qr_decode_accuracy: Some(0.985),
                    status_note: Some("secondary review flagged tamper".into()),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert!(!updated.tamper_detected);
        assert!(!updated.sla_accuracy_met);
        assert_eq!(updated.status, "metadata_review_required");

        let stale = svc.update(
            "t1",
            &created.id,
            GlobalKycParserUpdateRequest {
                expected_version: 1,
                expiry_date: None,
                glare_score: None,
                blur_score: None,
                tamper_score: None,
                mrz_qr_decode_accuracy: None,
                status_note: Some("stale write".into()),
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn tenant_isolation_prevents_cross_tenant_read_and_hash_correlation() {
        let (_dir, svc, _, _) = make_service();
        let (t1_entry, _) = svc.create("t1", "idem-t1", valid_passport_req()).unwrap();
        let (t2_entry, _) = svc.create("t2", "idem-t2", valid_passport_req()).unwrap();
        assert_ne!(t1_entry.id, t2_entry.id);
        assert_ne!(t1_entry.document_id, t2_entry.document_id);
        assert!(matches!(
            svc.get("t2", &t1_entry.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(svc.list("t1").len(), 1);
        assert_eq!(svc.list("t2").len(), 1);
    }

    #[test]
    fn degraded_mode_marks_response_fallback() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_passport_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "metadata_degraded_review_required");
    }

    #[test]
    fn strict_td3_grammar_and_calendar_fail_closed() {
        assert!(!verify_icao_9303_mrz_line("A0"));
        assert!(!verify_icao_9303_mrz_line(&"é".repeat(22)));
        assert!(!verify_icao_9303_mrz_line(
            &VALID_TD3_LINE2.to_ascii_lowercase()
        ));
        assert!(parse_iso_ymd("2024-02-29").is_ok());
        assert!(parse_iso_ymd("2023-02-29").is_err());
        assert!(parse_iso_ymd("２０２６-01-01").is_err());
        assert!(parse_iso_ymd("2024-04-31").is_err());
        assert!(!is_expiry_valid(None, now_ms()).unwrap());
        let upper = "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<";
        let review = td3_review(upper, VALID_TD3_LINE2, now_ms());
        assert_eq!(review["td3_grammar_and_checksums_match"], true);
        assert_eq!(review["kyc_approved"], false);
        assert_ne!(review["expiry_review"], "not_expired_by_window");
        assert_eq!(
            td3_review("bad", VALID_TD3_LINE2, now_ms())["td3_grammar_and_checksums_match"],
            false
        );
    }

    #[test]
    fn metadata_projections_do_not_store_free_text_or_raw_id_hashes() {
        let (dir, svc, _, _) = make_service();
        let mut req = valid_passport_req();
        req.id = Some("PRIVATE-ID-CANARY".into());
        req.document_id = "PRIVATE-DOCUMENT-CANARY".into();
        req.holder_name_initial = Some("PRIVATE-HOLDER-CANARY".into());
        req.correlation_id = Some("PRIVATE-CORRELATION-CANARY".into());
        let (resp, _) = svc.create("t1", "PRIVATE-IDEMPOTENCY-CANARY", req).unwrap();
        let event = serde_json::to_string(&svc.build_cloudevent(&resp)).unwrap();
        let wal = fs::read_to_string(dir.path().join("f58.wal")).unwrap();
        assert!(!event.contains("PRIVATE-"));
        assert!(!wal.contains("PRIVATE-"));
        assert!(resp.id_number_sha256.is_empty());
        assert!(resp.mrz_line_sha256.is_none());
        assert!(resp.holder_name_initial.is_none());
    }

    #[test]
    fn stable_operator_secret_required_and_replays_after_reopen() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("stable.wal");
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let repo = Arc::new(WalEntityRepository::open(&path).unwrap());
        let no_key =
            GlobalKycParserService::new(repo.clone(), ledger, resilience.clone(), otel.clone());
        assert!(no_key.create("t1", "idem", valid_passport_req()).is_err());
        let svc =
            GlobalKycParserService::new_with_key(repo, resilience.clone(), otel.clone(), [7; 32]);
        let (first, replay) = svc.create("t1", "idem", valid_passport_req()).unwrap();
        assert!(!replay);
        drop(svc);
        drop(no_key);
        let reopened = GlobalKycParserService::new_with_key(
            Arc::new(WalEntityRepository::open(path).unwrap()),
            resilience,
            otel,
            [7; 32],
        );
        let (second, replay) = reopened.create("t1", "idem", valid_passport_req()).unwrap();
        assert!(replay);
        assert_eq!(first.id, second.id);
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_passport_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "quality".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "redact".into(),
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
    fn soft_delete_non_resurrection_and_cloudevent() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", valid_passport_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 0);
    }
}
