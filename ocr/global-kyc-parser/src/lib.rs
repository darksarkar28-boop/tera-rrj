//! Feature `R34-F58`: Global ID, Passport, Aadhaar & KYC Document Parser (`ocr/global-kyc-parser`).
//!
//! Supports `passport_mrz`, `aadhaar_qr`, `pan_card`, `national_id`, `drivers_license`, and
//! `emirates_id` with ICAO 9303 MRZ check-digit verification (weights 7-3-1 mod 10), Aadhaar
//! 12-digit masking (last 4 digits only), R08 instant PII redaction (raw ID numbers and raw MRZ
//! lines are never persisted in WAL or returned in API responses), glare/blur quality rejection,
//! tamper-check scoring, R38 expiry verification, and >99% MRZ/QR decode accuracy SLA tracking.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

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
    0.994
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

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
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

fn parse_iso_ymd(date_str: &str) -> Result<(i32, u32, u32), KernelError> {
    let trimmed = date_str.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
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
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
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
        _ => Ok(true),
    }
}

fn icao_char_value(ch: char) -> Result<u32, KernelError> {
    match ch {
        '0'..='9' => Ok(ch as u32 - '0' as u32),
        'A'..='Z' => Ok(ch as u32 - 'A' as u32 + 10),
        'a'..='z' => Ok(ch as u32 - 'a' as u32 + 10),
        '<' => Ok(0),
        _ => Err(KernelError::Validation(format!(
            "invalid ICAO 9303 MRZ character: '{ch}'"
        ))),
    }
}

/// Computes the ICAO Doc 9303 check digit using repeating weights `7, 3, 1` modulo 10.
pub fn icao_9303_check_digit(input: &str) -> Result<u8, KernelError> {
    const WEIGHTS: [u32; 3] = [7, 3, 1];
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

/// Verifies an ICAO 9303 MRZ line.
///
/// For 44-character TD3 passport line 2, verifies all 5 check digits:
/// document number, date of birth, expiry date, optional personal number, and composite.
/// For other MRZ strings of length >= 2, verifies the trailing check digit over the prefix.
#[must_use]
pub fn verify_icao_9303_mrz_line(mrz_line: &str) -> bool {
    let normalized = mrz_line.trim().to_ascii_uppercase();
    if normalized.len() == 44 {
        let chars: Vec<char> = normalized.chars().collect();
        let doc_num_ok = check_digit_matches(&normalized[0..9], chars[9]);
        let dob_ok = check_digit_matches(&normalized[13..19], chars[19]);
        let exp_ok = check_digit_matches(&normalized[21..27], chars[27]);
        let opt_ok = check_digit_matches(&normalized[28..42], chars[42]);
        let composite_material = format!(
            "{}{}{}",
            &normalized[0..10],
            &normalized[13..20],
            &normalized[21..43]
        );
        let composite_ok = check_digit_matches(&composite_material, chars[43]);
        return doc_num_ok && dob_ok && exp_ok && opt_ok && composite_ok;
    }
    if normalized.len() >= 2 {
        let split = normalized.len() - 1;
        let check_char = match normalized.chars().last() {
            Some(c) => c,
            None => return false,
        };
        return check_digit_matches(&normalized[..split], check_char);
    }
    false
}

/// Masks a raw ID number for safe persistence and display under R08 instant PII redaction.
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
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation("document_id is required".into()));
    }
    if !ALLOWED_ID_TYPES.contains(&req.id_type.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported id_type: {}",
            req.id_type
        )));
    }
    let country = req.issuing_country.trim();
    if country.len() < 2 || country.len() > 3 || !country.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(KernelError::Validation(
            "issuing_country must be a 2- or 3-letter ISO country code".into(),
        ));
    }
    if req.raw_id_number.trim().is_empty() {
        return Err(KernelError::Validation("raw_id_number is required".into()));
    }
    if req.id_type == "aadhaar_qr" {
        let digits: String = req
            .raw_id_number
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        if digits.len() != 12 {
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

pub struct GlobalKycParserService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl GlobalKycParserService {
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
        req: GlobalKycParserRequest,
    ) -> Result<(GlobalKycParserResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let expiry_valid = validate_request(&req, ts)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "quality_glare_blur_gate".into(),
                "mrz_qr_icao9303_decode_verify".into(),
                "r08_instant_pii_redaction".into(),
                "tamper_and_r38_expiry_check".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "f58-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        // R08 instant PII redaction: hash with tenant salt, mask raw ID, drop raw values before WAL write.
        let normalized_id: String = req
            .raw_id_number
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_uppercase();
        let redacted_id_preview = redact_id_number(&req.id_type, &req.raw_id_number);
        let id_number_sha256 =
            sha256_hex(format!("tenant={tenant_id}|id={normalized_id}").as_bytes());

        let (mrz_line_sha256, mrz_checksum_valid, mrz_present) = match req.mrz_line.as_deref() {
            Some(mrz) if !mrz.trim().is_empty() => {
                let norm_mrz = mrz.trim().to_ascii_uppercase();
                let hash = sha256_hex(format!("tenant={tenant_id}|mrz={norm_mrz}").as_bytes());
                let valid = verify_icao_9303_mrz_line(&norm_mrz);
                (Some(hash), valid, true)
            }
            _ => (None, req.id_type != "passport_mrz", false),
        };

        let tamper_detected = req.tamper_score >= MAX_TAMPER_SCORE;
        let sla_accuracy_met = req.mrz_qr_decode_accuracy >= TARGET_MRZ_QR_ACCURACY;
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        let status = if degraded {
            "degraded_fallback".to_string()
        } else if tamper_detected {
            "tamper_flagged".to_string()
        } else if !expiry_valid {
            "expired_document".to_string()
        } else if req.id_type == "passport_mrz" && mrz_present && !mrz_checksum_valid {
            "mrz_checksum_failed".to_string()
        } else {
            "verified_kyc_parsed".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("QUALITY_GATE", &status, &id_number_sha256[..16]);
        chain.push("PII_REDACTED", &status, "r08_raw_id_dropped");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = GlobalKycParserResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            id_type: req.id_type,
            issuing_country: req.issuing_country.trim().to_ascii_uppercase(),
            redacted_id_preview,
            id_number_sha256,
            mrz_line_sha256,
            mrz_checksum_valid,
            pii_redacted_in_transit: true,
            holder_name_initial: req
                .holder_name_initial
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty()),
            expiry_date: req
                .expiry_date
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            expiry_valid,
            glare_score: req.glare_score,
            blur_score: req.blur_score,
            quality_rejected: false,
            tamper_score: req.tamper_score,
            tamper_detected,
            mrz_qr_decode_accuracy: req.mrz_qr_decode_accuracy,
            sla_accuracy_met,
            degraded_mode: degraded,
            status_note: None,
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
            action: "kyc_parse_create".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: GlobalKycParserResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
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
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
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
                out.status = rec.status;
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
        req: GlobalKycParserUpdateRequest,
    ) -> Result<GlobalKycParserResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;

        if let Some(glare) = req.glare_score {
            validate_unit_score("glare_score", glare)?;
            if glare > MAX_GLARE_SCORE {
                return Err(KernelError::Validation(format!(
                    "image quality rejected: glare_score {glare:.2} exceeds threshold {MAX_GLARE_SCORE:.2}"
                )));
            }
            current.glare_score = glare;
        }
        if let Some(blur) = req.blur_score {
            validate_unit_score("blur_score", blur)?;
            if blur > MAX_BLUR_SCORE {
                return Err(KernelError::Validation(format!(
                    "image quality rejected: blur_score {blur:.2} exceeds threshold {MAX_BLUR_SCORE:.2}"
                )));
            }
            current.blur_score = blur;
        }
        if let Some(tamper) = req.tamper_score {
            validate_unit_score("tamper_score", tamper)?;
            current.tamper_score = tamper;
            current.tamper_detected = tamper >= MAX_TAMPER_SCORE;
        }
        if let Some(acc) = req.mrz_qr_decode_accuracy {
            validate_unit_score("mrz_qr_decode_accuracy", acc)?;
            current.mrz_qr_decode_accuracy = acc;
            current.sla_accuracy_met = acc >= TARGET_MRZ_QR_ACCURACY;
        }
        if let Some(expiry) = req.expiry_date {
            let trimmed = expiry.trim();
            if trimmed.is_empty() {
                current.expiry_date = None;
                current.expiry_valid = true;
            } else {
                current.expiry_valid = is_expiry_valid(Some(trimmed), ts)?;
                current.expiry_date = Some(trimmed.to_string());
            }
        }
        if let Some(note) = req.status_note {
            current.status_note = Some(note.trim().to_string()).filter(|s| !s.is_empty());
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;

        current.status = if degraded {
            "degraded_fallback".to_string()
        } else if current.tamper_detected {
            "tamper_flagged".to_string()
        } else if !current.expiry_valid {
            "expired_document".to_string()
        } else if current.id_type == "passport_mrz"
            && current.mrz_line_sha256.is_some()
            && !current.mrz_checksum_valid
        {
            "mrz_checksum_failed".to_string()
        } else {
            "verified_kyc_parsed".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "kyc_reverified");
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
    pub fn build_cloudevent(&self, resp: &GlobalKycParserResponse) -> CloudEventEnvelope {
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
            GlobalKycParserService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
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
            expiry_date: Some("2032-12-31".into()),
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
    fn passport_parse_with_valid_mrz_succeeds_and_redacts_pii() {
        let (dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-p1", valid_passport_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.status, "verified_kyc_parsed");
        assert!(resp.mrz_checksum_valid);
        assert!(resp.pii_redacted_in_transit);
        assert!(resp.expiry_valid);
        assert!(!resp.tamper_detected);
        assert!(resp.sla_accuracy_met);
        assert_eq!(resp.redacted_id_preview, "*****02C3");
        assert_eq!(resp.id_number_sha256.len(), 64);
        assert!(resp.mrz_line_sha256.is_some());
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let serialized_resp = serde_json::to_string(&resp).unwrap();
        assert!(!serialized_resp.contains("L898902C3"));
        assert!(!serialized_resp.contains(VALID_TD3_LINE2));

        let wal_bytes = fs::read_to_string(dir.path().join("f58.wal")).unwrap();
        assert!(!wal_bytes.contains("L898902C3"));
        assert!(!wal_bytes.contains(VALID_TD3_LINE2));
    }

    #[test]
    fn aadhaar_and_pan_instant_pii_redaction_drops_raw_numbers_from_wal() {
        let (dir, svc, _, _) = make_service();

        let raw_aadhaar = "2345 6789 9012";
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
        assert_eq!(aadhaar_resp.redacted_id_preview, "XXXX-XXXX-9012");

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
        assert_eq!(pan_resp.redacted_id_preview, "XXXXXX234F");

        let wal_bytes = fs::read_to_string(dir.path().join("f58.wal")).unwrap();
        assert!(!wal_bytes.contains("234567899012"));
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
    fn flags_tamper_detection_expired_document_and_bad_mrz_checksum() {
        let (_dir, svc, _, _) = make_service();

        let mut tampered = valid_passport_req();
        tampered.tamper_score = 0.72;
        let (t_resp, _) = svc.create("t1", "idem-tamper", tampered).unwrap();
        assert!(t_resp.tamper_detected);
        assert_eq!(t_resp.status, "tamper_flagged");

        let mut expired = valid_passport_req();
        expired.expiry_date = Some("2020-01-01".into());
        let (e_resp, _) = svc.create("t1", "idem-exp", expired).unwrap();
        assert!(!e_resp.expiry_valid);
        assert_eq!(e_resp.status, "expired_document");

        let mut bad_mrz = valid_passport_req();
        bad_mrz.mrz_line = Some("L898902C39UTO7408122F1204159ZE184226B<<<<<10".into());
        let (m_resp, _) = svc.create("t1", "idem-mrz-bad", bad_mrz).unwrap();
        assert!(!m_resp.mrz_checksum_valid);
        assert_eq!(m_resp.status, "mrz_checksum_failed");
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (a, r1) = svc.create("t1", "idem-x", valid_passport_req()).unwrap();
        let (b, r2) = svc.create("t1", "idem-x", valid_passport_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(a.id, b.id);
        assert_eq!(ledger.tenant_total_units("t1"), 1);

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
        assert!(updated.tamper_detected);
        assert!(!updated.sla_accuracy_met);
        assert_eq!(updated.status, "tamper_flagged");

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
        assert_ne!(t1_entry.id_number_sha256, t2_entry.id_number_sha256);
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
        assert_eq!(resp.status, "degraded_fallback");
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
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}
