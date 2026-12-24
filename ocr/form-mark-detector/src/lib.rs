//! Feature `R34-F52`: Checkbox, Radio, Stamp & Signature Zone Detector (`ocr/form-mark-detector`).
//!
//! Legacy supplied-zone metadata lifecycle. Real CPU grayscale detection is
//! provided separately by pixels::detect; this service does not dispatch it.
pub mod pixels;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F52";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/form-mark-detector";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/checkbox-radio-stamp-signature-zone-detector";
pub const EVENT_TYPE: &str = "com.signet.r34.checkbox_radio_stamp_signature_zone_detector.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_form_mark_detectors_f52";
pub const MODEL_ID: &str = "rf-detr-doc-onnx-apache2";
pub const LATENCY_BUDGET_MS: u64 = 30;
pub const TARGET_CHECKBOX_ACCURACY: f64 = 0.98;
pub const FAINT_SCAN_CONTRAST_THRESHOLD: f64 = 0.35;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormZoneKind {
    Checkbox,
    RadioButton,
    RubberStamp,
    SignatureZone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckboxState {
    Checked,
    Unchecked,
    Indeterminate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RadioState {
    Selected,
    Unselected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormZoneInput {
    pub zone_id: String,
    pub kind: FormZoneKind,
    /// Normalized bounding box `[x0, y0, x1, y1]` within `[0.0, 1.0]`.
    pub bbox: [f64; 4],
    /// Ink/fill ratio inside the mark box in `[0.0, 1.0]`.
    pub fill_ratio: f64,
    /// Detector confidence score in `[0.0, 1.0]`.
    pub confidence: f64,
    /// Optional radio button group identifier for mutual-exclusion validation.
    #[serde(default)]
    pub group_id: Option<String>,
    /// Optional stamp or signature label.
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectedFormZone {
    pub zone_id: String,
    pub kind: FormZoneKind,
    /// Normalized audit bounding box `[x0, y0, x1, y1]` rounded to 6 decimal places.
    pub audit_bbox: [f64; 4],
    pub fill_ratio: f64,
    pub effective_fill_ratio: f64,
    pub confidence: f64,
    pub checkbox_state: Option<CheckboxState>,
    pub radio_state: Option<RadioState>,
    pub group_id: Option<String>,
    pub label: Option<String>,
    pub signature_present: Option<bool>,
    pub otsu_enhanced: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadioGroupValidation {
    pub group_id: String,
    pub option_count: usize,
    pub selected_count: usize,
    pub selected_zone_ids: Vec<String>,
    pub mutual_exclusion_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtsuTelemetry {
    pub scan_contrast: f64,
    pub adaptive_threshold_applied: bool,
    pub otsu_threshold_level: Option<u8>,
    pub contrast_gain_factor: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormMarkDetectorRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub page_number: u32,
    #[serde(default = "default_model_id")]
    pub model_id: String,
    /// Estimated scan contrast in `[0.0, 1.0]`. Values below `0.35` trigger adaptive Otsu fallback.
    pub scan_contrast: f64,
    /// Optional 256-bin grayscale histogram for deterministic Otsu threshold calculation.
    #[serde(default)]
    pub intensity_histogram: Vec<u32>,
    pub zones: Vec<FormZoneInput>,
    #[serde(default = "default_true")]
    pub enforce_radio_mutex: bool,
    #[serde(default = "default_accuracy")]
    pub checkbox_accuracy_estimate: f64,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_true() -> bool {
    true
}

fn default_model_id() -> String {
    MODEL_ID.to_string()
}

fn default_accuracy() -> f64 {
    0.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormMarkDetectorUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub scan_contrast: Option<f64>,
    #[serde(default)]
    pub zones: Option<Vec<FormZoneInput>>,
    #[serde(default)]
    pub enforce_radio_mutex: Option<bool>,
    #[serde(default)]
    pub checkbox_accuracy_estimate: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormMarkDetectorResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub page_number: u32,
    pub model_id: String,
    pub model_license: String,
    pub detected_zones: Vec<DetectedFormZone>,
    pub radio_group_validations: Vec<RadioGroupValidation>,
    pub otsu: OtsuTelemetry,
    pub checkbox_count: usize,
    pub radio_count: usize,
    pub stamp_count: usize,
    pub signature_zone_count: usize,
    pub checkbox_accuracy_estimate: f64,
    pub accuracy_target_met: bool,
    pub latency_ms: u64,
    pub latency_budget_ms: u64,
    pub latency_budget_met: bool,
    pub detection_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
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

fn round6(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

/// Validates and normalizes an audit bounding box `[x0, y0, x1, y1]` into `[0.0, 1.0]`.
pub fn normalize_audit_bbox(bbox: [f64; 4]) -> Result<[f64; 4], KernelError> {
    let [x0, y0, x1, y1] = bbox;
    if !bbox.iter().all(|v| v.is_finite()) {
        return Err(KernelError::Validation(
            "bbox coordinates must be finite numbers".into(),
        ));
    }
    if x0 < 0.0 || y0 < 0.0 || x1 > 1.0 || y1 > 1.0 {
        return Err(KernelError::Validation(
            "bbox coordinates must be normalized within [0.0, 1.0]".into(),
        ));
    }
    if x0 >= x1 || y0 >= y1 {
        return Err(KernelError::Validation(
            "bbox requires x0 < x1 and y0 < y1".into(),
        ));
    }
    let rounded = [round6(x0), round6(y0), round6(x1), round6(y1)];
    if rounded[0] >= rounded[2] || rounded[1] >= rounded[3] {
        return Err(KernelError::Validation(
            "bbox collapses after normalization".into(),
        ));
    }
    Ok(rounded)
}

/// Deterministic Otsu threshold computation maximizing between-class variance.
pub fn compute_otsu_threshold(histogram: &[u32], scan_contrast: f64) -> u8 {
    if histogram.len() == 256 {
        let total: f64 = histogram.iter().map(|&c| f64::from(c)).sum();
        if total > 0.0 {
            let sum_all: f64 = histogram
                .iter()
                .enumerate()
                .map(|(i, &c)| (i as f64) * f64::from(c))
                .sum();
            let mut sum_b = 0.0;
            let mut w_b = 0.0;
            let mut max_var = -1.0;
            let mut best = 127u8;
            for (i, &count) in histogram.iter().enumerate() {
                let c = f64::from(count);
                w_b += c;
                if w_b <= 0.0 {
                    continue;
                }
                let w_f = total - w_b;
                if w_f <= 0.0 {
                    break;
                }
                sum_b += (i as f64) * c;
                let m_b = sum_b / w_b;
                let m_f = (sum_all - sum_b) / w_f;
                let between = w_b * w_f * (m_b - m_f) * (m_b - m_f);
                if between > max_var {
                    max_var = between;
                    best = i as u8;
                }
            }
            return best;
        }
    }
    let clamped = scan_contrast.clamp(0.0, 1.0);
    (96.0 + clamped * 96.0).round() as u8
}

fn validate_zones(zones: &[FormZoneInput]) -> Result<(), KernelError> {
    if zones.is_empty() {
        return Err(KernelError::Validation(
            "zones must contain at least one detected form mark".into(),
        ));
    }
    if zones.len() > 2048 {
        return Err(KernelError::Validation(
            "zones exceeds maximum of 2048 marks per page".into(),
        ));
    }
    let mut ids = std::collections::HashSet::new();
    for zone in zones {
        if zone.zone_id.trim().is_empty() || !ids.insert(zone.zone_id.trim()) {
            return Err(KernelError::Validation("zone_id must be non-empty".into()));
        }
        normalize_audit_bbox(zone.bbox)?;
        if !zone.fill_ratio.is_finite() || !(0.0..=1.0).contains(&zone.fill_ratio) {
            return Err(KernelError::Validation(
                "fill_ratio must be finite and within [0.0, 1.0]".into(),
            ));
        }
        if !zone.confidence.is_finite() || !(0.0..=1.0).contains(&zone.confidence) {
            return Err(KernelError::Validation(
                "confidence must be finite and within [0.0, 1.0]".into(),
            ));
        }
    }
    Ok(())
}

pub fn validate_request(req: &FormMarkDetectorRequest) -> Result<(), KernelError> {
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation("document_id is required".into()));
    }
    if req.page_number == 0 {
        return Err(KernelError::Validation("page_number must be >= 1".into()));
    }
    if req.model_id.trim() != MODEL_ID {
        return Err(KernelError::Validation(format!(
            "unsupported model_id '{}'; expected '{}'",
            req.model_id, MODEL_ID
        )));
    }
    if !req.scan_contrast.is_finite() || !(0.0..=1.0).contains(&req.scan_contrast) {
        return Err(KernelError::Validation(
            "scan_contrast must be finite and within [0.0, 1.0]".into(),
        ));
    }
    if !req.intensity_histogram.is_empty() && req.intensity_histogram.len() != 256 {
        return Err(KernelError::Validation(
            "intensity_histogram must be empty or have exactly 256 bins".into(),
        ));
    }
    if !req.checkbox_accuracy_estimate.is_finite()
        || !(0.0..=1.0).contains(&req.checkbox_accuracy_estimate)
    {
        return Err(KernelError::Validation(
            "checkbox_accuracy_estimate must be within [0.0, 1.0]".into(),
        ));
    }
    validate_zones(&req.zones)
}

fn classify_checkbox(effective_fill: f64) -> CheckboxState {
    if effective_fill >= 0.42 {
        CheckboxState::Checked
    } else if effective_fill <= 0.16 {
        CheckboxState::Unchecked
    } else {
        CheckboxState::Indeterminate
    }
}

fn classify_radio(effective_fill: f64) -> RadioState {
    if effective_fill >= 0.40 {
        RadioState::Selected
    } else {
        RadioState::Unselected
    }
}

fn evaluate_zones(
    zones: &[FormZoneInput],
    scan_contrast: f64,
    intensity_histogram: &[u32],
    enforce_radio_mutex: bool,
) -> Result<
    (
        Vec<DetectedFormZone>,
        Vec<RadioGroupValidation>,
        OtsuTelemetry,
    ),
    KernelError,
> {
    // A supplied histogram may yield a numeric threshold; no image was
    // thresholded. Never multiply caller fill values to manufacture evidence.
    let adaptive_applied = false;
    let otsu_threshold_level = if intensity_histogram.len() == 256
        && intensity_histogram.iter().filter(|&&n| n > 0).count() >= 2
    {
        Some(compute_otsu_threshold(intensity_histogram, scan_contrast))
    } else {
        None
    };
    let contrast_gain_factor = 1.0;

    let mut detected = Vec::with_capacity(zones.len());
    let mut radio_groups: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();

    for zone in zones {
        let audit_bbox = normalize_audit_bbox(zone.bbox)?;
        let effective_fill = round4((zone.fill_ratio * contrast_gain_factor).min(1.0));
        let (checkbox_state, radio_state, signature_present) = match zone.kind {
            FormZoneKind::Checkbox => (Some(classify_checkbox(effective_fill)), None, None),
            FormZoneKind::RadioButton => {
                let state = classify_radio(effective_fill);
                if let Some(group_id) = zone
                    .group_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let entry = radio_groups
                        .entry(group_id.to_string())
                        .or_insert_with(|| (0, Vec::new()));
                    entry.0 += 1;
                    if state == RadioState::Selected {
                        entry.1.push(zone.zone_id.clone());
                    }
                }
                (None, Some(state), None)
            }
            FormZoneKind::RubberStamp => (None, None, None),
            FormZoneKind::SignatureZone => (None, None, None),
        };

        detected.push(DetectedFormZone {
            zone_id: zone.zone_id.clone(),
            kind: zone.kind,
            audit_bbox,
            fill_ratio: round4(zone.fill_ratio),
            effective_fill_ratio: effective_fill,
            confidence: round4(zone.confidence),
            checkbox_state,
            radio_state,
            group_id: zone.group_id.clone(),
            label: zone.label.clone(),
            signature_present,
            otsu_enhanced: adaptive_applied,
        });
    }

    let mut validations = Vec::with_capacity(radio_groups.len());
    for (group_id, (option_count, selected_zone_ids)) in radio_groups {
        let selected_count = selected_zone_ids.len();
        let mutual_exclusion_valid = selected_count <= 1;
        if enforce_radio_mutex && !mutual_exclusion_valid {
            return Err(KernelError::Validation(format!(
                "radio group '{group_id}' violates mutual exclusion: {selected_count} selected ({selected_zone_ids:?})"
            )));
        }
        validations.push(RadioGroupValidation {
            group_id,
            option_count,
            selected_count,
            selected_zone_ids,
            mutual_exclusion_valid,
        });
    }

    let otsu = OtsuTelemetry {
        scan_contrast: round4(scan_contrast),
        adaptive_threshold_applied: adaptive_applied,
        otsu_threshold_level,
        contrast_gain_factor,
    };

    Ok((detected, validations, otsu))
}

pub struct FormMarkDetectorService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

fn mark_metadata_only(out: &mut FormMarkDetectorResponse) {
    out.status = if out.degraded_mode {
        "metadata_only_degraded"
    } else {
        "metadata_only"
    }
    .into();
    out.model_id = "metadata_only".into();
    out.model_license = "not_applicable".into();
    out.checkbox_accuracy_estimate = 0.0;
    out.accuracy_target_met = false;
    out.latency_budget_met = false;
    out.otsu.adaptive_threshold_applied = false;
    out.otsu.contrast_gain_factor = 1.0;
    out.execution_plan = vec![
        "supplied_zone_metadata_validate".into(),
        "metadata_mutex_check".into(),
    ];
    let mut groups: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();
    for zone in &mut out.detected_zones {
        zone.otsu_enhanced = false;
        zone.signature_present = None;
        zone.effective_fill_ratio = zone.fill_ratio;
        zone.checkbox_state =
            (zone.kind == FormZoneKind::Checkbox).then(|| classify_checkbox(zone.fill_ratio));
        zone.radio_state =
            (zone.kind == FormZoneKind::RadioButton).then(|| classify_radio(zone.fill_ratio));
        if zone.kind == FormZoneKind::RadioButton
            && let Some(group_id) = zone
                .group_id
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
        {
            let entry = groups.entry(group_id.to_string()).or_default();
            entry.0 += 1;
            if zone.radio_state == Some(RadioState::Selected) {
                entry.1.push(zone.zone_id.clone());
            }
        }
    }
    out.radio_group_validations = groups
        .into_iter()
        .map(|(group_id, (option_count, selected_zone_ids))| {
            let selected_count = selected_zone_ids.len();
            RadioGroupValidation {
                group_id,
                option_count,
                selected_count,
                selected_zone_ids,
                mutual_exclusion_valid: selected_count <= 1,
            }
        })
        .collect();
}

impl FormMarkDetectorService {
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
        req: FormMarkDetectorRequest,
    ) -> Result<(FormMarkDetectorResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "supplied_zone_metadata_validate".into(),
                "metadata_mutex_check".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f52-{}", &request_digest[..12]));

        let (detected_zones, radio_group_validations, otsu) = evaluate_zones(
            &req.zones,
            req.scan_contrast,
            &req.intensity_histogram,
            req.enforce_radio_mutex,
        )?;

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = if degraded {
            "metadata_only_degraded".to_string()
        } else {
            "metadata_only".to_string()
        };

        let checkbox_count = detected_zones
            .iter()
            .filter(|z| z.kind == FormZoneKind::Checkbox)
            .count();
        let radio_count = detected_zones
            .iter()
            .filter(|z| z.kind == FormZoneKind::RadioButton)
            .count();
        let stamp_count = detected_zones
            .iter()
            .filter(|z| z.kind == FormZoneKind::RubberStamp)
            .count();
        let signature_zone_count = detected_zones
            .iter()
            .filter(|z| z.kind == FormZoneKind::SignatureZone)
            .count();

        let detection_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{}:{}",
                tenant_id,
                req.document_id,
                req.page_number,
                MODEL_ID,
                serde_json::to_string(&detected_zones).unwrap_or_default()
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("ADMITTED", "METADATA", "supplied_zones");
        chain.push("METADATA", &status, "metadata_zones_sealed");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = FormMarkDetectorResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            page_number: req.page_number,
            model_id: "metadata_only".to_string(),
            model_license: "not_applicable".to_string(),
            detected_zones,
            radio_group_validations,
            otsu,
            checkbox_count,
            radio_count,
            stamp_count,
            signature_zone_count,
            checkbox_accuracy_estimate: 0.0,
            accuracy_target_met: false,
            latency_ms,
            latency_budget_ms: LATENCY_BUDGET_MS,
            latency_budget_met: false,
            detection_digest_blake3,
            degraded_mode: degraded,
            execution_plan,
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
            action: "create".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: FormMarkDetectorResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        mark_metadata_only(&mut out);
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<FormMarkDetectorResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("form mark job {id} not found")))?;
        let mut out: FormMarkDetectorResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        mark_metadata_only(&mut out);
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<FormMarkDetectorResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: FormMarkDetectorResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                out.status = rec.status;
                out.audit_checksum = rec.audit_checksum;
                out.updated_at_ms = rec.updated_at_ms;
                mark_metadata_only(&mut out);
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: FormMarkDetectorUpdateRequest,
    ) -> Result<FormMarkDetectorResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        let scan_contrast = req.scan_contrast.unwrap_or(current.otsu.scan_contrast);
        if !scan_contrast.is_finite() || !(0.0..=1.0).contains(&scan_contrast) {
            return Err(KernelError::Validation(
                "scan_contrast must be finite and within [0.0, 1.0]".into(),
            ));
        }
        let enforce_mutex = req.enforce_radio_mutex.unwrap_or(true);

        if let Some(zones) = &req.zones {
            validate_zones(zones)?;
            let (detected, validations, otsu) =
                evaluate_zones(zones, scan_contrast, &[], enforce_mutex)?;
            current.checkbox_count = detected
                .iter()
                .filter(|z| z.kind == FormZoneKind::Checkbox)
                .count();
            current.radio_count = detected
                .iter()
                .filter(|z| z.kind == FormZoneKind::RadioButton)
                .count();
            current.stamp_count = detected
                .iter()
                .filter(|z| z.kind == FormZoneKind::RubberStamp)
                .count();
            current.signature_zone_count = detected
                .iter()
                .filter(|z| z.kind == FormZoneKind::SignatureZone)
                .count();
            current.detection_digest_blake3 = blake3_hex(
                format!(
                    "{}:{}:{}:{}:{}",
                    tenant_id,
                    current.document_id,
                    current.page_number,
                    MODEL_ID,
                    serde_json::to_string(&detected).unwrap_or_default()
                )
                .as_bytes(),
            );
            current.detected_zones = detected;
            current.radio_group_validations = validations;
            current.otsu = otsu;
        } else if req.scan_contrast.is_some() {
            current.otsu.scan_contrast = round4(scan_contrast);
            current.otsu.adaptive_threshold_applied = false;
            current.otsu.otsu_threshold_level = None;
            current.otsu.contrast_gain_factor = 1.0;
        }

        if enforce_mutex
            && current
                .radio_group_validations
                .iter()
                .any(|g| !g.mutual_exclusion_valid)
        {
            return Err(KernelError::Validation(
                "metadata radio group violates mutual exclusion".into(),
            ));
        }

        if let Some(acc) = req.checkbox_accuracy_estimate {
            if !acc.is_finite() || !(0.0..=1.0).contains(&acc) {
                return Err(KernelError::Validation(
                    "checkbox_accuracy_estimate must be within [0.0, 1.0]".into(),
                ));
            }
            current.checkbox_accuracy_estimate = 0.0;
            current.accuracy_target_met = false;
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
        chain.push("UPDATED", &current.status, "form_zones_reclassified");
        current.audit_checksum = chain.head().to_string();
        current.latency_ms = start.elapsed().as_millis() as u64;
        current.latency_budget_met = false;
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
    pub fn build_cloudevent(&self, resp: &FormMarkDetectorResponse) -> CloudEventEnvelope {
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
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service() -> (
        tempfile::TempDir,
        FormMarkDetectorService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f52.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            FormMarkDetectorService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_zones() -> Vec<FormZoneInput> {
        vec![
            FormZoneInput {
                zone_id: "cb-agree".into(),
                kind: FormZoneKind::Checkbox,
                bbox: [0.10, 0.20, 0.14, 0.24],
                fill_ratio: 0.72,
                confidence: 0.99,
                group_id: None,
                label: Some("I agree".into()),
            },
            FormZoneInput {
                zone_id: "cb-optin".into(),
                kind: FormZoneKind::Checkbox,
                bbox: [0.10, 0.28, 0.14, 0.32],
                fill_ratio: 0.05,
                confidence: 0.99,
                group_id: None,
                label: Some("Marketing opt-in".into()),
            },
            FormZoneInput {
                zone_id: "cb-ambig".into(),
                kind: FormZoneKind::Checkbox,
                bbox: [0.10, 0.36, 0.14, 0.40],
                fill_ratio: 0.28,
                confidence: 0.91,
                group_id: None,
                label: Some("Partial mark".into()),
            },
            FormZoneInput {
                zone_id: "rad-a".into(),
                kind: FormZoneKind::RadioButton,
                bbox: [0.30, 0.20, 0.33, 0.23],
                fill_ratio: 0.68,
                confidence: 0.98,
                group_id: Some("plan".into()),
                label: Some("Annual".into()),
            },
            FormZoneInput {
                zone_id: "rad-b".into(),
                kind: FormZoneKind::RadioButton,
                bbox: [0.30, 0.26, 0.33, 0.29],
                fill_ratio: 0.08,
                confidence: 0.98,
                group_id: Some("plan".into()),
                label: Some("Monthly".into()),
            },
            FormZoneInput {
                zone_id: "stamp-1".into(),
                kind: FormZoneKind::RubberStamp,
                bbox: [0.60, 0.10, 0.85, 0.25],
                fill_ratio: 0.55,
                confidence: 0.97,
                group_id: None,
                label: Some("RECEIVED".into()),
            },
            FormZoneInput {
                zone_id: "sig-1".into(),
                kind: FormZoneKind::SignatureZone,
                bbox: [0.55, 0.72, 0.90, 0.86],
                fill_ratio: 0.31,
                confidence: 0.96,
                group_id: None,
                label: Some("Applicant Signature".into()),
            },
        ]
    }

    fn valid_req() -> FormMarkDetectorRequest {
        FormMarkDetectorRequest {
            id: None,
            document_id: "w9-2026-001".into(),
            page_number: 1,
            model_id: MODEL_ID.into(),
            scan_contrast: 0.82,
            intensity_histogram: Vec::new(),
            zones: valid_zones(),
            enforce_radio_mutex: true,
            checkbox_accuracy_estimate: 0.987,
            dag: None,
            correlation_id: Some("corr-f52".into()),
        }
    }

    #[test]
    fn supplied_zone_lifecycle_is_not_image_detection() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.model_id, "metadata_only");
        assert_eq!(resp.model_license, "not_applicable");
        assert_eq!(resp.checkbox_count, 3);
        assert_eq!(resp.radio_count, 2);
        assert_eq!(resp.stamp_count, 1);
        assert_eq!(resp.signature_zone_count, 1);
        assert!(!resp.accuracy_target_met);
        assert!(!resp.latency_budget_met);
        assert!(!resp.otsu.adaptive_threshold_applied);
        assert_eq!(
            resp.detected_zones[0].checkbox_state,
            Some(CheckboxState::Checked)
        );
        assert_eq!(
            resp.detected_zones[1].checkbox_state,
            Some(CheckboxState::Unchecked)
        );
        assert_eq!(
            resp.detected_zones[2].checkbox_state,
            Some(CheckboxState::Indeterminate)
        );
        assert_eq!(
            resp.detected_zones[3].radio_state,
            Some(RadioState::Selected)
        );
        assert_eq!(
            resp.detected_zones[4].radio_state,
            Some(RadioState::Unselected)
        );
        assert_eq!(resp.detected_zones[6].signature_present, None);
        assert_eq!(resp.radio_group_validations.len(), 1);
        assert!(resp.radio_group_validations[0].mutual_exclusion_valid);
        assert_eq!(resp.detection_digest_blake3.len(), 64);
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn supplied_histogram_cannot_claim_pixel_enhancement() {
        let (_dir, svc, _, _) = make_service();
        let mut hist = vec![0u32; 256];
        hist[45] = 500;
        hist[185] = 700;
        let mut req = valid_req();
        req.scan_contrast = 0.22;
        req.intensity_histogram = hist;
        req.zones[0].fill_ratio = 0.36;

        let (resp, _) = svc.create("t1", "idem-otsu", req).unwrap();
        assert!(!resp.otsu.adaptive_threshold_applied);
        assert!(resp.otsu.otsu_threshold_level.is_some());
        assert_eq!(resp.otsu.contrast_gain_factor, 1.0);
        assert!(!resp.detected_zones[0].otsu_enhanced);
        assert_eq!(
            resp.detected_zones[0].checkbox_state,
            Some(CheckboxState::Indeterminate)
        );
    }

    #[test]
    fn rejects_radio_group_mutual_exclusion_violation() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.zones[4].fill_ratio = 0.75;
        assert!(matches!(
            svc.create("t1", "idem-rad-err", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_duplicate_ids_and_collapsed_bboxes() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.zones[1].zone_id = req.zones[0].zone_id.clone();
        assert!(svc.create("t1", "duplicate-zone", req).is_err());
        assert!(normalize_audit_bbox([0.2, 0.2, 0.20000001, 0.3]).is_err());
        let mut req = valid_req();
        req.checkbox_accuracy_estimate = 1.0;
        let (response, _) = svc.create("t1", "metadata-proof", req).unwrap();
        assert!(!response.accuracy_target_met);
        assert_eq!(response.status, "metadata_only");
    }

    #[test]
    fn rejects_invalid_audit_bbox_and_model_id() {
        let (_dir, svc, _, _) = make_service();
        let mut bad_bbox = valid_req();
        bad_bbox.zones[0].bbox = [0.5, 0.2, 0.4, 0.3];
        assert!(matches!(
            svc.create("t1", "i-bbox", bad_bbox),
            Err(KernelError::Validation(_))
        ));

        let mut bad_model = valid_req();
        bad_model.model_id = "proprietary-vlm-unknown".into();
        assert!(matches!(
            svc.create("t1", "i-model", bad_model),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (a, r1) = svc.create("t1", "idem-x", valid_req()).unwrap();
        let (b, r2) = svc.create("t1", "idem-x", valid_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(a.id, b.id);
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let mut mod_req = valid_req();
        mod_req.page_number = 2;
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "i-lock", valid_req()).unwrap();
        assert!(matches!(
            svc.get("t2", &created.id),
            Err(KernelError::NotFound(_))
        ));

        let upd = svc
            .update(
                "t1",
                &created.id,
                FormMarkDetectorUpdateRequest {
                    expected_version: 1,
                    scan_contrast: Some(0.28),
                    zones: None,
                    enforce_radio_mutex: None,
                    checkbox_accuracy_estimate: Some(0.991),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert!(!upd.otsu.adaptive_threshold_applied);
        assert!(!upd.accuracy_target_met);
        assert!(!upd.latency_budget_met);

        let stale = svc.update(
            "t1",
            &created.id,
            FormMarkDetectorUpdateRequest {
                expected_version: 1,
                scan_contrast: Some(0.75),
                zones: None,
                enforce_radio_mutex: None,
                checkbox_accuracy_estimate: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn degraded_metadata_does_not_claim_otsu_inference() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "metadata_only_degraded");
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "detect".into(),
                    stage: "rf_detr".into(),
                },
                DagNode {
                    id: "classify".into(),
                    stage: "state".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "detect".into(),
                    to: "classify".into(),
                },
                DagEdge {
                    from: "classify".into(),
                    to: "detect".into(),
                },
            ],
        });
        assert!(matches!(
            svc.create("t1", "i-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rate_limit_429_and_circuit_breaker() {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f52-rl.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger-rl.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(1.0, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = FormMarkDetectorService::new(repo, ledger, Arc::clone(&resilience), otel);

        let (_ok, _) = svc.create("t1", "r-1", valid_req()).unwrap();
        let err = svc.create("t1", "r-2", valid_req()).unwrap_err();
        assert!(matches!(err, KernelError::RateLimited(_)));
        assert_eq!(err.status_code(), 429);

        let ts = now_ms();
        for _ in 0..5 {
            resilience.record_pool_failure("t2", ts);
        }
        assert!(resilience.is_circuit_open("t2", ts));
    }

    #[test]
    fn soft_delete_and_cloudevent() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", valid_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("t1").is_empty());
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}
