//! Feature `R34-F59`: Pre-OCR Image Enhancement & Dewarping Pipeline (`ocr/image-enhancer`).
//!
//! Deterministic local CPU/WASM pre-OCR pipeline providing affine deskew (inverse 2x3 matrix),
//! shadow-removal illumination normalization, and 3D page-curl dewarping mesh coefficients, with
//! a strict over-binarization guard that preserves grayscale output for downstream VLM engines.
//! Tracks `<40ms/pg` CPU enhance latency budget and `>=+15%` mobile scan accuracy lift.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F59";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/image-enhancer";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/pre-ocr-image-enhancement-dewarping-pipeline";
pub const EVENT_TYPE: &str = "com.signet.r34.pre_ocr_image_enhancement_dewarping_pipeline.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_image_enhancements_f59";

pub const LATENCY_BUDGET_MS: u64 = 40;
pub const TARGET_MOBILE_ACCURACY_LIFT_PCT: f64 = 15.0;
pub const MAX_SKEW_ANGLE_DEG: f64 = 45.0;
pub const ALLOWED_ENGINES: &[&str] = &["vlm", "tesseract", "docling", "paddleocr"];
pub const ALLOWED_BINARIZATION_MODES: &[&str] = &["none", "adaptive_sauvola", "hard_1bit"];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageEnhancerRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub page_index: u32,
    #[serde(default = "default_image_width")]
    pub image_width: u32,
    #[serde(default = "default_image_height")]
    pub image_height: u32,
    #[serde(default)]
    pub skew_angle_deg: f64,
    #[serde(default)]
    pub shadow_index: f64,
    #[serde(default)]
    pub curl_curvature: f64,
    #[serde(default = "default_downstream_engine")]
    pub downstream_engine: String,
    #[serde(default = "default_binarization_mode")]
    pub binarization_mode: String,
    #[serde(default = "default_true")]
    pub preserve_grayscale_for_vlm: bool,
    #[serde(default)]
    pub mobile_accuracy_lift_pct: f64,
    #[serde(default)]
    pub page_count: u64,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_image_width() -> u32 {
    2480
}

fn default_image_height() -> u32 {
    3508
}

fn default_downstream_engine() -> String {
    "vlm".to_string()
}

fn default_binarization_mode() -> String {
    "none".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageEnhancerUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub skew_angle_deg: Option<f64>,
    #[serde(default)]
    pub shadow_index: Option<f64>,
    #[serde(default)]
    pub curl_curvature: Option<f64>,
    #[serde(default)]
    pub downstream_engine: Option<String>,
    #[serde(default)]
    pub binarization_mode: Option<String>,
    #[serde(default)]
    pub preserve_grayscale_for_vlm: Option<bool>,
    #[serde(default)]
    pub mobile_accuracy_lift_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageEnhancerResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub page_index: u32,
    pub image_width: u32,
    pub image_height: u32,
    pub skew_angle_deg: f64,
    pub inverse_deskew_matrix_2x3: [f64; 6],
    pub shadow_index: f64,
    pub illumination_gain: f64,
    pub background_norm_applied: bool,
    pub normalized_contrast_ratio: f64,
    pub curl_curvature: f64,
    pub dewarp_mesh_coeffs: Vec<f64>,
    pub downstream_engine: String,
    pub binarization_mode: String,
    pub preserve_grayscale_for_vlm: bool,
    pub grayscale_output_preserved: bool,
    pub mobile_accuracy_lift_pct: f64,
    pub accuracy_lift_target_met: bool,
    pub latency_budget_ms: u64,
    pub latency_budget_met: bool,
    pub credits_charged: u64,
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

fn round6(v: f64) -> f64 {
    (v * 1_000_000.0).round() / 1_000_000.0
}

/// Computes the inverse 2x3 affine deskew matrix `[a, b, tx, c, d, ty]` that rotates
/// a skewed page by `-skew_angle_deg` around the image center `(image_width/2, image_height/2)`.
#[must_use]
pub fn compute_inverse_deskew_matrix(
    skew_angle_deg: f64,
    image_width: u32,
    image_height: u32,
) -> [f64; 6] {
    let theta = (-skew_angle_deg).to_radians();
    let cos_t = theta.cos();
    let sin_t = theta.sin();
    let cx = f64::from(image_width) * 0.5;
    let cy = f64::from(image_height) * 0.5;
    let tx = cx - cos_t * cx + sin_t * cy;
    let ty = cy - sin_t * cx - cos_t * cy;
    [
        round6(cos_t),
        round6(-sin_t),
        round6(tx),
        round6(sin_t),
        round6(cos_t),
        round6(ty),
    ]
}

/// Computes deterministic illumination gain and normalized contrast ratio for shadow removal.
#[must_use]
pub fn compute_shadow_normalization(shadow_index: f64) -> (f64, bool, f64) {
    let gain = round6(1.0 + shadow_index * 0.45);
    let applied = shadow_index > 0.0;
    let contrast_ratio = round6(1.0 + shadow_index * 0.35);
    (gain, applied, contrast_ratio)
}

/// Computes deterministic 4x2 (8-element) polynomial mesh grid warp coefficients for
/// 3D cylindrical page-curl dewarping derived from `curl_curvature`.
#[must_use]
pub fn compute_dewarp_mesh_coeffs(curl_curvature: f64) -> Vec<f64> {
    let k = curl_curvature;
    let k2 = k * k;
    vec![
        round6(1.0 - 0.12 * k2),
        round6(0.5 * k),
        round6(-0.25 * k),
        round6(0.18 * k2),
        round6(1.0 + 0.08 * k2),
        round6(-0.5 * k),
        round6(0.25 * k),
        round6(-0.14 * k2),
    ]
}

fn validate_over_binarization_guard(
    downstream_engine: &str,
    binarization_mode: &str,
    preserve_grayscale_for_vlm: bool,
) -> Result<(), KernelError> {
    if downstream_engine.eq_ignore_ascii_case("vlm") {
        if binarization_mode.eq_ignore_ascii_case("hard_1bit") {
            return Err(KernelError::Validation(
                "over-binarization guard: hard_1bit binarization is rejected for downstream vlm engine"
                    .into(),
            ));
        }
        if !preserve_grayscale_for_vlm {
            return Err(KernelError::Validation(
                "over-binarization guard: preserve_grayscale_for_vlm must be true for downstream vlm engine"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn validate_scalar_params(
    skew_angle_deg: f64,
    shadow_index: f64,
    curl_curvature: f64,
    mobile_accuracy_lift_pct: f64,
) -> Result<(), KernelError> {
    if !skew_angle_deg.is_finite()
        || !(-MAX_SKEW_ANGLE_DEG..=MAX_SKEW_ANGLE_DEG).contains(&skew_angle_deg)
    {
        return Err(KernelError::Validation(format!(
            "skew_angle_deg must be within -{MAX_SKEW_ANGLE_DEG}..={MAX_SKEW_ANGLE_DEG}"
        )));
    }
    if !shadow_index.is_finite() || !(0.0..=1.0).contains(&shadow_index) {
        return Err(KernelError::Validation(
            "shadow_index must be within 0.0..=1.0".into(),
        ));
    }
    if !curl_curvature.is_finite() || !(-1.0..=1.0).contains(&curl_curvature) {
        return Err(KernelError::Validation(
            "curl_curvature must be within -1.0..=1.0".into(),
        ));
    }
    if !mobile_accuracy_lift_pct.is_finite() || !(0.0..=100.0).contains(&mobile_accuracy_lift_pct) {
        return Err(KernelError::Validation(
            "mobile_accuracy_lift_pct must be within 0.0..=100.0".into(),
        ));
    }
    Ok(())
}

fn validate_engine_and_binarization(
    downstream_engine: &str,
    binarization_mode: &str,
) -> Result<(), KernelError> {
    let eng_lower = downstream_engine.to_ascii_lowercase();
    if !ALLOWED_ENGINES.contains(&eng_lower.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported downstream_engine: {downstream_engine}"
        )));
    }
    let bin_lower = binarization_mode.to_ascii_lowercase();
    if !ALLOWED_BINARIZATION_MODES.contains(&bin_lower.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported binarization_mode: {binarization_mode}"
        )));
    }
    Ok(())
}

pub fn validate_request(req: &ImageEnhancerRequest) -> Result<(), KernelError> {
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation("document_id is required".into()));
    }
    if req.image_width == 0 || req.image_height == 0 {
        return Err(KernelError::Validation(
            "image_width and image_height must be greater than 0".into(),
        ));
    }
    validate_scalar_params(
        req.skew_angle_deg,
        req.shadow_index,
        req.curl_curvature,
        req.mobile_accuracy_lift_pct,
    )?;
    validate_engine_and_binarization(&req.downstream_engine, &req.binarization_mode)?;
    validate_over_binarization_guard(
        &req.downstream_engine,
        &req.binarization_mode,
        req.preserve_grayscale_for_vlm,
    )?;
    Ok(())
}

pub struct ImageEnhancerService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl ImageEnhancerService {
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
        req: ImageEnhancerRequest,
    ) -> Result<(ImageEnhancerResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "affine_deskew_matrix".into(),
                "shadow_illumination_normalization".into(),
                "page_curl_3d_dewarp_mesh".into(),
                "vlm_grayscale_preservation_guard".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "f59-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        let downstream_engine = req.downstream_engine.to_ascii_lowercase();
        let binarization_mode = req.binarization_mode.to_ascii_lowercase();

        let (
            inverse_deskew_matrix_2x3,
            illumination_gain,
            background_norm_applied,
            normalized_contrast_ratio,
            dewarp_mesh_coeffs,
            status,
        ) = if degraded {
            (
                [1.0, 0.0, 0.0, 0.0, 1.0, 0.0],
                1.0,
                false,
                1.0,
                vec![1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0],
                "degraded_passthrough".to_string(),
            )
        } else {
            let mat = compute_inverse_deskew_matrix(
                req.skew_angle_deg,
                req.image_width,
                req.image_height,
            );
            let (gain, bg_applied, contrast) = compute_shadow_normalization(req.shadow_index);
            let mesh = compute_dewarp_mesh_coeffs(req.curl_curvature);
            (
                mat,
                gain,
                bg_applied,
                contrast,
                mesh,
                "enhanced_grayscale_ready".to_string(),
            )
        };

        let grayscale_output_preserved =
            req.preserve_grayscale_for_vlm || binarization_mode != "hard_1bit";
        let accuracy_lift_target_met =
            req.mobile_accuracy_lift_pct >= TARGET_MOBILE_ACCURACY_LIFT_PCT;
        let credits_charged = req.page_count.max(1);

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("VALIDATED", &status, &downstream_engine);
        chain.push(
            &status,
            if grayscale_output_preserved {
                "GRAYSCALE_PRESERVED"
            } else {
                "BINARIZED_NON_VLM"
            },
            &binarization_mode,
        );

        let latency_ms = start.elapsed().as_millis() as u64;
        let latency_budget_met = latency_ms < LATENCY_BUDGET_MS;

        let response = ImageEnhancerResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            page_index: req.page_index,
            image_width: req.image_width,
            image_height: req.image_height,
            skew_angle_deg: req.skew_angle_deg,
            inverse_deskew_matrix_2x3,
            shadow_index: req.shadow_index,
            illumination_gain,
            background_norm_applied,
            normalized_contrast_ratio,
            curl_curvature: req.curl_curvature,
            dewarp_mesh_coeffs,
            downstream_engine,
            binarization_mode,
            preserve_grayscale_for_vlm: req.preserve_grayscale_for_vlm,
            grayscale_output_preserved,
            mobile_accuracy_lift_pct: req.mobile_accuracy_lift_pct,
            accuracy_lift_target_met,
            latency_budget_ms: LATENCY_BUDGET_MS,
            latency_budget_met,
            credits_charged,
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

        if !replayed {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, credits_charged)?;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: if degraded {
                "enhance_degraded_passthrough".to_string()
            } else {
                "enhance_deskew_dewarp".to_string()
            },
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: ImageEnhancerResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<ImageEnhancerResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("image enhancement {id} not found")))?;
        let mut out: ImageEnhancerResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<ImageEnhancerResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: ImageEnhancerResponse =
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
        req: ImageEnhancerUpdateRequest,
    ) -> Result<ImageEnhancerResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        let mut params_changed = false;

        if let Some(skew) = req.skew_angle_deg {
            current.skew_angle_deg = skew;
            params_changed = true;
        }
        if let Some(shadow) = req.shadow_index {
            current.shadow_index = shadow;
            params_changed = true;
        }
        if let Some(curl) = req.curl_curvature {
            current.curl_curvature = curl;
            params_changed = true;
        }
        if let Some(engine) = req.downstream_engine {
            current.downstream_engine = engine.to_ascii_lowercase();
            params_changed = true;
        }
        if let Some(mode) = req.binarization_mode {
            current.binarization_mode = mode.to_ascii_lowercase();
            params_changed = true;
        }
        if let Some(preserve) = req.preserve_grayscale_for_vlm {
            current.preserve_grayscale_for_vlm = preserve;
            params_changed = true;
        }
        if let Some(lift) = req.mobile_accuracy_lift_pct {
            current.mobile_accuracy_lift_pct = lift;
        }

        validate_scalar_params(
            current.skew_angle_deg,
            current.shadow_index,
            current.curl_curvature,
            current.mobile_accuracy_lift_pct,
        )?;
        validate_engine_and_binarization(&current.downstream_engine, &current.binarization_mode)?;
        validate_over_binarization_guard(
            &current.downstream_engine,
            &current.binarization_mode,
            current.preserve_grayscale_for_vlm,
        )?;

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;

        if degraded {
            current.inverse_deskew_matrix_2x3 = [1.0, 0.0, 0.0, 0.0, 1.0, 0.0];
            current.illumination_gain = 1.0;
            current.background_norm_applied = false;
            current.normalized_contrast_ratio = 1.0;
            current.dewarp_mesh_coeffs = vec![1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0];
            current.status = "degraded_passthrough".to_string();
        } else if params_changed {
            current.inverse_deskew_matrix_2x3 = compute_inverse_deskew_matrix(
                current.skew_angle_deg,
                current.image_width,
                current.image_height,
            );
            let (gain, bg_applied, contrast) = compute_shadow_normalization(current.shadow_index);
            current.illumination_gain = gain;
            current.background_norm_applied = bg_applied;
            current.normalized_contrast_ratio = contrast;
            current.dewarp_mesh_coeffs = compute_dewarp_mesh_coeffs(current.curl_curvature);
            current.status = "enhanced_recomputed".to_string();
        }

        current.grayscale_output_preserved =
            current.preserve_grayscale_for_vlm || current.binarization_mode != "hard_1bit";
        current.accuracy_lift_target_met =
            current.mobile_accuracy_lift_pct >= TARGET_MOBILE_ACCURACY_LIFT_PCT;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push(
            "UPDATED",
            &current.status,
            if params_changed {
                "pipeline_recomputed"
            } else {
                "metadata_updated"
            },
        );
        current.audit_checksum = chain.head().to_string();
        current.latency_ms = start.elapsed().as_millis() as u64;
        current.latency_budget_met = current.latency_ms < LATENCY_BUDGET_MS;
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
    pub fn build_cloudevent(&self, resp: &ImageEnhancerResponse) -> CloudEventEnvelope {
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
        ImageEnhancerService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f59.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            ImageEnhancerService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> ImageEnhancerRequest {
        ImageEnhancerRequest {
            id: None,
            document_id: "mobile-receipt-2026.jpg".into(),
            page_index: 0,
            image_width: 2480,
            image_height: 3508,
            skew_angle_deg: 3.5,
            shadow_index: 0.4,
            curl_curvature: 0.25,
            downstream_engine: "vlm".into(),
            binarization_mode: "none".into(),
            preserve_grayscale_for_vlm: true,
            mobile_accuracy_lift_pct: 18.5,
            page_count: 1,
            dag: None,
            correlation_id: Some("corr-f59".into()),
        }
    }

    #[test]
    fn affine_deskew_identity_and_inverse_matrix_computation() {
        let identity = compute_inverse_deskew_matrix(0.0, 2480, 3508);
        assert_eq!(identity, [1.0, 0.0, 0.0, 0.0, 1.0, 0.0]);

        let inv = compute_inverse_deskew_matrix(3.5, 2480, 3508);
        let theta = (-3.5_f64).to_radians();
        assert!((inv[0] - theta.cos()).abs() < 1e-5);
        assert!((inv[1] + theta.sin()).abs() < 1e-5);
        assert!((inv[3] - theta.sin()).abs() < 1e-5);
        assert!((inv[4] - theta.cos()).abs() < 1e-5);
        assert!(inv[2].is_finite() && inv[5].is_finite());
        // Check center point maps to itself
        let cx = 1240.0;
        let cy = 1754.0;
        let mapped_x = inv[0] * cx + inv[1] * cy + inv[2];
        let mapped_y = inv[3] * cx + inv[4] * cy + inv[5];
        assert!((mapped_x - cx).abs() < 1e-2);
        assert!((mapped_y - cy).abs() < 1e-2);
    }

    #[test]
    fn shadow_removal_and_3d_dewarp_mesh_coefficients() {
        let (_dir, svc, _, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert!(resp.background_norm_applied);
        assert!((resp.illumination_gain - 1.18).abs() < 1e-6);
        assert!((resp.normalized_contrast_ratio - 1.14).abs() < 1e-6);
        assert_eq!(resp.dewarp_mesh_coeffs.len(), 8);
        assert!(resp.dewarp_mesh_coeffs.iter().all(|c| c.is_finite()));
        assert_eq!(resp.status, "enhanced_grayscale_ready");
    }

    #[test]
    fn rejects_hard_1bit_binarization_for_vlm_engine() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.binarization_mode = "hard_1bit".into();
        let err = svc.create("t1", "idem-bin", req);
        assert!(matches!(err, Err(KernelError::Validation(_))));

        // Allowed for non-VLM engine (e.g. tesseract)
        let mut tess_req = valid_req();
        tess_req.downstream_engine = "tesseract".into();
        tess_req.binarization_mode = "hard_1bit".into();
        tess_req.preserve_grayscale_for_vlm = false;
        let (tess_resp, _) = svc.create("t1", "idem-tess", tess_req).unwrap();
        assert!(!tess_resp.grayscale_output_preserved);
    }

    #[test]
    fn rejects_unpreserved_grayscale_for_vlm_engine() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.preserve_grayscale_for_vlm = false;
        let err = svc.create("t1", "idem-gray", req);
        assert!(matches!(err, Err(KernelError::Validation(_))));
    }

    #[test]
    fn latency_budget_and_mobile_accuracy_lift_sla_tracking() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, _) = svc.create("t1", "idem-sla", valid_req()).unwrap();
        assert_eq!(resp.latency_budget_ms, LATENCY_BUDGET_MS);
        assert!(resp.latency_budget_met);
        assert!(resp.accuracy_lift_target_met);
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let mut low_lift = valid_req();
        low_lift.mobile_accuracy_lift_pct = 12.0;
        let (low_resp, _) = svc.create("t1", "idem-low", low_lift).unwrap();
        assert!(!low_resp.accuracy_lift_target_met);
    }

    #[test]
    fn rejects_out_of_range_skew_shadow_and_curl_parameters() {
        let (_dir, svc, _, _) = make_service();
        let mut bad_skew = valid_req();
        bad_skew.skew_angle_deg = 45.1;
        assert!(matches!(
            svc.create("t1", "i-skew", bad_skew),
            Err(KernelError::Validation(_))
        ));

        let mut bad_shadow = valid_req();
        bad_shadow.shadow_index = 1.2;
        assert!(matches!(
            svc.create("t1", "i-shadow", bad_shadow),
            Err(KernelError::Validation(_))
        ));

        let mut bad_curl = valid_req();
        bad_curl.curl_curvature = -1.5;
        assert!(matches!(
            svc.create("t1", "i-curl", bad_curl),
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
        mod_req.skew_angle_deg = -5.0;
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_update_recomputes_pipeline_and_rejects_stale_version() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "idem-upd", valid_req()).unwrap();
        let old_mat = created.inverse_deskew_matrix_2x3;

        let updated = svc
            .update(
                "t1",
                &created.id,
                ImageEnhancerUpdateRequest {
                    expected_version: 1,
                    skew_angle_deg: Some(-10.0),
                    shadow_index: Some(0.6),
                    curl_curvature: Some(-0.3),
                    downstream_engine: None,
                    binarization_mode: None,
                    preserve_grayscale_for_vlm: None,
                    mobile_accuracy_lift_pct: Some(21.0),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_ne!(updated.inverse_deskew_matrix_2x3, old_mat);
        assert_eq!(updated.status, "enhanced_recomputed");
        assert!(updated.accuracy_lift_target_met);

        let stale = svc.update(
            "t1",
            &created.id,
            ImageEnhancerUpdateRequest {
                expected_version: 1,
                skew_angle_deg: Some(0.0),
                shadow_index: None,
                curl_curvature: None,
                downstream_engine: None,
                binarization_mode: None,
                preserve_grayscale_for_vlm: None,
                mobile_accuracy_lift_pct: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn tenant_isolation_and_scoped_generated_ids() {
        let (_dir, svc, ledger, _) = make_service();
        let (t1, _) = svc.create("t1", "idem-t1", valid_req()).unwrap();
        let (t2, _) = svc.create("t2", "idem-t2", valid_req()).unwrap();
        assert_ne!(t1.id, t2.id);
        assert!(t1.id.starts_with("f59-"));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
        assert_eq!(ledger.tenant_total_units("t2"), 1);
        assert!(matches!(
            svc.get("t2", &t1.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(svc.list("t1").len(), 1);
        assert_eq!(svc.list("t2").len(), 1);
    }

    #[test]
    fn degraded_mode_passthrough_preserves_original() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_passthrough");
        assert_eq!(
            resp.inverse_deskew_matrix_2x3,
            [1.0, 0.0, 0.0, 0.0, 1.0, 0.0]
        );
        assert!(!resp.background_norm_applied);
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "deskew".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "dewarp".into(),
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
        let (created, _) = svc.create("t1", "i-del", valid_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);
        assert_eq!(ev.source, ROUTE_SHORT);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}
