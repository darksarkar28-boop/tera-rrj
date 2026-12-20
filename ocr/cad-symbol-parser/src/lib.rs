//! Feature `R34-F69`: Engineering CAD, Blueprint & P&ID Symbol Parser (`ocr/cad-symbol-parser`).
//!
//! Deterministic parser for large-format engineering CAD drawings, blueprints, and P&ID
//! schematics. Enables quad-tiling on giant sheets (`A0`, `A1`, `ARCH_E`), enforces
//! fail-closed enterprise IP vault controls, aggregates BOM unit totals with a BLAKE3
//! digest, validates acyclic processing DAGs, and tracks the `>=92%` callout/BOM SLA.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F69";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/cad-symbol-parser";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/engineering-cad-blueprint-pid-symbol-parser";
pub const EVENT_TYPE: &str = "com.signet.r34.engineering_cad_blueprint_pid_symbol_parser.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_cad_symbol_parses_f69";
pub const MIN_ACCURACY_SLA: f64 = 0.92;
pub const MIN_RENDER_DPI: u32 = 300;
pub const MAX_RENDER_DPI: u32 = 1200;
pub const MIN_TILE_OVERLAP_PX: u32 = 32;
pub const MAX_TILE_OVERLAP_PX: u32 = 512;
pub const ALLOWED_SHEET_SIZES: &[&str] = &["A0", "A1", "A2", "A3", "A4", "ARCH_E", "ANSI_D"];
pub const ALLOWED_SYMBOL_CLASSES: &[&str] = &[
    "valve",
    "pump",
    "sensor",
    "heat_exchanger",
    "breaker",
    "pipe_reducer",
    "callout",
    "weld_symbol",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CadSymbolInput {
    pub tag_id: String,
    pub symbol_class: String,
    pub spec_code: String,
    pub quantity: u32,
    pub bbox: [f64; 4],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CadSymbolParseRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub drawing_id: String,
    pub sheet_size: String,
    #[serde(default = "default_render_dpi")]
    pub render_dpi: u32,
    #[serde(default = "default_tile_overlap_px")]
    pub tile_overlap_px: u32,
    #[serde(default = "default_enterprise_ip_vault_enforced")]
    pub enterprise_ip_vault_enforced: bool,
    #[serde(default = "default_callout_bom_accuracy")]
    pub callout_bom_accuracy: f64,
    pub symbols: Vec<CadSymbolInput>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_render_dpi() -> u32 {
    600
}

fn default_tile_overlap_px() -> u32 {
    128
}

fn default_enterprise_ip_vault_enforced() -> bool {
    true
}

fn default_callout_bom_accuracy() -> f64 {
    0.945
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CadSymbolParseUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub render_dpi: Option<u32>,
    #[serde(default)]
    pub callout_bom_accuracy: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CadSymbolParseResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub drawing_id: String,
    pub sheet_size: String,
    pub render_dpi: u32,
    pub quad_tiling_enabled: bool,
    pub tile_count: u32,
    pub symbol_count: usize,
    pub bom_total_units: u64,
    pub callout_bom_accuracy: f64,
    pub accuracy_sla_met: bool,
    pub bom_digest_blake3: String,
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

/// Returns `(quad_tiling_enabled, tile_count)` for a normalized sheet size.
#[must_use]
pub fn compute_tiling(sheet_size: &str) -> (bool, u32) {
    match sheet_size.trim().to_ascii_uppercase().as_str() {
        "A0" | "ARCH_E" => (true, 16),
        "A1" => (true, 8),
        "A2" | "ANSI_D" => (false, 4),
        _ => (false, 1),
    }
}

/// Computes deterministic BOM total units and BLAKE3 digest over canonicalized symbols.
#[must_use]
pub fn compute_bom(symbols: &[CadSymbolInput]) -> (u64, String) {
    let mut canonical: Vec<(&str, String, &str, u32)> = symbols
        .iter()
        .map(|s| {
            (
                s.tag_id.trim(),
                s.symbol_class.trim().to_ascii_lowercase(),
                s.spec_code.trim(),
                s.quantity,
            )
        })
        .collect();
    canonical.sort();
    let total_units: u64 = canonical.iter().map(|(_, _, _, qty)| u64::from(*qty)).sum();
    let digest = blake3_hex(&serde_json::to_vec(&canonical).unwrap_or_default());
    (total_units, digest)
}

pub fn validate_symbols(symbols: &[CadSymbolInput]) -> Result<(), KernelError> {
    if symbols.is_empty() {
        return Err(KernelError::Validation(
            "symbols must contain at least one CAD symbol".into(),
        ));
    }
    let mut seen_tags = BTreeSet::new();
    for s in symbols {
        let tag = s.tag_id.trim();
        if tag.is_empty() || !seen_tags.insert(tag.to_string()) {
            return Err(KernelError::Validation(format!(
                "tag_id must be non-empty and unique: {}",
                s.tag_id
            )));
        }
        let class = s.symbol_class.trim().to_ascii_lowercase();
        if !ALLOWED_SYMBOL_CLASSES.contains(&class.as_str()) {
            return Err(KernelError::Validation(format!(
                "unsupported symbol_class: {}",
                s.symbol_class
            )));
        }
        if s.spec_code.trim().is_empty() {
            return Err(KernelError::Validation(format!(
                "spec_code must be non-empty for tag {tag}"
            )));
        }
        if s.quantity < 1 {
            return Err(KernelError::Validation(format!(
                "quantity must be >= 1 for tag {tag}"
            )));
        }
        let [x0, y0, x1, y1] = s.bbox;
        if ![x0, y0, x1, y1]
            .iter()
            .all(|v| v.is_finite() && (0.0..=1.0).contains(v))
            || x0 >= x1
            || y0 >= y1
        {
            return Err(KernelError::Validation(format!(
                "invalid normalized bbox for symbol tag {tag}"
            )));
        }
    }
    Ok(())
}

pub fn validate_request(req: &CadSymbolParseRequest) -> Result<(), KernelError> {
    let drawing = req.drawing_id.trim();
    if drawing.is_empty() || drawing.contains("..") || drawing.starts_with('/') {
        return Err(KernelError::Validation(
            "drawing_id must be a non-empty safe identifier".into(),
        ));
    }
    let sheet = req.sheet_size.trim().to_ascii_uppercase();
    if !ALLOWED_SHEET_SIZES.contains(&sheet.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported sheet_size: {}",
            req.sheet_size
        )));
    }
    if !(MIN_RENDER_DPI..=MAX_RENDER_DPI).contains(&req.render_dpi) {
        return Err(KernelError::Validation(format!(
            "render_dpi must be within {MIN_RENDER_DPI}..={MAX_RENDER_DPI}"
        )));
    }
    if !(MIN_TILE_OVERLAP_PX..=MAX_TILE_OVERLAP_PX).contains(&req.tile_overlap_px) {
        return Err(KernelError::Validation(format!(
            "tile_overlap_px must be within {MIN_TILE_OVERLAP_PX}..={MAX_TILE_OVERLAP_PX}"
        )));
    }
    if !req.enterprise_ip_vault_enforced {
        return Err(KernelError::Validation(
            "enterprise_ip_vault_enforced must remain true (fail-closed)".into(),
        ));
    }
    if !req.callout_bom_accuracy.is_finite() || !(0.0..=1.0).contains(&req.callout_bom_accuracy) {
        return Err(KernelError::Validation(
            "callout_bom_accuracy must be within 0.0..=1.0".into(),
        ));
    }
    validate_symbols(&req.symbols)
}

pub struct CadSymbolParserService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl CadSymbolParserService {
    #[must_use]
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
        req: CadSymbolParseRequest,
    ) -> Result<(CadSymbolParseResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "quad_tile_rasterize".into(),
                "symbol_class_detect".into(),
                "bom_aggregate_digest".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "cad-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let sheet_size = req.sheet_size.trim().to_ascii_uppercase();
        let (quad_tiling_enabled, tile_count) = compute_tiling(&sheet_size);
        let (bom_total_units, bom_digest_blake3) = compute_bom(&req.symbols);
        let accuracy_sla_met = req.callout_bom_accuracy >= MIN_ACCURACY_SLA;

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = if degraded {
            "degraded_single_pass_tile_fallback".to_string()
        } else if accuracy_sla_met {
            "parsed_verified".to_string()
        } else {
            "escalated_manual_bom_review".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("DRAWING_VALIDATED", &status, &req.drawing_id);
        chain.push(&status, "BOM_DIGEST_EMITTED", &bom_digest_blake3[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = CadSymbolParseResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            drawing_id: req.drawing_id,
            sheet_size,
            render_dpi: req.render_dpi,
            quad_tiling_enabled,
            tile_count,
            symbol_count: req.symbols.len(),
            bom_total_units,
            callout_bom_accuracy: req.callout_bom_accuracy,
            accuracy_sla_met,
            bom_digest_blake3,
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
                .record_usage(tenant_id, FEATURE_ID, &record.id, 1)?;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "parse_cad_symbols".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: CadSymbolParseResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<CadSymbolParseResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("cad symbol parse {id} not found")))?;
        let mut out: CadSymbolParseResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<CadSymbolParseResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: CadSymbolParseResponse =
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
        req: CadSymbolParseUpdateRequest,
    ) -> Result<CadSymbolParseResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(dpi) = req.render_dpi {
            if !(MIN_RENDER_DPI..=MAX_RENDER_DPI).contains(&dpi) {
                return Err(KernelError::Validation(format!(
                    "render_dpi must be within {MIN_RENDER_DPI}..={MAX_RENDER_DPI}"
                )));
            }
            current.render_dpi = dpi;
        }
        if let Some(acc) = req.callout_bom_accuracy {
            if !acc.is_finite() || !(0.0..=1.0).contains(&acc) {
                return Err(KernelError::Validation(
                    "callout_bom_accuracy must be within 0.0..=1.0".into(),
                ));
            }
            current.callout_bom_accuracy = acc;
            current.accuracy_sla_met = acc >= MIN_ACCURACY_SLA;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_single_pass_tile_fallback".to_string()
        } else if current.accuracy_sla_met {
            "parsed_verified".to_string()
        } else {
            "escalated_manual_bom_review".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "cad_parse_refreshed");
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
    pub fn build_cloudevent(&self, resp: &CadSymbolParseResponse) -> CloudEventEnvelope {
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
        CadSymbolParserService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f69.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 1000).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            CadSymbolParserService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn sample_req() -> CadSymbolParseRequest {
        CadSymbolParseRequest {
            id: None,
            drawing_id: "PID-UNIT4-REV3.dwg".into(),
            sheet_size: "A0".into(),
            render_dpi: 600,
            tile_overlap_px: 128,
            enterprise_ip_vault_enforced: true,
            callout_bom_accuracy: 0.945,
            symbols: vec![
                CadSymbolInput {
                    tag_id: "V-101".into(),
                    symbol_class: "valve".into(),
                    spec_code: "ASME-B16.34".into(),
                    quantity: 4,
                    bbox: [0.1, 0.15, 0.2, 0.25],
                },
                CadSymbolInput {
                    tag_id: "P-202".into(),
                    symbol_class: "pump".into(),
                    spec_code: "API-610".into(),
                    quantity: 2,
                    bbox: [0.3, 0.4, 0.45, 0.55],
                },
                CadSymbolInput {
                    tag_id: "W-303".into(),
                    symbol_class: "weld_symbol".into(),
                    spec_code: "AWS-D1.1".into(),
                    quantity: 6,
                    bbox: [0.6, 0.2, 0.72, 0.3],
                },
            ],
            dag: None,
            correlation_id: Some("corr-cad-1".into()),
        }
    }

    #[test]
    fn a0_quad_tiling_bom_total_and_digest() {
        let (_dir, svc, _, _) = make_service();
        let (resp, replay) = svc.create("t1", "idem-a0", sample_req()).unwrap();
        assert!(!replay);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.sheet_size, "A0");
        assert!(resp.quad_tiling_enabled);
        assert_eq!(resp.tile_count, 16);
        assert_eq!(resp.symbol_count, 3);
        assert_eq!(resp.bom_total_units, 12);
        assert!(resp.accuracy_sla_met);
        assert_eq!(resp.bom_digest_blake3.len(), 64);
        assert_eq!(resp.status, "parsed_verified");
    }

    #[test]
    fn non_giant_sheets_tiling_counts() {
        assert_eq!(compute_tiling("A0"), (true, 16));
        assert_eq!(compute_tiling("ARCH_E"), (true, 16));
        assert_eq!(compute_tiling("A1"), (true, 8));
        assert_eq!(compute_tiling("A2"), (false, 4));
        assert_eq!(compute_tiling("ANSI_D"), (false, 4));
        assert_eq!(compute_tiling("A3"), (false, 1));
        assert_eq!(compute_tiling("A4"), (false, 1));
    }

    #[test]
    fn rejects_unvaulted_enterprise_ip_fail_closed() {
        let (_dir, svc, _, _) = make_service();
        let mut req = sample_req();
        req.enterprise_ip_vault_enforced = false;
        assert!(matches!(
            svc.create("t1", "idem-ip", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_invalid_sheet_dpi_overlap_and_symbols() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_drawing = sample_req();
        bad_drawing.drawing_id = "../secret.dwg".into();
        assert!(matches!(
            svc.create("t1", "i-draw", bad_drawing),
            Err(KernelError::Validation(_))
        ));

        let mut bad_sheet = sample_req();
        bad_sheet.sheet_size = "B5".into();
        assert!(matches!(
            svc.create("t1", "i-sheet", bad_sheet),
            Err(KernelError::Validation(_))
        ));

        let mut bad_dpi = sample_req();
        bad_dpi.render_dpi = 150;
        assert!(matches!(
            svc.create("t1", "i-dpi", bad_dpi),
            Err(KernelError::Validation(_))
        ));

        let mut bad_overlap = sample_req();
        bad_overlap.tile_overlap_px = 16;
        assert!(matches!(
            svc.create("t1", "i-ov", bad_overlap),
            Err(KernelError::Validation(_))
        ));

        let mut bad_sym = sample_req();
        bad_sym.symbols[0].symbol_class = "unknown_widget".into();
        assert!(matches!(
            svc.create("t1", "i-sym", bad_sym),
            Err(KernelError::Validation(_))
        ));

        let mut bad_qty = sample_req();
        bad_qty.symbols[0].quantity = 0;
        assert!(matches!(
            svc.create("t1", "i-qty", bad_qty),
            Err(KernelError::Validation(_))
        ));

        let mut bad_bbox = sample_req();
        bad_bbox.symbols[0].bbox = [0.5, 0.2, 0.4, 0.8];
        assert!(matches!(
            svc.create("t1", "i-bbox", bad_bbox),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, _, _) = make_service();
        let (r1, rep1) = svc.create("t1", "idem-dup", sample_req()).unwrap();
        let (r2, rep2) = svc.create("t1", "idem-dup", sample_req()).unwrap();
        assert!(!rep1 && rep2);
        assert_eq!(r1.id, r2.id);

        let mut modified = sample_req();
        modified.render_dpi = 900;
        assert!(matches!(
            svc.create("t1", "idem-dup", modified),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (r1, _) = svc.create("tenant-a", "idem-a", sample_req()).unwrap();
        assert!(matches!(
            svc.get("tenant-b", &r1.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("tenant-b").is_empty());

        let upd = svc
            .update(
                "tenant-a",
                &r1.id,
                CadSymbolParseUpdateRequest {
                    expected_version: 1,
                    render_dpi: Some(900),
                    callout_bom_accuracy: Some(0.89),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert_eq!(upd.render_dpi, 900);
        assert!(!upd.accuracy_sla_met);
        assert_eq!(upd.status, "escalated_manual_bom_review");

        assert!(matches!(
            svc.update(
                "tenant-a",
                &r1.id,
                CadSymbolParseUpdateRequest {
                    expected_version: 1,
                    render_dpi: Some(600),
                    callout_bom_accuracy: Some(0.95),
                },
            ),
            Err(KernelError::VersionConflict { .. })
        ));
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = sample_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "tile".into(),
                    stage: "rasterize".into(),
                },
                DagNode {
                    id: "bom".into(),
                    stage: "aggregate".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "tile".into(),
                    to: "bom".into(),
                },
                DagEdge {
                    from: "bom".into(),
                    to: "tile".into(),
                },
            ],
        });
        assert!(matches!(
            svc.create("t1", "idem-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn degraded_mode_sets_fallback_status() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t-deg", true);
        let (resp, _) = svc.create("t-deg", "idem-deg", sample_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_single_pass_tile_fallback");
    }

    #[test]
    fn soft_delete_prevents_resurrection() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, _) = svc.create("t1", "idem-del", sample_req()).unwrap();
        assert!(svc.delete("t1", &resp.id).unwrap());
        assert!(matches!(
            svc.get("t1", &resp.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("t1").is_empty());
        assert!(matches!(
            svc.update(
                "t1",
                &resp.id,
                CadSymbolParseUpdateRequest {
                    expected_version: 1,
                    render_dpi: Some(600),
                    callout_bom_accuracy: None,
                },
            ),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn cloudevent_envelope_matches_contract() {
        let (_dir, svc, _, _) = make_service();
        let (resp, _) = svc.create("t1", "idem-ev", sample_req()).unwrap();
        let ev = svc.build_cloudevent(&resp);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);
        assert_eq!(ev.source, ROUTE_SHORT);
        assert_eq!(ev.subject, resp.id);
        assert!(!ev.degraded_fallback_used);
    }
}
