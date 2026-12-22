//! Feature `R34-F51`: Chart, Plot & Infographic Data-Table Extractor (`ocr/chart-extractor`).
//!
//! Legacy metadata lifecycle and numeric sanity checks. Actual bounded raster
//! extraction is provided by extract_bars.py; this service does not invoke it.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms, sha256_hex,
};

pub const FEATURE_ID: &str = "R34-F51";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/chart-extractor";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/chart-plot-infographic-data-table-extractor";
pub const EVENT_TYPE: &str = "com.signet.r34.chart_plot_infographic_data_table_extractor.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_chart_extractors_f51";
pub const TARGET_AXIS_ACCURACY_MIN: f64 = 0.93;
pub const ALLOWED_CHART_TYPES: &[&str] = &["bar", "line", "pie", "stacked_bar", "infographic"];
pub const MAX_SERIES_COUNT: usize = 64;
pub const MAX_POINTS_PER_SERIES: usize = 10_000;
const SERIES_SUM_TOLERANCE: f64 = 1e-2;
const OUTLIER_MAD_MULTIPLIER: f64 = 3.5;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChartSeries {
    pub name: String,
    pub values: Vec<f64>,
    #[serde(default)]
    pub unit: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NumericSanityReport {
    pub axis_monotonic: bool,
    pub series_sums_valid: bool,
    pub outlier_count: usize,
    pub passed: bool,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProvenanceCrop {
    pub crop_uri: String,
    pub sha256_hex: String,
    pub bbox: [f64; 4],
    pub page_number: u32,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChartExtractorRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub page_number: u32,
    pub chart_type: String,
    pub title: String,
    pub x_axis_labels: Vec<String>,
    pub y_axis_ticks: Vec<f64>,
    pub series: Vec<ChartSeries>,
    pub bbox: [f64; 4],
    #[serde(default)]
    pub expected_series_totals: Option<Vec<f64>>,
    #[serde(default = "default_axis_accuracy")]
    pub numeric_axis_accuracy: f64,
    #[serde(default)]
    pub crop_bytes_hex: Option<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_axis_accuracy() -> f64 {
    0.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChartExtractorUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub y_axis_ticks: Option<Vec<f64>>,
    #[serde(default)]
    pub series: Option<Vec<ChartSeries>>,
    #[serde(default)]
    pub numeric_axis_accuracy: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChartExtractorResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub page_number: u32,
    pub chart_type: String,
    pub title: String,
    pub confidence_mode: String,
    pub numeric_axis_accuracy: f64,
    pub axis_accuracy_sla_met: bool,
    pub x_axis_labels: Vec<String>,
    pub y_axis_ticks: Vec<f64>,
    pub series: Vec<ChartSeries>,
    pub sanity_report: NumericSanityReport,
    pub provenance: ProvenanceCrop,
    pub csv_table: String,
    pub json_table: serde_json::Value,
    pub extractor_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn validate_bbox(bbox: [f64; 4]) -> Result<(), KernelError> {
    if bbox.iter().any(|v| !v.is_finite() || *v < 0.0 || *v > 1.0) {
        return Err(KernelError::Validation(
            "bbox coordinates must be finite values in 0.0..=1.0".into(),
        ));
    }
    if bbox[2] <= bbox[0] || bbox[3] <= bbox[1] {
        return Err(KernelError::Validation(
            "bbox must satisfy x1 > x0 and y1 > y0".into(),
        ));
    }
    Ok(())
}

/// Validates a chart extraction request against domain invariants.
pub fn validate_request(req: &ChartExtractorRequest) -> Result<(), KernelError> {
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation("document_id is required".into()));
    }
    if req.page_number == 0 {
        return Err(KernelError::Validation(
            "page_number must be at least 1".into(),
        ));
    }
    if !ALLOWED_CHART_TYPES.contains(&req.chart_type.as_str()) {
        return Err(KernelError::Validation(format!(
            "unsupported chart_type: {}",
            req.chart_type
        )));
    }
    if req.title.trim().is_empty() {
        return Err(KernelError::Validation("title is required".into()));
    }
    validate_bbox(req.bbox)?;
    if req.x_axis_labels.is_empty() || req.x_axis_labels.len() > MAX_POINTS_PER_SERIES {
        return Err(KernelError::Validation(
            "x_axis_labels must contain at least one label".into(),
        ));
    }
    if req.series.is_empty() || req.series.len() > MAX_SERIES_COUNT {
        return Err(KernelError::Validation(format!(
            "series count must be within 1..={MAX_SERIES_COUNT}"
        )));
    }
    if !req.numeric_axis_accuracy.is_finite()
        || req.numeric_axis_accuracy < 0.0
        || req.numeric_axis_accuracy > 1.0
    {
        return Err(KernelError::Validation(
            "numeric_axis_accuracy must be finite within 0.0..=1.0".into(),
        ));
    }
    let mut names = std::collections::HashSet::new();
    for s in &req.series {
        if s.name.trim().is_empty() || s.name == "label" || !names.insert(&s.name) {
            return Err(KernelError::Validation("series name is required".into()));
        }
        if s.values.is_empty() || s.values.len() > MAX_POINTS_PER_SERIES {
            return Err(KernelError::Validation(format!(
                "series '{}' value count must be within 1..={MAX_POINTS_PER_SERIES}",
                s.name
            )));
        }
        if s.values.len() != req.x_axis_labels.len() {
            return Err(KernelError::Validation(format!(
                "series '{}' length ({}) must match x_axis_labels length ({})",
                s.name,
                s.values.len(),
                req.x_axis_labels.len()
            )));
        }
        if s.values.iter().any(|v| !v.is_finite()) {
            return Err(KernelError::Validation(format!(
                "series '{}' contains non-finite values",
                s.name
            )));
        }
    }
    if req.y_axis_ticks.len() > MAX_POINTS_PER_SERIES
        || req.y_axis_ticks.iter().any(|v| !v.is_finite())
    {
        return Err(KernelError::Validation(
            "y_axis_ticks contains non-finite values".into(),
        ));
    }
    if let Some(totals) = &req.expected_series_totals {
        if totals.len() != req.series.len() {
            return Err(KernelError::Validation(
                "expected_series_totals length must match series count".into(),
            ));
        }
        if totals.iter().any(|v| !v.is_finite()) {
            return Err(KernelError::Validation(
                "expected_series_totals contains non-finite values".into(),
            ));
        }
    }
    if let Some(hex_bytes) = &req.crop_bytes_hex {
        if hex_bytes.len() > 2 * 6_000_064 {
            return Err(KernelError::Validation("crop bytes exceed limit".into()));
        }
        hex::decode(hex_bytes).map_err(|_| {
            KernelError::Validation("crop_bytes_hex must be valid hexadecimal".into())
        })?;
    }
    Ok(())
}

/// Runs R38 numeric sanity checks: axis monotonicity, series sum validation, and MAD outlier bounds.
#[must_use]
pub fn run_r38_numeric_sanity(
    y_axis_ticks: &[f64],
    series: &[ChartSeries],
    expected_series_totals: Option<&[f64]>,
) -> NumericSanityReport {
    let mut notes = Vec::new();

    let axis_monotonic = if y_axis_ticks.len() <= 1 {
        true
    } else {
        let non_dec = y_axis_ticks.windows(2).all(|w| w[1] > w[0]);
        let non_inc = y_axis_ticks.windows(2).all(|w| w[1] < w[0]);
        non_dec || non_inc
    };
    if !axis_monotonic {
        notes.push("y_axis_ticks are not monotonic".to_string());
    }

    let mut series_sums_valid = true;
    if let Some(expected_totals) = expected_series_totals {
        for (idx, s) in series.iter().enumerate() {
            if let Some(&expected) = expected_totals.get(idx) {
                let actual: f64 = s.values.iter().sum();
                if !actual.is_finite() || (actual - expected).abs() > SERIES_SUM_TOLERANCE {
                    series_sums_valid = false;
                    notes.push(format!(
                        "series '{}' sum mismatch: actual={actual:.4}, expected={expected:.4}",
                        s.name
                    ));
                }
            }
        }
    }

    let mut outlier_count = 0usize;
    for s in series {
        if s.values.len() < 4 {
            continue;
        }
        let mut sorted = s.values.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let mid = sorted.len() / 2;
        let median = if sorted.len().is_multiple_of(2) {
            (sorted[mid - 1] + sorted[mid]) / 2.0
        } else {
            sorted[mid]
        };
        let mut abs_devs: Vec<f64> = sorted.iter().map(|v| (v - median).abs()).collect();
        abs_devs.sort_by(|a, b| a.total_cmp(b));
        let mad = if abs_devs.len().is_multiple_of(2) {
            (abs_devs[mid - 1] + abs_devs[mid]) / 2.0
        } else {
            abs_devs[mid]
        };
        if mad > 1e-9 {
            for &val in &s.values {
                let modified_z = 0.6745 * (val - median).abs() / mad;
                if modified_z > OUTLIER_MAD_MULTIPLIER {
                    outlier_count += 1;
                }
            }
        }
    }
    if outlier_count > 0 {
        notes.push(format!(
            "detected {outlier_count} potential numeric outlier(s) above MAD bound"
        ));
    }

    let passed = axis_monotonic && series_sums_valid && outlier_count == 0;
    NumericSanityReport {
        axis_monotonic,
        series_sums_valid,
        outlier_count,
        passed,
        notes,
    }
}

/// Hash provided bytes only; this does not verify a source crop or store an object.
#[must_use]
pub fn build_provenance_crop(
    _tenant_id: &str,
    _document_id: &str,
    page_number: u32,
    bbox: [f64; 4],
    crop_bytes_hex: Option<&str>,
) -> ProvenanceCrop {
    let digest = crop_bytes_hex
        .and_then(|h| hex::decode(h).ok())
        .filter(|bytes| !bytes.is_empty())
        .map_or_else(String::new, |bytes| sha256_hex(&bytes));
    ProvenanceCrop {
        crop_uri: String::new(),
        sha256_hex: digest,
        bbox,
        page_number,
        verified: false,
    }
}

fn csv_escape(field: &str) -> String {
    // Prevent user-supplied spreadsheet formulas, including after whitespace.
    let guarded;
    let field = if field.starts_with(['\t', '\r', '\n'])
        || field.trim_start().starts_with(['=', '+', '-', '@'])
    {
        guarded = format!("'{field}");
        &guarded
    } else {
        field
    };
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

fn format_float(v: f64) -> String {
    if v == 0.0 {
        "0".to_string()
    } else {
        v.to_string()
    }
}

/// Deterministic RFC-4180 CSV serializer for extracted chart data tables.
#[must_use]
pub fn serialize_deterministic_csv(x_axis_labels: &[String], series: &[ChartSeries]) -> String {
    let mut lines = Vec::with_capacity(x_axis_labels.len() + 1);
    let mut header = Vec::with_capacity(series.len() + 1);
    header.push("label".to_string());
    for s in series {
        header.push(csv_escape(&s.name));
    }
    lines.push(header.join(","));

    for (i, label) in x_axis_labels.iter().enumerate() {
        let mut row = Vec::with_capacity(series.len() + 1);
        row.push(csv_escape(label));
        for s in series {
            let val = s.values.get(i).copied().unwrap_or(0.0);
            row.push(format_float(val));
        }
        lines.push(row.join(","));
    }
    lines.join("\n")
}

/// Structured JSON data-table serializer with explicit confidence mode tagging.
#[must_use]
pub fn serialize_structured_json_table(
    title: &str,
    chart_type: &str,
    confidence_mode: &str,
    x_axis_labels: &[String],
    series: &[ChartSeries],
) -> serde_json::Value {
    let columns: Vec<String> = std::iter::once("label".to_string())
        .chain(series.iter().map(|s| s.name.clone()))
        .collect();
    let rows: Vec<serde_json::Value> = x_axis_labels
        .iter()
        .enumerate()
        .map(|(i, label)| {
            let mut obj = serde_json::Map::new();
            obj.insert(
                "label".to_string(),
                serde_json::Value::String(label.clone()),
            );
            for s in series {
                let v = s.values.get(i).copied().unwrap_or(0.0);
                obj.insert(s.name.clone(), serde_json::json!(v));
            }
            serde_json::Value::Object(obj)
        })
        .collect();
    serde_json::json!({
        "title": title,
        "chart_type": chart_type,
        "confidence_mode": confidence_mode,
        "columns": columns,
        "rows": rows,
    })
}

pub struct ChartExtractorService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

fn mark_metadata_only(out: &mut ChartExtractorResponse) {
    out.confidence_mode = "unverified_metadata".into();
    out.numeric_axis_accuracy = 0.0;
    out.axis_accuracy_sla_met = false;
    if !out.provenance.crop_uri.is_empty() {
        // Prior versions may have hashed invented metadata, not bytes.
        out.provenance.sha256_hex.clear();
    }
    out.provenance.verified = false;
    out.provenance.crop_uri.clear();
    out.execution_plan = vec!["metadata_sanity_check".into(), "metadata_csv_json".into()];
    out.csv_table = serialize_deterministic_csv(&out.x_axis_labels, &out.series);
    out.status = if out.degraded_mode {
        "metadata_only_degraded"
    } else if !out.sanity_report.passed {
        "metadata_only_with_sanity_warnings"
    } else {
        "metadata_only"
    }
    .into();
    out.json_table = serialize_structured_json_table(
        &out.title,
        &out.chart_type,
        &out.confidence_mode,
        &out.x_axis_labels,
        &out.series,
    );
}

impl ChartExtractorService {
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
        req: ChartExtractorRequest,
    ) -> Result<(ChartExtractorResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec!["metadata_sanity_check".into(), "metadata_csv_json".into()]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f51-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let confidence_mode = "unverified_metadata".to_string();
        let axis_accuracy_sla_met = false;

        let sanity_report = run_r38_numeric_sanity(
            &req.y_axis_ticks,
            &req.series,
            req.expected_series_totals.as_deref(),
        );
        let provenance = build_provenance_crop(
            tenant_id,
            &req.document_id,
            req.page_number,
            req.bbox,
            req.crop_bytes_hex.as_deref(),
        );
        let csv_table = serialize_deterministic_csv(&req.x_axis_labels, &req.series);
        let json_table = serialize_structured_json_table(
            &req.title,
            &req.chart_type,
            &confidence_mode,
            &req.x_axis_labels,
            &req.series,
        );

        let status = if degraded {
            "metadata_only_degraded".to_string()
        } else if !sanity_report.passed {
            "metadata_only_with_sanity_warnings".to_string()
        } else {
            "metadata_only".to_string()
        };

        let extractor_digest_blake3 = blake3_hex(
            format!(
                "{tenant_id}:{}:{}:{}:{}:{csv_table}:{}",
                req.document_id,
                req.page_number,
                req.chart_type,
                confidence_mode,
                provenance.sha256_hex
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("ADMITTED", "METADATA", &req.chart_type);
        chain.push("METADATA", &status, &confidence_mode);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = ChartExtractorResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            page_number: req.page_number,
            chart_type: req.chart_type,
            title: req.title,
            confidence_mode,
            numeric_axis_accuracy: 0.0,
            axis_accuracy_sla_met,
            x_axis_labels: req.x_axis_labels,
            y_axis_ticks: req.y_axis_ticks,
            series: req.series,
            sanity_report,
            provenance,
            csv_table,
            json_table,
            extractor_digest_blake3,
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
            action: "create".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: ChartExtractorResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        mark_metadata_only(&mut out);
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<ChartExtractorResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("chart extraction {id} not found")))?;
        let mut out: ChartExtractorResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        mark_metadata_only(&mut out);
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<ChartExtractorResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: ChartExtractorResponse =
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
        req: ChartExtractorUpdateRequest,
    ) -> Result<ChartExtractorResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(title) = req.title {
            if title.trim().is_empty() {
                return Err(KernelError::Validation("title cannot be empty".into()));
            }
            current.title = title;
        }
        if let Some(ticks) = req.y_axis_ticks {
            if ticks.len() > MAX_POINTS_PER_SERIES || ticks.iter().any(|v| !v.is_finite()) {
                return Err(KernelError::Validation(
                    "y_axis_ticks contains non-finite values".into(),
                ));
            }
            current.y_axis_ticks = ticks;
        }
        if let Some(series) = req.series {
            if series.is_empty() || series.len() > MAX_SERIES_COUNT {
                return Err(KernelError::Validation(format!(
                    "series count must be within 1..={MAX_SERIES_COUNT}"
                )));
            }
            let mut names = std::collections::HashSet::new();
            for s in &series {
                if s.name.trim().is_empty()
                    || s.name == "label"
                    || !names.insert(&s.name)
                    || s.values.len() != current.x_axis_labels.len()
                    || s.values.iter().any(|v| !v.is_finite())
                {
                    return Err(KernelError::Validation(format!(
                        "series '{}' values must match x_axis_labels length and be finite",
                        s.name
                    )));
                }
            }
            current.series = series;
        }
        if let Some(acc) = req.numeric_axis_accuracy {
            if !acc.is_finite() || !(0.0..=1.0).contains(&acc) {
                return Err(KernelError::Validation(
                    "numeric_axis_accuracy must be finite within 0.0..=1.0".into(),
                ));
            }
            // Retain compatibility with the input field; no accuracy measurement occurred.
            current.numeric_axis_accuracy = 0.0;
            current.axis_accuracy_sla_met = false;
        }

        current.sanity_report =
            run_r38_numeric_sanity(&current.y_axis_ticks, &current.series, None);
        current.csv_table = serialize_deterministic_csv(&current.x_axis_labels, &current.series);
        current.json_table = serialize_structured_json_table(
            &current.title,
            &current.chart_type,
            &current.confidence_mode,
            &current.x_axis_labels,
            &current.series,
        );

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "metadata_only_degraded".to_string()
        } else if !current.sanity_report.passed {
            "metadata_only_with_sanity_warnings".to_string()
        } else {
            "metadata_only".to_string()
        };

        current.extractor_digest_blake3 = blake3_hex(
            format!(
                "{tenant_id}:{}:{}:{}:{}:{}:{}",
                current.document_id,
                current.page_number,
                current.chart_type,
                current.confidence_mode,
                current.csv_table,
                current.provenance.sha256_hex
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "chart_table_revised");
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
    pub fn build_cloudevent(&self, resp: &ChartExtractorResponse) -> CloudEventEnvelope {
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
        ChartExtractorService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f51.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            ChartExtractorService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> ChartExtractorRequest {
        ChartExtractorRequest {
            id: None,
            document_id: "q4-earnings-deck".into(),
            page_number: 7,
            chart_type: "bar".into(),
            title: "Quarterly Revenue".into(),
            x_axis_labels: vec!["Q1".into(), "Q2".into(), "Q3".into(), "Q4".into()],
            y_axis_ticks: vec![0.0, 25.0, 50.0, 75.0, 100.0],
            series: vec![ChartSeries {
                name: "Revenue".into(),
                values: vec![40.0, 52.0, 61.0, 74.0],
                unit: Some("USD_M".into()),
            }],
            bbox: [0.1, 0.2, 0.85, 0.75],
            expected_series_totals: Some(vec![227.0]),
            numeric_axis_accuracy: 0.96,
            crop_bytes_hex: Some(hex::encode(b"fake-png-chart-crop")),
            dag: None,
            correlation_id: Some("corr-f51".into()),
        }
    }

    #[test]
    fn serializes_unverified_chart_metadata_with_optional_bytes_digest() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert_eq!(resp.confidence_mode, "unverified_metadata");
        assert!(!resp.axis_accuracy_sla_met);
        assert!(resp.sanity_report.passed);
        assert!(!resp.provenance.verified);
        assert!(resp.provenance.crop_uri.is_empty());
        assert_eq!(resp.provenance.sha256_hex.len(), 64);
        assert_eq!(resp.extractor_digest_blake3.len(), 64);
        assert!(
            resp.csv_table
                .starts_with("label,Revenue\nQ1,40\nQ2,52\nQ3,61\nQ4,74")
        );
        assert_eq!(resp.json_table["confidence_mode"], "unverified_metadata");
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn stacked_bar_metadata_is_not_inference_evidence() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.chart_type = "stacked_bar".into();
        let (resp, _) = svc.create("t1", "idem-stack", req).unwrap();
        assert_eq!(resp.confidence_mode, "unverified_metadata");
        assert_eq!(resp.json_table["confidence_mode"], "unverified_metadata");
    }

    #[test]
    fn r38_sanity_flags_non_monotonic_axis_sum_mismatch_and_outlier() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.y_axis_ticks = vec![0.0, 50.0, 25.0, 100.0];
        req.expected_series_totals = Some(vec![999.0]);
        req.series[0].values = vec![10.0, 10.5, 10.2, 500.0];
        let (resp, _) = svc.create("t1", "idem-sanity", req).unwrap();
        assert!(!resp.sanity_report.axis_monotonic);
        assert!(!resp.sanity_report.series_sums_valid);
        assert!(resp.sanity_report.outlier_count >= 1);
        assert!(!resp.sanity_report.passed);
        assert_eq!(resp.status, "metadata_only_with_sanity_warnings");
    }

    #[test]
    fn metadata_without_bytes_and_csv_formula_are_not_trusted() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.crop_bytes_hex = None;
        req.numeric_axis_accuracy = 1.0;
        req.x_axis_labels[0] = " =SUM(A1:A2)".into();
        req.series[0].name = "@formula".into();
        let (resp, _) = svc.create("t1", "metadata-safety", req).unwrap();
        assert_eq!(resp.status, "metadata_only");
        assert!(!resp.axis_accuracy_sla_met);
        assert!(resp.provenance.sha256_hex.is_empty());
        assert!(
            resp.csv_table
                .starts_with("label,'@formula\n' =SUM(A1:A2),40")
        );
        assert!(!run_r38_numeric_sanity(&[0.0, 0.0, 1.0], &resp.series, None).axis_monotonic);
    }

    #[test]
    fn rejects_invalid_chart_type_bbox_and_mismatched_series_length() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_type = valid_req();
        bad_type.chart_type = "radar_unknown".into();
        assert!(matches!(
            svc.create("t1", "i-type", bad_type),
            Err(KernelError::Validation(_))
        ));

        let mut bad_bbox = valid_req();
        bad_bbox.bbox = [0.8, 0.2, 0.3, 0.7];
        assert!(matches!(
            svc.create("t1", "i-bbox", bad_bbox),
            Err(KernelError::Validation(_))
        ));

        let mut bad_len = valid_req();
        bad_len.series[0].values = vec![1.0, 2.0];
        assert!(matches!(
            svc.create("t1", "i-len", bad_len),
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
        mod_req.title = "Different Title".into();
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
                ChartExtractorUpdateRequest {
                    expected_version: 1,
                    title: Some("Revised Revenue".into()),
                    y_axis_ticks: None,
                    series: None,
                    numeric_axis_accuracy: Some(0.98),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert_eq!(upd.title, "Revised Revenue");
        assert!(!upd.axis_accuracy_sla_met);
        assert_eq!(upd.numeric_axis_accuracy, 0.0);
        assert!(!upd.provenance.verified);

        let stale = svc.update(
            "t1",
            &created.id,
            ChartExtractorUpdateRequest {
                expected_version: 1,
                title: Some("Stale".into()),
                y_axis_ticks: None,
                series: None,
                numeric_axis_accuracy: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn degraded_mode_and_circuit_breaker_isolate_tenants() {
        let (_dir, svc, _, resilience) = make_service();
        let ts = now_ms();
        for _ in 0..5 {
            resilience.record_pool_failure("t1", ts);
        }
        let (resp_t1, _) = svc.create("t1", "i-cb-1", valid_req()).unwrap();
        assert!(resp_t1.degraded_mode);
        assert_eq!(resp_t1.status, "metadata_only_degraded");

        let (resp_t2, _) = svc.create("t2", "i-cb-2", valid_req()).unwrap();
        assert!(!resp_t2.degraded_mode);

        resilience.set_tenant_degraded("t2", true);
        let (resp_t2_deg, _) = svc.create("t2", "i-cb-3", valid_req()).unwrap();
        assert!(resp_t2_deg.degraded_mode);
    }

    #[test]
    fn rate_limiter_blocks_when_bucket_exhausted() {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f51.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(1.0, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = ChartExtractorService::new(repo, ledger, resilience, otel);

        let _ = svc.create("t1", "i-rl-1", valid_req()).unwrap();
        assert!(matches!(
            svc.create("t1", "i-rl-2", valid_req()),
            Err(KernelError::RateLimited(_))
        ));
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "detect".into(),
                    stage: "onnx".into(),
                },
                DagNode {
                    id: "extract".into(),
                    stage: "vlm".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "detect".into(),
                    to: "extract".into(),
                },
                DagEdge {
                    from: "extract".into(),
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
    fn soft_delete_prevents_resurrection_and_builds_cloudevent() {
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
        assert!(matches!(
            svc.create("t1", "i-del", valid_req()),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}
