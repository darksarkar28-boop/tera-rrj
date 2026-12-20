//! Schema and strict validation for R34-F11 R07 Telemetry, Error & Usage Metering Hook.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{AuditTransition, DagEdge, DagNode, DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F11";
pub const ENTITY_TABLE: &str = "tera_rrj_telemetry_slo_windows_f11";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/telemetry";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r07-telemetry-error-usage-metering-hook";
pub const EVENT_TYPE: &str = "com.signet.r34.r07_telemetry_error_usage_metering_hook.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";
pub const MAX_SPANS_PER_WINDOW: usize = 1000;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TelemetrySpanInput {
    pub trace_id: String,
    pub latency_ms: u64,
    pub is_error: bool,
    pub cost_microusd: u64,
    pub service: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TelemetryRequest {
    pub id: Option<String>,
    pub window_label: String,
    pub base_sample_rate: f64,
    pub latency_tail_threshold_ms: u64,
    pub cost_anomaly_microusd: u64,
    pub spans: Vec<TelemetrySpanInput>,
    pub dag: Option<DagSpec>,
    pub correlation_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TelemetryUpdateRequest {
    pub expected_version: u64,
    pub base_sample_rate: Option<f64>,
    pub status_note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TelemetryResponse {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub window_label: String,
    pub base_sample_rate: f64,
    pub total_spans: usize,
    pub kept_spans: usize,
    pub error_spans_preserved: usize,
    pub tail_latency_preserved: usize,
    pub cost_anomalies_preserved: usize,
    pub sampled_trace_ids: Vec<String>,
    pub digest_blake3: String,
    pub degraded_fallback: bool,
    pub execution_plan: Vec<String>,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

impl TelemetryRequest {
    pub fn validate(&self) -> Result<(), KernelError> {
        if let Some(ref custom_id) = self.id {
            let trimmed = custom_id.trim();
            if trimmed.is_empty()
                || trimmed.len() > 128
                || trimmed.contains("..")
                || trimmed.contains('/')
                || trimmed.contains('\\')
                || trimmed.chars().any(char::is_control)
            {
                return Err(KernelError::Validation(
                    "invalid telemetry window id".into(),
                ));
            }
        }

        let label = self.window_label.trim();
        if label.is_empty() || label.len() > 160 || label.chars().any(char::is_control) {
            return Err(KernelError::Validation(
                "window_label must be non-empty, <= 160 chars, and contain no control characters"
                    .into(),
            ));
        }

        if !self.base_sample_rate.is_finite() || !(0.0..=1.0).contains(&self.base_sample_rate) {
            return Err(KernelError::Validation(
                "base_sample_rate must be finite in [0.0, 1.0]".into(),
            ));
        }

        if self.spans.is_empty() {
            return Err(KernelError::Validation(
                "spans must contain at least 1 telemetry span".into(),
            ));
        }

        if self.spans.len() > MAX_SPANS_PER_WINDOW {
            return Err(KernelError::Validation(format!(
                "spans count {} exceeds maximum {MAX_SPANS_PER_WINDOW}",
                self.spans.len()
            )));
        }

        for (idx, span) in self.spans.iter().enumerate() {
            let trace = span.trace_id.trim();
            if trace.is_empty() || trace.len() > 128 || trace.chars().any(char::is_control) {
                return Err(KernelError::Validation(format!(
                    "spans[{idx}].trace_id is invalid"
                )));
            }
            let svc = span.service.trim();
            if svc.is_empty() || svc.len() > 128 || svc.chars().any(char::is_control) {
                return Err(KernelError::Validation(format!(
                    "spans[{idx}].service is invalid"
                )));
            }
        }

        Ok(())
    }

    #[must_use]
    pub fn canonical_fingerprint(&self) -> String {
        let norm_rate = if self.base_sample_rate == 0.0 {
            0.0_f64.to_bits()
        } else {
            self.base_sample_rate.to_bits()
        };
        let payload = serde_json::json!({
            "schema_version": SCHEMA_VERSION_V2,
            "id": self.id,
            "window_label": self.window_label,
            "base_sample_rate_bits": norm_rate,
            "latency_tail_threshold_ms": self.latency_tail_threshold_ms,
            "cost_anomaly_microusd": self.cost_anomaly_microusd,
            "spans": self.spans,
            "dag": self.dag,
        });
        let digest = blake3::hash(payload.to_string().as_bytes());
        hex::encode(digest.as_bytes())
    }
}

impl TelemetryUpdateRequest {
    pub fn validate(&self) -> Result<(), KernelError> {
        if let Some(rate) = self.base_sample_rate
            && (!rate.is_finite() || !(0.0..=1.0).contains(&rate))
        {
            return Err(KernelError::Validation(
                "base_sample_rate must be finite in [0.0, 1.0]".into(),
            ));
        }
        if let Some(ref note) = self.status_note
            && (note.len() > 256 || note.chars().any(char::is_control))
        {
            return Err(KernelError::Validation(
                "status_note must be <= 256 chars with no control characters".into(),
            ));
        }
        Ok(())
    }
}

#[must_use]
pub fn default_telemetry_dag() -> DagSpec {
    DagSpec {
        nodes: vec![
            DagNode {
                id: "n1_ingest".into(),
                stage: "ingest_spans".into(),
            },
            DagNode {
                id: "n2_classify".into(),
                stage: "classify_error_tail_cost".into(),
            },
            DagNode {
                id: "n3_sample".into(),
                stage: "adaptive_head_tail_sample".into(),
            },
            DagNode {
                id: "n4_meter".into(),
                stage: "record_usage_meter".into(),
            },
            DagNode {
                id: "n5_emit".into(),
                stage: "emit_otel_cloudevent".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "n1_ingest".into(),
                to: "n2_classify".into(),
            },
            DagEdge {
                from: "n2_classify".into(),
                to: "n3_sample".into(),
            },
            DagEdge {
                from: "n3_sample".into(),
                to: "n4_meter".into(),
            },
            DagEdge {
                from: "n4_meter".into(),
                to: "n5_emit".into(),
            },
        ],
    }
}
