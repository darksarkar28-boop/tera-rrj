//! Strict schema and validation for `R34-F21` Edge Caching, Streaming & Latency Optimization.

use serde::{Deserialize, Serialize};
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F21";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/perf";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/edge-caching-streaming-latency-optimization";
pub const EVENT_TYPE: &str = "com.signet.r34.edge_caching_streaming_latency_optimization.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_perf_benchmark_runs_f21";

/// Adaptive LRU and edge TTL cache policy configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeCachePolicy {
    pub max_entries: usize,
    pub ttl_secs: u64,
    pub stale_while_revalidate_secs: u64,
    pub singleflight_enabled: bool,
}

/// Streaming chunk latency and singleflight request-coalescing telemetry metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamingLatencyMetrics {
    pub baseline_p95_ms: f64,
    pub optimized_p95_ms: f64,
    pub reduction_pct: f64,
    pub sla_met: bool,
    pub chunk_count: u32,
    pub total_requests: u64,
    pub coalesced_requests: u64,
    pub coalescing_savings_pct: f64,
}

/// Request payload to create or idempotently replay a latency-optimization benchmark run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerfCacheCreateRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub route: String,
    #[serde(default)]
    pub normalized_query: String,
    pub policy: EdgeCachePolicy,
    pub baseline_p95_ms: f64,
    pub optimized_p95_ms: f64,
    pub chunk_count: u32,
    pub total_requests: u64,
    pub coalesced_requests: u64,
    #[serde(default)]
    pub pipeline_dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

/// Request payload for optimistic-locking updates to an existing benchmark run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerfCacheUpdateRequest {
    pub expected_version: u64,
    pub policy: Option<EdgeCachePolicy>,
    pub optimized_p95_ms: Option<f64>,
    pub chunk_count: Option<u32>,
    pub total_requests: Option<u64>,
    pub coalesced_requests: Option<u64>,
}

/// Canonical response representation persisted in WAL and returned to callers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerfCacheRecordResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub route: String,
    pub normalized_query: String,
    pub cache_key_blake3: String,
    pub policy: EdgeCachePolicy,
    pub metrics: StreamingLatencyMetrics,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Validates adaptive edge cache TTL and capacity bounds.
pub fn validate_policy(policy: &EdgeCachePolicy) -> Result<(), KernelError> {
    if policy.max_entries == 0 {
        return Err(KernelError::Validation(
            "policy.max_entries must be greater than 0".into(),
        ));
    }
    if !(1..=86_400).contains(&policy.ttl_secs) {
        return Err(KernelError::Validation(
            "policy.ttl_secs must be within 1..=86400 seconds".into(),
        ));
    }
    if policy.stale_while_revalidate_secs > 86_400 {
        return Err(KernelError::Validation(
            "policy.stale_while_revalidate_secs must be <= 86400 seconds".into(),
        ));
    }
    Ok(())
}

/// Strictly validates a create request before computing cache keys or writing WAL frames.
pub fn validate_create_request(req: &PerfCacheCreateRequest) -> Result<(), KernelError> {
    let route = req.route.trim();
    if route.is_empty() || route.len() > 256 || route.chars().any(char::is_control) {
        return Err(KernelError::Validation(
            "route must be non-empty, <= 256 chars, and contain no control characters".into(),
        ));
    }
    if req.normalized_query.len() > 1024 || req.normalized_query.chars().any(char::is_control) {
        return Err(KernelError::Validation(
            "normalized_query must be <= 1024 chars and contain no control characters".into(),
        ));
    }
    validate_policy(&req.policy)?;
    if !req.baseline_p95_ms.is_finite() || req.baseline_p95_ms <= 0.0 {
        return Err(KernelError::Validation(
            "baseline_p95_ms must be a finite number strictly greater than 0".into(),
        ));
    }
    if !req.optimized_p95_ms.is_finite() || req.optimized_p95_ms < 0.0 {
        return Err(KernelError::Validation(
            "optimized_p95_ms must be a finite non-negative number".into(),
        ));
    }
    if req.coalesced_requests > req.total_requests {
        return Err(KernelError::Validation(
            "coalesced_requests cannot exceed total_requests".into(),
        ));
    }
    Ok(())
}

/// Validates an optimistic update request against the existing baseline.
pub fn validate_update_request(
    req: &PerfCacheUpdateRequest,
    baseline_p95_ms: f64,
    current_total_requests: u64,
    current_coalesced_requests: u64,
) -> Result<(), KernelError> {
    if !baseline_p95_ms.is_finite() || baseline_p95_ms <= 0.0 {
        return Err(KernelError::Validation(
            "baseline_p95_ms must be a finite number strictly greater than 0".into(),
        ));
    }
    if let Some(policy) = &req.policy {
        validate_policy(policy)?;
    }
    if let Some(opt_ms) = req.optimized_p95_ms
        && (!opt_ms.is_finite() || opt_ms < 0.0)
    {
        return Err(KernelError::Validation(
            "optimized_p95_ms must be a finite non-negative number".into(),
        ));
    }
    let next_total = req.total_requests.unwrap_or(current_total_requests);
    let next_coalesced = req.coalesced_requests.unwrap_or(current_coalesced_requests);
    if next_coalesced > next_total {
        return Err(KernelError::Validation(
            "coalesced_requests cannot exceed total_requests".into(),
        ));
    }
    Ok(())
}
