//! Edge caching, singleflight BLAKE3 deduplication, streaming latency metrics, and WAL CRUD service for `R34-F21`.

use crate::edge_caching_streaming_latency_optimization_schema::{
    EVENT_TYPE, EdgeCachePolicy, FEATURE_ID, PerfCacheCreateRequest, PerfCacheRecordResponse,
    PerfCacheUpdateRequest, ROUTE_SHORT, StreamingLatencyMetrics, validate_create_request,
    validate_update_request,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms,
};

/// Minimum required P95 latency reduction percentage vs baseline to meet SLA.
pub const P95_SLA_MIN_REDUCTION_PCT: f64 = 40.0;

/// Computes a deterministic BLAKE3 cache key from `tenant_id`, `route`, and `normalized_query`.
#[must_use]
pub fn compute_cache_key(tenant_id: &str, route: &str, normalized_query: &str) -> String {
    let canonical = format!(
        "{}|{}|{}",
        tenant_id.trim(),
        route.trim(),
        normalized_query.trim()
    );
    blake3_hex(canonical.as_bytes())
}

/// Computes streaming P95 latency reduction and singleflight request-coalescing savings.
#[must_use]
pub fn compute_latency_metrics(
    baseline_p95_ms: f64,
    optimized_p95_ms: f64,
    chunk_count: u32,
    total_requests: u64,
    coalesced_requests: u64,
) -> StreamingLatencyMetrics {
    let reduction_pct = if baseline_p95_ms > 0.0 {
        ((baseline_p95_ms - optimized_p95_ms) / baseline_p95_ms) * 100.0
    } else {
        0.0
    };
    let sla_met = reduction_pct >= P95_SLA_MIN_REDUCTION_PCT;
    let clamped_coalesced = coalesced_requests.min(total_requests);
    let coalescing_savings_pct = if total_requests == 0 {
        0.0
    } else {
        (clamped_coalesced as f64 / total_requests as f64) * 100.0
    };

    StreamingLatencyMetrics {
        baseline_p95_ms,
        optimized_p95_ms,
        reduction_pct,
        sla_met,
        chunk_count,
        total_requests,
        coalesced_requests: clamped_coalesced,
        coalescing_savings_pct,
    }
}

struct CachedEntry {
    record_id: String,
    expires_at_ms: u64,
    stale_until_ms: u64,
}

#[derive(Default)]
struct LruState {
    entries: HashMap<String, CachedEntry>,
    order: VecDeque<String>,
    inflight_keys: HashSet<String>,
}

/// Thread-safe bounded LRU + edge TTL cache with singleflight key deduplication.
///
/// Always backed by `WalEntityRepository` for durable state; this cache accelerates reads only.
pub struct AdaptiveLruCache {
    max_entries: usize,
    state: Mutex<LruState>,
}

impl AdaptiveLruCache {
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            state: Mutex::new(LruState::default()),
        }
    }

    /// Inserts or refreshes a cache key entry with TTL and stale-while-revalidate window.
    pub fn put(&self, cache_key: &str, record_id: &str, policy: &EdgeCachePolicy, ts_ms: u64) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let ttl_ms = policy.ttl_secs.saturating_mul(1_000);
        let swr_ms = policy.stale_while_revalidate_secs.saturating_mul(1_000);
        let expires_at_ms = ts_ms.saturating_add(ttl_ms);
        let stale_until_ms = expires_at_ms.saturating_add(swr_ms);

        let limit = self.max_entries.min(policy.max_entries.max(1));
        state.order.retain(|k| k != cache_key);
        state.order.push_back(cache_key.to_string());
        state.entries.insert(
            cache_key.to_string(),
            CachedEntry {
                record_id: record_id.to_string(),
                expires_at_ms,
                stale_until_ms,
            },
        );
        while state.order.len() > limit {
            if let Some(evicted) = state.order.pop_front() {
                state.entries.remove(&evicted);
            }
        }
    }

    /// Returns `(record_id, is_stale)` if the key is present within its TTL or SWR window.
    #[must_use]
    pub fn get(&self, cache_key: &str, ts_ms: u64) -> Option<(String, bool)> {
        let mut state = self.state.lock().ok()?;
        let entry = state.entries.get(cache_key)?;
        if ts_ms > entry.stale_until_ms {
            state.entries.remove(cache_key);
            state.order.retain(|k| k != cache_key);
            return None;
        }
        let result = (entry.record_id.clone(), ts_ms > entry.expires_at_ms);
        state.order.retain(|k| k != cache_key);
        state.order.push_back(cache_key.to_string());
        Some(result)
    }

    /// Removes a specific cache key (e.g., on soft-delete).
    pub fn remove(&self, cache_key: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.entries.remove(cache_key);
            state.order.retain(|k| k != cache_key);
        }
    }

    /// Attempts to claim a singleflight slot for `cache_key`. Returns `true` if caller is leader.
    #[must_use]
    pub fn try_acquire_singleflight(&self, cache_key: &str) -> bool {
        let Ok(mut state) = self.state.lock() else {
            return true;
        };
        state.inflight_keys.insert(cache_key.to_string())
    }

    /// Releases a previously acquired singleflight slot.
    pub fn release_singleflight(&self, cache_key: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.inflight_keys.remove(cache_key);
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.state.lock().map(|s| s.entries.len()).unwrap_or(0)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub struct PerfCacheService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
    edge_cache: AdaptiveLruCache,
}

impl PerfCacheService {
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
            edge_cache: AdaptiveLruCache::new(4_096),
        }
    }

    pub fn create_or_replay(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: PerfCacheCreateRequest,
    ) -> Result<(PerfCacheRecordResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_create_request(&req)?;

        let execution_plan = if let Some(dag) = &req.pipeline_dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "blake3_cache_key".into(),
                "singleflight_dedup".into(),
                "adaptive_lru_ttl".into(),
                "streaming_p95_eval".into(),
            ]
        };

        let route = req.route.trim().to_string();
        let normalized_query = req.normalized_query.trim().to_string();
        let cache_key_blake3 = compute_cache_key(tenant_id, &route, &normalized_query);
        if cache_key_blake3.is_empty() {
            return Err(KernelError::Validation(
                "computed cache_key_blake3 must be non-empty".into(),
            ));
        }

        let request_fingerprint = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f21-{}", &request_fingerprint[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        let metrics = compute_latency_metrics(
            req.baseline_p95_ms,
            req.optimized_p95_ms,
            req.chunk_count,
            req.total_requests,
            req.coalesced_requests,
        );

        let status = if degraded {
            "degraded_bypass".to_string()
        } else if metrics.sla_met {
            "sla_met".to_string()
        } else {
            "sla_missed".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "EVALUATED", "latency_metrics_computed");
        chain.push("EVALUATED", &status, "edge_cache_run_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = PerfCacheRecordResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            route,
            normalized_query,
            cache_key_blake3: cache_key_blake3.clone(),
            policy: req.policy.clone(),
            metrics,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let acquired = if req.policy.singleflight_enabled {
            self.edge_cache.try_acquire_singleflight(&cache_key_blake3)
        } else {
            false
        };

        let payload_json = serde_json::to_string(&response)?;
        let create_result = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint,
            status,
            payload_json,
            audit_checksum: chain.head().to_string(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        });

        if acquired {
            self.edge_cache.release_singleflight(&cache_key_blake3);
        }

        let (record, replayed) = create_result?;
        if !replayed {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, 1)?;
            if !degraded {
                self.edge_cache
                    .put(&cache_key_blake3, &record.id, &req.policy, ts);
            }
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: if replayed { "replay" } else { "create" }.to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let out = Self::to_response(record)?;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<PerfCacheRecordResponse, KernelError> {
        let rec = self.repo.get_for_tenant(tenant_id, id).ok_or_else(|| {
            KernelError::NotFound(format!("Perf cache benchmark run '{id}' not found"))
        })?;
        Self::to_response(rec)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<PerfCacheRecordResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| Self::to_response(rec).ok())
            .collect()
    }

    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        req: PerfCacheUpdateRequest,
    ) -> Result<PerfCacheRecordResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let existing = self.repo.get_for_tenant(tenant_id, id).ok_or_else(|| {
            KernelError::NotFound(format!("Perf cache benchmark run '{id}' not found"))
        })?;
        let mut resp: PerfCacheRecordResponse = serde_json::from_str(&existing.payload_json)?;
        validate_update_request(
            &req,
            resp.metrics.baseline_p95_ms,
            resp.metrics.total_requests,
            resp.metrics.coalesced_requests,
        )?;

        let next_policy = req.policy.unwrap_or(resp.policy);
        let next_optimized = req
            .optimized_p95_ms
            .unwrap_or(resp.metrics.optimized_p95_ms);
        let next_chunks = req.chunk_count.unwrap_or(resp.metrics.chunk_count);
        let next_total = req.total_requests.unwrap_or(resp.metrics.total_requests);
        let next_coalesced = req
            .coalesced_requests
            .unwrap_or(resp.metrics.coalesced_requests);

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let next_metrics = compute_latency_metrics(
            resp.metrics.baseline_p95_ms,
            next_optimized,
            next_chunks,
            next_total,
            next_coalesced,
        );
        let next_status = if degraded {
            "degraded_bypass".to_string()
        } else if next_metrics.sla_met {
            "sla_met".to_string()
        } else {
            "sla_missed".to_string()
        };

        resp.policy = next_policy.clone();
        resp.metrics = next_metrics;
        resp.degraded_mode = degraded;
        resp.status = next_status.clone();
        resp.updated_at_ms = ts;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &existing.idempotency_key);
        chain.push(&existing.status, &next_status, "edge_cache_run_updated");
        resp.audit_checksum = chain.head().to_string();
        let next_payload = serde_json::to_string(&resp)?;

        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            next_status,
            next_payload,
            chain.head().to_string(),
        )?;

        if !degraded {
            self.edge_cache
                .put(&resp.cache_key_blake3, &updated.id, &next_policy, ts);
        } else {
            self.edge_cache.remove(&resp.cache_key_blake3);
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f21-upd-{}", updated.id),
            action: "update".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded,
            timestamp_ms: ts,
        });

        Self::to_response(updated)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        let existing = self.repo.get_for_tenant(tenant_id, id);
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        if let Some(rec) = existing
            && let Ok(parsed) = serde_json::from_str::<PerfCacheRecordResponse>(&rec.payload_json)
        {
            self.edge_cache.remove(&parsed.cache_key_blake3);
        }
        Ok(deleted)
    }

    pub fn set_tenant_degraded(&self, tenant_id: &str, degraded: bool) {
        self.resilience.set_tenant_degraded(tenant_id, degraded);
    }

    #[must_use]
    pub fn usage_units(&self, tenant_id: &str) -> u64 {
        self.ledger.tenant_total_units(tenant_id)
    }

    #[must_use]
    pub fn otel_snapshot(&self) -> Vec<OtelEvent> {
        self.otel.snapshot()
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let resp = self.get(tenant_id, id)?;
        Ok(vec![
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &resp.id,
                tenant_id,
                &format!("corr-f21-sse-1-{}", resp.id),
                &resp.audit_checksum,
                resp.degraded_mode,
                serde_json::json!({
                    "phase": "cache_key_computed",
                    "id": resp.id,
                    "cache_key_blake3": resp.cache_key_blake3,
                    "singleflight_enabled": resp.policy.singleflight_enabled,
                }),
            ),
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &resp.id,
                tenant_id,
                &format!("corr-f21-sse-2-{}", resp.id),
                &resp.audit_checksum,
                resp.degraded_mode,
                serde_json::json!({
                    "phase": "latency_sla_evaluated",
                    "id": resp.id,
                    "reduction_pct": resp.metrics.reduction_pct,
                    "sla_met": resp.metrics.sla_met,
                    "coalescing_savings_pct": resp.metrics.coalescing_savings_pct,
                    "status": resp.status,
                    "version": resp.version,
                }),
            ),
        ])
    }

    fn to_response(rec: FeatureStateRecord) -> Result<PerfCacheRecordResponse, KernelError> {
        let mut out: PerfCacheRecordResponse = serde_json::from_str(&rec.payload_json)?;
        out.version = rec.version;
        out.status = rec.status;
        out.audit_checksum = rec.audit_checksum;
        out.updated_at_ms = rec.updated_at_ms;
        Ok(out)
    }
}
