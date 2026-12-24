//! Feature `R34-F21`: Edge Caching, Streaming & Latency Optimization (`core/perf`).

pub mod edge_caching_streaming_latency_optimization_adapter;
pub mod edge_caching_streaming_latency_optimization_schema;
pub mod edge_caching_streaming_latency_optimization_service;
pub mod response_store;

pub use edge_caching_streaming_latency_optimization_adapter::PerfCacheAdapter;
pub use edge_caching_streaming_latency_optimization_schema::{
    ENTITY_TABLE, EVENT_TYPE, EdgeCachePolicy, FEATURE_ID, PerfCacheCreateRequest,
    PerfCacheRecordResponse, PerfCacheUpdateRequest, ROUTE_ALIAS, ROUTE_SHORT,
    StreamingLatencyMetrics, validate_create_request, validate_policy, validate_update_request,
};
pub use edge_caching_streaming_latency_optimization_service::{
    AdaptiveLruCache, P95_SLA_MIN_REDUCTION_PCT, PerfCacheService, compute_cache_key,
    compute_latency_metrics,
};
