//! Feature `R34-F28`: R42 LightRAG Multi-Hop Context Enrichment (`OWN-08`, `ai/graph-rag`).

pub mod r42_lightrag_multi_hop_context_enrichment_adapter;
pub mod r42_lightrag_multi_hop_context_enrichment_schema;
pub mod r42_lightrag_multi_hop_context_enrichment_service;

pub use r42_lightrag_multi_hop_context_enrichment_adapter::GraphRagAdapter;
pub use r42_lightrag_multi_hop_context_enrichment_schema::{
    ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, GraphEntity, GraphRagRequest, GraphRagResponse,
    GraphRagUpdateRequest, GraphRelation, MAX_ENTITIES, MAX_HOPS, MAX_RELATIONS, MIN_HOPS,
    ROUTE_ALIAS, ROUTE_SHORT, validate_graph_inputs, validate_request,
};
pub use r42_lightrag_multi_hop_context_enrichment_service::{
    GraphRagService, compute_enrichment_score, compute_subgraph_digest_blake3,
    traverse_multi_hop_subgraph,
};
