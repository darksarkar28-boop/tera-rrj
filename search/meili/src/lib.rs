//! R34-F14: R24 Hybrid Lexical-Vector Search Adapter (`OWN-02`).

pub mod r24_hybrid_lexical_vector_search_adapter_adapter;
pub mod r24_hybrid_lexical_vector_search_adapter_schema;
pub mod r24_hybrid_lexical_vector_search_adapter_service;

pub use r24_hybrid_lexical_vector_search_adapter_adapter::HybridSearchAdapter;
pub use r24_hybrid_lexical_vector_search_adapter_schema::{
    DEFAULT_RRF_K, ENTITY_TABLE, EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS, ROUTE_SHORT, RankedHit,
    SCHEMA_VERSION_V2, SearchDocumentInput, SearchRequest, SearchResponse, SearchUpdateRequest,
    default_hybrid_search_dag,
};
pub use r24_hybrid_lexical_vector_search_adapter_service::HybridSearchService;
