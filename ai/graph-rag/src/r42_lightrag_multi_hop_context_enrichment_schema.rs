//! Schema and validation for `R34-F28` R42 LightRAG Multi-Hop Context Enrichment.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use tera_rrj_kernel::{DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F28";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/graph-rag";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r42-lightrag-multi-hop-context-enrichment";
pub const EVENT_TYPE: &str = "com.signet.r34.r42_lightrag_multi_hop_context_enrichment.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_graph_sync_entities_f28";

pub const MIN_HOPS: u8 = 1;
pub const MAX_HOPS: u8 = 4;
pub const MAX_ENTITIES: usize = 256;
pub const MAX_RELATIONS: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEntity {
    pub id: String,
    pub label: String,
    pub entity_type: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GraphRelation {
    pub source_id: String,
    pub target_id: String,
    pub relation: String,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphRagRequest {
    pub id: Option<String>,
    pub seed_entity_id: String,
    pub max_hops: u8,
    pub entities: Vec<GraphEntity>,
    #[serde(default)]
    pub relations: Vec<GraphRelation>,
    #[serde(default)]
    pub correlation_id: Option<String>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphRagUpdateRequest {
    pub expected_version: u64,
    pub seed_entity_id: Option<String>,
    pub max_hops: Option<u8>,
    pub entities: Option<Vec<GraphEntity>>,
    pub relations: Option<Vec<GraphRelation>>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphRagResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub seed_entity_id: String,
    pub max_hops: u8,
    pub effective_hops: u8,
    pub entities: Vec<GraphEntity>,
    pub relations: Vec<GraphRelation>,
    pub reachable_entity_ids: Vec<String>,
    pub reachable_edge_count: usize,
    pub enrichment_score: f64,
    pub subgraph_digest_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

pub fn validate_graph_inputs(
    seed_entity_id: &str,
    max_hops: u8,
    entities: &[GraphEntity],
    relations: &[GraphRelation],
) -> Result<(), KernelError> {
    if !(MIN_HOPS..=MAX_HOPS).contains(&max_hops) {
        return Err(KernelError::Validation(format!(
            "max_hops must be within {MIN_HOPS}..={MAX_HOPS}, got {max_hops}"
        )));
    }
    if entities.is_empty() || entities.len() > MAX_ENTITIES {
        return Err(KernelError::Validation(format!(
            "entities count must be within 1..={MAX_ENTITIES}, got {}",
            entities.len()
        )));
    }
    if relations.len() > MAX_RELATIONS {
        return Err(KernelError::Validation(format!(
            "relations count cannot exceed {MAX_RELATIONS}, got {}",
            relations.len()
        )));
    }
    if seed_entity_id.trim().is_empty() {
        return Err(KernelError::Validation(
            "seed_entity_id must not be empty".into(),
        ));
    }

    let mut entity_ids: BTreeSet<&str> = BTreeSet::new();
    for entity in entities {
        if entity.id.trim().is_empty() || entity.id.len() > 128 {
            return Err(KernelError::Validation(
                "entity id must be between 1 and 128 characters".into(),
            ));
        }
        if !entity_ids.insert(entity.id.as_str()) {
            return Err(KernelError::Validation(format!(
                "duplicate entity id '{}'",
                entity.id
            )));
        }
    }

    if !entity_ids.contains(seed_entity_id) {
        return Err(KernelError::Validation(format!(
            "seed_entity_id '{seed_entity_id}' does not exist in entities"
        )));
    }

    for rel in relations {
        if !rel.weight.is_finite() || !(0.0..=1.0).contains(&rel.weight) {
            return Err(KernelError::Validation(format!(
                "relation weight must be finite and within 0.0..=1.0, got {}",
                rel.weight
            )));
        }
        if rel.source_id.trim().is_empty() || rel.target_id.trim().is_empty() {
            return Err(KernelError::Validation(
                "relation source_id and target_id must not be empty".into(),
            ));
        }
        if !entity_ids.contains(rel.source_id.as_str())
            || !entity_ids.contains(rel.target_id.as_str())
        {
            return Err(KernelError::Validation(format!(
                "relation references unknown entity '{}' -> '{}'",
                rel.source_id, rel.target_id
            )));
        }
    }

    Ok(())
}

pub fn validate_request(req: &GraphRagRequest) -> Result<(), KernelError> {
    validate_graph_inputs(
        &req.seed_entity_id,
        req.max_hops,
        &req.entities,
        &req.relations,
    )
}
