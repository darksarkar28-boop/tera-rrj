//! Schema and strict validation for R34-F14 R24 Hybrid Lexical-Vector Search Adapter.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use tera_rrj_kernel::{AuditTransition, CompiledDag, DagEdge, DagNode, DagSpec, KernelError};

pub const FEATURE_ID: &str = "R34-F14";
pub const ENTITY_TABLE: &str = "tera_rrj_search_sync_checkpoints_f14";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/search";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r24-hybrid-lexical-vector-search-adapter";
pub const EVENT_TYPE: &str = "com.signet.r34.r24_hybrid_lexical_vector_search_adapter.v1";
pub const SCHEMA_VERSION_V2: &str = "2.0";
pub const DEFAULT_RRF_K: f32 = 60.0;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchDocumentInput {
    pub doc_id: String,
    pub text: String,
    pub embedding: Vec<f32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchRequest {
    pub id: Option<String>,
    pub index_name: String,
    pub query_text: String,
    pub query_embedding: Vec<f32>,
    pub top_k: usize,
    pub rrf_k: Option<f32>,
    pub documents: Vec<SearchDocumentInput>,
    pub dag: Option<DagSpec>,
    pub correlation_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchUpdateRequest {
    pub expected_version: u64,
    pub query_text: Option<String>,
    pub top_k: Option<usize>,
    pub status_note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RankedHit {
    pub doc_id: String,
    pub lexical_rank: usize,
    pub vector_rank: usize,
    pub rrf_score: f32,
    pub cosine_similarity: f32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SearchResponse {
    pub id: String,
    pub tenant_id: String,
    pub version: u64,
    pub status: String,
    pub index_name: String,
    pub query_text: String,
    pub checkpoint_blake3: String,
    pub hits: Vec<RankedHit>,
    pub degraded_fallback: bool,
    pub execution_plan: CompiledDag,
    pub audit_checksum: String,
    pub transitions: Vec<AuditTransition>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn normalize_f32_bits(value: f32) -> u32 {
    if value == 0.0 {
        0.0_f32.to_bits()
    } else {
        value.to_bits()
    }
}

fn validate_identifier(value: &str, field: &str, max_len: usize) -> Result<(), KernelError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        return Err(KernelError::Validation(format!("invalid {field}")));
    }
    Ok(())
}

impl SearchRequest {
    /// Validates the hybrid search request.
    ///
    /// When `degraded_fallback` is `false`, requires matching non-zero finite embedding
    /// dimensions across `query_embedding` and every document. When `degraded_fallback` is
    /// `true`, lexical-only ranking is used so embedding checks are bypassed.
    pub fn validate(&self, degraded_fallback: bool) -> Result<(), KernelError> {
        if let Some(ref custom_id) = self.id {
            validate_identifier(custom_id, "id", 128)?;
        }
        validate_identifier(&self.index_name, "index_name", 128)?;

        let query = self.query_text.trim();
        if query.is_empty() || query.len() > 4096 {
            return Err(KernelError::Validation(
                "query_text must be non-empty and at most 4096 bytes".into(),
            ));
        }

        if !(1..=100).contains(&self.top_k) {
            return Err(KernelError::Validation(
                "top_k must be between 1 and 100".into(),
            ));
        }

        if let Some(k) = self.rrf_k
            && (!k.is_finite() || k <= 0.0)
        {
            return Err(KernelError::Validation(
                "rrf_k must be finite and greater than 0.0".into(),
            ));
        }

        if self.documents.is_empty() {
            return Err(KernelError::Validation(
                "documents must contain at least one document".into(),
            ));
        }

        let mut seen_ids = HashSet::with_capacity(self.documents.len());
        for doc in &self.documents {
            validate_identifier(&doc.doc_id, "doc_id", 160)?;
            if !seen_ids.insert(doc.doc_id.trim()) {
                return Err(KernelError::Validation(format!(
                    "duplicate doc_id '{}'",
                    doc.doc_id
                )));
            }
        }

        if !degraded_fallback {
            let expected_dim = self.query_embedding.len();
            if expected_dim == 0 {
                return Err(KernelError::Validation(
                    "query_embedding must be non-empty when not in degraded lexical-only mode"
                        .into(),
                ));
            }
            if !self.query_embedding.iter().all(|v| v.is_finite()) {
                return Err(KernelError::Validation(
                    "query_embedding contains non-finite values".into(),
                ));
            }
            for doc in &self.documents {
                if doc.embedding.len() != expected_dim {
                    return Err(KernelError::Validation(format!(
                        "embedding dimension mismatch for doc '{}': expected {expected_dim}, got {}",
                        doc.doc_id,
                        doc.embedding.len()
                    )));
                }
                if !doc.embedding.iter().all(|v| v.is_finite()) {
                    return Err(KernelError::Validation(format!(
                        "embedding for doc '{}' contains non-finite values",
                        doc.doc_id
                    )));
                }
            }
        }

        Ok(())
    }

    #[must_use]
    pub fn canonical_fingerprint(&self) -> String {
        let query_bits: Vec<u32> = self
            .query_embedding
            .iter()
            .copied()
            .map(normalize_f32_bits)
            .collect();
        let docs_canonical: Vec<serde_json::Value> = self
            .documents
            .iter()
            .map(|d| {
                let emb_bits: Vec<u32> = d
                    .embedding
                    .iter()
                    .copied()
                    .map(normalize_f32_bits)
                    .collect();
                serde_json::json!({
                    "doc_id": d.doc_id,
                    "text": d.text,
                    "embedding_bits": emb_bits,
                })
            })
            .collect();
        let rrf_k_bits = normalize_f32_bits(self.rrf_k.unwrap_or(DEFAULT_RRF_K));
        let payload = serde_json::json!({
            "schema_version": SCHEMA_VERSION_V2,
            "id": self.id,
            "index_name": self.index_name,
            "query_text": self.query_text,
            "query_embedding_bits": query_bits,
            "top_k": self.top_k,
            "rrf_k_bits": rrf_k_bits,
            "documents": docs_canonical,
            "dag": self.dag,
        });
        let digest = blake3::hash(payload.to_string().as_bytes());
        hex::encode(digest.as_bytes())
    }
}

impl SearchUpdateRequest {
    pub fn validate(&self) -> Result<(), KernelError> {
        if let Some(ref q) = self.query_text {
            let trimmed = q.trim();
            if trimmed.is_empty() || trimmed.len() > 4096 {
                return Err(KernelError::Validation(
                    "query_text must be non-empty and at most 4096 bytes".into(),
                ));
            }
        }
        if let Some(k) = self.top_k
            && !(1..=100).contains(&k)
        {
            return Err(KernelError::Validation(
                "top_k must be between 1 and 100".into(),
            ));
        }
        if let Some(ref note) = self.status_note
            && note.len() > 512
        {
            return Err(KernelError::Validation(
                "status_note must be at most 512 bytes".into(),
            ));
        }
        Ok(())
    }
}

#[must_use]
pub fn default_hybrid_search_dag() -> DagSpec {
    DagSpec {
        nodes: vec![
            DagNode {
                id: "n1_tokenize".into(),
                stage: "tokenize_query_and_corpus".into(),
            },
            DagNode {
                id: "n2_lexical".into(),
                stage: "score_lexical_bm25".into(),
            },
            DagNode {
                id: "n3_vector".into(),
                stage: "score_vector_cosine".into(),
            },
            DagNode {
                id: "n4_rrf".into(),
                stage: "fuse_reciprocal_rank".into(),
            },
            DagNode {
                id: "n5_checkpoint".into(),
                stage: "persist_blake3_checkpoint".into(),
            },
        ],
        edges: vec![
            DagEdge {
                from: "n1_tokenize".into(),
                to: "n2_lexical".into(),
            },
            DagEdge {
                from: "n1_tokenize".into(),
                to: "n3_vector".into(),
            },
            DagEdge {
                from: "n2_lexical".into(),
                to: "n4_rrf".into(),
            },
            DagEdge {
                from: "n3_vector".into(),
                to: "n4_rrf".into(),
            },
            DagEdge {
                from: "n4_rrf".into(),
                to: "n5_checkpoint".into(),
            },
        ],
    }
}
