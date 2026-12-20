//! Service kernel for R34-F14 R24 Hybrid Lexical-Vector Search Adapter.

use crate::r24_hybrid_lexical_vector_search_adapter_schema::{
    DEFAULT_RRF_K, EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS, RankedHit, SCHEMA_VERSION_V2,
    SearchDocumentInput, SearchRequest, SearchResponse, SearchUpdateRequest,
    default_hybrid_search_dag,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms,
};

const BM25_K1: f32 = 1.2;
const BM25_B: f32 = 0.75;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedSearchPayload {
    response: SearchResponse,
    correlation_id: String,
    documents: Vec<SearchDocumentInput>,
    query_embedding: Vec<f32>,
    top_k: usize,
    rrf_k: f32,
}

pub struct HybridSearchService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl HybridSearchService {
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
        req: SearchRequest,
    ) -> Result<(SearchResponse, bool), KernelError> {
        let started = Instant::now();
        if tenant_id.trim().is_empty() {
            return Err(KernelError::Validation("invalid tenant_id".into()));
        }
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 128 {
            return Err(KernelError::Validation("invalid Idempotency-Key".into()));
        }

        let ts = now_ms();
        let degraded_fallback = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        req.validate(degraded_fallback)?;
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let dag_spec = req.dag.clone().unwrap_or_else(default_hybrid_search_dag);
        let execution_plan = compile_bounded_dag(&dag_spec)?;
        let fp = req.canonical_fingerprint();
        let job_id = match &req.id {
            Some(custom) => custom.trim().to_string(),
            None => format!(
                "f14-{}",
                &blake3_hex(format!("{tenant_id}:{idempotency_key}:{fp}").as_bytes())[..20]
            ),
        };
        let corr = req
            .correlation_id
            .clone()
            .unwrap_or_else(|| format!("corr-f14-{}", &blake3_hex(job_id.as_bytes())[..8]));

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &job_id, idempotency_key);
        chain.push(
            "pending",
            "compiled",
            &format!(
                "compiled DAG nodes={} depth={}",
                execution_plan.execution_order.len(),
                execution_plan.max_depth
            ),
        );
        chain.push(
            "compiled",
            "running",
            if degraded_fallback {
                "executing degraded lexical-only BM25 fallback search"
            } else {
                "executing hybrid lexical-vector RRF search"
            },
        );

        let rrf_k = req.rrf_k.unwrap_or(DEFAULT_RRF_K);
        let hits = rank_hybrid(
            &req.query_text,
            &req.query_embedding,
            &req.documents,
            req.top_k,
            rrf_k,
            degraded_fallback,
        );
        let checkpoint_blake3 =
            compute_checkpoint_blake3(&req.index_name, &req.query_text, degraded_fallback, &hits);

        let status = if degraded_fallback {
            "degraded_completed".to_string()
        } else {
            "completed".to_string()
        };
        chain.push(
            "running",
            &status,
            &format!(
                "index={} hits={} degraded={} checkpoint={}",
                req.index_name,
                hits.len(),
                degraded_fallback,
                &checkpoint_blake3[..12]
            ),
        );

        let response = SearchResponse {
            id: job_id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.clone(),
            index_name: req.index_name.clone(),
            query_text: req.query_text.clone(),
            checkpoint_blake3,
            hits,
            degraded_fallback,
            execution_plan,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let persisted = PersistedSearchPayload {
            response: response.clone(),
            correlation_id: corr.clone(),
            documents: req.documents,
            query_embedding: req.query_embedding,
            top_k: req.top_k,
            rrf_k,
        };

        let state = FeatureStateRecord {
            id: job_id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: fp,
            status,
            payload_json: serde_json::to_string(&persisted)?,
            audit_checksum: response.audit_checksum.clone(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let (stored, is_replay) = self.repo.create_idempotent(state)?;
        if !is_replay {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &stored.id, 1)?;
        }

        let stored_payload: PersistedSearchPayload = serde_json::from_str(&stored.payload_json)?;
        let mut final_resp = stored_payload.response;
        final_resp.version = stored.version;
        final_resp.updated_at_ms = stored.updated_at_ms;

        let latency_ms = started.elapsed().as_millis() as u64;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: corr,
            action: if is_replay { "replay" } else { "create" }.to_string(),
            latency_ms,
            degraded: final_resp.degraded_fallback,
            timestamp_ms: now_ms(),
        });

        Ok((final_resp, is_replay))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<SearchResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("search checkpoint '{id}' not found")))?;
        let persisted: PersistedSearchPayload = serde_json::from_str(&rec.payload_json)?;
        let mut resp = persisted.response;
        resp.version = rec.version;
        resp.updated_at_ms = rec.updated_at_ms;
        Ok(resp)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<SearchResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let persisted: PersistedSearchPayload =
                    serde_json::from_str(&rec.payload_json).ok()?;
                let mut resp = persisted.response;
                resp.version = rec.version;
                resp.updated_at_ms = rec.updated_at_ms;
                Some(resp)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: SearchUpdateRequest,
    ) -> Result<SearchResponse, KernelError> {
        let started = Instant::now();
        req.validate()?;

        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("search checkpoint '{id}' not found")))?;
        let mut persisted: PersistedSearchPayload = serde_json::from_str(&rec.payload_json)?;

        let mut needs_rerank = false;
        if let Some(new_query) = req.query_text {
            persisted.response.query_text = new_query;
            needs_rerank = true;
        }
        if let Some(new_top_k) = req.top_k {
            persisted.top_k = new_top_k;
            needs_rerank = true;
        }

        if needs_rerank {
            persisted.response.hits = rank_hybrid(
                &persisted.response.query_text,
                &persisted.query_embedding,
                &persisted.documents,
                persisted.top_k,
                persisted.rrf_k,
                persisted.response.degraded_fallback,
            );
            persisted.response.checkpoint_blake3 = compute_checkpoint_blake3(
                &persisted.response.index_name,
                &persisted.response.query_text,
                persisted.response.degraded_fallback,
                &persisted.response.hits,
            );
        }

        let prev_status = persisted.response.status.clone();
        let next_status = req
            .status_note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|_| "updated".to_string())
            .unwrap_or_else(|| prev_status.clone());
        let reason = match req.status_note {
            Some(note) if !note.trim().is_empty() => {
                format!("update v{}: {}", req.expected_version + 1, note.trim())
            }
            _ => format!(
                "update v{}: refreshed search checkpoint",
                req.expected_version + 1
            ),
        };

        let next_transition = append_audit_transition(
            &persisted.response.transitions,
            &persisted.response.audit_checksum,
            &prev_status,
            &next_status,
            &reason,
        );
        persisted.response.status = next_status.clone();
        persisted.response.audit_checksum = next_transition.audit_checksum.clone();
        persisted.response.transitions.push(next_transition);
        persisted.response.version = req.expected_version + 1;
        persisted.response.updated_at_ms = now_ms();

        let stored = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            next_status,
            serde_json::to_string(&persisted)?,
            persisted.response.audit_checksum.clone(),
        )?;

        persisted.response.version = stored.version;
        persisted.response.updated_at_ms = stored.updated_at_ms;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: persisted.correlation_id,
            action: "update".to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            degraded: persisted.response.degraded_fallback,
            timestamp_ms: now_ms(),
        });

        Ok(persisted.response)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        let started = Instant::now();
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f14-{}", &blake3_hex(id.as_bytes())[..8]),
            action: "delete".to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            degraded: false,
            timestamp_ms: now_ms(),
        });
        Ok(deleted)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("search checkpoint '{id}' not found")))?;
        let persisted: PersistedSearchPayload = serde_json::from_str(&rec.payload_json)?;
        let resp = persisted.response;
        let events = resp
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_ALIAS,
                    &resp.id,
                    &resp.tenant_id,
                    &persisted.correlation_id,
                    &t.audit_checksum,
                    resp.degraded_fallback,
                    serde_json::json!({
                        "schema_version": SCHEMA_VERSION_V2,
                        "sequence": t.sequence,
                        "status": t.to_status,
                        "reason": t.reason,
                        "index_name": resp.index_name,
                        "checkpoint_blake3": resp.checkpoint_blake3,
                        "hit_count": resp.hits.len(),
                        "degraded_fallback": resp.degraded_fallback,
                    }),
                )
            })
            .collect();
        Ok(events)
    }
}

fn append_audit_transition(
    existing: &[AuditTransition],
    head_checksum: &str,
    from_status: &str,
    to_status: &str,
    reason: &str,
) -> AuditTransition {
    let sequence = (existing.len() as u32) + 1;
    let timestamp_ms = now_ms();
    let prev_checksum = existing
        .last()
        .map_or_else(|| head_checksum.to_string(), |t| t.audit_checksum.clone());
    let audit_checksum = blake3_hex(
        format!("{prev_checksum}|{sequence}|{from_status}|{to_status}|{reason}|{timestamp_ms}")
            .as_bytes(),
    );
    AuditTransition {
        sequence,
        from_status: from_status.to_string(),
        to_status: to_status.to_string(),
        reason: reason.to_string(),
        timestamp_ms,
        prev_checksum,
        audit_checksum,
    }
}

fn tokenize(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(str::to_lowercase)
        .collect()
}

fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0_f32;
    let mut norm_a = 0.0_f32;
    let mut norm_b = 0.0_f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += x * y;
        norm_a += x * x;
        norm_b += y * y;
    }
    let denom = norm_a.sqrt() * norm_b.sqrt();
    if denom <= f32::EPSILON {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

fn rank_hybrid(
    query_text: &str,
    query_embedding: &[f32],
    documents: &[SearchDocumentInput],
    top_k: usize,
    rrf_k: f32,
    degraded_fallback: bool,
) -> Vec<RankedHit> {
    let query_terms: Vec<String> = {
        let mut seen = HashSet::new();
        tokenize(query_text)
            .into_iter()
            .filter(|t| seen.insert(t.clone()))
            .collect()
    };

    let doc_tokens: Vec<Vec<String>> = documents.iter().map(|d| tokenize(&d.text)).collect();
    let doc_count = documents.len() as f32;
    let total_len: usize = doc_tokens.iter().map(Vec::len).sum();
    let avgdl = ((total_len as f32) / doc_count.max(1.0)).max(1.0);

    // Document frequency per query term for BM25 IDF.
    let mut df_map: HashMap<&str, usize> = HashMap::with_capacity(query_terms.len());
    for term in &query_terms {
        let df = doc_tokens
            .iter()
            .filter(|toks| toks.iter().any(|t| t == term))
            .count();
        df_map.insert(term.as_str(), df);
    }

    // Compute BM25-style length-normalized lexical scores.
    let mut lexical_scored: Vec<(usize, f32)> = doc_tokens
        .iter()
        .enumerate()
        .map(|(idx, toks)| {
            let dl = toks.len() as f32;
            let mut tf_map: HashMap<&str, usize> = HashMap::new();
            for tok in toks {
                *tf_map.entry(tok.as_str()).or_insert(0) += 1;
            }
            let mut score = 0.0_f32;
            for term in &query_terms {
                let tf = *tf_map.get(term.as_str()).unwrap_or(&0) as f32;
                if tf > 0.0 {
                    let df = *df_map.get(term.as_str()).unwrap_or(&0) as f32;
                    let idf = (((doc_count - df + 0.5) / (df + 0.5)) + 1.0).ln();
                    let denom = tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / avgdl));
                    score += idf * (tf * (BM25_K1 + 1.0)) / denom;
                }
            }
            (idx, score)
        })
        .collect();

    lexical_scored.sort_by(|&(idx_a, score_a), &(idx_b, score_b)| {
        score_b
            .total_cmp(&score_a)
            .then_with(|| documents[idx_a].doc_id.cmp(&documents[idx_b].doc_id))
    });

    let mut lexical_ranks = vec![0usize; documents.len()];
    for (rank_zero, &(doc_idx, _)) in lexical_scored.iter().enumerate() {
        lexical_ranks[doc_idx] = rank_zero + 1;
    }

    let mut vector_ranks = vec![0usize; documents.len()];
    let mut cosines = vec![0.0_f32; documents.len()];

    if !degraded_fallback {
        let mut vector_scored: Vec<(usize, f32)> = documents
            .iter()
            .enumerate()
            .map(|(idx, doc)| {
                let cos = cosine_similarity(query_embedding, &doc.embedding);
                cosines[idx] = cos;
                (idx, cos)
            })
            .collect();

        vector_scored.sort_by(|&(idx_a, sim_a), &(idx_b, sim_b)| {
            sim_b
                .total_cmp(&sim_a)
                .then_with(|| documents[idx_a].doc_id.cmp(&documents[idx_b].doc_id))
        });

        for (rank_zero, &(doc_idx, _)) in vector_scored.iter().enumerate() {
            vector_ranks[doc_idx] = rank_zero + 1;
        }
    }

    let mut hits: Vec<RankedHit> = documents
        .iter()
        .enumerate()
        .map(|(idx, doc)| {
            let lex_rank = lexical_ranks[idx];
            let vec_rank = vector_ranks[idx];
            let rrf_score = if degraded_fallback {
                1.0 / (rrf_k + lex_rank as f32)
            } else {
                (1.0 / (rrf_k + lex_rank as f32)) + (1.0 / (rrf_k + vec_rank as f32))
            };
            RankedHit {
                doc_id: doc.doc_id.clone(),
                lexical_rank: lex_rank,
                vector_rank: vec_rank,
                rrf_score,
                cosine_similarity: cosines[idx],
            }
        })
        .collect();

    hits.sort_by(|a, b| {
        b.rrf_score
            .total_cmp(&a.rrf_score)
            .then_with(|| a.lexical_rank.cmp(&b.lexical_rank))
            .then_with(|| a.doc_id.cmp(&b.doc_id))
    });
    hits.truncate(top_k);
    hits
}

fn compute_checkpoint_blake3(
    index_name: &str,
    query_text: &str,
    degraded_fallback: bool,
    hits: &[RankedHit],
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(FEATURE_ID.as_bytes());
    hasher.update(b"|");
    hasher.update(index_name.as_bytes());
    hasher.update(b"|");
    hasher.update(query_text.as_bytes());
    hasher.update(b"|");
    hasher.update(if degraded_fallback {
        b"degraded"
    } else {
        b"hybrid"
    });
    for hit in hits {
        hasher.update(b"|");
        hasher.update(hit.doc_id.as_bytes());
        hasher.update(b":");
        hasher.update(&hit.lexical_rank.to_le_bytes());
        hasher.update(&hit.vector_rank.to_le_bytes());
        hasher.update(&hit.rrf_score.to_bits().to_le_bytes());
        hasher.update(&hit.cosine_similarity.to_bits().to_le_bytes());
    }
    hex::encode(hasher.finalize().as_bytes())
}
