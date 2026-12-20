//! LightRAG multi-hop BFS traversal, BLAKE3 subgraph digest, and WAL CRUD service for `R34-F28`.

use crate::r42_lightrag_multi_hop_context_enrichment_schema::{
    EVENT_TYPE, FEATURE_ID, GraphEntity, GraphRagRequest, GraphRagResponse, GraphRagUpdateRequest,
    GraphRelation, MAX_HOPS, MIN_HOPS, ROUTE_SHORT, validate_graph_inputs, validate_request,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger, compile_bounded_dag, now_ms,
};

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

fn bfs_distances(
    seed_entity_id: &str,
    max_hops: u8,
    entities: &[GraphEntity],
    relations: &[GraphRelation],
) -> BTreeMap<String, u8> {
    let mut visited: BTreeMap<String, u8> = BTreeMap::new();
    if !(MIN_HOPS..=MAX_HOPS).contains(&max_hops) {
        return visited;
    }

    let known_ids: BTreeSet<&str> = entities.iter().map(|e| e.id.as_str()).collect();
    if !known_ids.contains(seed_entity_id) {
        return visited;
    }

    let mut adjacency: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for rel in relations {
        if known_ids.contains(rel.source_id.as_str()) && known_ids.contains(rel.target_id.as_str())
        {
            adjacency
                .entry(rel.source_id.as_str())
                .or_default()
                .insert(rel.target_id.as_str());
        }
    }

    let mut queue: VecDeque<(&str, u8)> = VecDeque::new();
    visited.insert(seed_entity_id.to_string(), 0);
    queue.push_back((seed_entity_id, 0));

    while let Some((current, depth)) = queue.pop_front() {
        if depth >= max_hops {
            continue;
        }
        if let Some(neighbors) = adjacency.get(current) {
            for &next in neighbors {
                if !visited.contains_key(next) {
                    visited.insert(next.to_string(), depth + 1);
                    queue.push_back((next, depth + 1));
                }
            }
        }
    }

    visited
}

/// Pure deterministic, cycle-safe bounded BFS traversal (`max_hops` in `1..=4`).
/// Returns deterministically sorted reachable entity IDs.
#[must_use]
pub fn traverse_multi_hop_subgraph(
    seed_entity_id: &str,
    max_hops: u8,
    entities: &[GraphEntity],
    relations: &[GraphRelation],
) -> Vec<String> {
    bfs_distances(seed_entity_id, max_hops, entities, relations)
        .into_keys()
        .collect()
}

/// Computes the hop-decayed enrichment score over reachable edges in the bounded subgraph.
/// Edges originating at hop `d` (`d < max_hops`) contribute `weight * 0.5^d`.
#[must_use]
pub fn compute_enrichment_score(
    seed_entity_id: &str,
    max_hops: u8,
    entities: &[GraphEntity],
    relations: &[GraphRelation],
) -> f64 {
    let distances = bfs_distances(seed_entity_id, max_hops, entities, relations);
    let mut score = 0.0_f64;
    for rel in relations {
        if let (Some(&src_hop), Some(&_dst_hop)) = (
            distances.get(rel.source_id.as_str()),
            distances.get(rel.target_id.as_str()),
        ) && src_hop < max_hops
        {
            let decay = 0.5_f64.powi(i32::from(src_hop));
            score += rel.weight * decay;
        }
    }
    score
}

/// Computes canonical BLAKE3 digest over sorted reachable nodes and reachable edges.
#[must_use]
pub fn compute_subgraph_digest_blake3(
    reachable_ids: &[String],
    entities: &[GraphEntity],
    relations: &[GraphRelation],
) -> String {
    let reachable_set: BTreeSet<&str> = reachable_ids.iter().map(String::as_str).collect();
    let entity_map: BTreeMap<&str, &GraphEntity> =
        entities.iter().map(|e| (e.id.as_str(), e)).collect();

    let mut nodes_sorted: Vec<&str> = reachable_set.iter().copied().collect();
    nodes_sorted.sort_unstable();

    let mut edges_sorted: Vec<(&str, &str, &str, String)> = relations
        .iter()
        .filter(|r| {
            reachable_set.contains(r.source_id.as_str())
                && reachable_set.contains(r.target_id.as_str())
        })
        .map(|r| {
            (
                r.source_id.as_str(),
                r.target_id.as_str(),
                r.relation.as_str(),
                format!("{:.6}", r.weight),
            )
        })
        .collect();
    edges_sorted.sort();

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"N:");
    for id in nodes_sorted {
        if let Some(entity) = entity_map.get(id) {
            hasher.update(entity.id.as_bytes());
            hasher.update(b"|");
            hasher.update(entity.label.as_bytes());
            hasher.update(b"|");
            hasher.update(entity.entity_type.as_bytes());
            hasher.update(b";");
        }
    }
    hasher.update(b"E:");
    for (src, dst, rel, weight) in edges_sorted {
        hasher.update(src.as_bytes());
        hasher.update(b"|");
        hasher.update(dst.as_bytes());
        hasher.update(b"|");
        hasher.update(rel.as_bytes());
        hasher.update(b"|");
        hasher.update(weight.as_bytes());
        hasher.update(b";");
    }
    hex::encode(hasher.finalize().as_bytes())
}

fn count_reachable_edges(reachable_ids: &[String], relations: &[GraphRelation]) -> usize {
    let reachable_set: BTreeSet<&str> = reachable_ids.iter().map(String::as_str).collect();
    relations
        .iter()
        .filter(|r| {
            reachable_set.contains(r.source_id.as_str())
                && reachable_set.contains(r.target_id.as_str())
        })
        .count()
}

pub struct GraphRagService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl GraphRagService {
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

    pub fn create_or_replay(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: GraphRagRequest,
    ) -> Result<(GraphRagResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "validate_graph_bounds".into(),
                "lightrag_multi_hop_bfs".into(),
                "blake3_subgraph_digest".into(),
                "wal_entity_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f28-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let effective_hops = if degraded { 1 } else { req.max_hops };
        let status = if degraded {
            "degraded_1hop_fallback".to_string()
        } else {
            "enriched".to_string()
        };

        let reachable_entity_ids = traverse_multi_hop_subgraph(
            &req.seed_entity_id,
            effective_hops,
            &req.entities,
            &req.relations,
        );
        let reachable_edge_count = count_reachable_edges(&reachable_entity_ids, &req.relations);
        let enrichment_score = compute_enrichment_score(
            &req.seed_entity_id,
            effective_hops,
            &req.entities,
            &req.relations,
        );
        let subgraph_digest_blake3 =
            compute_subgraph_digest_blake3(&reachable_entity_ids, &req.entities, &req.relations);

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "TRAVERSED", "lightrag_bounded_bfs_completed");
        chain.push("TRAVERSED", &status, "subgraph_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = GraphRagResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            seed_entity_id: req.seed_entity_id,
            max_hops: req.max_hops,
            effective_hops,
            entities: req.entities,
            relations: req.relations,
            reachable_entity_ids,
            reachable_edge_count,
            enrichment_score,
            subgraph_digest_blake3,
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
            action: if replayed {
                "replay".to_string()
            } else {
                "create".to_string()
            },
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: GraphRagResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<GraphRagResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("graph subgraph {id} not found")))?;
        let mut out: GraphRagResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<GraphRagResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: GraphRagResponse = serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                out.status = rec.status;
                out.audit_checksum = rec.audit_checksum;
                out.updated_at_ms = rec.updated_at_ms;
                Some(out)
            })
            .collect()
    }

    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        req: GraphRagUpdateRequest,
    ) -> Result<GraphRagResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(seed) = req.seed_entity_id {
            current.seed_entity_id = seed;
        }
        if let Some(max_hops) = req.max_hops {
            current.max_hops = max_hops;
        }
        if let Some(entities) = req.entities {
            current.entities = entities;
        }
        if let Some(relations) = req.relations {
            current.relations = relations;
        }
        validate_graph_inputs(
            &current.seed_entity_id,
            current.max_hops,
            &current.entities,
            &current.relations,
        )?;

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let effective_hops = if degraded { 1 } else { current.max_hops };
        current.effective_hops = effective_hops;
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_1hop_fallback".to_string()
        } else {
            "enriched".to_string()
        };
        current.reachable_entity_ids = traverse_multi_hop_subgraph(
            &current.seed_entity_id,
            effective_hops,
            &current.entities,
            &current.relations,
        );
        current.reachable_edge_count =
            count_reachable_edges(&current.reachable_entity_ids, &current.relations);
        current.enrichment_score = compute_enrichment_score(
            &current.seed_entity_id,
            effective_hops,
            &current.entities,
            &current.relations,
        );
        current.subgraph_digest_blake3 = compute_subgraph_digest_blake3(
            &current.reachable_entity_ids,
            &current.entities,
            &current.relations,
        );

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("ENRICHED", &current.status, "subgraph_updated");
        let audit_checksum = chain.head().to_string();
        current.audit_checksum = audit_checksum.clone();
        current.updated_at_ms = ts;
        current.latency_ms = start.elapsed().as_millis() as u64;

        let payload_json = serde_json::to_string(&current)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            current.status.clone(),
            payload_json,
            audit_checksum,
        )?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| id.to_string()),
            action: "update".to_string(),
            latency_ms: current.latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        current.version = updated.version;
        current.updated_at_ms = updated.updated_at_ms;
        Ok(current)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        let ts = now_ms();
        let rec = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: id.to_string(),
            action: "delete".to_string(),
            latency_ms: 0,
            degraded: self.resilience.is_tenant_degraded(tenant_id),
            timestamp_ms: ts,
        });
        Ok(rec)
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
        let item = self.get(tenant_id, id)?;
        Ok(vec![
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &item.id,
                tenant_id,
                &item.id,
                &item.audit_checksum,
                item.degraded_mode,
                serde_json::json!({
                    "stage": "traversed",
                    "seed_entity_id": item.seed_entity_id,
                    "effective_hops": item.effective_hops,
                    "reachable_count": item.reachable_entity_ids.len(),
                }),
            ),
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &item.id,
                tenant_id,
                &item.id,
                &item.audit_checksum,
                item.degraded_mode,
                serde_json::json!({
                    "stage": "enriched",
                    "enrichment_score": item.enrichment_score,
                    "subgraph_digest_blake3": item.subgraph_digest_blake3,
                    "reachable_edge_count": item.reachable_edge_count,
                }),
            ),
        ])
    }
}
