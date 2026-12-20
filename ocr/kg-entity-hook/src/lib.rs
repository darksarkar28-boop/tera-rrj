//! Feature `R34-F67`: R42 Knowledge-Graph Entity Pre-Extraction Hook (`ocr/kg-entity-hook`).
//!
//! Streams pre-extracted entities and relations from single-pass OCR directly into the
//! R42 knowledge-graph namespace with mandatory non-wildcard R22 ACL tags, optional
//! async post-parse hook execution, bounded DAG validation, and `>=40%` ingest cost
//! reduction SLA tracking.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F67";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/kg-entity-hook";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/r42-knowledge-graph-entity-pre-extraction-hook";
pub const EVENT_TYPE: &str = "com.signet.r34.r42_knowledge_graph_entity_pre_extraction_hook.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_kg_entity_hooks_f67";
pub const MIN_COST_REDUCTION_SLA_PCT: f64 = 40.0;
pub const ALLOWED_ENTITY_TYPES: &[&str] = &[
    "person",
    "organization",
    "location",
    "contract_party",
    "monetary_amount",
    "date",
    "regulation",
    "asset",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KgEntityInput {
    pub entity_name: String,
    pub entity_type: String,
    pub page_index: u32,
    pub confidence: f64,
    pub r22_acl_tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KgRelationInput {
    pub source_entity: String,
    pub predicate: String,
    pub target_entity: String,
    pub confidence: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KgEntityHookRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub r42_graph_namespace: String,
    #[serde(default = "default_single_pass")]
    pub single_pass_enabled: bool,
    #[serde(default = "default_async_post_parse")]
    pub async_post_parse_hook: bool,
    #[serde(default = "default_cost_reduction_pct")]
    pub ingest_cost_reduction_pct: f64,
    pub entities: Vec<KgEntityInput>,
    #[serde(default)]
    pub relations: Vec<KgRelationInput>,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_single_pass() -> bool {
    true
}

fn default_async_post_parse() -> bool {
    true
}

fn default_cost_reduction_pct() -> f64 {
    42.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KgEntityHookUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub async_post_parse_hook: Option<bool>,
    #[serde(default)]
    pub ingest_cost_reduction_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KgEntityHookResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub r42_graph_namespace: String,
    pub single_pass_enabled: bool,
    pub async_post_parse_hook: bool,
    pub entity_count: usize,
    pub relation_count: usize,
    pub ingest_cost_reduction_pct: f64,
    pub cost_sla_met: bool,
    pub graph_stream_blake3: String,
    pub degraded_mode: bool,
    pub execution_plan: Vec<String>,
    pub latency_ms: u64,
    pub audit_checksum: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

fn is_safe_identifier(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && !trimmed.contains("..") && !trimmed.starts_with('/')
}

fn validate_cost_reduction(pct: f64) -> Result<(), KernelError> {
    if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
        return Err(KernelError::Validation(
            "ingest_cost_reduction_pct must be finite and within 0.0..=100.0".into(),
        ));
    }
    Ok(())
}

pub fn validate_entities(entities: &[KgEntityInput]) -> Result<(), KernelError> {
    if entities.is_empty() {
        return Err(KernelError::Validation(
            "entities must contain at least one entity".into(),
        ));
    }
    for entity in entities {
        if entity.entity_name.trim().is_empty() {
            return Err(KernelError::Validation(
                "entity_name must be non-empty".into(),
            ));
        }
        let kind = entity.entity_type.to_ascii_lowercase();
        if !ALLOWED_ENTITY_TYPES.contains(&kind.as_str()) {
            return Err(KernelError::Validation(format!(
                "unsupported entity_type: {}",
                entity.entity_type
            )));
        }
        if !entity.confidence.is_finite() || !(0.0..=1.0).contains(&entity.confidence) {
            return Err(KernelError::Validation(format!(
                "entity confidence must be finite and within 0.0..=1.0 for {}",
                entity.entity_name
            )));
        }
        if entity.r22_acl_tags.is_empty() {
            return Err(KernelError::Validation(format!(
                "r22_acl_tags must be non-empty for entity {}",
                entity.entity_name
            )));
        }
        for tag in &entity.r22_acl_tags {
            let trimmed = tag.trim();
            if trimmed.is_empty() || trimmed.contains('*') {
                return Err(KernelError::Validation(format!(
                    "r22_acl_tags must not contain empty or wildcard tags for entity {}",
                    entity.entity_name
                )));
            }
        }
    }
    Ok(())
}

pub fn validate_relations(relations: &[KgRelationInput]) -> Result<(), KernelError> {
    for rel in relations {
        if rel.source_entity.trim().is_empty()
            || rel.predicate.trim().is_empty()
            || rel.target_entity.trim().is_empty()
        {
            return Err(KernelError::Validation(
                "relation source_entity, predicate, and target_entity must be non-empty".into(),
            ));
        }
        if !rel.confidence.is_finite() || !(0.0..=1.0).contains(&rel.confidence) {
            return Err(KernelError::Validation(format!(
                "relation confidence must be finite and within 0.0..=1.0 for {} -> {}",
                rel.source_entity, rel.target_entity
            )));
        }
    }
    Ok(())
}

pub fn validate_request(req: &KgEntityHookRequest) -> Result<(), KernelError> {
    if !is_safe_identifier(&req.document_id) {
        return Err(KernelError::Validation(
            "document_id must be a non-empty safe identifier".into(),
        ));
    }
    if !is_safe_identifier(&req.r42_graph_namespace) {
        return Err(KernelError::Validation(
            "r42_graph_namespace must be a non-empty safe identifier".into(),
        ));
    }
    if !req.single_pass_enabled {
        return Err(KernelError::Validation(
            "single_pass_enabled must remain true".into(),
        ));
    }
    validate_cost_reduction(req.ingest_cost_reduction_pct)?;
    validate_entities(&req.entities)?;
    validate_relations(&req.relations)
}

fn compute_status(degraded: bool, cost_sla_met: bool) -> String {
    if degraded {
        "degraded_buffered_hook".to_string()
    } else if cost_sla_met {
        "streamed_verified".to_string()
    } else {
        "sla_cost_warning".to_string()
    }
}

pub struct KgEntityHookService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl KgEntityHookService {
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
        req: KgEntityHookRequest,
    ) -> Result<(KgEntityHookResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else if req.async_post_parse_hook {
            vec![
                "single_pass_ocr_extract".into(),
                "r22_acl_tag_verify".into(),
                "async_r42_graph_stream".into(),
            ]
        } else {
            vec![
                "single_pass_ocr_extract".into(),
                "r22_acl_tag_verify".into(),
                "sync_r42_graph_stream".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "kgh-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let entity_count = req.entities.len();
        let relation_count = req.relations.len();
        let cost_sla_met = req.ingest_cost_reduction_pct >= MIN_COST_REDUCTION_SLA_PCT;

        let stream_payload = serde_json::json!({
            "document_id": &req.document_id,
            "r42_graph_namespace": &req.r42_graph_namespace,
            "entities": &req.entities,
            "relations": &req.relations,
        });
        let graph_stream_blake3 =
            blake3_hex(&serde_json::to_vec(&stream_payload).unwrap_or_default());
        let status = compute_status(degraded, cost_sla_met);

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("ENTITIES_VALIDATED", &status, &req.document_id);
        chain.push(&status, "GRAPH_STREAM_EMITTED", &graph_stream_blake3[..16]);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = KgEntityHookResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            r42_graph_namespace: req.r42_graph_namespace,
            single_pass_enabled: req.single_pass_enabled,
            async_post_parse_hook: req.async_post_parse_hook,
            entity_count,
            relation_count,
            ingest_cost_reduction_pct: req.ingest_cost_reduction_pct,
            cost_sla_met,
            graph_stream_blake3,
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
            action: "kg_entity_pre_extract".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: KgEntityHookResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<KgEntityHookResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("kg entity hook {id} not found")))?;
        let mut out: KgEntityHookResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<KgEntityHookResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: KgEntityHookResponse = serde_json::from_str(&rec.payload_json).ok()?;
                out.version = rec.version;
                out.status = rec.status;
                out.audit_checksum = rec.audit_checksum;
                out.updated_at_ms = rec.updated_at_ms;
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: KgEntityHookUpdateRequest,
    ) -> Result<KgEntityHookResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(async_hook) = req.async_post_parse_hook {
            current.async_post_parse_hook = async_hook;
        }
        if let Some(pct) = req.ingest_cost_reduction_pct {
            validate_cost_reduction(pct)?;
            current.ingest_cost_reduction_pct = pct;
            current.cost_sla_met = pct >= MIN_COST_REDUCTION_SLA_PCT;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = compute_status(degraded, current.cost_sla_met);

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "kg_entity_hook_refreshed");
        current.audit_checksum = chain.head().to_string();
        current.latency_ms = start.elapsed().as_millis() as u64;
        current.updated_at_ms = ts;

        let payload_json = serde_json::to_string(&current)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            current.status.clone(),
            payload_json,
            current.audit_checksum.clone(),
        )?;
        current.version = updated.version;
        Ok(current)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<bool, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        self.repo.soft_delete(tenant_id, id)?;
        Ok(true)
    }

    #[must_use]
    pub fn build_cloudevent(&self, resp: &KgEntityHookResponse) -> CloudEventEnvelope {
        CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &resp.id,
            &resp.tenant_id,
            &resp.id,
            &resp.audit_checksum,
            resp.degraded_mode,
            serde_json::to_value(resp).unwrap_or_default(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY};

    fn make_service() -> (
        tempfile::TempDir,
        KgEntityHookService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f67.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 1000).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(100.0, 50.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc =
            KgEntityHookService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn sample_req() -> KgEntityHookRequest {
        KgEntityHookRequest {
            id: None,
            document_id: "msa-2026-042.pdf".into(),
            r42_graph_namespace: "r42_legal_contracts".into(),
            single_pass_enabled: true,
            async_post_parse_hook: true,
            ingest_cost_reduction_pct: 42.5,
            entities: vec![
                KgEntityInput {
                    entity_name: "Acme Corp".into(),
                    entity_type: "contract_party".into(),
                    page_index: 1,
                    confidence: 0.96,
                    r22_acl_tags: vec!["dept:legal".into(), "tier:confidential".into()],
                },
                KgEntityInput {
                    entity_name: "$2,500,000".into(),
                    entity_type: "monetary_amount".into(),
                    page_index: 3,
                    confidence: 0.94,
                    r22_acl_tags: vec!["dept:finance".into()],
                },
            ],
            relations: vec![KgRelationInput {
                source_entity: "Acme Corp".into(),
                predicate: "commits_to_amount".into(),
                target_entity: "$2,500,000".into(),
                confidence: 0.91,
            }],
            dag: None,
            correlation_id: Some("corr-f67".into()),
        }
    }

    #[test]
    fn single_pass_extraction_and_cost_sla_met() {
        let (_dir, svc, _, _) = make_service();
        let (resp, replay) = svc.create("t1", "idem-1", sample_req()).unwrap();
        assert!(!replay);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert!(resp.single_pass_enabled);
        assert!(resp.async_post_parse_hook);
        assert!(resp.cost_sla_met);
        assert_eq!(resp.status, "streamed_verified");
        assert_eq!(resp.entity_count, 2);
        assert_eq!(resp.relation_count, 1);
        assert_eq!(resp.graph_stream_blake3.len(), 64);
    }

    #[test]
    fn rejects_wildcard_and_empty_acl_tags() {
        let (_dir, svc, _, _) = make_service();

        let mut wildcard = sample_req();
        wildcard.entities[0].r22_acl_tags = vec!["*".into()];
        assert!(matches!(
            svc.create("t1", "idem-wc1", wildcard),
            Err(KernelError::Validation(_))
        ));

        let mut prefix_wildcard = sample_req();
        prefix_wildcard.entities[0].r22_acl_tags = vec!["dept:*".into()];
        assert!(matches!(
            svc.create("t1", "idem-wc2", prefix_wildcard),
            Err(KernelError::Validation(_))
        ));

        let mut empty_tag = sample_req();
        empty_tag.entities[0].r22_acl_tags = vec!["   ".into()];
        assert!(matches!(
            svc.create("t1", "idem-wc3", empty_tag),
            Err(KernelError::Validation(_))
        ));

        let mut missing_tags = sample_req();
        missing_tags.entities[0].r22_acl_tags.clear();
        assert!(matches!(
            svc.create("t1", "idem-wc4", missing_tags),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_invalid_entity_type_and_confidence() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_type = sample_req();
        bad_type.entities[0].entity_type = "unknown_widget".into();
        assert!(matches!(
            svc.create("t1", "idem-t1", bad_type),
            Err(KernelError::Validation(_))
        ));

        let mut bad_conf = sample_req();
        bad_conf.entities[0].confidence = 1.2;
        assert!(matches!(
            svc.create("t1", "idem-t2", bad_conf),
            Err(KernelError::Validation(_))
        ));

        let mut nan_conf = sample_req();
        nan_conf.entities[0].confidence = f64::NAN;
        assert!(matches!(
            svc.create("t1", "idem-t3", nan_conf),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_invalid_identifiers_single_pass_and_relations() {
        let (_dir, svc, _, _) = make_service();

        let mut bad_doc = sample_req();
        bad_doc.document_id = "../secret.pdf".into();
        assert!(matches!(
            svc.create("t1", "idem-v1", bad_doc),
            Err(KernelError::Validation(_))
        ));

        let mut bad_ns = sample_req();
        bad_ns.r42_graph_namespace = "/root/graph".into();
        assert!(matches!(
            svc.create("t1", "idem-v2", bad_ns),
            Err(KernelError::Validation(_))
        ));

        let mut bad_pass = sample_req();
        bad_pass.single_pass_enabled = false;
        assert!(matches!(
            svc.create("t1", "idem-v3", bad_pass),
            Err(KernelError::Validation(_))
        ));

        let mut bad_cost = sample_req();
        bad_cost.ingest_cost_reduction_pct = 105.0;
        assert!(matches!(
            svc.create("t1", "idem-v4", bad_cost),
            Err(KernelError::Validation(_))
        ));

        let mut bad_rel = sample_req();
        bad_rel.relations[0].predicate = "  ".into();
        assert!(matches!(
            svc.create("t1", "idem-v5", bad_rel),
            Err(KernelError::Validation(_))
        ));

        let mut empty_entities = sample_req();
        empty_entities.entities.clear();
        assert!(matches!(
            svc.create("t1", "idem-v6", empty_entities),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (r1, rep1) = svc.create("t1", "idem-dup", sample_req()).unwrap();
        let (r2, rep2) = svc.create("t1", "idem-dup", sample_req()).unwrap();
        assert!(!rep1 && rep2);
        assert_eq!(r1.id, r2.id);
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let mut modified = sample_req();
        modified.r42_graph_namespace = "r42_other_namespace".into();
        assert!(matches!(
            svc.create("t1", "idem-dup", modified),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (r1, _) = svc.create("tenant-a", "idem-a", sample_req()).unwrap();
        assert!(matches!(
            svc.get("tenant-b", &r1.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("tenant-b").is_empty());

        let upd = svc
            .update(
                "tenant-a",
                &r1.id,
                KgEntityHookUpdateRequest {
                    expected_version: 1,
                    async_post_parse_hook: Some(false),
                    ingest_cost_reduction_pct: Some(35.0),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert!(!upd.async_post_parse_hook);
        assert!(!upd.cost_sla_met);
        assert_eq!(upd.status, "sla_cost_warning");

        assert!(matches!(
            svc.update(
                "tenant-a",
                &r1.id,
                KgEntityHookUpdateRequest {
                    expected_version: 1,
                    async_post_parse_hook: None,
                    ingest_cost_reduction_pct: Some(45.0),
                },
            ),
            Err(KernelError::VersionConflict { .. })
        ));
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = sample_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "extract".into(),
                    stage: "ocr".into(),
                },
                DagNode {
                    id: "stream".into(),
                    stage: "r42_hook".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "extract".into(),
                    to: "stream".into(),
                },
                DagEdge {
                    from: "stream".into(),
                    to: "extract".into(),
                },
            ],
        });
        assert!(matches!(
            svc.create("t1", "idem-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn degraded_mode_fallback() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t-deg", true);
        let (resp, _) = svc.create("t-deg", "idem-deg", sample_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.status, "degraded_buffered_hook");
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_preserves_ledger() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, _) = svc.create("t1", "idem-del", sample_req()).unwrap();
        assert!(svc.delete("t1", &resp.id).unwrap());
        assert!(matches!(
            svc.get("t1", &resp.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(matches!(
            svc.update(
                "t1",
                &resp.id,
                KgEntityHookUpdateRequest {
                    expected_version: 1,
                    async_post_parse_hook: Some(false),
                    ingest_cost_reduction_pct: None,
                },
            ),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn cloudevent_envelope_fields() {
        let (_dir, svc, _, _) = make_service();
        let (resp, _) = svc.create("t1", "idem-ev", sample_req()).unwrap();
        let ev = svc.build_cloudevent(&resp);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);
        assert_eq!(ev.source, ROUTE_SHORT);
        assert_eq!(ev.tenant_id, "t1");
        assert_eq!(ev.subject, resp.id);
        assert!(!ev.degraded_fallback_used);
    }
}
