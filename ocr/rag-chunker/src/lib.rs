//! Feature `R34-F46`: Structure-Aware RAG Chunker & R24 Direct Push (`ocr/rag-chunker`).
//!
//! The ast module performs actual local chunking. The legacy WAL service only
//! records requested chunking configuration: it does not dispatch to R24 or
//! independently measure retrieval quality.

pub mod ast;
pub mod retrieval_eval;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagSpec, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F46";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/rag-chunker";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/structure-aware-rag-chunker-r24-direct-push";
pub const EVENT_TYPE: &str = "com.signet.r34.structure_aware_rag_chunker_r24_direct_push.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_rag_chunk_batches_f46";
pub const MIN_CHUNK_TOKENS: u32 = 64;
pub const MAX_CHUNK_TOKENS: u32 = 8192;
pub const MAX_HEADING_DEPTH: u8 = 6;
pub const RECALL_AT_5_LIFT_SLA_PCT: f64 = 24.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RagChunkerRequest {
    #[serde(default)]
    pub id: Option<String>,
    pub document_id: String,
    pub r24_target_index: String,
    pub max_chunk_tokens: u32,
    pub heading_depth: u8,
    pub acl_tags: Vec<String>,
    #[serde(default = "default_true")]
    pub repeat_table_headers: bool,
    pub recall_at_5_lift_pct: f64,
    #[serde(default)]
    pub dag: Option<DagSpec>,
    #[serde(default)]
    pub correlation_id: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RagChunkerUpdateRequest {
    pub expected_version: u64,
    #[serde(default)]
    pub max_chunk_tokens: Option<u32>,
    #[serde(default)]
    pub recall_at_5_lift_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RagChunkerResponse {
    pub id: String,
    pub tenant_id: String,
    pub feature_id: String,
    pub version: u64,
    pub status: String,
    pub document_id: String,
    pub r24_target_index: String,
    pub max_chunk_tokens: u32,
    pub heading_depth: u8,
    pub acl_tags: Vec<String>,
    pub repeat_table_headers: bool,
    pub recall_at_5_lift_pct: f64,
    pub sla_met: bool,
    pub delivery_mode: String,
    pub chunk_manifest_blake3: String,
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

fn validate_chunk_tokens(tokens: u32) -> Result<(), KernelError> {
    if !(MIN_CHUNK_TOKENS..=MAX_CHUNK_TOKENS).contains(&tokens) {
        return Err(KernelError::Validation(format!(
            "max_chunk_tokens must be within {MIN_CHUNK_TOKENS}..={MAX_CHUNK_TOKENS}"
        )));
    }
    Ok(())
}

fn validate_recall_lift(lift: f64) -> Result<(), KernelError> {
    if !lift.is_finite() || !(-100.0..=200.0).contains(&lift) {
        return Err(KernelError::Validation(
            "recall_at_5_lift_pct must be finite and within -100.0..=200.0".into(),
        ));
    }
    Ok(())
}

pub fn validate_request(req: &RagChunkerRequest) -> Result<(), KernelError> {
    if req.document_id.trim().is_empty() {
        return Err(KernelError::Validation("document_id is required".into()));
    }
    if req.r24_target_index.trim().is_empty() {
        return Err(KernelError::Validation(
            "r24_target_index is required".into(),
        ));
    }
    validate_chunk_tokens(req.max_chunk_tokens)?;
    if req.heading_depth == 0 || req.heading_depth > MAX_HEADING_DEPTH {
        return Err(KernelError::Validation(format!(
            "heading_depth must be within 1..={MAX_HEADING_DEPTH}"
        )));
    }
    if req.acl_tags.is_empty() {
        return Err(KernelError::Validation(
            "at least one acl_tag must be specified".into(),
        ));
    }
    for tag in &req.acl_tags {
        let trimmed = tag.trim();
        if trimmed.is_empty() || trimmed.contains('*') || trimmed.eq_ignore_ascii_case("public:all")
        {
            return Err(KernelError::Validation(format!(
                "invalid or overly permissive acl_tag: {tag}"
            )));
        }
    }
    validate_recall_lift(req.recall_at_5_lift_pct)?;
    Ok(())
}

pub struct RagChunkerService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl RagChunkerService {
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
        req: RagChunkerRequest,
    ) -> Result<(RagChunkerResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "ast_heading_table_segment".into(),
                "acl_tag_attach".into(),
                "r24_direct_push_dispatch".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                format!(
                    "f46-{}",
                    &blake3_hex(format!("{tenant_id}:{request_digest}").as_bytes())[..12]
                )
            });

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        // No AST or transport is mounted in this legacy metadata service.
        let delivery_mode = "not_dispatched".to_string();
        let status = if degraded {
            "metadata_only_degraded".to_string()
        } else {
            "metadata_only".to_string()
        };

        // Compatibility field: this is a configuration digest, not the real
        // content-bound manifest returned by ast::chunk_document.
        let chunk_manifest_blake3 = blake3_hex(&serde_json::to_vec(&(
            "f46-metadata-v1",
            tenant_id,
            &req.document_id,
            &req.r24_target_index,
            req.max_chunk_tokens,
            req.heading_depth,
            &req.acl_tags,
            req.repeat_table_headers,
            req.recall_at_5_lift_pct,
        ))?);

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("CONFIG_VALIDATED", &status, &delivery_mode);

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = RagChunkerResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            document_id: req.document_id,
            r24_target_index: req.r24_target_index,
            max_chunk_tokens: req.max_chunk_tokens,
            heading_depth: req.heading_depth,
            acl_tags: req.acl_tags,
            repeat_table_headers: req.repeat_table_headers,
            recall_at_5_lift_pct: req.recall_at_5_lift_pct,
            sla_met: false,
            delivery_mode,
            chunk_manifest_blake3,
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
            action: "create".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: RagChunkerResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<RagChunkerResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("rag chunk batch {id} not found")))?;
        let mut out: RagChunkerResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<RagChunkerResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: RagChunkerResponse = serde_json::from_str(&rec.payload_json).ok()?;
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
        req: RagChunkerUpdateRequest,
    ) -> Result<RagChunkerResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(tokens) = req.max_chunk_tokens {
            validate_chunk_tokens(tokens)?;
            current.max_chunk_tokens = tokens;
        }
        if let Some(lift) = req.recall_at_5_lift_pct {
            validate_recall_lift(lift)?;
            current.recall_at_5_lift_pct = lift;
            current.sla_met = false;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.sla_met = false;
        current.delivery_mode = "not_dispatched".to_string();
        current.status = if degraded {
            "metadata_only_degraded".to_string()
        } else {
            "metadata_only".to_string()
        };
        current.chunk_manifest_blake3 = blake3_hex(&serde_json::to_vec(&(
            "f46-metadata-v1",
            tenant_id,
            &current.document_id,
            &current.r24_target_index,
            current.max_chunk_tokens,
            current.heading_depth,
            &current.acl_tags,
            current.repeat_table_headers,
            current.recall_at_5_lift_pct,
        ))?);

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &current.audit_checksum);
        chain.push("UPDATED", &current.status, "metadata_config_updated");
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
    pub fn build_cloudevent(&self, resp: &RagChunkerResponse) -> CloudEventEnvelope {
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
        RagChunkerService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let repo = Arc::new(WalEntityRepository::open(dir.path().join("f46.wal")).unwrap());
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(20.0, 20.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let svc = RagChunkerService::new(repo, Arc::clone(&ledger), Arc::clone(&resilience), otel);
        (dir, svc, ledger, resilience)
    }

    fn valid_req() -> RagChunkerRequest {
        RagChunkerRequest {
            id: None,
            document_id: "doc-rag-01".into(),
            r24_target_index: "r24-legal-prod".into(),
            max_chunk_tokens: 512,
            heading_depth: 3,
            acl_tags: vec!["tenant:acme".into(), "dept:legal".into()],
            repeat_table_headers: true,
            recall_at_5_lift_pct: 28.5,
            dag: None,
            correlation_id: Some("corr-f46".into()),
        }
    }

    #[test]
    fn metadata_only_never_claims_recall_or_delivery() {
        let (_dir, svc, ledger, _) = make_service();
        let (resp, replayed) = svc.create("t1", "idem-1", valid_req()).unwrap();
        assert!(!replayed);
        assert_eq!(resp.feature_id, FEATURE_ID);
        assert!(!resp.sla_met);
        assert_eq!(resp.delivery_mode, "not_dispatched");
        assert_eq!(resp.status, "metadata_only");
        assert!(resp.repeat_table_headers);
        assert_eq!(resp.chunk_manifest_blake3.len(), 64);
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }

    #[test]
    fn marks_sla_unmet_below_24_percent_lift() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.recall_at_5_lift_pct = 23.9;
        let (resp, _) = svc.create("t1", "idem-sla-miss", req).unwrap();
        assert!(!resp.sla_met);
        assert_eq!(resp.delivery_mode, "not_dispatched");
        assert_eq!(resp.status, "metadata_only");
    }

    #[test]
    fn rejects_empty_document_id_and_target_index() {
        let (_dir, svc, _, _) = make_service();
        let mut empty_doc = valid_req();
        empty_doc.document_id = "   ".into();
        assert!(matches!(
            svc.create("t1", "i-doc", empty_doc),
            Err(KernelError::Validation(_))
        ));

        let mut empty_idx = valid_req();
        empty_idx.r24_target_index = "".into();
        assert!(matches!(
            svc.create("t1", "i-idx", empty_idx),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_invalid_chunk_tokens_and_heading_depth() {
        let (_dir, svc, _, _) = make_service();
        let mut low_tok = valid_req();
        low_tok.max_chunk_tokens = 63;
        assert!(matches!(
            svc.create("t1", "i-ltok", low_tok),
            Err(KernelError::Validation(_))
        ));

        let mut high_tok = valid_req();
        high_tok.max_chunk_tokens = 8193;
        assert!(matches!(
            svc.create("t1", "i-htok", high_tok),
            Err(KernelError::Validation(_))
        ));

        let mut zero_depth = valid_req();
        zero_depth.heading_depth = 0;
        assert!(matches!(
            svc.create("t1", "i-zdep", zero_depth),
            Err(KernelError::Validation(_))
        ));

        let mut high_depth = valid_req();
        high_depth.heading_depth = 7;
        assert!(matches!(
            svc.create("t1", "i-hdep", high_depth),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_empty_or_wildcard_acl_tags() {
        let (_dir, svc, _, _) = make_service();
        let mut empty_acl = valid_req();
        empty_acl.acl_tags = vec![];
        assert!(matches!(
            svc.create("t1", "i-eacl", empty_acl),
            Err(KernelError::Validation(_))
        ));

        let mut star_acl = valid_req();
        star_acl.acl_tags = vec!["tenant:acme".into(), "*".into()];
        assert!(matches!(
            svc.create("t1", "i-star", star_acl),
            Err(KernelError::Validation(_))
        ));

        let mut public_acl = valid_req();
        public_acl.acl_tags = vec!["public:all".into()];
        assert!(matches!(
            svc.create("t1", "i-pub", public_acl),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn rejects_non_finite_or_out_of_range_recall_lift() {
        let (_dir, svc, _, _) = make_service();
        for (i, lift) in [f64::NAN, f64::INFINITY, -100.1, 200.1]
            .into_iter()
            .enumerate()
        {
            let mut req = valid_req();
            req.recall_at_5_lift_pct = lift;
            assert!(matches!(
                svc.create("t1", &format!("i-lift-{i}"), req),
                Err(KernelError::Validation(_))
            ));
        }
    }

    #[test]
    fn idempotency_replay_and_conflict() {
        let (_dir, svc, ledger, _) = make_service();
        let (a, r1) = svc.create("t1", "idem-x", valid_req()).unwrap();
        let (b, r2) = svc.create("t1", "idem-x", valid_req()).unwrap();
        assert!(!r1);
        assert!(r2);
        assert_eq!(a.id, b.id);
        assert_eq!(ledger.tenant_total_units("t1"), 1);

        let mut mod_req = valid_req();
        mod_req.max_chunk_tokens = 1024;
        assert!(matches!(
            svc.create("t1", "idem-x", mod_req),
            Err(KernelError::IdempotencyConflict(_))
        ));
    }

    #[test]
    fn optimistic_lock_update_validation_and_cross_tenant_isolation() {
        let (_dir, svc, _, _) = make_service();
        let (created, _) = svc.create("t1", "i-lock", valid_req()).unwrap();
        assert!(matches!(
            svc.get("t2", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert!(svc.list("t2").is_empty());
        assert_eq!(svc.list("t1").len(), 1);

        let bad_upd = svc.update(
            "t1",
            &created.id,
            RagChunkerUpdateRequest {
                expected_version: 1,
                max_chunk_tokens: Some(32),
                recall_at_5_lift_pct: None,
            },
        );
        assert!(matches!(bad_upd, Err(KernelError::Validation(_))));

        let upd = svc
            .update(
                "t1",
                &created.id,
                RagChunkerUpdateRequest {
                    expected_version: 1,
                    max_chunk_tokens: Some(1024),
                    recall_at_5_lift_pct: Some(31.2),
                },
            )
            .unwrap();
        assert_eq!(upd.version, 2);
        assert_eq!(upd.max_chunk_tokens, 1024);
        assert!(!upd.sla_met);

        let stale = svc.update(
            "t1",
            &created.id,
            RagChunkerUpdateRequest {
                expected_version: 1,
                max_chunk_tokens: Some(512),
                recall_at_5_lift_pct: None,
            },
        );
        assert!(matches!(stale, Err(KernelError::VersionConflict { .. })));
    }

    #[test]
    fn degraded_mode_does_not_claim_local_spool() {
        let (_dir, svc, _, resilience) = make_service();
        resilience.set_tenant_degraded("t1", true);
        let (resp, _) = svc.create("t1", "i-deg", valid_req()).unwrap();
        assert!(resp.degraded_mode);
        assert_eq!(resp.delivery_mode, "not_dispatched");
        assert_eq!(resp.status, "metadata_only_degraded");
    }

    #[test]
    fn rejects_cyclic_dag() {
        let (_dir, svc, _, _) = make_service();
        let mut req = valid_req();
        req.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "a".into(),
                    stage: "segment".into(),
                },
                DagNode {
                    id: "b".into(),
                    stage: "push".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "a".into(),
                    to: "b".into(),
                },
                DagEdge {
                    from: "b".into(),
                    to: "a".into(),
                },
            ],
        });
        assert!(matches!(
            svc.create("t1", "i-cyc", req),
            Err(KernelError::Validation(_))
        ));
    }

    #[test]
    fn soft_delete_and_cloudevent() {
        let (_dir, svc, ledger, _) = make_service();
        let (created, _) = svc.create("t1", "i-del", valid_req()).unwrap();
        let ev = svc.build_cloudevent(&created);
        assert_eq!(ev.specversion, "1.0");
        assert_eq!(ev.event_type, EVENT_TYPE);

        assert!(svc.delete("t1", &created.id).unwrap());
        assert!(matches!(
            svc.get("t1", &created.id),
            Err(KernelError::NotFound(_))
        ));
        assert_eq!(ledger.tenant_total_units("t1"), 1);
    }
}
