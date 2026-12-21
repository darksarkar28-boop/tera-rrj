//! Feature `R34-F36`: Active-Active Multi-Region Geo-Replication (`infra/multi-region`).

pub mod read_routing;

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagEdge, DagNode, DagSpec, FeatureStateRecord, KernelError,
    OtelEvent, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F36";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/multi-region";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/active-active-multi-region-geo-replication";
pub const EVENT_TYPE: &str = "com.signet.r34.active_active_multi_region_geo_replication.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_regional_shard_directory_f36";

pub const SLA_EDGE_TTFB_MS_LIMIT: u32 = 80;
pub const MAX_EDGE_TTFB_MS: u32 = 5_000;
pub const ROUTE_MODE_ACTIVE_ACTIVE: &str = "active_active_geo_dns";
pub const ROUTE_MODE_LOCAL_FALLBACK: &str = "single_region_local_fallback";

const ALLOWED_REGIONS: &[&str] = &[
    "us-east-1",
    "us-west-2",
    "eu-central-1",
    "eu-west-1",
    "ap-south-1",
    "ap-northeast-1",
    "me-central-1",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiRegionShardRequest {
    #[serde(default)]
    pub idempotency_key: String,
    pub home_region: String,
    pub replica_regions: Vec<String>,
    pub edge_ttfb_ms: u32,
    pub quorum_size: u8,
    #[serde(default)]
    pub workflow_edges: Vec<(String, String)>,
    #[serde(default)]
    pub degraded_fallback_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiRegionShardUpdateRequest {
    pub expected_version: u64,
    pub replica_regions: Option<Vec<String>>,
    pub edge_ttfb_ms: Option<u32>,
    pub quorum_size: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultiRegionShardRecord {
    pub id: String,
    pub tenant_id: String,
    pub home_region: String,
    pub replica_regions: Vec<String>,
    pub active_route_mode: String,
    pub edge_ttfb_ms: u32,
    pub sla_met: bool,
    pub quorum_size: u8,
    pub shard_digest_blake3: String,
    pub degraded: bool,
    pub version: u64,
    pub status: String,
    pub deleted: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Computes lowercase hexadecimal BLAKE3 digest for arbitrary bytes.
#[must_use]
pub fn canonical_blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

/// Validates a workflow edge list is acyclic using Kahn's bounded DAG compiler.
pub fn validate_dag_acyclic(edges: &[(String, String)]) -> Result<Vec<String>, KernelError> {
    if edges.is_empty() {
        return Ok(Vec::new());
    }
    let mut node_ids = BTreeSet::new();
    let mut dag_edges = Vec::with_capacity(edges.len());
    for (from, to) in edges {
        node_ids.insert(from.trim().to_string());
        node_ids.insert(to.trim().to_string());
        dag_edges.push(DagEdge {
            from: from.trim().to_string(),
            to: to.trim().to_string(),
        });
    }
    let nodes = node_ids
        .into_iter()
        .map(|id| DagNode {
            id,
            stage: "replication".to_string(),
        })
        .collect();
    let compiled = compile_bounded_dag(&DagSpec {
        nodes,
        edges: dag_edges,
    })?;
    Ok(compiled.execution_order)
}

fn validate_region(region: &str, label: &str) -> Result<(), KernelError> {
    let trimmed = region.trim();
    if trimmed.is_empty() {
        return Err(KernelError::Validation(format!(
            "{label} must not be empty"
        )));
    }
    if !ALLOWED_REGIONS.contains(&trimmed) {
        return Err(KernelError::Validation(format!(
            "{label} '{trimmed}' is not in the allowlisted regions"
        )));
    }
    Ok(())
}

fn validate_topology(
    home_region: &str,
    replica_regions: &[String],
    edge_ttfb_ms: u32,
    quorum_size: u8,
) -> Result<(), KernelError> {
    validate_region(home_region, "home_region")?;
    let home = home_region.trim();
    let mut seen = BTreeSet::new();
    for replica in replica_regions {
        validate_region(replica, "replica_region")?;
        let r = replica.trim();
        if r == home {
            return Err(KernelError::Validation(format!(
                "home_region '{home}' must not be duplicated in replica_regions"
            )));
        }
        if !seen.insert(r) {
            return Err(KernelError::Validation(format!(
                "duplicate replica_region '{r}'"
            )));
        }
    }
    let total_regions = 1 + replica_regions.len();
    if quorum_size == 0 || usize::from(quorum_size) > total_regions {
        return Err(KernelError::Validation(format!(
            "quorum_size must be within 1..={total_regions}"
        )));
    }
    if edge_ttfb_ms == 0 || edge_ttfb_ms > MAX_EDGE_TTFB_MS {
        return Err(KernelError::Validation(format!(
            "edge_ttfb_ms must be within 1..={MAX_EDGE_TTFB_MS}"
        )));
    }
    Ok(())
}

fn compute_shard_digest(
    tenant_id: &str,
    home_region: &str,
    replica_regions: &[String],
    active_route_mode: &str,
    edge_ttfb_ms: u32,
    quorum_size: u8,
) -> String {
    let replicas = replica_regions.join(",");
    let canonical = format!(
        "{FEATURE_ID}|{tenant_id}|{home_region}|{replicas}|{active_route_mode}|{edge_ttfb_ms}|{quorum_size}"
    );
    canonical_blake3_hex(canonical.as_bytes())
}

pub struct MultiRegionService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl MultiRegionService {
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
        actor_id: &str,
        req: MultiRegionShardRequest,
        now_ms: u64,
    ) -> Result<(MultiRegionShardRecord, bool), KernelError> {
        self.resilience.check_rate_limit(tenant_id, now_ms)?;
        if req.idempotency_key.trim().is_empty() {
            return Err(KernelError::Validation(
                "idempotency_key must not be empty".into(),
            ));
        }
        validate_topology(
            &req.home_region,
            &req.replica_regions,
            req.edge_ttfb_ms,
            req.quorum_size,
        )?;
        let _plan = validate_dag_acyclic(&req.workflow_edges)?;

        let request_fingerprint = canonical_blake3_hex(&serde_json::to_vec(&req)?);
        let id = format!("f36-{}", &request_fingerprint[..16]);

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, now_ms);
        let active_route_mode = if degraded {
            ROUTE_MODE_LOCAL_FALLBACK
        } else {
            ROUTE_MODE_ACTIVE_ACTIVE
        };
        let status = if degraded {
            "degraded_fallback"
        } else {
            "active"
        };
        let sla_met = req.edge_ttfb_ms < SLA_EDGE_TTFB_MS_LIMIT;
        let shard_digest_blake3 = compute_shard_digest(
            tenant_id,
            req.home_region.trim(),
            &req.replica_regions,
            active_route_mode,
            req.edge_ttfb_ms,
            req.quorum_size,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, &req.idempotency_key);
        chain.push("PROVISIONING", status, &format!("actor={actor_id}"));

        let record = MultiRegionShardRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            home_region: req.home_region.trim().to_string(),
            replica_regions: req.replica_regions,
            active_route_mode: active_route_mode.to_string(),
            edge_ttfb_ms: req.edge_ttfb_ms,
            sla_met,
            quorum_size: req.quorum_size,
            shard_digest_blake3,
            degraded,
            version: 1,
            status: status.to_string(),
            deleted: false,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };

        let payload_json = serde_json::to_string(&record)?;
        let (stored, replayed) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: req.idempotency_key,
            request_fingerprint,
            status: status.to_string(),
            payload_json,
            audit_checksum: chain.head().to_string(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        })?;

        if !replayed {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &stored.id, 1)?;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: stored.id.clone(),
            action: if replayed {
                "create_replay".to_string()
            } else {
                "create".to_string()
            },
            latency_ms: u64::from(record.edge_ttfb_ms),
            degraded,
            timestamp_ms: now_ms,
        });

        let mut out: MultiRegionShardRecord = serde_json::from_str(&stored.payload_json)?;
        out.version = stored.version;
        out.status = stored.status;
        out.deleted = stored.deleted_at_ms.is_some();
        out.updated_at_ms = stored.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<MultiRegionShardRecord, KernelError> {
        let stored = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("shard '{id}' not found")))?;
        let mut out: MultiRegionShardRecord = serde_json::from_str(&stored.payload_json)?;
        out.version = stored.version;
        out.status = stored.status;
        out.deleted = stored.deleted_at_ms.is_some();
        out.updated_at_ms = stored.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<MultiRegionShardRecord> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|stored| {
                let mut out: MultiRegionShardRecord =
                    serde_json::from_str(&stored.payload_json).ok()?;
                out.version = stored.version;
                out.status = stored.status;
                out.deleted = stored.deleted_at_ms.is_some();
                out.updated_at_ms = stored.updated_at_ms;
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        actor_id: &str,
        req: MultiRegionShardUpdateRequest,
        now_ms: u64,
    ) -> Result<MultiRegionShardRecord, KernelError> {
        self.resilience.check_rate_limit(tenant_id, now_ms)?;
        let mut current = self.get(tenant_id, id)?;

        if let Some(replicas) = req.replica_regions {
            current.replica_regions = replicas;
        }
        if let Some(ttfb) = req.edge_ttfb_ms {
            current.edge_ttfb_ms = ttfb;
        }
        if let Some(quorum) = req.quorum_size {
            current.quorum_size = quorum;
        }
        validate_topology(
            &current.home_region,
            &current.replica_regions,
            current.edge_ttfb_ms,
            current.quorum_size,
        )?;

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, now_ms);
        current.degraded = degraded;
        current.active_route_mode = if degraded {
            ROUTE_MODE_LOCAL_FALLBACK.to_string()
        } else {
            ROUTE_MODE_ACTIVE_ACTIVE.to_string()
        };
        current.status = if degraded {
            "degraded_fallback".to_string()
        } else {
            "active".to_string()
        };
        current.sla_met = current.edge_ttfb_ms < SLA_EDGE_TTFB_MS_LIMIT;
        current.shard_digest_blake3 = compute_shard_digest(
            tenant_id,
            &current.home_region,
            &current.replica_regions,
            &current.active_route_mode,
            current.edge_ttfb_ms,
            current.quorum_size,
        );
        current.updated_at_ms = now_ms;

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("ACTIVE", &current.status, &format!("actor={actor_id}"));

        let payload_json = serde_json::to_string(&current)?;
        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            current.status.clone(),
            payload_json,
            chain.head().to_string(),
        )?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: id.to_string(),
            action: "update".to_string(),
            latency_ms: u64::from(current.edge_ttfb_ms),
            degraded,
            timestamp_ms: now_ms,
        });

        current.version = updated.version;
        current.updated_at_ms = updated.updated_at_ms;
        Ok(current)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        id: &str,
        actor_id: &str,
        now_ms: u64,
    ) -> Result<MultiRegionShardRecord, KernelError> {
        let deleted_state = self.repo.soft_delete(tenant_id, id)?;
        let mut out: MultiRegionShardRecord = serde_json::from_str(&deleted_state.payload_json)?;
        out.version = deleted_state.version;
        out.status = deleted_state.status;
        out.deleted = true;
        out.updated_at_ms = deleted_state.updated_at_ms;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("{id}:{actor_id}"),
            action: "delete".to_string(),
            latency_ms: 0,
            degraded: self.resilience.is_tenant_degraded(tenant_id),
            timestamp_ms: now_ms,
        });

        Ok(out)
    }

    #[must_use]
    pub fn emit_event(
        &self,
        record: &MultiRegionShardRecord,
        action: &str,
        correlation_id: &str,
    ) -> CloudEventEnvelope {
        CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &record.id,
            &record.tenant_id,
            correlation_id,
            &record.shard_digest_blake3,
            record.degraded,
            serde_json::json!({
                "action": action,
                "home_region": record.home_region,
                "replica_regions": record.replica_regions,
                "active_route_mode": record.active_route_mode,
                "edge_ttfb_ms": record.edge_ttfb_ms,
                "sla_met": record.sla_met,
                "quorum_size": record.quorum_size,
                "version": record.version,
                "deleted": record.deleted,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn setup(
        rate_capacity: f64,
    ) -> (
        TempDir,
        MultiRegionService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = TempDir::new().unwrap();
        let repo = Arc::new(
            WalEntityRepository::open(dir.path().join(format!("{ENTITY_TABLE}.wal"))).unwrap(),
        );
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(128));
        let svc = MultiRegionService::new(repo, ledger.clone(), resilience.clone(), otel.clone());
        (dir, svc, ledger, resilience, otel)
    }

    fn sample_req(idem: &str) -> MultiRegionShardRequest {
        MultiRegionShardRequest {
            idempotency_key: idem.to_string(),
            home_region: "us-east-1".to_string(),
            replica_regions: vec!["eu-central-1".to_string(), "ap-south-1".to_string()],
            edge_ttfb_ms: 48,
            quorum_size: 2,
            workflow_edges: vec![
                ("ingest".to_string(), "replicate".to_string()),
                ("replicate".to_string(), "ack".to_string()),
            ],
            degraded_fallback_enabled: true,
        }
    }

    #[test]
    fn create_valid_shard_sets_sla_and_blake3_digest() {
        let (_dir, svc, ledger, _res, _otel) = setup(10.0);
        let (rec, replayed) = svc
            .create("tenant-a", "actor-1", sample_req("idem-1"), 1_000)
            .unwrap();
        assert!(!replayed);
        assert!(rec.sla_met);
        assert_eq!(rec.active_route_mode, ROUTE_MODE_ACTIVE_ACTIVE);
        assert_eq!(rec.shard_digest_blake3.len(), 64);
        assert_eq!(rec.version, 1);
        assert!(!rec.deleted);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let mut slow = sample_req("idem-slow");
        slow.edge_ttfb_ms = 80;
        let (slow_rec, _) = svc.create("tenant-a", "actor-1", slow, 1_001).unwrap();
        assert!(!slow_rec.sla_met);
    }

    #[test]
    fn idempotency_replay_and_conflict_on_mismatch() {
        let (_dir, svc, ledger, _res, _otel) = setup(10.0);
        let (first, r1) = svc
            .create("tenant-a", "actor-1", sample_req("idem-dup"), 1_000)
            .unwrap();
        assert!(!r1);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let (second, r2) = svc
            .create("tenant-a", "actor-1", sample_req("idem-dup"), 1_005)
            .unwrap();
        assert!(r2);
        assert_eq!(second.id, first.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let mut altered = sample_req("idem-dup");
        altered.quorum_size = 3;
        let err = svc
            .create("tenant-a", "actor-1", altered, 1_010)
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn optimistic_locking_rejects_stale_version_with_409() {
        let (_dir, svc, _ledger, _res, _otel) = setup(10.0);
        let (created, _) = svc
            .create("tenant-a", "actor-1", sample_req("idem-opt"), 1_000)
            .unwrap();

        let err = svc
            .update(
                "tenant-a",
                &created.id,
                "actor-2",
                MultiRegionShardUpdateRequest {
                    expected_version: 99,
                    replica_regions: None,
                    edge_ttfb_ms: Some(35),
                    quorum_size: None,
                },
                1_010,
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 409);
        assert!(matches!(err, KernelError::VersionConflict { .. }));

        let updated = svc
            .update(
                "tenant-a",
                &created.id,
                "actor-2",
                MultiRegionShardUpdateRequest {
                    expected_version: 1,
                    replica_regions: Some(vec!["eu-west-1".into(), "ap-northeast-1".into()]),
                    edge_ttfb_ms: Some(62),
                    quorum_size: Some(2),
                },
                1_020,
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.edge_ttfb_ms, 62);
        assert!(updated.sla_met);
        assert_ne!(updated.shard_digest_blake3, created.shard_digest_blake3);
    }

    #[test]
    fn cross_tenant_isolation_hides_records() {
        let (_dir, svc, _ledger, _res, _otel) = setup(10.0);
        let (created, _) = svc
            .create("tenant-a", "actor-1", sample_req("idem-iso"), 1_000)
            .unwrap();

        assert!(svc.get("tenant-b", &created.id).is_err());
        assert!(svc.list("tenant-b").is_empty());
        assert_eq!(svc.list("tenant-a").len(), 1);
    }

    #[test]
    fn rejects_invalid_region_duplicate_quorum_and_ttfb() {
        let (_dir, svc, _ledger, _res, _otel) = setup(20.0);

        let mut bad_home = sample_req("idem-r1");
        bad_home.home_region = "mars-north-1".into();
        assert!(matches!(
            svc.create("tenant-a", "a", bad_home, 1_000).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut dup_home = sample_req("idem-r2");
        dup_home.replica_regions = vec!["us-east-1".into()];
        assert!(matches!(
            svc.create("tenant-a", "a", dup_home, 1_000).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut bad_quorum = sample_req("idem-r3");
        bad_quorum.quorum_size = 4;
        assert!(matches!(
            svc.create("tenant-a", "a", bad_quorum, 1_000).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut zero_quorum = sample_req("idem-r4");
        zero_quorum.quorum_size = 0;
        assert!(matches!(
            svc.create("tenant-a", "a", zero_quorum, 1_000).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut bad_ttfb = sample_req("idem-r5");
        bad_ttfb.edge_ttfb_ms = 5_001;
        assert!(matches!(
            svc.create("tenant-a", "a", bad_ttfb, 1_000).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut zero_ttfb = sample_req("idem-r6");
        zero_ttfb.edge_ttfb_ms = 0;
        assert!(matches!(
            svc.create("tenant-a", "a", zero_ttfb, 1_000).unwrap_err(),
            KernelError::Validation(_)
        ));
    }

    #[test]
    fn rejects_cyclic_workflow_dag() {
        let (_dir, svc, _ledger, _res, _otel) = setup(10.0);
        let mut cyc = sample_req("idem-cyc");
        cyc.workflow_edges = vec![
            ("a".to_string(), "b".to_string()),
            ("b".to_string(), "a".to_string()),
        ];
        assert!(matches!(
            svc.create("tenant-a", "a", cyc, 1_000).unwrap_err(),
            KernelError::Validation(_)
        ));
    }

    #[test]
    fn per_tenant_degraded_mode_switches_route_mode() {
        let (_dir, svc, _ledger, res, _otel) = setup(10.0);
        res.set_tenant_degraded("tenant-deg", true);

        let (deg_rec, _) = svc
            .create("tenant-deg", "a", sample_req("idem-deg"), 1_000)
            .unwrap();
        assert!(deg_rec.degraded);
        assert_eq!(deg_rec.active_route_mode, ROUTE_MODE_LOCAL_FALLBACK);

        let (ok_rec, _) = svc
            .create("tenant-ok", "a", sample_req("idem-ok"), 1_000)
            .unwrap();
        assert!(!ok_rec.degraded);
        assert_eq!(ok_rec.active_route_mode, ROUTE_MODE_ACTIVE_ACTIVE);
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_preserves_ledger() {
        let (_dir, svc, ledger, _res, _otel) = setup(10.0);
        let (created, _) = svc
            .create("tenant-a", "actor-1", sample_req("idem-del"), 1_000)
            .unwrap();
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let deleted = svc
            .delete("tenant-a", &created.id, "actor-1", 1_050)
            .unwrap();
        assert!(deleted.deleted);
        assert_eq!(deleted.status, "deleted");
        assert!(svc.get("tenant-a", &created.id).is_err());
        assert!(svc.list("tenant-a").is_empty());
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let res_err = svc
            .create("tenant-a", "actor-1", sample_req("idem-del"), 1_100)
            .unwrap_err();
        assert!(res_err.status_code() == 404 || res_err.status_code() == 409);
    }

    #[test]
    fn cloud_event_envelope_and_rate_limit_429() {
        let (_dir, svc, _ledger, _res, otel) = setup(1.0);
        let (created, _) = svc
            .create("tenant-a", "actor-1", sample_req("idem-evt"), 1_000)
            .unwrap();
        let env = svc.emit_event(&created, "create", "corr-36");
        assert_eq!(env.specversion, "1.0");
        assert_eq!(env.event_type, EVENT_TYPE);
        assert_eq!(env.source, ROUTE_SHORT);
        assert_eq!(env.tenant_id, "tenant-a");
        assert_eq!(env.audit_checksum, created.shard_digest_blake3);
        assert!(!otel.is_empty());

        let err = svc
            .create("tenant-a", "actor-1", sample_req("idem-rl"), 1_000)
            .unwrap_err();
        assert_eq!(err.status_code(), 429);
        assert!(matches!(err, KernelError::RateLimited(_)));
    }
}
