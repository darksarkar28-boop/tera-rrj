//! WAL-backed adapter and unit/negative test suite for Feature `R34-F17`
//! (Postgres/Object-Store Partitioning & Backup).

use crate::postgres_object_store_partitioning_backup_schema::{
    ENTITY_TABLE, StoragePartitionError, StoragePartitionRequest, StoragePartitionResponse,
    StoragePartitionUpdateRequest,
};
use crate::postgres_object_store_partitioning_backup_service::StoragePartitionService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, OtelRingBuffer, TenantResilienceController,
    WalEntityRepository, WalUsageLedger,
};

/// Adapter exposing `StoragePartitionService` over a persistent WAL file in `data_dir`.
pub struct StoragePartitionAdapter {
    pub service: StoragePartitionService,
}

impl StoragePartitionAdapter {
    /// Opens `{ENTITY_TABLE}.wal` under `data_dir` and initializes the storage partition service.
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, StoragePartitionError> {
        let repo = Arc::new(WalEntityRepository::open(
            data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal")),
        )?);
        Ok(Self {
            service: StoragePartitionService::new(repo, ledger, resilience, otel),
        })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: StoragePartitionRequest,
    ) -> Result<(StoragePartitionResponse, bool), StoragePartitionError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<StoragePartitionResponse, StoragePartitionError> {
        self.service.get(tenant_id, id)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<StoragePartitionResponse> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: StoragePartitionUpdateRequest,
    ) -> Result<StoragePartitionResponse, StoragePartitionError> {
        self.service.update(tenant_id, id, req)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, StoragePartitionError> {
        self.service.soft_delete(tenant_id, id)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, StoragePartitionError> {
        self.service.delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, StoragePartitionError> {
        self.service.build_sse_events(tenant_id, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::postgres_object_store_partitioning_backup_schema::{
        EVENT_TYPE, blake3_tenant_shard,
    };
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, OTEL_RING_CAPACITY, verify_audit_chain};

    fn make_adapter(
        rate_cap: f64,
    ) -> (
        tempfile::TempDir,
        StoragePartitionAdapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = tempdir().unwrap();
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("usage.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(rate_cap, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter = StoragePartitionAdapter::open(
            dir.path(),
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            Arc::clone(&otel),
        )
        .unwrap();
        (dir, adapter, ledger, resilience, otel)
    }

    fn base_request(id: Option<&str>) -> StoragePartitionRequest {
        StoragePartitionRequest {
            id: id.map(str::to_string),
            table_name: "audit_events_v2".into(),
            partition_count: 64,
            time_range_days: 30,
            retention_days: 90,
            object_store_prefix: "s3://signet-backups/prod/audit".into(),
            pitr_enabled: true,
            p95_read_sla_ms: 45,
            dag: vec![],
            dag_edges: vec![],
            correlation_id: Some("corr-f17-01".into()),
        }
    }

    #[test]
    fn valid_tenant_hash_time_range_partition_and_deterministic_shard() {
        let (_dir, adapter, _ledger, _resilience, _otel) = make_adapter(50.0);
        let s1 = blake3_tenant_shard("tenant-alpha", 64);
        let s2 = blake3_tenant_shard("tenant-alpha", 64);
        assert_eq!(s1, s2);
        assert!(s1 < 64);

        let (created, replay) = adapter
            .create("tenant-alpha", "idem-part-1", base_request(Some("part-1")))
            .unwrap();
        assert!(!replay);
        assert_eq!(created.tenant_shard, s1);
        assert_eq!(
            created.partition_key,
            format!("audit_events_v2_p{s1:04}_r30d")
        );
        assert_eq!(created.backup_manifest_blake3.len(), 64);
        assert_eq!(created.status, "ACTIVE");
        assert_eq!(created.backup_status, "PITR_ACTIVE");
        assert_eq!(created.read_route, "primary_partition_pool");
        assert!(verify_audit_chain(&created.transitions));

        assert_eq!(adapter.list("tenant-alpha").len(), 1);
        assert!(adapter.list("tenant-beta").is_empty());
        assert_eq!(
            adapter
                .get("tenant-beta", "part-1")
                .unwrap_err()
                .status_code(),
            404
        );
    }

    #[test]
    fn rejects_path_traversal_invalid_partition_count_and_retention_with_400() {
        let (_dir, adapter, _, _, _) = make_adapter(50.0);

        let mut traversal = base_request(None);
        traversal.object_store_prefix = "s3://signet-backups/../../etc/passwd".into();
        assert_eq!(
            adapter
                .create("tenant-alpha", "bad-prefix", traversal)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_table = base_request(None);
        bad_table.table_name = "events; DROP TABLE users;--".into();
        assert_eq!(
            adapter
                .create("tenant-alpha", "bad-table", bad_table)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut zero_parts = base_request(None);
        zero_parts.partition_count = 0;
        assert_eq!(
            adapter
                .create("tenant-alpha", "bad-part-0", zero_parts)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut too_many_parts = base_request(None);
        too_many_parts.partition_count = 1025;
        assert_eq!(
            adapter
                .create("tenant-alpha", "bad-part-1025", too_many_parts)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut bad_retention = base_request(None);
        bad_retention.time_range_days = 60;
        bad_retention.retention_days = 30;
        assert_eq!(
            adapter
                .create("tenant-alpha", "bad-retention", bad_retention)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn rejects_cyclic_dag_with_400_and_compiles_acyclic_dag() {
        let (_dir, adapter, _, _, _) = make_adapter(50.0);

        let mut cyclic = base_request(Some("cyc-1"));
        cyclic.dag = vec![
            DagNode {
                id: "snapshot".into(),
                stage: "backup".into(),
            },
            DagNode {
                id: "upload".into(),
                stage: "object_store".into(),
            },
        ];
        cyclic.dag_edges = vec![
            DagEdge {
                from: "snapshot".into(),
                to: "upload".into(),
            },
            DagEdge {
                from: "upload".into(),
                to: "snapshot".into(),
            },
        ];
        assert_eq!(
            adapter
                .create("tenant-alpha", "idem-cyc", cyclic)
                .unwrap_err()
                .status_code(),
            400
        );

        let mut valid_dag = base_request(Some("dag-ok"));
        valid_dag.dag = vec![
            DagNode {
                id: "upload".into(),
                stage: "object_store".into(),
            },
            DagNode {
                id: "snapshot".into(),
                stage: "backup".into(),
            },
        ];
        valid_dag.dag_edges = vec![DagEdge {
            from: "snapshot".into(),
            to: "upload".into(),
        }];
        let (created, _) = adapter
            .create("tenant-alpha", "idem-dag-ok", valid_dag)
            .unwrap();
        assert_eq!(created.execution_plan, vec!["snapshot", "upload"]);
    }

    #[test]
    fn idempotency_replay_succeeds_and_payload_mismatch_returns_409() {
        let (_dir, adapter, ledger, _, _) = make_adapter(50.0);
        let req = base_request(Some("idem-rec"));

        let (first, r1) = adapter
            .create("tenant-alpha", "idem-key-1", req.clone())
            .unwrap();
        assert!(!r1);
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);

        let (second, r2) = adapter
            .create("tenant-alpha", "idem-key-1", req.clone())
            .unwrap();
        assert!(r2);
        assert_eq!(first.id, second.id);
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);

        let mut mutated = req;
        mutated.retention_days = 180;
        assert_eq!(
            adapter
                .create("tenant-alpha", "idem-key-1", mutated)
                .unwrap_err()
                .status_code(),
            409
        );
    }

    #[test]
    fn optimistic_lock_409_and_valid_update_maintains_audit_chain() {
        let (_dir, adapter, _, _, _) = make_adapter(50.0);
        let (created, _) = adapter
            .create("tenant-alpha", "idem-upd-1", base_request(Some("upd-1")))
            .unwrap();

        assert_eq!(
            adapter
                .update(
                    "tenant-alpha",
                    "upd-1",
                    StoragePartitionUpdateRequest {
                        expected_version: 99,
                        retention_days: Some(120),
                        pitr_enabled: None,
                        backup_status: None,
                    }
                )
                .unwrap_err()
                .status_code(),
            409
        );

        let updated = adapter
            .update(
                "tenant-alpha",
                "upd-1",
                StoragePartitionUpdateRequest {
                    expected_version: 1,
                    retention_days: Some(180),
                    pitr_enabled: Some(true),
                    backup_status: Some("PITR_VERIFIED".into()),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.retention_days, 180);
        assert_eq!(updated.backup_status, "PITR_VERIFIED");
        assert_ne!(
            updated.backup_manifest_blake3,
            created.backup_manifest_blake3
        );
        assert!(verify_audit_chain(&updated.transitions));
        assert_eq!(updated.transitions.len(), 3);
    }

    #[test]
    fn degraded_fallback_routes_local_replica_under_90ms_per_tenant() {
        let (_dir, adapter, _, resilience, _) = make_adapter(50.0);
        resilience.set_tenant_degraded("tenant-alpha", true);

        let mut high_sla = base_request(Some("deg-1"));
        high_sla.p95_read_sla_ms = 250;

        let (degraded_rec, _) = adapter
            .create("tenant-alpha", "idem-deg-1", high_sla.clone())
            .unwrap();
        assert!(degraded_rec.degraded_fallback);
        assert_eq!(degraded_rec.status, "DEGRADED_REPLICA_ROUTED");
        assert_eq!(degraded_rec.read_route, "local_read_replica_fallback");
        assert!(degraded_rec.effective_read_sla_ms < 90);

        let (healthy_rec, _) = adapter
            .create("tenant-beta", "idem-deg-2", high_sla)
            .unwrap();
        assert!(!healthy_rec.degraded_fallback);
        assert_eq!(healthy_rec.status, "ACTIVE");
        assert_eq!(healthy_rec.read_route, "primary_partition_pool");
        assert_eq!(healthy_rec.effective_read_sla_ms, 250);
    }

    #[test]
    fn enforces_per_tenant_token_bucket_rate_limit_429() {
        let (_dir, adapter, _, _, _) = make_adapter(1.0);
        adapter
            .create("tenant-alpha", "rl-1", base_request(Some("rl-a1")))
            .unwrap();
        assert_eq!(
            adapter
                .create("tenant-alpha", "rl-2", base_request(Some("rl-a2")))
                .unwrap_err()
                .status_code(),
            429
        );
        assert!(
            adapter
                .create("tenant-beta", "rl-3", base_request(Some("rl-b1")))
                .is_ok()
        );
    }

    #[test]
    fn soft_delete_prevents_resurrection_and_keeps_immutable_ledger() {
        let (dir, adapter, ledger, resilience, otel) = make_adapter(50.0);
        let req = base_request(Some("del-1"));
        adapter
            .create("tenant-alpha", "idem-del-1", req.clone())
            .unwrap();
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);

        let deleted = adapter.soft_delete("tenant-alpha", "del-1").unwrap();
        assert!(deleted.deleted_at_ms.is_some());
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);
        assert_eq!(
            adapter
                .get("tenant-alpha", "del-1")
                .unwrap_err()
                .status_code(),
            404
        );
        assert!(adapter.list("tenant-alpha").is_empty());

        let reopen =
            StoragePartitionAdapter::open(dir.path(), Arc::clone(&ledger), resilience, otel)
                .unwrap();
        let res_err = reopen
            .create("tenant-alpha", "idem-del-1", req)
            .unwrap_err();
        assert!(res_err.status_code() == 404 || res_err.status_code() == 409);
    }

    #[test]
    fn emits_cloudevents_1_0_sse_and_records_otel_telemetry() {
        let (_dir, adapter, _, _, otel) = make_adapter(50.0);
        let (created, _) = adapter
            .create("tenant-alpha", "idem-sse-1", base_request(Some("sse-1")))
            .unwrap();

        let events = adapter.build_sse_events("tenant-alpha", "sse-1").unwrap();
        assert_eq!(events.len(), 2);
        for ev in &events {
            assert_eq!(ev.specversion, "1.0");
            assert_eq!(ev.event_type, EVENT_TYPE);
            assert_eq!(ev.tenant_id, "tenant-alpha");
            assert_eq!(ev.audit_checksum, created.audit_checksum);
            assert_eq!(ev.data["table_name"], "audit_events_v2");
            assert_eq!(
                ev.data["backup_manifest_blake3"],
                created.backup_manifest_blake3
            );
        }

        let telemetry = otel.snapshot();
        assert_eq!(telemetry.len(), 1);
        assert_eq!(telemetry[0].feature_id, "R34-F17");
        assert_eq!(telemetry[0].action, "create");
        assert_eq!(telemetry[0].correlation_id, "corr-f17-01");
    }
}
