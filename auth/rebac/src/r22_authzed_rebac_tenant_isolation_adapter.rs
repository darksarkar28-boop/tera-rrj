//! WAL-backed adapter and comprehensive unit test suite for Feature `R34-F09`.

use crate::r22_authzed_rebac_tenant_isolation_schema::{
    ENTITY_TABLE, RebacPolicyRequest, RebacPolicyResponse, RebacUpdateRequest,
};
use crate::r22_authzed_rebac_tenant_isolation_service::RebacService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct RebacAdapter {
    pub service: RebacService,
}

impl RebacAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let repo = Arc::new(WalEntityRepository::open(
            data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal")),
        )?);
        Ok(Self {
            service: RebacService::new(repo, ledger, resilience, otel),
        })
    }

    pub fn create(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: RebacPolicyRequest,
    ) -> Result<(RebacPolicyResponse, bool), KernelError> {
        self.service.create(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<RebacPolicyResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    pub fn list(&self, tenant_id: &str) -> Vec<RebacPolicyResponse> {
        self.service.list(tenant_id)
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: RebacUpdateRequest,
    ) -> Result<RebacPolicyResponse, KernelError> {
        self.service.update(tenant_id, id, req)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        self.service.delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        self.service.build_sse_events(tenant_id, id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r22_authzed_rebac_tenant_isolation_schema::{RebacCheckQuery, RelationTuple};
    use crate::r22_authzed_rebac_tenant_isolation_service::evaluate_rebac_permission;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, OTEL_RING_CAPACITY};

    fn make_adapter(
        rate_cap: f64,
    ) -> (
        tempfile::TempDir,
        RebacAdapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().unwrap();
        let ledger = Arc::new(WalUsageLedger::open(dir.path().join("usage.wal"), 100).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(rate_cap, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter = RebacAdapter::open(
            dir.path(),
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            otel,
        )
        .unwrap();
        (dir, adapter, ledger, resilience)
    }

    fn sample_tuples() -> Vec<RelationTuple> {
        vec![
            RelationTuple {
                resource_type: "folder".into(),
                resource_id: "f-root".into(),
                relation: "owner".into(),
                subject_type: "group".into(),
                subject_id: "eng".into(),
            },
            RelationTuple {
                resource_type: "group".into(),
                resource_id: "eng".into(),
                relation: "member".into(),
                subject_type: "user".into(),
                subject_id: "alice".into(),
            },
            RelationTuple {
                resource_type: "document".into(),
                resource_id: "doc-1".into(),
                relation: "parent".into(),
                subject_type: "folder".into(),
                subject_id: "f-root".into(),
            },
        ]
    }

    #[test]
    fn evaluates_transitive_group_and_parent_permissions_and_denies_unauthorized() {
        let tuples = sample_tuples();
        let (allow, trace) = evaluate_rebac_permission(
            &tuples,
            &RebacCheckQuery {
                resource_type: "document".into(),
                resource_id: "doc-1".into(),
                permission: "viewer".into(),
                subject_type: "user".into(),
                subject_id: "alice".into(),
            },
        );
        assert!(allow);
        assert!(!trace.is_empty());

        let (deny, _) = evaluate_rebac_permission(
            &tuples,
            &RebacCheckQuery {
                resource_type: "document".into(),
                resource_id: "doc-1".into(),
                permission: "viewer".into(),
                subject_type: "user".into(),
                subject_id: "mallory".into(),
            },
        );
        assert!(!deny);
    }

    #[test]
    fn handles_cyclic_parent_tuples_without_infinite_loop() {
        let cyclic = vec![
            RelationTuple {
                resource_type: "folder".into(),
                resource_id: "a".into(),
                relation: "parent".into(),
                subject_type: "folder".into(),
                subject_id: "b".into(),
            },
            RelationTuple {
                resource_type: "folder".into(),
                resource_id: "b".into(),
                relation: "parent".into(),
                subject_type: "folder".into(),
                subject_id: "a".into(),
            },
        ];
        let (allow, _) = evaluate_rebac_permission(
            &cyclic,
            &RebacCheckQuery {
                resource_type: "folder".into(),
                resource_id: "a".into(),
                permission: "viewer".into(),
                subject_type: "user".into(),
                subject_id: "nobody".into(),
            },
        );
        assert!(!allow);
    }

    #[test]
    fn rejects_cross_tenant_idor_and_invalid_relations() {
        let (_dir, adapter, _, _) = make_adapter(50.0);
        let idor_req = RebacPolicyRequest {
            id: None,
            policy_name: "p1".into(),
            target_tenant_id: Some("tenant-beta".into()),
            tuples: sample_tuples(),
            check: None,
            outbox_replay: None,
            dag: None,
            correlation_id: None,
        };
        let err = adapter
            .create("tenant-alpha", "idem-idor", idor_req)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);

        let bad_rel = RebacPolicyRequest {
            id: None,
            policy_name: "p2".into(),
            target_tenant_id: None,
            tuples: vec![RelationTuple {
                resource_type: "document".into(),
                resource_id: "d1".into(),
                relation: "super_god_mode".into(),
                subject_type: "user".into(),
                subject_id: "alice".into(),
            }],
            check: None,
            outbox_replay: None,
            dag: None,
            correlation_id: None,
        };
        assert_eq!(
            adapter
                .create("tenant-alpha", "idem-bad", bad_rel)
                .unwrap_err()
                .status_code(),
            400
        );
    }

    #[test]
    fn full_crud_idempotency_optimistic_lock_and_immutable_ledger() {
        let (dir, adapter, ledger, _) = make_adapter(50.0);
        let req = RebacPolicyRequest {
            id: Some("pol-1".into()),
            policy_name: "alpha-rebac".into(),
            target_tenant_id: None,
            tuples: sample_tuples(),
            check: Some(RebacCheckQuery {
                resource_type: "document".into(),
                resource_id: "doc-1".into(),
                permission: "editor".into(),
                subject_type: "user".into(),
                subject_id: "alice".into(),
            }),
            outbox_replay: Some(true),
            dag: None,
            correlation_id: None,
        };

        let (created, replay1) = adapter
            .create("tenant-alpha", "idem-1", req.clone())
            .unwrap();
        assert!(!replay1);
        assert_eq!(created.check_allowed, Some(true));
        assert_eq!(created.version, 1);

        let (replayed, replay2) = adapter.create("tenant-alpha", "idem-1", req).unwrap();
        assert!(replay2);
        assert_eq!(replayed.id, created.id);

        let mut mismatch = RebacPolicyRequest {
            id: Some("pol-1".into()),
            policy_name: "different-name".into(),
            target_tenant_id: None,
            tuples: sample_tuples(),
            check: None,
            outbox_replay: None,
            dag: None,
            correlation_id: None,
        };
        assert_eq!(
            adapter
                .create("tenant-alpha", "idem-1", mismatch.clone())
                .unwrap_err()
                .status_code(),
            409
        );
        mismatch.policy_name = "alpha-rebac".into();

        // Cross-tenant read returns NotFound
        assert!(adapter.get("tenant-beta", "pol-1").is_err());

        // Optimistic lock update
        let updated = adapter
            .update(
                "tenant-alpha",
                "pol-1",
                RebacUpdateRequest {
                    expected_version: 1,
                    policy_name: Some("alpha-rebac-v2".into()),
                    tuples: None,
                    check: None,
                    status_note: Some("promoted".into()),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);

        // Stale version conflict
        assert_eq!(
            adapter
                .update(
                    "tenant-alpha",
                    "pol-1",
                    RebacUpdateRequest {
                        expected_version: 1,
                        policy_name: Some("stale".into()),
                        tuples: None,
                        check: None,
                        status_note: None,
                    },
                )
                .unwrap_err()
                .status_code(),
            409
        );

        let events = adapter.build_sse_events("tenant-alpha", "pol-1").unwrap();
        assert!(!events.is_empty());

        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);
        adapter.delete("tenant-alpha", "pol-1").unwrap();
        assert_eq!(ledger.tenant_total_units("tenant-alpha"), 1);
        assert!(adapter.get("tenant-alpha", "pol-1").is_err());

        // Reopen WAL and verify non-resurrection
        let reopened = RebacAdapter::open(
            dir.path(),
            ledger,
            Arc::new(TenantResilienceController::new(50.0, 0.0)),
            Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY)),
        )
        .unwrap();
        assert!(reopened.get("tenant-alpha", "pol-1").is_err());
    }

    #[test]
    fn enforces_cyclic_dag_400_rate_limit_429_and_degraded_fail_closed() {
        let (_dir, adapter, _, resilience) = make_adapter(2.0);
        resilience.set_tenant_degraded("tenant-alpha", true);

        let req = RebacPolicyRequest {
            id: None,
            policy_name: "degraded-check".into(),
            target_tenant_id: None,
            tuples: sample_tuples(),
            check: Some(RebacCheckQuery {
                resource_type: "document".into(),
                resource_id: "doc-1".into(),
                permission: "viewer".into(),
                subject_type: "user".into(),
                subject_id: "alice".into(),
            }),
            outbox_replay: None,
            dag: None,
            correlation_id: None,
        };
        let (resp, _) = adapter.create("tenant-alpha", "idem-d1", req).unwrap();
        assert!(resp.degraded_fallback);
        assert_eq!(resp.check_allowed, Some(false)); // fail-closed in degraded mode (no indirect graph expansion)

        let cyclic_req = RebacPolicyRequest {
            id: None,
            policy_name: "cyclic-dag".into(),
            target_tenant_id: None,
            tuples: sample_tuples(),
            check: None,
            outbox_replay: None,
            dag: Some(DagSpec {
                nodes: vec![
                    DagNode {
                        id: "n1".into(),
                        stage: "s1".into(),
                    },
                    DagNode {
                        id: "n2".into(),
                        stage: "s2".into(),
                    },
                ],
                edges: vec![
                    DagEdge {
                        from: "n1".into(),
                        to: "n2".into(),
                    },
                    DagEdge {
                        from: "n2".into(),
                        to: "n1".into(),
                    },
                ],
            }),
            correlation_id: None,
        };
        assert_eq!(
            adapter
                .create("tenant-alpha", "idem-cyc", cyclic_req)
                .unwrap_err()
                .status_code(),
            400
        );

        let rl_req = RebacPolicyRequest {
            id: None,
            policy_name: "rl".into(),
            target_tenant_id: None,
            tuples: sample_tuples(),
            check: None,
            outbox_replay: None,
            dag: None,
            correlation_id: None,
        };
        assert_eq!(
            adapter
                .create("tenant-alpha", "idem-rl", rl_req)
                .unwrap_err()
                .status_code(),
            429
        );
    }
}
