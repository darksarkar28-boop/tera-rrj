//! Persistent adapter and unit tests for R34-F12 Typed MCP Server & Tool-Schema Contract.

use crate::typed_mcp_server_tool_schema_contract_schema::ENTITY_TABLE;
use crate::typed_mcp_server_tool_schema_contract_service::McpService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    KernelError, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct McpAdapter {
    pub service: McpService,
}

impl McpAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let wal_path = data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal"));
        let repo = Arc::new(WalEntityRepository::open(wal_path)?);
        Ok(Self {
            service: McpService::new(repo, ledger, resilience, otel),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed_mcp_server_tool_schema_contract_schema::{
        EVENT_TYPE, McpRequest, McpUpdateRequest, ROUTE_ALIAS, SCHEMA_VERSION_V2,
    };
    use std::collections::BTreeMap;
    use tempfile::tempdir;
    use tera_rrj_kernel::{DagEdge, DagNode, DagSpec, OTEL_RING_CAPACITY, verify_audit_chain};

    fn sample_req(tool_name: &str, requires_hitl: bool) -> McpRequest {
        let mut params = BTreeMap::new();
        params.insert("document_id".to_string(), serde_json::json!("doc-2026-001"));
        params.insert("language".to_string(), serde_json::json!("en"));
        McpRequest {
            id: None,
            tool_name: tool_name.to_string(),
            tool_version: "2.0.0".to_string(),
            required_params: vec!["document_id".to_string(), "language".to_string()],
            params,
            requires_hitl_approval: requires_hitl,
            approval_state: None,
            capability_scopes: vec!["mcp:invoke".to_string(), "ocr:read".to_string()],
            dag: None,
            correlation_id: Some("corr-mcp-test-1".to_string()),
        }
    }

    fn open_adapter(
        rate_capacity: f64,
        refill_per_sec: f64,
    ) -> (
        tempfile::TempDir,
        McpAdapter,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
    ) {
        let dir = tempdir().expect("tempdir");
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage.wal"), 100).expect("ledger"));
        let resilience = Arc::new(TenantResilienceController::new(
            rate_capacity,
            refill_per_sec,
        ));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let adapter = McpAdapter::open(
            dir.path(),
            Arc::clone(&ledger),
            Arc::clone(&resilience),
            otel,
        )
        .expect("open");
        (dir, adapter, ledger, resilience)
    }

    #[test]
    fn mcp_valid_invocation_persists_and_verifies_params_blake3_and_audit_chain() {
        let (_dir, adapter, ledger, _resilience) = open_adapter(100.0, 10.0);
        let (created, is_replay) = adapter
            .service
            .create("tenant-a", "idem-valid-1", sample_req("ocr.extract", false))
            .expect("create");

        assert!(!is_replay);
        assert_eq!(created.tenant_id, "tenant-a");
        assert_eq!(created.version, 1);
        assert_eq!(created.status, "completed");
        assert_eq!(created.approval_state, "auto_approved");
        assert!(created.params_validated);
        assert_eq!(created.params_blake3.len(), 64);
        assert!(!created.degraded_fallback);
        assert_eq!(created.execution_plan.execution_order.len(), 5);
        assert!(verify_audit_chain(&created.transitions));
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let fetched = adapter.service.get("tenant-a", &created.id).expect("get");
        assert_eq!(fetched.id, created.id);
        assert_eq!(fetched.params_blake3, created.params_blake3);
        assert_eq!(adapter.service.list("tenant-a").len(), 1);
        assert!(adapter.service.list("tenant-b").is_empty());
    }

    #[test]
    fn mcp_rejects_missing_or_null_required_param_with_400() {
        let (_dir, adapter, _ledger, _resilience) = open_adapter(100.0, 10.0);

        let mut missing = sample_req("table.parse", false);
        missing.params.remove("language");
        let err = adapter
            .service
            .create("tenant-a", "idem-missing", missing)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);

        let mut null_param = sample_req("table.parse", false);
        null_param
            .params
            .insert("language".to_string(), serde_json::Value::Null);
        let null_err = adapter
            .service
            .create("tenant-a", "idem-null", null_param)
            .unwrap_err();
        assert_eq!(null_err.status_code(), 400);
    }

    #[test]
    fn mcp_rejects_unknown_tool_and_privileged_capability_scope_with_400() {
        let (_dir, adapter, _ledger, _resilience) = open_adapter(100.0, 10.0);

        let unknown_tool = sample_req("shell.exec", false);
        let err = adapter
            .service
            .create("tenant-a", "idem-tool", unknown_tool)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);

        let mut privileged = sample_req("pii.redact", false);
        privileged.capability_scopes.push("root:*".to_string());
        let scope_err = adapter
            .service
            .create("tenant-a", "idem-scope", privileged)
            .unwrap_err();
        assert_eq!(scope_err.status_code(), 400);
    }

    #[test]
    fn mcp_hitl_approval_state_machine_and_rejects_rejected_to_approved_with_400() {
        let (_dir, adapter, _ledger, _resilience) = open_adapter(100.0, 10.0);

        // Path 1: pending_approval -> approved
        let (pending_ok, _) = adapter
            .service
            .create("tenant-a", "idem-hitl-1", sample_req("pii.redact", true))
            .expect("create hitl");
        assert_eq!(pending_ok.approval_state, "pending_approval");
        assert_eq!(pending_ok.status, "pending_approval");

        let approved = adapter
            .service
            .update(
                "tenant-a",
                &pending_ok.id,
                McpUpdateRequest {
                    expected_version: 1,
                    approval_state: Some("approved".to_string()),
                    status_note: Some("reviewed by security lead".to_string()),
                },
            )
            .expect("approve");
        assert_eq!(approved.version, 2);
        assert_eq!(approved.approval_state, "approved");
        assert_eq!(approved.status, "completed");
        assert!(verify_audit_chain(&approved.transitions));

        // Path 2: pending_approval -> rejected -> approved (400)
        let (pending_rej, _) = adapter
            .service
            .create(
                "tenant-a",
                "idem-hitl-2",
                sample_req("pdf.searchable", true),
            )
            .expect("create hitl 2");
        let rejected = adapter
            .service
            .update(
                "tenant-a",
                &pending_rej.id,
                McpUpdateRequest {
                    expected_version: 1,
                    approval_state: Some("rejected".to_string()),
                    status_note: Some("policy denied".to_string()),
                },
            )
            .expect("reject");
        assert_eq!(rejected.version, 2);
        assert_eq!(rejected.approval_state, "rejected");
        assert_eq!(rejected.status, "rejected");

        let invalid = adapter
            .service
            .update(
                "tenant-a",
                &pending_rej.id,
                McpUpdateRequest {
                    expected_version: 2,
                    approval_state: Some("approved".to_string()),
                    status_note: Some("attempting resurrection".to_string()),
                },
            )
            .unwrap_err();
        assert_eq!(invalid.status_code(), 400);
    }

    #[test]
    fn mcp_idempotency_replay_and_payload_mismatch_409() {
        let (_dir, adapter, ledger, _resilience) = open_adapter(100.0, 10.0);

        let req = sample_req("search.hybrid", false);
        let (first, replay1) = adapter
            .service
            .create("tenant-a", "idem-dup", req.clone())
            .expect("first");
        assert!(!replay1);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let (second, replay2) = adapter
            .service
            .create("tenant-a", "idem-dup", req)
            .expect("replay");
        assert!(replay2);
        assert_eq!(second.id, first.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let mut divergent = sample_req("search.hybrid", false);
        divergent.params.insert(
            "document_id".to_string(),
            serde_json::json!("doc-different"),
        );
        let conflict = adapter
            .service
            .create("tenant-a", "idem-dup", divergent)
            .unwrap_err();
        assert_eq!(conflict.status_code(), 409);
    }

    #[test]
    fn mcp_optimistic_lock_version_conflict_409() {
        let (_dir, adapter, _ledger, _resilience) = open_adapter(100.0, 10.0);

        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-lock", sample_req("ocr.extract", true))
            .expect("create");

        let conflict = adapter
            .service
            .update(
                "tenant-a",
                &created.id,
                McpUpdateRequest {
                    expected_version: 99,
                    approval_state: Some("approved".to_string()),
                    status_note: None,
                },
            )
            .unwrap_err();
        assert_eq!(conflict.status_code(), 409);
    }

    #[test]
    fn mcp_rejects_cyclic_dag_with_400() {
        let (_dir, adapter, _ledger, _resilience) = open_adapter(100.0, 10.0);

        let mut cyclic = sample_req("ocr.extract", false);
        cyclic.dag = Some(DagSpec {
            nodes: vec![
                DagNode {
                    id: "step_a".into(),
                    stage: "validate".into(),
                },
                DagNode {
                    id: "step_b".into(),
                    stage: "dispatch".into(),
                },
            ],
            edges: vec![
                DagEdge {
                    from: "step_a".into(),
                    to: "step_b".into(),
                },
                DagEdge {
                    from: "step_b".into(),
                    to: "step_a".into(),
                },
            ],
        });

        let err = adapter
            .service
            .create("tenant-a", "idem-cycle", cyclic)
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn mcp_degraded_fallback_and_per_tenant_rate_limit_429() {
        let (_dir, adapter, _ledger, resilience) = open_adapter(1.0, 0.0);
        resilience.set_tenant_degraded("tenant-a", true);

        let (degraded_resp, _) = adapter
            .service
            .create("tenant-a", "idem-deg-1", sample_req("ocr.extract", false))
            .expect("degraded");
        assert!(degraded_resp.degraded_fallback);
        assert_eq!(degraded_resp.status, "degraded_completed");

        // Second request for tenant-a exhausts bucket -> 429
        let rate_err = adapter
            .service
            .create("tenant-a", "idem-deg-2", sample_req("ocr.extract", false))
            .unwrap_err();
        assert_eq!(rate_err.status_code(), 429);

        // Tenant-b remains isolated and non-degraded
        let (other_tenant, _) = adapter
            .service
            .create("tenant-b", "idem-deg-3", sample_req("ocr.extract", false))
            .expect("tenant-b");
        assert!(!other_tenant.degraded_fallback);
        assert_eq!(other_tenant.status, "completed");
    }

    #[test]
    fn mcp_soft_delete_preserves_immutable_ledger_and_builds_cloudevents_sse() {
        let (_dir, adapter, ledger, _resilience) = open_adapter(100.0, 10.0);

        let (created, _) = adapter
            .service
            .create("tenant-a", "idem-sse-1", sample_req("table.parse", false))
            .expect("create");
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let events = adapter
            .service
            .build_sse_events("tenant-a", &created.id)
            .expect("sse");
        assert_eq!(events.len(), created.transitions.len());
        assert_eq!(events[0].specversion, "1.0");
        assert_eq!(events[0].event_type, EVENT_TYPE);
        assert_eq!(events[0].source, ROUTE_ALIAS);
        assert_eq!(events[0].subject, created.id);
        assert_eq!(events[0].tenant_id, "tenant-a");
        assert_eq!(
            events[0]
                .data
                .get("schema_version")
                .and_then(|v| v.as_str()),
            Some(SCHEMA_VERSION_V2)
        );

        adapter
            .service
            .delete("tenant-a", &created.id)
            .expect("delete");
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);
        assert_eq!(
            adapter
                .service
                .get("tenant-a", &created.id)
                .unwrap_err()
                .status_code(),
            404
        );
    }
}
