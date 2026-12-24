//! Feature `R34-F38`: Standalone Web Application (`apps/web`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, DagEdge, DagNode, DagSpec, FeatureStateRecord, KernelError,
    OtelEvent, OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag,
};

pub const FEATURE_ID: &str = "R34-F38";
pub const ROUTE_SHORT: &str = "/api/v2/tera_rrj/web-app";
pub const ROUTE_ALIAS: &str = "/api/v2/tera_rrj/standalone-web-application";
pub const EVENT_TYPE: &str = "com.signet.r34.standalone_web_application.v1";
pub const ENTITY_TABLE: &str = "tera_rrj_web_workspace_sessions_f38";

pub const ALLOWED_ROUTES: &[&str] = &[
    "/workbench",
    "/schemas",
    "/review",
    "/benchmarks",
    "/api-keys",
];

pub const BANNER_HEALTHY: &str = "healthy_l1_standalone";
pub const BANNER_DEGRADED: &str = "degraded_standalone_offline_banner";

const MAX_LCP_SLA_MS: u32 = 1_200;
const MAX_CLS_SLA: f64 = 0.05;
const MAX_INP_SLA_MS: u32 = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebWorkspaceSessionRequest {
    #[serde(default)]
    pub idempotency_key: String,
    pub user_id: String,
    pub active_route: String,
    pub command_palette_enabled: bool,
    pub lcp_ms: u32,
    pub cls_score: f64,
    pub inp_ms: u32,
    pub wcag_critical_violations: u32,
    pub standalone_l1_mode: bool,
    #[serde(default)]
    pub workflow_edges: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebWorkspaceSessionUpdateRequest {
    pub expected_version: u64,
    pub active_route: Option<String>,
    pub lcp_ms: Option<u32>,
    pub inp_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebWorkspaceSessionRecord {
    pub id: String,
    pub tenant_id: String,
    pub user_id: String,
    pub active_route: String,
    pub command_palette_enabled: bool,
    pub lcp_ms: u32,
    pub cls_score: f64,
    pub inp_ms: u32,
    pub wcag_critical_violations: u32,
    pub standalone_l1_mode: bool,
    pub cwv_sla_met: bool,
    pub session_digest_blake3: String,
    pub banner_state: String,
    pub degraded: bool,
    pub version: u64,
    pub status: String,
    pub deleted: bool,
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

fn compute_cwv_sla_met(lcp_ms: u32, cls_score: f64, inp_ms: u32) -> bool {
    lcp_ms < MAX_LCP_SLA_MS && cls_score < MAX_CLS_SLA && inp_ms < MAX_INP_SLA_MS
}

fn banner_state_for(degraded: bool) -> &'static str {
    if degraded {
        BANNER_DEGRADED
    } else {
        BANNER_HEALTHY
    }
}

fn validate_route(route: &str) -> Result<(), KernelError> {
    let lower = route.to_ascii_lowercase();
    if route.contains("..") || lower.contains("<script") {
        return Err(KernelError::Validation(format!(
            "active_route '{route}' contains forbidden path traversal or script sequence"
        )));
    }
    if !ALLOWED_ROUTES.contains(&route) {
        return Err(KernelError::Validation(format!(
            "active_route '{route}' is not in the allowlist"
        )));
    }
    Ok(())
}

fn validate_metrics(lcp_ms: u32, cls_score: f64, inp_ms: u32) -> Result<(), KernelError> {
    if lcp_ms == 0 {
        return Err(KernelError::Validation(
            "lcp_ms must be greater than 0".into(),
        ));
    }
    if !cls_score.is_finite() || !(0.0..=1.0).contains(&cls_score) {
        return Err(KernelError::Validation(
            "cls_score must be a finite value within 0.0..=1.0".into(),
        ));
    }
    if inp_ms == 0 {
        return Err(KernelError::Validation(
            "inp_ms must be greater than 0".into(),
        ));
    }
    Ok(())
}

fn validate_workflow_dag(workflow_edges: &[(String, String)]) -> Result<(), KernelError> {
    if workflow_edges.is_empty() {
        return Ok(());
    }
    let mut node_ids = BTreeSet::new();
    let mut edges = Vec::with_capacity(workflow_edges.len());
    for (from, to) in workflow_edges {
        if from.trim().is_empty() || to.trim().is_empty() {
            return Err(KernelError::Validation(
                "workflow_edges node identifiers must be non-empty".into(),
            ));
        }
        node_ids.insert(from.clone());
        node_ids.insert(to.clone());
        edges.push(DagEdge {
            from: from.clone(),
            to: to.clone(),
        });
    }
    let nodes = node_ids
        .into_iter()
        .map(|id| DagNode {
            id,
            stage: "web_workflow".into(),
        })
        .collect();
    let spec = DagSpec { nodes, edges };
    compile_bounded_dag(&spec)?;
    Ok(())
}

fn validate_create_request(req: &WebWorkspaceSessionRequest) -> Result<(), KernelError> {
    if req.idempotency_key.trim().is_empty() {
        return Err(KernelError::Validation(
            "idempotency_key must be non-empty".into(),
        ));
    }
    if req.user_id.trim().is_empty() {
        return Err(KernelError::Validation("user_id must be non-empty".into()));
    }
    validate_route(&req.active_route)?;
    if !req.standalone_l1_mode {
        return Err(KernelError::Validation(
            "standalone_l1_mode must be true (zero P2 dependency guarantee)".into(),
        ));
    }
    if req.wcag_critical_violations > 0 {
        return Err(KernelError::Validation(format!(
            "wcag_critical_violations must be 0 (WCAG 2.2 AA gate), got {}",
            req.wcag_critical_violations
        )));
    }
    validate_metrics(req.lcp_ms, req.cls_score, req.inp_ms)?;
    validate_workflow_dag(&req.workflow_edges)?;
    Ok(())
}

fn compute_session_digest(rec: &WebWorkspaceSessionRecord) -> String {
    blake3_hex(
        format!(
            "{}:{}:{}:{}:{}:{:.6}:{}:{}",
            rec.tenant_id,
            rec.user_id,
            rec.active_route,
            rec.command_palette_enabled,
            rec.lcp_ms,
            rec.cls_score,
            rec.inp_ms,
            rec.standalone_l1_mode
        )
        .as_bytes(),
    )
}

pub struct WebAppSessionService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl WebAppSessionService {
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
        req: WebWorkspaceSessionRequest,
    ) -> Result<(WebWorkspaceSessionRecord, bool), KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_create_request(&req)?;

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = format!("f38-{}", &request_digest[..12]);

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let banner_state = banner_state_for(degraded).to_string();
        let cwv_sla_met = compute_cwv_sla_met(req.lcp_ms, req.cls_score, req.inp_ms);
        let status = if degraded {
            "degraded_active".to_string()
        } else {
            "active".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, &req.idempotency_key);
        chain.push("INIT", "VALIDATED", "l1_standalone_wcag_gate_passed");
        chain.push("VALIDATED", &status, &banner_state);

        let mut session = WebWorkspaceSessionRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            user_id: req.user_id,
            active_route: req.active_route,
            command_palette_enabled: req.command_palette_enabled,
            lcp_ms: req.lcp_ms,
            cls_score: req.cls_score,
            inp_ms: req.inp_ms,
            wcag_critical_violations: req.wcag_critical_violations,
            standalone_l1_mode: req.standalone_l1_mode,
            cwv_sla_met,
            session_digest_blake3: String::new(),
            banner_state,
            degraded,
            version: 1,
            status: status.clone(),
            deleted: false,
            created_at_ms: ts,
            updated_at_ms: ts,
        };
        session.session_digest_blake3 = compute_session_digest(&session);

        let payload_json = serde_json::to_string(&session)?;
        let (record, replayed) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: req.idempotency_key,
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
            correlation_id: record.id.clone(),
            action: "create".to_string(),
            latency_ms: 0,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: WebWorkspaceSessionRecord = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.deleted = record.deleted_at_ms.is_some();
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<WebWorkspaceSessionRecord, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("web session {id} not found")))?;
        let mut out: WebWorkspaceSessionRecord = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.deleted = record.deleted_at_ms.is_some();
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<WebWorkspaceSessionRecord> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|record| {
                let mut out: WebWorkspaceSessionRecord =
                    serde_json::from_str(&record.payload_json).ok()?;
                out.version = record.version;
                out.status = record.status;
                out.deleted = record.deleted_at_ms.is_some();
                out.updated_at_ms = record.updated_at_ms;
                Some(out)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: WebWorkspaceSessionUpdateRequest,
    ) -> Result<WebWorkspaceSessionRecord, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(route) = req.active_route {
            validate_route(&route)?;
            current.active_route = route;
        }
        if let Some(lcp_ms) = req.lcp_ms {
            if lcp_ms == 0 {
                return Err(KernelError::Validation(
                    "lcp_ms must be greater than 0".into(),
                ));
            }
            current.lcp_ms = lcp_ms;
        }
        if let Some(inp_ms) = req.inp_ms {
            if inp_ms == 0 {
                return Err(KernelError::Validation(
                    "inp_ms must be greater than 0".into(),
                ));
            }
            current.inp_ms = inp_ms;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded = degraded;
        current.banner_state = banner_state_for(degraded).to_string();
        current.status = if degraded {
            "degraded_active".to_string()
        } else {
            "active".to_string()
        };
        current.cwv_sla_met =
            compute_cwv_sla_met(current.lcp_ms, current.cls_score, current.inp_ms);
        current.session_digest_blake3 = compute_session_digest(&current);
        current.updated_at_ms = ts;

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("ACTIVE", &current.status, "session_updated");
        let audit_checksum = chain.head().to_string();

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
            correlation_id: id.to_string(),
            action: "update".to_string(),
            latency_ms: 0,
            degraded,
            timestamp_ms: ts,
        });

        current.version = updated.version;
        current.status = updated.status;
        current.deleted = updated.deleted_at_ms.is_some();
        current.updated_at_ms = updated.updated_at_ms;
        Ok(current)
    }

    pub fn delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<WebWorkspaceSessionRecord, KernelError> {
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
        let mut out: WebWorkspaceSessionRecord = serde_json::from_str(&rec.payload_json)?;
        out.version = rec.version;
        out.status = rec.status;
        out.deleted = true;
        out.updated_at_ms = rec.updated_at_ms;
        Ok(out)
    }

    pub fn emit_event(&self, tenant_id: &str, id: &str) -> Result<CloudEventEnvelope, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("web session {id} not found")))?;
        let item: WebWorkspaceSessionRecord = serde_json::from_str(&record.payload_json)?;
        Ok(CloudEventEnvelope::new(
            EVENT_TYPE,
            ROUTE_SHORT,
            &item.id,
            tenant_id,
            &item.id,
            &record.audit_checksum,
            item.degraded,
            serde_json::json!({
                "active_route": item.active_route,
                "banner_state": item.banner_state,
                "cwv_sla_met": item.cwv_sla_met,
                "session_digest_blake3": item.session_digest_blake3,
                "standalone_l1_mode": item.standalone_l1_mode,
                "wcag_critical_violations": item.wcag_critical_violations,
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn setup_service(
        rate_capacity: f64,
    ) -> (
        TempDir,
        WebAppSessionService,
        Arc<WalUsageLedger>,
        Arc<TenantResilienceController>,
        Arc<OtelRingBuffer>,
    ) {
        let dir = TempDir::new().unwrap();
        let repo = Arc::new(
            WalEntityRepository::open(dir.path().join(format!("{ENTITY_TABLE}.wal"))).unwrap(),
        );
        let ledger =
            Arc::new(WalUsageLedger::open(dir.path().join("usage_ledger.wal"), 500).unwrap());
        let resilience = Arc::new(TenantResilienceController::new(rate_capacity, 0.0));
        let otel = Arc::new(OtelRingBuffer::new(128));
        let service =
            WebAppSessionService::new(repo, ledger.clone(), resilience.clone(), otel.clone());
        (dir, service, ledger, resilience, otel)
    }

    fn sample_req() -> WebWorkspaceSessionRequest {
        WebWorkspaceSessionRequest {
            idempotency_key: "idem-f38-1".into(),
            user_id: "user-42".into(),
            active_route: "/workbench".into(),
            command_palette_enabled: true,
            lcp_ms: 820,
            cls_score: 0.02,
            inp_ms: 55,
            wcag_critical_violations: 0,
            standalone_l1_mode: true,
            workflow_edges: vec![
                ("load".into(), "hydrate".into()),
                ("hydrate".into(), "interactive".into()),
            ],
        }
    }

    #[test]
    fn route_allowlist_and_traversal_and_xss_rejection() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(20.0);

        for route in ALLOWED_ROUTES {
            let mut req = sample_req();
            req.idempotency_key = format!("idem-route-{route}");
            req.active_route = (*route).to_string();
            let (rec, _) = service.create("tenant-a", req).unwrap();
            assert_eq!(rec.active_route, *route);
        }

        for bad in [
            "/admin",
            "/workbench/../etc",
            "/review?q=<script>alert(1)</script>",
        ] {
            let mut req = sample_req();
            req.idempotency_key = format!("idem-bad-{bad}");
            req.active_route = bad.to_string();
            let err = service.create("tenant-a", req).unwrap_err();
            assert!(matches!(err, KernelError::Validation(_)));
        }
    }

    #[test]
    fn rejects_wcag_critical_violations() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        let mut req = sample_req();
        req.wcag_critical_violations = 1;
        let err = service.create("tenant-a", req).unwrap_err();
        assert!(matches!(err, KernelError::Validation(_)));
    }

    #[test]
    fn rejects_non_standalone_l1_mode() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);
        let mut req = sample_req();
        req.standalone_l1_mode = false;
        let err = service.create("tenant-a", req).unwrap_err();
        assert!(matches!(err, KernelError::Validation(_)));
    }

    #[test]
    fn rejects_invalid_web_vitals_metrics() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);

        let mut bad_lcp = sample_req();
        bad_lcp.lcp_ms = 0;
        assert!(matches!(
            service.create("tenant-a", bad_lcp).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut bad_cls_nan = sample_req();
        bad_cls_nan.cls_score = f64::NAN;
        assert!(matches!(
            service.create("tenant-a", bad_cls_nan).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut bad_cls_high = sample_req();
        bad_cls_high.cls_score = 1.2;
        assert!(matches!(
            service.create("tenant-a", bad_cls_high).unwrap_err(),
            KernelError::Validation(_)
        ));

        let mut bad_inp = sample_req();
        bad_inp.inp_ms = 0;
        assert!(matches!(
            service.create("tenant-a", bad_inp).unwrap_err(),
            KernelError::Validation(_)
        ));
    }

    #[test]
    fn computes_core_web_vitals_sla_accurately() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);

        let (met, _) = service.create("tenant-a", sample_req()).unwrap();
        assert!(met.cwv_sla_met);
        assert_eq!(met.session_digest_blake3.len(), 64);

        let mut slow_req = sample_req();
        slow_req.idempotency_key = "idem-slow".into();
        slow_req.lcp_ms = 1_200;
        let (miss_lcp, _) = service.create("tenant-a", slow_req).unwrap();
        assert!(!miss_lcp.cwv_sla_met);

        let mut cls_req = sample_req();
        cls_req.idempotency_key = "idem-cls".into();
        cls_req.cls_score = 0.05;
        let (miss_cls, _) = service.create("tenant-a", cls_req).unwrap();
        assert!(!miss_cls.cwv_sla_met);

        let mut inp_req = sample_req();
        inp_req.idempotency_key = "idem-inp".into();
        inp_req.inp_ms = 100;
        let (miss_inp, _) = service.create("tenant-a", inp_req).unwrap();
        assert!(!miss_inp.cwv_sla_met);
    }

    #[test]
    fn rejects_cyclic_workflow_dag_and_accepts_acyclic() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);

        let mut cyc = sample_req();
        cyc.workflow_edges = vec![("a".into(), "b".into()), ("b".into(), "a".into())];
        assert!(matches!(
            service.create("tenant-a", cyc).unwrap_err(),
            KernelError::Validation(_)
        ));

        let (ok, _) = service.create("tenant-a", sample_req()).unwrap();
        assert_eq!(ok.status, "active");
    }

    #[test]
    fn create_idempotent_replay_and_conflict() {
        let (_dir, service, ledger, _res, _otel) = setup_service(10.0);

        let (created, replayed) = service.create("tenant-a", sample_req()).unwrap();
        assert!(!replayed);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let (again, replayed2) = service.create("tenant-a", sample_req()).unwrap();
        assert!(replayed2);
        assert_eq!(again.id, created.id);
        assert_eq!(ledger.tenant_total_units("tenant-a"), 1);

        let mut modified = sample_req();
        modified.lcp_ms = 900;
        let err = service.create("tenant-a", modified).unwrap_err();
        assert!(matches!(err, KernelError::IdempotencyConflict(_)));
    }

    #[test]
    fn tenant_isolation_and_optimistic_locking_update() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);

        let (created, _) = service.create("tenant-a", sample_req()).unwrap();
        assert!(service.get("tenant-b", &created.id).is_err());
        assert!(service.list("tenant-b").is_empty());

        let conflict = service
            .update(
                "tenant-a",
                &created.id,
                WebWorkspaceSessionUpdateRequest {
                    expected_version: 99,
                    active_route: Some("/schemas".into()),
                    lcp_ms: None,
                    inp_ms: None,
                },
            )
            .unwrap_err();
        assert!(matches!(conflict, KernelError::VersionConflict { .. }));

        let updated = service
            .update(
                "tenant-a",
                &created.id,
                WebWorkspaceSessionUpdateRequest {
                    expected_version: 1,
                    active_route: Some("/schemas".into()),
                    lcp_ms: Some(1_500),
                    inp_ms: Some(80),
                },
            )
            .unwrap();
        assert_eq!(updated.version, 2);
        assert_eq!(updated.active_route, "/schemas");
        assert!(!updated.cwv_sla_met);
        assert_ne!(updated.session_digest_blake3, created.session_digest_blake3);
    }

    #[test]
    fn per_tenant_degraded_banner_and_rate_limiting() {
        let (_dir, service, _ledger, res, _otel) = setup_service(1.0);
        res.set_tenant_degraded("tenant-a", true);

        let (rec, _) = service.create("tenant-a", sample_req()).unwrap();
        assert!(rec.degraded);
        assert_eq!(rec.banner_state, BANNER_DEGRADED);

        let mut second = sample_req();
        second.idempotency_key = "idem-f38-2".into();
        let err = service.create("tenant-a", second).unwrap_err();
        assert!(matches!(err, KernelError::RateLimited(_)));
    }

    #[test]
    fn soft_delete_does_not_resurrect_and_emits_cloud_event() {
        let (_dir, service, _ledger, _res, _otel) = setup_service(10.0);

        let (created, _) = service.create("tenant-a", sample_req()).unwrap();
        let event = service.emit_event("tenant-a", &created.id).unwrap();
        assert_eq!(event.event_type, EVENT_TYPE);

        let deleted = service.delete("tenant-a", &created.id).unwrap();
        assert!(deleted.deleted);
        assert!(service.get("tenant-a", &created.id).is_err());
        assert!(service.list("tenant-a").is_empty());
    }
}
