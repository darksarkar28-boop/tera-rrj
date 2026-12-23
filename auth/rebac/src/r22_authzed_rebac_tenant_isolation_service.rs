//! Zanzibar-style cycle-safe ReBAC evaluation engine and persistent CRUD service for `R34-F09`.

use crate::r22_authzed_rebac_tenant_isolation_schema::{
    EVENT_TYPE, FEATURE_ID, ROUTE_SHORT, RebacCheckQuery, RebacPolicyRequest, RebacPolicyResponse,
    RebacUpdateRequest, RelationTuple, validate_create_request, validate_tuple,
};
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger, compile_bounded_dag,
};

const MAX_BFS_DEPTH: usize = 16;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

fn relation_implies(granted: &str, required: &str) -> bool {
    if granted == required {
        return true;
    }
    match granted {
        "owner" => matches!(
            required,
            "admin" | "editor" | "writer" | "viewer" | "reader"
        ),
        "admin" => matches!(required, "editor" | "writer" | "viewer" | "reader"),
        "editor" | "writer" => matches!(required, "viewer" | "reader"),
        "viewer" => required == "reader",
        _ => false,
    }
}

/// Evaluates a Zanzibar-style ReBAC permission check with cycle-safe BFS traversal across
/// direct grants, indirect group/team `member` edges, and hierarchical `parent` relations.
#[must_use]
pub fn evaluate_rebac_permission(
    tuples: &[RelationTuple],
    query: &RebacCheckQuery,
) -> (bool, Vec<String>) {
    let mut trace = Vec::new();
    let mut visited: HashSet<(String, String, String)> = HashSet::new();
    let mut queue: VecDeque<(String, String, String, usize)> = VecDeque::new();

    queue.push_back((
        query.resource_type.clone(),
        query.resource_id.clone(),
        query.permission.clone(),
        0,
    ));

    while let Some((res_type, res_id, req_perm, depth)) = queue.pop_front() {
        if depth > MAX_BFS_DEPTH {
            trace.push(format!(
                "depth_limit_reached:{res_type}:{res_id}#{req_perm}"
            ));
            continue;
        }
        let key = (res_type.clone(), res_id.clone(), req_perm.clone());
        if !visited.insert(key) {
            continue;
        }

        for t in tuples {
            if t.resource_type != res_type || t.resource_id != res_id {
                continue;
            }
            if relation_implies(&t.relation, &req_perm) {
                if t.subject_type == query.subject_type && t.subject_id == query.subject_id {
                    trace.push(format!(
                        "allow:{}:{}#{}->{}:{}",
                        t.resource_type, t.resource_id, t.relation, t.subject_type, t.subject_id
                    ));
                    return (true, trace);
                }
                // Follow indirect group/team membership edges
                if t.subject_type == "group" || t.subject_type == "team" || t.subject_type == "role"
                {
                    trace.push(format!(
                        "expand_group:{}:{}#{}->{}:{}",
                        t.resource_type, t.resource_id, t.relation, t.subject_type, t.subject_id
                    ));
                    queue.push_back((
                        t.subject_type.clone(),
                        t.subject_id.clone(),
                        "member".to_string(),
                        depth + 1,
                    ));
                }
            }
            // Follow hierarchical parent resource edges
            if t.relation == "parent" {
                trace.push(format!(
                    "expand_parent:{}:{}->{}:{}",
                    t.resource_type, t.resource_id, t.subject_type, t.subject_id
                ));
                queue.push_back((
                    t.subject_type.clone(),
                    t.subject_id.clone(),
                    req_perm.clone(),
                    depth + 1,
                ));
            }
        }
    }

    trace.push(format!(
        "deny:{}:{}#{} for {}:{}",
        query.resource_type,
        query.resource_id,
        query.permission,
        query.subject_type,
        query.subject_id
    ));
    (false, trace)
}

fn compute_policy_digest(tenant_id: &str, policy_name: &str, tuples: &[RelationTuple]) -> String {
    let mut canonical = serde_json::json!({
        "tenant_id": tenant_id,
        "policy_name": policy_name,
        "tuples": tuples,
    });
    let serialized = serde_json::to_vec(&canonical).unwrap_or_default();
    canonical.take();
    blake3_hex(&serialized)
}

pub struct RebacService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl RebacService {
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
        req: RebacPolicyRequest,
    ) -> Result<(RebacPolicyResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_create_request(tenant_id, &req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "validate_tuples".into(),
                "graph_compile".into(),
                "rebac_check".into(),
                "outbox_emit".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("rebac-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let (check_allowed, check_trace) = if let Some(q) = &req.check {
            if degraded {
                // Fail-closed local degraded check: evaluate only direct tuples
                let direct_hit = req.tuples.iter().any(|t| {
                    t.resource_type == q.resource_type
                        && t.resource_id == q.resource_id
                        && relation_implies(&t.relation, &q.permission)
                        && t.subject_type == q.subject_type
                        && t.subject_id == q.subject_id
                });
                (
                    Some(direct_hit),
                    vec![format!("degraded_direct_check:{direct_hit}")],
                )
            } else {
                let (ok, trace) = evaluate_rebac_permission(&req.tuples, q);
                (Some(ok), trace)
            }
        } else {
            (None, Vec::new())
        };

        let policy_blake3 = compute_policy_digest(tenant_id, &req.policy_name, &req.tuples);
        let outbox_event_id = format!(
            "outbox-{}",
            &blake3_hex(format!("{tenant_id}:{id}:{policy_blake3}").as_bytes())[..16]
        );
        let status = if degraded { "DEGRADED_READY" } else { "ACTIVE" };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "VALIDATED", "schema_and_idor_check_passed");
        chain.push(
            "VALIDATED",
            status,
            if req.outbox_replay.unwrap_or(false) {
                "transactional_outbox_replayed"
            } else {
                "rebac_policy_persisted"
            },
        );

        let response = RebacPolicyResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.to_string(),
            policy_name: req.policy_name.clone(),
            tuple_count: req.tuples.len(),
            tuples: req.tuples,
            check_allowed,
            check_trace,
            outbox_event_id,
            policy_blake3,
            degraded_fallback: degraded,
            execution_plan,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&response)?;
        let (record, replay) = self.repo.create_idempotent(FeatureStateRecord {
            id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: request_digest,
            status: status.to_string(),
            payload_json,
            audit_checksum: chain.head().to_string(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        })?;

        if !replay {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &record.id, 1)?;
        }

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: req.correlation_id.unwrap_or_else(|| record.id.clone()),
            action: "create".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: RebacPolicyResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replay))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<RebacPolicyResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("ReBAC policy '{id}' not found")))?;
        let mut resp: RebacPolicyResponse = serde_json::from_str(&rec.payload_json)?;
        resp.version = rec.version;
        resp.status = rec.status;
        resp.audit_checksum = rec.audit_checksum;
        resp.updated_at_ms = rec.updated_at_ms;
        Ok(resp)
    }

    pub fn list(&self, tenant_id: &str) -> Vec<RebacPolicyResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut resp: RebacPolicyResponse = serde_json::from_str(&rec.payload_json).ok()?;
                resp.version = rec.version;
                resp.status = rec.status;
                resp.audit_checksum = rec.audit_checksum;
                resp.updated_at_ms = rec.updated_at_ms;
                Some(resp)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: RebacUpdateRequest,
    ) -> Result<RebacPolicyResponse, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let existing = self.get(tenant_id, id)?;
        let new_name = req
            .policy_name
            .clone()
            .unwrap_or_else(|| existing.policy_name.clone());
        let new_tuples = if let Some(tuples) = req.tuples {
            if tuples.is_empty() {
                return Err(KernelError::Validation("tuples must be non-empty".into()));
            }
            for t in &tuples {
                validate_tuple(t)?;
            }
            tuples
        } else {
            existing.tuples.clone()
        };

        let (check_allowed, check_trace) = if let Some(q) = &req.check {
            let (ok, trace) = evaluate_rebac_permission(&new_tuples, q);
            (Some(ok), trace)
        } else {
            (existing.check_allowed, existing.check_trace.clone())
        };

        let policy_blake3 = compute_policy_digest(tenant_id, &new_name, &new_tuples);
        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, "update");
        chain.push(
            &existing.status,
            "ACTIVE",
            req.status_note.as_deref().unwrap_or("policy_updated"),
        );
        let mut transitions = existing.transitions;
        transitions.extend(chain.transitions().iter().cloned());

        let updated = RebacPolicyResponse {
            id: existing.id,
            tenant_id: existing.tenant_id,
            version: existing.version + 1,
            status: "ACTIVE".to_string(),
            policy_name: new_name,
            tuple_count: new_tuples.len(),
            tuples: new_tuples,
            check_allowed,
            check_trace,
            outbox_event_id: existing.outbox_event_id,
            policy_blake3,
            degraded_fallback: existing.degraded_fallback,
            execution_plan: existing.execution_plan,
            audit_checksum: chain.head().to_string(),
            transitions,
            created_at_ms: existing.created_at_ms,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&updated)?;
        let rec = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            "ACTIVE".to_string(),
            payload_json,
            chain.head().to_string(),
        )?;
        let mut out: RebacPolicyResponse = serde_json::from_str(&rec.payload_json)?;
        out.version = rec.version;
        out.audit_checksum = rec.audit_checksum;
        out.updated_at_ms = rec.updated_at_ms;
        Ok(out)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        self.repo.soft_delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let resp = self.get(tenant_id, id)?;
        Ok(resp
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_SHORT,
                    &resp.id,
                    &resp.tenant_id,
                    &resp.id,
                    &resp.audit_checksum,
                    resp.degraded_fallback,
                    serde_json::json!({
                        "feature_id": FEATURE_ID,
                        "from_status": t.from_status,
                        "to_status": t.to_status,
                        "reason": t.reason,
                        "policy_blake3": resp.policy_blake3,
                    }),
                )
            })
            .collect())
    }
}
