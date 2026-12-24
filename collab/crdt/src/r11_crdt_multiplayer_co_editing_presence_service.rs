//! Yjs-style CRDT state-vector delta sync, presence tracking, and WAL CRUD service for `R34-F22`.

use crate::r11_crdt_multiplayer_co_editing_presence_schema::{
    CrdtSnapshotRequest, CrdtSnapshotResponse, CrdtSnapshotUpdateRequest, EVENT_TYPE, FEATURE_ID,
    PRESENCE_SLA_P95_MS, ROUTE_SHORT, validate_request, validate_update_request,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger, compile_bounded_dag,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

/// Deterministic, commutative, and idempotent Yjs-style state-vector merge (element-wise max).
#[must_use]
pub fn merge_state_vectors(
    a: &BTreeMap<String, u64>,
    b: &BTreeMap<String, u64>,
) -> BTreeMap<String, u64> {
    let mut merged = a.clone();
    for (client_id, &clock) in b {
        let entry = merged.entry(client_id.clone()).or_insert(0);
        if clock > *entry {
            *entry = clock;
        }
    }
    merged
}

/// Computes a canonical BLAKE3 snapshot digest over `doc_id`, sorted `state_vector`, and `content`.
#[must_use]
pub fn compute_snapshot_digest(
    doc_id: &str,
    state_vector: &BTreeMap<String, u64>,
    content: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(doc_id.as_bytes());
    hasher.update(b"\0sv\0");
    for (client_id, clock) in state_vector {
        hasher.update((client_id.len() as u64).to_le_bytes().as_slice());
        hasher.update(client_id.as_bytes());
        hasher.update(clock.to_le_bytes().as_slice());
    }
    hasher.update(b"\0content\0");
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

pub struct CrdtCollabService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl CrdtCollabService {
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
        req: CrdtSnapshotRequest,
    ) -> Result<(CrdtSnapshotResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "state_vector_merge".into(),
                "presence_broadcast".into(),
                "snapshot_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f22-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        let active_editor_count = req.presence_cursors.iter().filter(|c| c.active).count();
        let presence_sla_met = req.propagation_p95_ms < PRESENCE_SLA_P95_MS;
        let snapshot_digest_blake3 =
            compute_snapshot_digest(&req.doc_id, &req.state_vector, &req.content);

        let status = if degraded {
            "degraded_local_buffer".to_string()
        } else if presence_sla_met {
            "synced".to_string()
        } else {
            "synced_sla_breach".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "MERGED", "state_vector_applied");
        chain.push("MERGED", &status, "snapshot_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = CrdtSnapshotResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            doc_id: req.doc_id,
            state_vector: req.state_vector,
            content: req.content,
            snapshot_digest_blake3,
            presence_cursors: req.presence_cursors,
            active_editor_count,
            propagation_p95_ms: req.propagation_p95_ms,
            presence_sla_met,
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
            action: "create_or_replay".to_string(),
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        Self::to_response(record).map(|out| (out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<CrdtSnapshotResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("CRDT snapshot '{id}' not found")))?;
        Self::to_response(rec)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<CrdtSnapshotResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| Self::to_response(rec).ok())
            .collect()
    }

    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        req: CrdtSnapshotUpdateRequest,
    ) -> Result<CrdtSnapshotResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_update_request(&req)?;

        let existing = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("CRDT snapshot '{id}' not found")))?;
        let mut resp: CrdtSnapshotResponse = serde_json::from_str(&existing.payload_json)?;

        let merged_sv = merge_state_vectors(&resp.state_vector, &req.state_vector_delta);
        if let Some(content) = req.content {
            resp.content = content;
        }
        if let Some(cursors) = req.presence_cursors {
            resp.presence_cursors = cursors;
        }
        if let Some(p95) = req.propagation_p95_ms {
            resp.propagation_p95_ms = p95;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        resp.state_vector = merged_sv;
        resp.active_editor_count = resp.presence_cursors.iter().filter(|c| c.active).count();
        resp.presence_sla_met = resp.propagation_p95_ms < PRESENCE_SLA_P95_MS;
        resp.degraded_mode = degraded;
        resp.snapshot_digest_blake3 =
            compute_snapshot_digest(&resp.doc_id, &resp.state_vector, &resp.content);

        let next_status = if degraded {
            "degraded_local_buffer".to_string()
        } else if resp.presence_sla_met {
            "synced".to_string()
        } else {
            "synced_sla_breach".to_string()
        };
        resp.status = next_status.clone();
        resp.updated_at_ms = ts;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &existing.idempotency_key);
        chain.push(&existing.status, &next_status, "state_vector_delta_merged");
        resp.audit_checksum = chain.head().to_string();
        let next_payload = serde_json::to_string(&resp)?;

        let updated = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            next_status,
            next_payload,
            chain.head().to_string(),
        )?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f22-upd-{}", updated.id),
            action: "update_optimistic".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded,
            timestamp_ms: ts,
        });

        Self::to_response(updated)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        self.repo.soft_delete(tenant_id, id)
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
        let resp = self.get(tenant_id, id)?;
        Ok(vec![
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &resp.id,
                tenant_id,
                &format!("corr-f22-sse-1-{}", resp.id),
                &resp.audit_checksum,
                resp.degraded_mode,
                serde_json::json!({
                    "phase": "state_vector_merged",
                    "id": resp.id,
                    "doc_id": resp.doc_id,
                    "snapshot_digest_blake3": resp.snapshot_digest_blake3,
                }),
            ),
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &resp.id,
                tenant_id,
                &format!("corr-f22-sse-2-{}", resp.id),
                &resp.audit_checksum,
                resp.degraded_mode,
                serde_json::json!({
                    "phase": "presence_broadcast",
                    "id": resp.id,
                    "active_editor_count": resp.active_editor_count,
                    "presence_sla_met": resp.presence_sla_met,
                    "version": resp.version,
                }),
            ),
        ])
    }

    fn to_response(rec: FeatureStateRecord) -> Result<CrdtSnapshotResponse, KernelError> {
        let mut out: CrdtSnapshotResponse = serde_json::from_str(&rec.payload_json)?;
        out.version = rec.version;
        out.status = rec.status;
        out.audit_checksum = rec.audit_checksum;
        out.updated_at_ms = rec.updated_at_ms;
        Ok(out)
    }
}
