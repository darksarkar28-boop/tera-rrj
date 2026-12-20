//! Capability-manifest sandboxing, BLAKE3 manifest hashing, and WAL CRUD service for `R34-F32`.

use crate::sandboxed_plugin_marketplace_hook_runtime_schema::{
    COLD_START_SLA_MS, EVENT_TYPE, FEATURE_ID, PluginManifestRequest, PluginManifestResponse,
    PluginManifestUpdateRequest, ROUTE_SHORT, validate_capabilities, validate_hook_point,
    validate_request, validate_resource_limits, validate_wasm_sha256,
};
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

/// Computes a deterministic BLAKE3 digest over the canonical plugin capability manifest.
#[must_use]
pub fn compute_manifest_digest_blake3(
    tenant_id: &str,
    plugin_id: &str,
    hook_point: &str,
    wasm_sha256: &str,
    capabilities: &[String],
    memory_limit_mb: u32,
    timeout_ms: u32,
) -> String {
    let mut sorted_caps: Vec<&str> = capabilities.iter().map(String::as_str).collect();
    sorted_caps.sort_unstable();
    let mut hasher = blake3::Hasher::new();
    hasher.update(FEATURE_ID.as_bytes());
    hasher.update(b":");
    hasher.update(tenant_id.as_bytes());
    hasher.update(b":");
    hasher.update(plugin_id.as_bytes());
    hasher.update(b":");
    hasher.update(hook_point.as_bytes());
    hasher.update(b":");
    hasher.update(wasm_sha256.as_bytes());
    hasher.update(b":");
    for cap in sorted_caps {
        hasher.update(cap.as_bytes());
        hasher.update(b",");
    }
    hasher.update(b":");
    hasher.update(memory_limit_mb.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(timeout_ms.to_string().as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

pub struct PluginRuntimeService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl PluginRuntimeService {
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
        req: PluginManifestRequest,
    ) -> Result<(PluginManifestResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "capability_manifest_verify".into(),
                "wasm_sha256_attest".into(),
                "sandbox_hook_register".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f32-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let cold_start_sla_met = req.cold_start_ms <= COLD_START_SLA_MS;
        let status = if degraded {
            "degraded_bypass".to_string()
        } else {
            "registered".to_string()
        };

        let manifest_digest_blake3 = compute_manifest_digest_blake3(
            tenant_id,
            &req.plugin_id,
            &req.hook_point,
            &req.wasm_sha256,
            &req.capabilities,
            req.memory_limit_mb,
            req.timeout_ms,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "VERIFIED", "capability_manifest_and_wasm_attested");
        chain.push("VERIFIED", &status, "plugin_hook_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = PluginManifestResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            plugin_id: req.plugin_id,
            hook_point: req.hook_point,
            wasm_sha256: req.wasm_sha256,
            capabilities: req.capabilities,
            memory_limit_mb: req.memory_limit_mb,
            timeout_ms: req.timeout_ms,
            cold_start_ms: req.cold_start_ms,
            cold_start_sla_met,
            sandboxed: true,
            manifest_digest_blake3,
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

        let mut out: PluginManifestResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<PluginManifestResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("plugin manifest {id} not found")))?;
        let mut out: PluginManifestResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<PluginManifestResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: PluginManifestResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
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
        req: PluginManifestUpdateRequest,
    ) -> Result<PluginManifestResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(hook_point) = req.hook_point {
            validate_hook_point(&hook_point)?;
            current.hook_point = hook_point;
        }
        if let Some(wasm_sha256) = req.wasm_sha256 {
            validate_wasm_sha256(&wasm_sha256)?;
            current.wasm_sha256 = wasm_sha256;
        }
        if let Some(capabilities) = req.capabilities {
            validate_capabilities(&capabilities)?;
            current.capabilities = capabilities;
        }
        let next_mem = req.memory_limit_mb.unwrap_or(current.memory_limit_mb);
        let next_timeout = req.timeout_ms.unwrap_or(current.timeout_ms);
        validate_resource_limits(next_mem, next_timeout)?;
        current.memory_limit_mb = next_mem;
        current.timeout_ms = next_timeout;
        if let Some(cold_start_ms) = req.cold_start_ms {
            current.cold_start_ms = cold_start_ms;
            current.cold_start_sla_met = cold_start_ms <= COLD_START_SLA_MS;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_bypass".to_string()
        } else {
            "registered".to_string()
        };
        current.manifest_digest_blake3 = compute_manifest_digest_blake3(
            tenant_id,
            &current.plugin_id,
            &current.hook_point,
            &current.wasm_sha256,
            &current.capabilities,
            current.memory_limit_mb,
            current.timeout_ms,
        );

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("REGISTERED", &current.status, "plugin_manifest_updated");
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
                    "stage": "manifest_verified",
                    "plugin_id": item.plugin_id,
                    "hook_point": item.hook_point,
                    "manifest_digest_blake3": item.manifest_digest_blake3,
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
                    "stage": "sandbox_registered",
                    "sandboxed": item.sandboxed,
                    "cold_start_ms": item.cold_start_ms,
                    "cold_start_sla_met": item.cold_start_sla_met,
                }),
            ),
        ])
    }
}
