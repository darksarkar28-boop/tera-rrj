//! Service kernel for R34-F08 Browser WASM+WebGPU Zero-Upload OCR.

use crate::browser_wasm_webgpu_zero_upload_ocr_schema::{
    ABI_WASM_SCALAR_V2, ABI_WASM_SIMD_V2, ABI_WEBGPU_V2, BrowserOcrSessionRequest,
    BrowserOcrSessionResponse, BrowserOcrUpdateRequest, EVENT_TYPE, FEATURE_ID, ROUTE_ALIAS,
    default_browser_ocr_dag,
};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms,
};

pub struct BrowserOcrService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl BrowserOcrService {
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
        req: BrowserOcrSessionRequest,
    ) -> Result<(BrowserOcrSessionResponse, bool), KernelError> {
        let started = Instant::now();
        if tenant_id.trim().is_empty() || tenant_id.len() > 128 {
            return Err(KernelError::Validation("invalid tenant_id".into()));
        }
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 128 {
            return Err(KernelError::Validation("invalid Idempotency-Key".into()));
        }

        let grants = req.validate()?;
        self.resilience.check_rate_limit(tenant_id, now_ms())?;

        let dag_spec = req.dag.clone().unwrap_or_else(default_browser_ocr_dag);
        let execution_plan = compile_bounded_dag(&dag_spec)?;
        let fp = req.canonical_fingerprint();
        let session_id = match &req.id {
            Some(custom_id) => custom_id.trim().to_string(),
            None => format!(
                "f08-{}",
                &blake3_hex(format!("{tenant_id}:{idempotency_key}:{fp}").as_bytes())[..20]
            ),
        };
        let corr = req
            .correlation_id
            .clone()
            .unwrap_or_else(|| format!("corr-{session_id}"));

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &session_id, idempotency_key);
        chain.push(
            "pending",
            "validated",
            &format!(
                "zero_upload=true capabilities={} sha256_prefix={}",
                grants.len(),
                &req.wasm_module_sha256[..12]
            ),
        );
        chain.push(
            "validated",
            "compiled",
            &format!(
                "compiled DAG nodes={} depth={}",
                execution_plan.execution_order.len(),
                execution_plan.max_depth
            ),
        );

        let tenant_degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, now_ms());

        let (effective_backend, selected_abi_version, degraded_fallback, status, base_cold_start) =
            if tenant_degraded {
                (
                    "wasm-scalar".to_string(),
                    ABI_WASM_SCALAR_V2.to_string(),
                    true,
                    "degraded_ready".to_string(),
                    28_u64,
                )
            } else {
                let (abi, cold_ms) = match req.backend.as_str() {
                    "webgpu" => (ABI_WEBGPU_V2, 18_u64),
                    "wasm-simd" => (ABI_WASM_SIMD_V2, 12_u64),
                    _ => (ABI_WASM_SCALAR_V2, 8_u64),
                };
                (
                    req.backend.clone(),
                    abi.to_string(),
                    false,
                    "ready".to_string(),
                    cold_ms,
                )
            };

        chain.push(
            "compiled",
            &status,
            &format!(
                "backend={effective_backend} abi={selected_abi_version} degraded={degraded_fallback}"
            ),
        );

        let elapsed_ms = started.elapsed().as_millis() as u64;
        let ts = now_ms();
        let response = BrowserOcrSessionResponse {
            id: session_id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.clone(),
            session_label: req.session_label.trim().to_string(),
            backend: effective_backend,
            selected_abi_version,
            ram_quota_mb: req.ram_quota_mb,
            cpu_budget_ms: req.cpu_budget_ms,
            capabilities: grants,
            wasm_module_sha256: req.wasm_module_sha256.to_ascii_lowercase(),
            zero_upload_enforced: req.zero_upload_enforced,
            isolate_cold_start_ms: base_cold_start.saturating_add(elapsed_ms),
            degraded_fallback,
            execution_plan,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let state = FeatureStateRecord {
            id: session_id,
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            request_fingerprint: fp,
            status,
            payload_json: serde_json::to_string(&response)?,
            audit_checksum: response.audit_checksum.clone(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let (stored, is_replay) = self.repo.create_idempotent(state)?;
        if !is_replay {
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &stored.id, 1)?;
        }

        let mut final_resp: BrowserOcrSessionResponse = serde_json::from_str(&stored.payload_json)?;
        final_resp.version = stored.version;
        final_resp.created_at_ms = stored.created_at_ms;
        final_resp.updated_at_ms = stored.updated_at_ms;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: corr,
            action: if is_replay { "replay" } else { "create" }.to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            degraded: final_resp.degraded_fallback,
            timestamp_ms: now_ms(),
        });

        Ok((final_resp, is_replay))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<BrowserOcrSessionResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("session '{id}' not found")))?;
        let mut resp: BrowserOcrSessionResponse = serde_json::from_str(&rec.payload_json)?;
        resp.version = rec.version;
        resp.created_at_ms = rec.created_at_ms;
        resp.updated_at_ms = rec.updated_at_ms;
        Ok(resp)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<BrowserOcrSessionResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut resp: BrowserOcrSessionResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
                resp.version = rec.version;
                resp.created_at_ms = rec.created_at_ms;
                resp.updated_at_ms = rec.updated_at_ms;
                Some(resp)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: BrowserOcrUpdateRequest,
    ) -> Result<BrowserOcrSessionResponse, KernelError> {
        let started = Instant::now();
        req.validate()?;
        let existing = self.get(tenant_id, id)?;
        let mut updated = existing.clone();

        if let Some(ram) = req.ram_quota_mb {
            updated.ram_quota_mb = ram;
        }
        if let Some(cpu) = req.cpu_budget_ms {
            updated.cpu_budget_ms = cpu;
        }

        let note = req
            .status_note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("quota_updated");
        let sequence = (updated.transitions.len() as u32) + 1;
        let ts = now_ms();
        let prev_checksum = existing.audit_checksum.clone();
        let reason = format!(
            "update ram={}MB cpu={}ms note={note}",
            updated.ram_quota_mb, updated.cpu_budget_ms
        );
        let new_checksum = blake3_hex(
            format!(
                "{prev_checksum}|{sequence}|{}|{}|{reason}|{ts}",
                existing.status, updated.status
            )
            .as_bytes(),
        );
        updated.transitions.push(AuditTransition {
            sequence,
            from_status: existing.status,
            to_status: updated.status.clone(),
            reason,
            timestamp_ms: ts,
            prev_checksum,
            audit_checksum: new_checksum.clone(),
        });
        updated.audit_checksum = new_checksum.clone();
        updated.version = req.expected_version + 1;
        updated.updated_at_ms = ts;

        let stored = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            updated.status.clone(),
            serde_json::to_string(&updated)?,
            new_checksum,
        )?;
        updated.version = stored.version;
        updated.updated_at_ms = stored.updated_at_ms;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-{id}"),
            action: "update".to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            degraded: updated.degraded_fallback,
            timestamp_ms: now_ms(),
        });

        Ok(updated)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        let started = Instant::now();
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-{id}"),
            action: "delete".to_string(),
            latency_ms: started.elapsed().as_millis() as u64,
            degraded: false,
            timestamp_ms: now_ms(),
        });
        Ok(deleted)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let session = self.get(tenant_id, id)?;
        let corr = format!("corr-{}", session.id);
        let events = session
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_ALIAS,
                    &session.id,
                    &session.tenant_id,
                    &corr,
                    &t.audit_checksum,
                    session.degraded_fallback,
                    serde_json::json!({
                        "sequence": t.sequence,
                        "status": t.to_status,
                        "reason": t.reason,
                        "backend": session.backend,
                        "selected_abi_version": session.selected_abi_version,
                        "zero_upload_enforced": session.zero_upload_enforced,
                    }),
                )
            })
            .collect();
        Ok(events)
    }
}
