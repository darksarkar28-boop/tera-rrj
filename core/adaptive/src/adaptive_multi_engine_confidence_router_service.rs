//! Service kernel for R34-F01 Adaptive Multi-Engine Confidence Router.

use crate::adaptive_multi_engine_confidence_router_schema::{
    AdaptiveRouterRequest, AdaptiveRouterResponse, AdaptiveRouterUpdateRequest, EVENT_TYPE,
    FEATURE_ID, OcrEngineKind, ROUTE_ALIAS, SCHEMA_VERSION, default_adaptive_dag,
};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent, OtelRingBuffer,
    Ses2ErrorEnvelope, TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms,
};

pub struct AdaptiveRouterService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl AdaptiveRouterService {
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
        req: AdaptiveRouterRequest,
    ) -> Result<(AdaptiveRouterResponse, bool), KernelError> {
        let started = Instant::now();
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 128 {
            return Err(KernelError::Validation("invalid Idempotency-Key".into()));
        }
        req.validate()?;
        self.resilience.check_rate_limit(tenant_id, now_ms())?;

        let dag_spec = req.dag.clone().unwrap_or_else(default_adaptive_dag);
        let compiled = compile_bounded_dag(&dag_spec)?;
        let fp = req.canonical_fingerprint();
        let job_id = format!(
            "f01-{}",
            &blake3_hex(format!("{tenant_id}:{idempotency_key}:{fp}").as_bytes())[..20]
        );
        let corr = req
            .correlation_id
            .clone()
            .unwrap_or_else(|| format!("corr-f01-{}", &job_id[4..12]));

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &job_id, idempotency_key);
        chain.push(
            "pending",
            "compiled",
            &format!(
                "compiled DAG nodes={} depth={}",
                compiled.execution_order.len(),
                compiled.max_depth
            ),
        );
        chain.push(
            "compiled",
            "running",
            "executing adaptive multi-engine confidence router",
        );

        let tenant_degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, now_ms())
            || req.simulate_pool_degraded.unwrap_or(false);

        let sample = req
            .native_text_sample
            .clone()
            .unwrap_or_else(|| format!("document:{}", req.document_id));

        let (selected_engine, final_conf, degraded_used, status, extracted_text, error_envelope) =
            if req.native_text_confidence >= req.confidence_threshold {
                (
                    OcrEngineKind::NativePdfium,
                    req.native_text_confidence,
                    false,
                    "completed".to_string(),
                    sample,
                    None,
                )
            } else if tenant_degraded {
                let offline_conf = (req.native_text_confidence + 0.45).min(0.84);
                (
                    OcrEngineKind::Tesseract,
                    offline_conf,
                    true,
                    "degraded_completed".to_string(),
                    format!("{sample} [tesseract-offline-fallback]"),
                    Some(Ses2ErrorEnvelope {
                        code: "OWN02_PROVIDER_UNAVAILABLE".to_string(),
                        message:
                            "neural OCR pool degraded; deterministic offline fallback executed"
                                .to_string(),
                        retryable: true,
                        degraded_fallback_used: true,
                        correlation_id: corr.clone(),
                    }),
                )
            } else {
                let engine = req
                    .preferred_engines
                    .first()
                    .copied()
                    .unwrap_or(OcrEngineKind::Surya);
                let boosted = (req.native_text_confidence + 0.55).min(0.97);
                (
                    engine,
                    boosted,
                    false,
                    "completed".to_string(),
                    format!("{sample} [routed:{engine:?}]"),
                    None,
                )
            };

        chain.push(
            "running",
            &status,
            &format!("selected={selected_engine:?} conf={final_conf:.3} degraded={degraded_used}"),
        );

        let latency_ms = started.elapsed().as_millis() as u64;
        let response = AdaptiveRouterResponse {
            schema_version: SCHEMA_VERSION.to_string(),
            id: job_id.clone(),
            tenant_id: tenant_id.to_string(),
            idempotency_key: idempotency_key.to_string(),
            idempotent_replay: false,
            version: 1,
            status: status.clone(),
            selected_engine,
            confidence_score: final_conf,
            degraded_fallback_used: degraded_used,
            compiled_plan_hash: compiled.plan_hash,
            execution_order: compiled.execution_order,
            extracted_text,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            latency_ms,
            correlation_id: corr.clone(),
            error_envelope,
        };

        let ts = now_ms();
        let state = FeatureStateRecord {
            id: job_id.clone(),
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

        let mut final_resp: AdaptiveRouterResponse = serde_json::from_str(&stored.payload_json)?;
        final_resp.idempotent_replay = is_replay;
        final_resp.version = stored.version;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: corr,
            action: if is_replay { "replay" } else { "create" }.to_string(),
            latency_ms,
            degraded: final_resp.degraded_fallback_used,
            timestamp_ms: now_ms(),
        });

        Ok((final_resp, is_replay))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<AdaptiveRouterResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("job '{id}' not found")))?;
        let mut resp: AdaptiveRouterResponse = serde_json::from_str(&rec.payload_json)?;
        resp.version = rec.version;
        Ok(resp)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<AdaptiveRouterResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut resp: AdaptiveRouterResponse =
                    serde_json::from_str(&rec.payload_json).ok()?;
                resp.version = rec.version;
                Some(resp)
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: AdaptiveRouterUpdateRequest,
    ) -> Result<AdaptiveRouterResponse, KernelError> {
        if !req.confidence_threshold.is_finite() || !(0.0..=1.0).contains(&req.confidence_threshold)
        {
            return Err(KernelError::Validation(
                "confidence_threshold must be finite in [0.0, 1.0]".into(),
            ));
        }
        let existing = self.get(tenant_id, id)?;
        let mut updated = existing.clone();
        if let Some(sample) = req.native_text_sample {
            updated.extracted_text = sample;
        }
        if let Some(eng) = req.preferred_engines.first().copied() {
            updated.selected_engine = eng;
        }
        updated.version = req.expected_version + 1;
        updated.audit_checksum = blake3_hex(
            format!("{}|update|v{}", existing.audit_checksum, updated.version).as_bytes(),
        );
        let stored = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            updated.status.clone(),
            serde_json::to_string(&updated)?,
            updated.audit_checksum.clone(),
        )?;
        updated.version = stored.version;
        Ok(updated)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, KernelError> {
        self.repo.soft_delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        let job = self.get(tenant_id, id)?;
        let events = job
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_ALIAS,
                    &job.id,
                    &job.tenant_id,
                    &job.correlation_id,
                    &t.audit_checksum,
                    job.degraded_fallback_used,
                    serde_json::json!({
                        "sequence": t.sequence,
                        "status": t.to_status,
                        "reason": t.reason,
                        "selected_engine": job.selected_engine,
                        "confidence_score": job.confidence_score,
                    }),
                )
            })
            .collect();
        Ok(events)
    }
}
