//! Persistent WAL CRUD service, progressive-disclosure state machine, degraded offline template
//! fallback, CloudEvents 1.0 SSE emitter, and OTel audit telemetry for Feature `R34-F19`.

use crate::zero_friction_importer_interactive_templates_schema::{
    EVENT_TYPE, FEATURE_ID, OFFLINE_STARTER_TEMPLATE_PACK, OnboardingError, OnboardingRecord,
    OnboardingRequest, OnboardingResponse, OnboardingStage, OnboardingUpdateRequest, ROUTE_SHORT,
    STARTER_DEMO_SOURCE, StarterImportReceipt, compute_template_checksum, starter_template,
    validate_request, validate_update_request,
};
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms,
};

pub struct OnboardingService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl OnboardingService {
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
        req: OnboardingRequest,
    ) -> Result<(OnboardingResponse, bool), OnboardingError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "welcome_disclosure".into(),
                "connect_import_source".into(),
                "hydrate_interactive_template".into(),
                "verify_sample_import".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("onb-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let offline_template_pack = degraded.then(|| OFFLINE_STARTER_TEMPLATE_PACK.to_string());
        let template_checksum = compute_template_checksum(
            &req.workspace_name,
            &req.import_source,
            &req.template_id,
            req.sample_doc_count,
            req.lcp_target_ms,
            offline_template_pack.as_deref(),
        );

        let initial_stage = OnboardingStage::Welcome;
        let status = if degraded {
            "DEGRADED_OFFLINE_TEMPLATE"
        } else {
            "WELCOME"
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "VALIDATED", "onboarding_request_validated");
        chain.push(
            "VALIDATED",
            status,
            if degraded {
                "offline_starter_template_pack_applied"
            } else {
                "onboarding_session_initialized"
            },
        );

        let domain_record = OnboardingRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.to_string(),
            workspace_name: req.workspace_name.trim().to_string(),
            import_source: req.import_source,
            template_id: req.template_id,
            template_checksum,
            stage: initial_stage,
            completed_steps: vec!["workspace_initialized".to_string()],
            sample_doc_count: req.sample_doc_count,
            lcp_target_ms: req.lcp_target_ms,
            degraded_fallback: degraded,
            offline_template_pack,
            starter_import: None,
            execution_plan,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&domain_record)?;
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

        let mut out: OnboardingRecord = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((OnboardingResponse::from(out), replay))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<OnboardingResponse, OnboardingError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("onboarding session '{id}' not found")))?;
        let mut domain: OnboardingRecord = serde_json::from_str(&rec.payload_json)?;
        domain.version = rec.version;
        domain.status = rec.status;
        domain.audit_checksum = rec.audit_checksum;
        domain.updated_at_ms = rec.updated_at_ms;
        Ok(OnboardingResponse::from(domain))
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<OnboardingResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut domain: OnboardingRecord = serde_json::from_str(&rec.payload_json).ok()?;
                domain.version = rec.version;
                domain.status = rec.status;
                domain.audit_checksum = rec.audit_checksum;
                domain.updated_at_ms = rec.updated_at_ms;
                Some(OnboardingResponse::from(domain))
            })
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: OnboardingUpdateRequest,
    ) -> Result<OnboardingResponse, OnboardingError> {
        self.advance(tenant_id, id, req, false)
    }

    /// Import the bundled starter preview, not user-supplied files or an external connector.
    pub fn import_starter(
        &self,
        tenant_id: &str,
        id: &str,
        expected_version: u64,
    ) -> Result<OnboardingResponse, OnboardingError> {
        self.advance(
            tenant_id,
            id,
            OnboardingUpdateRequest {
                expected_version,
                next_stage: OnboardingStage::FirstImportVerified,
                completed_steps: Vec::new(),
            },
            true,
        )
    }

    fn advance(
        &self,
        tenant_id: &str,
        id: &str,
        req: OnboardingUpdateRequest,
        import_starter: bool,
    ) -> Result<OnboardingResponse, OnboardingError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let existing = self.get(tenant_id, id)?;
        if existing.version != req.expected_version {
            return Err(KernelError::VersionConflict {
                expected: req.expected_version,
                actual: existing.version,
            });
        }
        validate_update_request(existing.stage, &req)?;
        let starter_import = match req.next_stage {
            OnboardingStage::FirstImportVerified => {
                if !import_starter || existing.import_source != STARTER_DEMO_SOURCE {
                    return Err(KernelError::Validation(
                        "First import requires a server-verified import receipt".into(),
                    ));
                }
                Some(StarterImportReceipt {
                    pack: OFFLINE_STARTER_TEMPLATE_PACK.into(),
                    document_count: 1,
                    preview: starter_template(&existing.template_id)?,
                })
            }
            OnboardingStage::Completed if existing.starter_import.is_none() => {
                return Err(KernelError::Validation(
                    "A verified import receipt is required to complete onboarding".into(),
                ));
            }
            _ => existing.starter_import,
        };

        // Client step strings are accepted for wire compatibility, never as audit evidence.
        let mut completed_steps = vec!["workspace_initialized".to_string()];
        for (stage, label) in [
            (OnboardingStage::SourceConnected, "source_selected"),
            (OnboardingStage::TemplateSelected, "template_selected"),
            (
                OnboardingStage::FirstImportVerified,
                "starter_import_verified",
            ),
            (OnboardingStage::Completed, "onboarding_completed"),
        ] {
            if req.next_stage >= stage {
                completed_steps.push(label.into());
            }
        }

        let new_status = req.next_stage.as_str().to_uppercase();
        let reason = format!(
            "stage_advanced:{}_to_{}",
            existing.stage.as_str(),
            req.next_stage.as_str()
        );
        let sequence = (existing.transitions.len() as u32) + 1;
        let prev_checksum = existing.audit_checksum.clone();
        let new_checksum = blake3_hex(
            format!(
                "{prev_checksum}|{sequence}|{}|{new_status}|{reason}|{ts}",
                existing.status
            )
            .as_bytes(),
        );

        let mut transitions = existing.transitions;
        transitions.push(AuditTransition {
            sequence,
            from_status: existing.status,
            to_status: new_status.clone(),
            reason,
            timestamp_ms: ts,
            prev_checksum,
            audit_checksum: new_checksum.clone(),
        });

        let updated = OnboardingRecord {
            id: existing.id,
            tenant_id: existing.tenant_id,
            version: existing.version + 1,
            status: new_status.clone(),
            workspace_name: existing.workspace_name,
            import_source: existing.import_source,
            template_id: existing.template_id,
            template_checksum: existing.template_checksum,
            stage: req.next_stage,
            completed_steps,
            sample_doc_count: existing.sample_doc_count,
            lcp_target_ms: existing.lcp_target_ms,
            degraded_fallback: existing.degraded_fallback,
            offline_template_pack: existing.offline_template_pack,
            starter_import,
            execution_plan: existing.execution_plan,
            audit_checksum: new_checksum.clone(),
            transitions,
            created_at_ms: existing.created_at_ms,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&updated)?;
        let rec = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            new_status,
            payload_json,
            new_checksum,
        )?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: rec.id.clone(),
            action: "update".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded: updated.degraded_fallback,
            timestamp_ms: ts,
        });

        let mut out: OnboardingRecord = serde_json::from_str(&rec.payload_json)?;
        out.version = rec.version;
        out.status = rec.status;
        out.audit_checksum = rec.audit_checksum;
        out.updated_at_ms = rec.updated_at_ms;
        Ok(OnboardingResponse::from(out))
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, OnboardingError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        let deleted = self.repo.soft_delete(tenant_id, id)?;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: deleted.id.clone(),
            action: "soft_delete".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded: self.resilience.is_tenant_degraded(tenant_id),
            timestamp_ms: ts,
        });
        Ok(deleted)
    }

    pub fn delete(&self, tenant_id: &str, id: &str) -> Result<FeatureStateRecord, OnboardingError> {
        self.soft_delete(tenant_id, id)
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, OnboardingError> {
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
                        "stage": resp.stage.as_str(),
                        "template_id": resp.template_id,
                        "template_checksum": resp.template_checksum,
                        "offline_template_pack": resp.offline_template_pack,
                    }),
                )
            })
            .collect())
    }
}
