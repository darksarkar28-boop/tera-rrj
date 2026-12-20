//! Service kernel for R34-F06 Schema-Validated Invoice/KYC Extractor.

use crate::schema_validated_invoice_kyc_extractor_schema::{
    EVENT_TYPE, ExtractionRequest, ExtractionResponse, ExtractionUpdateRequest, FEATURE_ID,
    ROUTE_ALIAS, blake3_digest_hex, canonical_request_fingerprint, compute_extracted_fields_digest,
    default_extraction_dag, validate_request,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, AuditTransition, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
    compile_bounded_dag, now_ms,
};

pub struct SchemaValidatedService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl SchemaValidatedService {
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
        req: ExtractionRequest,
    ) -> Result<(ExtractionResponse, bool), KernelError> {
        let started = Instant::now();
        if tenant_id.trim().is_empty() {
            return Err(KernelError::Validation(
                "tenant_id must be non-empty".into(),
            ));
        }
        if idempotency_key.trim().is_empty() || idempotency_key.len() > 128 {
            return Err(KernelError::Validation("invalid Idempotency-Key".into()));
        }

        let parsed_doc_type = validate_request(&req)?;
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let dag_spec = req.dag.clone().unwrap_or_else(default_extraction_dag);
        let compiled = compile_bounded_dag(&dag_spec)?;

        let fp = canonical_request_fingerprint(&req);
        let job_id = match req.id.as_deref() {
            Some(custom) => custom.trim().to_string(),
            None => format!(
                "f06-{}",
                &blake3_digest_hex(format!("{tenant_id}:{idempotency_key}:{fp}").as_bytes())[..20]
            ),
        };
        let corr = req
            .correlation_id
            .clone()
            .unwrap_or_else(|| format!("corr-f06-{}", &blake3_digest_hex(job_id.as_bytes())[..12]));

        let degraded_fallback = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);

        let computed_subtotal_cents = if req.line_items.is_empty() {
            req.total_cents.saturating_sub(req.tax_cents)
        } else {
            req.line_items
                .iter()
                .try_fold(0_u64, |acc, item| acc.checked_add(item.amount_cents))
                .ok_or_else(|| {
                    KernelError::Validation("line_items subtotal overflowed u64".into())
                })?
        };

        let doc_type_str = parsed_doc_type.as_str().to_string();
        let doc_id_trimmed = req.document_id.trim().to_string();
        let vendor_trimmed = req.vendor_or_subject.trim().to_string();

        let extracted_fields_digest = compute_extracted_fields_digest(
            &doc_type_str,
            &doc_id_trimmed,
            &vendor_trimmed,
            &req.currency,
            req.total_cents,
            req.tax_cents,
            computed_subtotal_cents,
            &req.line_items,
            &req.kyc_fields,
            degraded_fallback,
        );

        let status = if degraded_fallback {
            "degraded_completed".to_string()
        } else {
            "completed".to_string()
        };

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &job_id, idempotency_key);
        chain.push(
            "pending",
            "compiled",
            &format!(
                "compiled DAG nodes={} depth={} plan_hash={}",
                compiled.execution_order.len(),
                compiled.max_depth,
                &compiled.plan_hash[..12]
            ),
        );
        chain.push(
            "compiled",
            "validated",
            &format!(
                "schema_valid=true doc_type={doc_type_str} currency={} subtotal={computed_subtotal_cents}",
                req.currency
            ),
        );
        chain.push(
            "validated",
            &status,
            &format!(
                "digest={} degraded_fallback={degraded_fallback}",
                &extracted_fields_digest[..16]
            ),
        );

        let response = ExtractionResponse {
            id: job_id.clone(),
            tenant_id: tenant_id.to_string(),
            version: 1,
            status: status.clone(),
            doc_type: doc_type_str,
            document_id: doc_id_trimmed,
            vendor_or_subject: vendor_trimmed,
            currency: req.currency,
            total_cents: req.total_cents,
            tax_cents: req.tax_cents,
            computed_subtotal_cents,
            schema_valid: true,
            extracted_fields_digest,
            degraded_fallback,
            execution_plan: compiled.execution_order,
            audit_checksum: chain.head().to_string(),
            transitions: chain.transitions().to_vec(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let state = FeatureStateRecord {
            id: job_id,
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
            let metered_units = 1_u64.saturating_add(req.line_items.len() as u64);
            self.ledger
                .record_usage(tenant_id, FEATURE_ID, &stored.id, metered_units)?;
        }

        let mut final_resp: ExtractionResponse = serde_json::from_str(&stored.payload_json)?;
        final_resp.version = stored.version;
        final_resp.created_at_ms = stored.created_at_ms;
        final_resp.updated_at_ms = stored.updated_at_ms;

        let latency_ms = started.elapsed().as_millis() as u64;
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: corr,
            action: if is_replay { "replay" } else { "create" }.to_string(),
            latency_ms,
            degraded: final_resp.degraded_fallback,
            timestamp_ms: now_ms(),
        });

        Ok((final_resp, is_replay))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<ExtractionResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("extraction '{id}' not found")))?;
        let mut resp: ExtractionResponse = serde_json::from_str(&rec.payload_json)?;
        resp.version = rec.version;
        resp.created_at_ms = rec.created_at_ms;
        resp.updated_at_ms = rec.updated_at_ms;
        Ok(resp)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<ExtractionResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut resp: ExtractionResponse = serde_json::from_str(&rec.payload_json).ok()?;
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
        req: ExtractionUpdateRequest,
    ) -> Result<ExtractionResponse, KernelError> {
        let started = Instant::now();
        let existing = self.get(tenant_id, id)?;
        let mut updated = existing.clone();

        if let Some(vendor) = req.vendor_or_subject {
            let trimmed = vendor.trim();
            if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
                return Err(KernelError::Validation(
                    "vendor_or_subject must be non-empty and <= 256 printable characters".into(),
                ));
            }
            updated.vendor_or_subject = trimmed.to_string();
        }

        if let Some(total) = req.total_cents {
            updated.total_cents = total;
        }
        if let Some(tax) = req.tax_cents {
            updated.tax_cents = tax;
        }
        if updated.tax_cents > updated.total_cents {
            return Err(KernelError::Validation(format!(
                "tax_cents ({}) cannot exceed total_cents ({})",
                updated.tax_cents, updated.total_cents
            )));
        }
        updated.computed_subtotal_cents = updated.total_cents - updated.tax_cents;

        let empty_kyc = BTreeMap::new();
        updated.extracted_fields_digest = compute_extracted_fields_digest(
            &updated.doc_type,
            &updated.document_id,
            &updated.vendor_or_subject,
            &updated.currency,
            updated.total_cents,
            updated.tax_cents,
            updated.computed_subtotal_cents,
            &[],
            &empty_kyc,
            updated.degraded_fallback,
        );

        let ts = now_ms();
        let next_seq = (updated.transitions.len() as u32) + 1;
        let prev_checksum = updated
            .transitions
            .last()
            .map(|t| t.audit_checksum.clone())
            .unwrap_or_else(|| existing.audit_checksum.clone());
        let reason = req
            .status_note
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("update v{}: {s}", req.expected_version + 1))
            .unwrap_or_else(|| format!("update v{}", req.expected_version + 1));

        let new_checksum = blake3_digest_hex(
            format!(
                "{prev_checksum}|{next_seq}|{}|{}|{reason}|{ts}",
                existing.status, updated.status
            )
            .as_bytes(),
        );
        updated.transitions.push(AuditTransition {
            sequence: next_seq,
            from_status: existing.status.clone(),
            to_status: updated.status.clone(),
            reason,
            timestamp_ms: ts,
            prev_checksum,
            audit_checksum: new_checksum.clone(),
        });
        updated.audit_checksum = new_checksum;
        updated.version = req.expected_version + 1;
        updated.updated_at_ms = ts;

        let stored = self.repo.update_optimistic(
            tenant_id,
            id,
            req.expected_version,
            updated.status.clone(),
            serde_json::to_string(&updated)?,
            updated.audit_checksum.clone(),
        )?;
        updated.version = stored.version;
        updated.updated_at_ms = stored.updated_at_ms;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f06-{}", &blake3_digest_hex(id.as_bytes())[..12]),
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
            correlation_id: format!("corr-f06-{}", &blake3_digest_hex(id.as_bytes())[..12]),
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
        let job = self.get(tenant_id, id)?;
        let corr = format!("corr-f06-{}", &blake3_digest_hex(job.id.as_bytes())[..12]);
        let events = job
            .transitions
            .iter()
            .map(|t| {
                CloudEventEnvelope::new(
                    EVENT_TYPE,
                    ROUTE_ALIAS,
                    &job.id,
                    &job.tenant_id,
                    &corr,
                    &t.audit_checksum,
                    job.degraded_fallback,
                    serde_json::json!({
                        "sequence": t.sequence,
                        "status": t.to_status,
                        "reason": t.reason,
                        "doc_type": job.doc_type,
                        "document_id": job.document_id,
                        "currency": job.currency,
                        "total_cents": job.total_cents,
                        "schema_valid": job.schema_valid,
                        "extracted_fields_digest": job.extracted_fields_digest,
                    }),
                )
            })
            .collect();
        Ok(events)
    }
}
