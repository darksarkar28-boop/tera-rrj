//! Deterministic BLAKE3 DKIM signing, MTA-STS enforcement, and WAL CRUD service for `R34-F26`.

use crate::r25_branded_email_edge_inbound_reply_pipe_schema::{
    CommsEmailRequest, CommsEmailResponse, CommsEmailUpdateRequest, DELIVERY_SLA_MS, EVENT_TYPE,
    FEATURE_ID, ROUTE_SHORT, validate_mta_sts_mode, validate_request, validate_subject,
    validate_thread_id,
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

/// Computes a deterministic BLAKE3 digest over canonical DKIM headers and body text.
#[must_use]
pub fn compute_dkim_blake3_digest(
    tenant_id: &str,
    sender_domain: &str,
    dkim_selector: &str,
    from_address: &str,
    recipient_address: &str,
    subject: &str,
    body_text: &str,
) -> String {
    let body_hash = blake3::hash(body_text.as_bytes());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"v=1; a=blake3-ed25519; c=relaxed/relaxed;");
    hasher.update(b"\nd=");
    hasher.update(sender_domain.as_bytes());
    hasher.update(b"; s=");
    hasher.update(dkim_selector.as_bytes());
    hasher.update(b"; t=");
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"\nfrom:");
    hasher.update(from_address.as_bytes());
    hasher.update(b"\nto:");
    hasher.update(recipient_address.as_bytes());
    hasher.update(b"\nsubject:");
    hasher.update(subject.trim().as_bytes());
    hasher.update(b"\nbh=");
    hasher.update(body_hash.to_hex().as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

pub struct CommsEmailService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl CommsEmailService {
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
        req: CommsEmailRequest,
    ) -> Result<(CommsEmailResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "header_and_domain_validate".into(),
                "dkim_blake3_sign".into(),
                "mta_sts_policy_check".into(),
                "wal_delivery_log_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f26-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let mta_sts_enforced = req.mta_sts_mode == "enforce";
        let sla_met = req.delivery_latency_ms <= DELIVERY_SLA_MS;
        let status = if degraded {
            "degraded_queued".to_string()
        } else if req.direction == "inbound_reply" {
            "inbound_routed".to_string()
        } else if mta_sts_enforced {
            "delivered_enforced".to_string()
        } else {
            "delivered_testing".to_string()
        };

        let dkim_digest_blake3 = compute_dkim_blake3_digest(
            tenant_id,
            &req.sender_domain,
            &req.dkim_selector,
            &req.from_address,
            &req.recipient_address,
            &req.subject,
            &req.body_text,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "DKIM_SIGNED", "blake3_dkim_digest_computed");
        chain.push("DKIM_SIGNED", &status, "delivery_log_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = CommsEmailResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            sender_domain: req.sender_domain,
            from_address: req.from_address,
            recipient_address: req.recipient_address,
            subject: req.subject,
            body_text: req.body_text,
            dkim_selector: req.dkim_selector,
            dkim_digest_blake3,
            mta_sts_mode: req.mta_sts_mode,
            mta_sts_enforced,
            direction: req.direction,
            in_reply_to_thread_id: req.in_reply_to_thread_id,
            delivery_latency_ms: req.delivery_latency_ms,
            sla_met,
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
            action: if replayed {
                "replay".to_string()
            } else {
                "create".to_string()
            },
            latency_ms,
            degraded,
            timestamp_ms: ts,
        });

        let mut out: CommsEmailResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<CommsEmailResponse, KernelError> {
        let record = self.repo.get_for_tenant(tenant_id, id).ok_or_else(|| {
            KernelError::NotFound(format!("email delivery record {id} not found"))
        })?;
        let mut out: CommsEmailResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<CommsEmailResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: CommsEmailResponse = serde_json::from_str(&rec.payload_json).ok()?;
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
        req: CommsEmailUpdateRequest,
    ) -> Result<CommsEmailResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(subject) = req.subject {
            validate_subject(&subject)?;
            current.subject = subject;
        }
        if let Some(body_text) = req.body_text {
            if body_text.len() > 65_536 {
                return Err(KernelError::Validation(
                    "body_text cannot exceed 65536 bytes".into(),
                ));
            }
            current.body_text = body_text;
        }
        if let Some(mta_sts_mode) = req.mta_sts_mode {
            validate_mta_sts_mode(&mta_sts_mode)?;
            current.mta_sts_enforced = mta_sts_mode == "enforce";
            current.mta_sts_mode = mta_sts_mode;
        }
        if let Some(delivery_latency_ms) = req.delivery_latency_ms {
            current.delivery_latency_ms = delivery_latency_ms;
            current.sla_met = delivery_latency_ms <= DELIVERY_SLA_MS;
        }
        if let Some(thread_id) = req.in_reply_to_thread_id {
            validate_thread_id(&thread_id)?;
            current.in_reply_to_thread_id = Some(thread_id);
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_queued".to_string()
        } else if current.direction == "inbound_reply" {
            "inbound_routed".to_string()
        } else if current.mta_sts_enforced {
            "delivered_enforced".to_string()
        } else {
            "delivered_testing".to_string()
        };
        current.dkim_digest_blake3 = compute_dkim_blake3_digest(
            tenant_id,
            &current.sender_domain,
            &current.dkim_selector,
            &current.from_address,
            &current.recipient_address,
            &current.subject,
            &current.body_text,
        );

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("DELIVERY_LOGGED", &current.status, "email_edge_updated");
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
                    "stage": "dkim_signed",
                    "sender_domain": item.sender_domain,
                    "dkim_selector": item.dkim_selector,
                    "dkim_digest_blake3": item.dkim_digest_blake3,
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
                    "stage": item.status,
                    "direction": item.direction,
                    "mta_sts_enforced": item.mta_sts_enforced,
                    "sla_met": item.sla_met,
                }),
            ),
        ])
    }
}
