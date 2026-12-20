//! ICU extraction, RTL detection, regional compliance pack validation, and WAL CRUD service for `R34-F33`.

use crate::full_i18n_rtl_regional_compliance_pack_schema::{
    EVENT_TYPE, FEATURE_ID, I18nPackRequest, I18nPackResponse, I18nPackUpdateRequest, ROUTE_SHORT,
    SLA_MAX_GZIPPED_BYTES, validate_compliance_pack, validate_gzipped_bytes, validate_icu_messages,
    validate_request,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger, blake3_hex,
    compile_bounded_dag, now_ms,
};

/// Returns `"rtl"` for `ar`, `he`, `fa`, `ur` locale prefixes (case-insensitive) and `"ltr"` otherwise.
#[must_use]
pub fn detect_text_direction(locale: &str) -> &'static str {
    let lower = locale.trim().to_ascii_lowercase();
    let primary = lower.split(['-', '_']).next().unwrap_or("");
    match primary {
        "ar" | "he" | "fa" | "ur" => "rtl",
        _ => "ltr",
    }
}

/// Computes a deterministic BLAKE3 digest for an i18n override bundle.
#[must_use]
pub fn compute_bundle_digest_blake3(
    tenant_id: &str,
    locale: &str,
    text_direction: &str,
    compliance_pack: &str,
    gzipped_bytes: u32,
    messages: &BTreeMap<String, String>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(FEATURE_ID.as_bytes());
    hasher.update(b"|");
    hasher.update(tenant_id.as_bytes());
    hasher.update(b"|");
    hasher.update(locale.as_bytes());
    hasher.update(b"|");
    hasher.update(text_direction.as_bytes());
    hasher.update(b"|");
    hasher.update(compliance_pack.as_bytes());
    hasher.update(b"|");
    hasher.update(gzipped_bytes.to_be_bytes().as_slice());
    for (k, v) in messages {
        hasher.update(b"|");
        hasher.update((k.len() as u64).to_be_bytes().as_slice());
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update((v.len() as u64).to_be_bytes().as_slice());
        hasher.update(v.as_bytes());
    }
    hex::encode(hasher.finalize().as_bytes())
}

pub struct I18nPackService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl I18nPackService {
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
        req: I18nPackRequest,
    ) -> Result<(I18nPackResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "icu_message_extraction".into(),
                "rtl_and_compliance_validation".into(),
                "blake3_bundle_digest".into(),
                "wal_bundle_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f33-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let text_direction = detect_text_direction(&req.locale);
        let sla_met = req.gzipped_bytes <= SLA_MAX_GZIPPED_BYTES;
        let status = if degraded {
            "degraded_fallback".to_string()
        } else {
            "compiled".to_string()
        };

        let bundle_digest_blake3 = compute_bundle_digest_blake3(
            tenant_id,
            &req.locale,
            text_direction,
            &req.compliance_pack,
            req.gzipped_bytes,
            &req.messages,
        );
        let message_count = req.messages.len();

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "VALIDATED", "icu_rtl_compliance_validated");
        chain.push("VALIDATED", &status, "bundle_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = I18nPackResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            locale: req.locale,
            text_direction: text_direction.to_string(),
            compliance_pack: req.compliance_pack,
            messages: req.messages,
            message_count,
            gzipped_bytes: req.gzipped_bytes,
            sla_met,
            bundle_digest_blake3,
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

        let mut out: I18nPackResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<I18nPackResponse, KernelError> {
        let record = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("i18n bundle '{id}' not found")))?;
        let mut out: I18nPackResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok(out)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<I18nPackResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| {
                let mut out: I18nPackResponse = serde_json::from_str(&rec.payload_json).ok()?;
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
        req: I18nPackUpdateRequest,
    ) -> Result<I18nPackResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let mut current = self.get(tenant_id, id)?;
        if let Some(compliance_pack) = req.compliance_pack {
            validate_compliance_pack(&compliance_pack)?;
            current.compliance_pack = compliance_pack;
        }
        if let Some(messages) = req.messages {
            validate_icu_messages(&messages)?;
            current.message_count = messages.len();
            current.messages = messages;
        }
        if let Some(gzipped_bytes) = req.gzipped_bytes {
            validate_gzipped_bytes(gzipped_bytes)?;
            current.gzipped_bytes = gzipped_bytes;
            current.sla_met = gzipped_bytes <= SLA_MAX_GZIPPED_BYTES;
        }

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        current.degraded_mode = degraded;
        current.status = if degraded {
            "degraded_fallback".to_string()
        } else {
            "compiled".to_string()
        };
        current.bundle_digest_blake3 = compute_bundle_digest_blake3(
            tenant_id,
            &current.locale,
            &current.text_direction,
            &current.compliance_pack,
            current.gzipped_bytes,
            &current.messages,
        );

        let mut chain = AuditChain::new(
            FEATURE_ID,
            tenant_id,
            id,
            &format!("update-v{}", req.expected_version),
        );
        chain.push("COMPILED", &current.status, "i18n_bundle_updated");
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
            action: "update_optimistic".to_string(),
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
            action: "soft_delete".to_string(),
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
                    "stage": "validated",
                    "locale": item.locale,
                    "text_direction": item.text_direction,
                    "compliance_pack": item.compliance_pack,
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
                    "stage": "compiled",
                    "bundle_digest_blake3": item.bundle_digest_blake3,
                    "gzipped_bytes": item.gzipped_bytes,
                    "sla_met": item.sla_met,
                }),
            ),
        ])
    }
}
