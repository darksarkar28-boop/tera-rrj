//! Windowed usage aggregation, Stripe entitlement metering, and WAL CRUD service for `R34-F20`.

use crate::stripe_usage_metering_self_serve_billing_schema::{
    BillingEntitlementRequest, BillingEntitlementResponse, BillingEntitlementUpdateRequest,
    BillingPlanTier, EVENT_TYPE, FEATURE_ID, ROUTE_SHORT, UsageWindowSummary, validate_request,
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

/// Computes deterministic windowed usage overage units and overage cost in cents.
#[must_use]
pub fn compute_windowed_overage_cents(
    tier: BillingPlanTier,
    metered_units: u64,
    allow_overage: bool,
) -> (u64, u64) {
    let included = tier.included_units();
    if metered_units <= included {
        return (0, 0);
    }
    let overage_units = metered_units - included;
    if !allow_overage {
        return (overage_units, 0);
    }
    let blocks = overage_units.div_ceil(1_000);
    let cents = blocks.saturating_mul(tier.unit_overage_cents_per_1k());
    (overage_units, cents)
}

pub struct BillingEntitlementService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
}

impl BillingEntitlementService {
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
        req: BillingEntitlementRequest,
    ) -> Result<(BillingEntitlementResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "window_aggregate".into(),
                "entitlement_cache_eval".into(),
                "stripe_meter_sync".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req).unwrap_or_default());
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f20-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let included = req.plan_tier.included_units();
        let (overage_units, overage_cents) =
            compute_windowed_overage_cents(req.plan_tier, req.metered_units, req.allow_overage);

        let hard_cap_exceeded = req
            .hard_cap_units
            .is_some_and(|cap| req.metered_units > cap);
        let entitlement_active =
            !hard_cap_exceeded && (req.metered_units <= included || req.allow_overage);

        let status = if degraded {
            "cached_degraded_entitlement".to_string()
        } else if entitlement_active {
            "active".to_string()
        } else {
            "quota_exceeded".to_string()
        };

        let usage_window = UsageWindowSummary {
            period_start_ms: req.period_start_ms,
            period_end_ms: req.period_end_ms,
            metered_units: req.metered_units,
            included_units: included,
            overage_units,
            overage_cents,
        };

        let entitlement_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{:?}:{}:{}",
                tenant_id, req.stripe_customer_ref, req.plan_tier, req.metered_units, overage_cents
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "METERED", "window_aggregated");
        chain.push("METERED", &status, "entitlement_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = BillingEntitlementResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            stripe_customer_ref: req.stripe_customer_ref,
            plan_tier: req.plan_tier,
            entitlement_active,
            allow_overage: req.allow_overage,
            hard_cap_units: req.hard_cap_units,
            usage_window,
            entitlement_digest_blake3,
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

        let mut out: BillingEntitlementResponse = serde_json::from_str(&record.payload_json)?;
        out.version = record.version;
        out.status = record.status;
        out.audit_checksum = record.audit_checksum;
        out.updated_at_ms = record.updated_at_ms;
        Ok((out, replayed))
    }

    pub fn get(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<BillingEntitlementResponse, KernelError> {
        let rec = self.repo.get_for_tenant(tenant_id, id).ok_or_else(|| {
            KernelError::NotFound(format!("Billing entitlement '{id}' not found"))
        })?;
        Self::to_response(rec)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<BillingEntitlementResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| Self::to_response(rec).ok())
            .collect()
    }

    pub fn update(
        &self,
        tenant_id: &str,
        id: &str,
        req: BillingEntitlementUpdateRequest,
    ) -> Result<BillingEntitlementResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let existing = self.repo.get_for_tenant(tenant_id, id).ok_or_else(|| {
            KernelError::NotFound(format!("Billing entitlement '{id}' not found"))
        })?;
        let mut resp: BillingEntitlementResponse = serde_json::from_str(&existing.payload_json)?;

        let next_tier = req.plan_tier.unwrap_or(resp.plan_tier);
        let next_allow_overage = req.allow_overage.unwrap_or(resp.allow_overage);
        if next_tier == BillingPlanTier::Free && next_allow_overage {
            return Err(KernelError::Validation(
                "Free tier cannot enable metered overage billing".into(),
            ));
        }

        let new_units = resp
            .usage_window
            .metered_units
            .saturating_add(req.additional_metered_units);
        let included = next_tier.included_units();
        let (overage_units, overage_cents) =
            compute_windowed_overage_cents(next_tier, new_units, next_allow_overage);
        resp.plan_tier = next_tier;
        resp.allow_overage = next_allow_overage;
        resp.usage_window.metered_units = new_units;
        resp.usage_window.included_units = included;
        resp.usage_window.overage_units = overage_units;
        resp.usage_window.overage_cents = overage_cents;

        let entitlement_active = !resp.hard_cap_units.is_some_and(|c| new_units > c)
            && (new_units <= included || next_allow_overage);
        resp.entitlement_active = entitlement_active;
        resp.entitlement_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{:?}:{}:{}",
                tenant_id, resp.stripe_customer_ref, next_tier, new_units, overage_cents
            )
            .as_bytes(),
        );
        let next_status = if entitlement_active {
            "active".to_string()
        } else {
            "quota_exceeded".to_string()
        };
        resp.status = next_status.clone();
        resp.updated_at_ms = ts;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &existing.idempotency_key);
        chain.push(&existing.status, &next_status, "usage_window_updated");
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
            correlation_id: format!("corr-f20-upd-{}", updated.id),
            action: "update".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded: false,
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
                &format!("corr-f20-sse-1-{}", resp.id),
                &resp.audit_checksum,
                resp.degraded_mode,
                serde_json::json!({
                    "phase": "window_aggregated",
                    "id": resp.id,
                    "metered_units": resp.usage_window.metered_units,
                    "overage_cents": resp.usage_window.overage_cents,
                }),
            ),
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &resp.id,
                tenant_id,
                &format!("corr-f20-sse-2-{}", resp.id),
                &resp.audit_checksum,
                resp.degraded_mode,
                serde_json::json!({
                    "phase": "entitlement_verified",
                    "id": resp.id,
                    "entitlement_active": resp.entitlement_active,
                    "status": resp.status,
                    "version": resp.version,
                }),
            ),
        ])
    }

    fn to_response(rec: FeatureStateRecord) -> Result<BillingEntitlementResponse, KernelError> {
        let mut out: BillingEntitlementResponse = serde_json::from_str(&rec.payload_json)?;
        out.version = rec.version;
        out.status = rec.status;
        out.audit_checksum = rec.audit_checksum;
        out.updated_at_ms = rec.updated_at_ms;
        Ok(out)
    }
}
