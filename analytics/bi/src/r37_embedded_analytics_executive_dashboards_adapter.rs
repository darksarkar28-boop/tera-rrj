//! Thin adapter for `R34-F23` R37 Embedded Analytics & Executive Dashboards.

use crate::r37_embedded_analytics_executive_dashboards_schema::{
    ENTITY_TABLE, EmbedTokenClaims, ReportScheduleRequest, ReportScheduleResponse,
    ReportScheduleUpdateRequest, validate_signing_secret,
};
use crate::r37_embedded_analytics_executive_dashboards_service::BiAnalyticsService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OTEL_RING_CAPACITY, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

const DEFAULT_MAX_USAGE_UNITS: u64 = 10_000;
const DEFAULT_RATE_CAPACITY: f64 = 100.0;
const DEFAULT_RATE_REFILL_PER_SEC: f64 = 50.0;

pub struct BiAnalyticsAdapter {
    pub service: BiAnalyticsService,
}

impl BiAnalyticsAdapter {
    pub fn open(data_dir: impl AsRef<Path>, signing_secret: Vec<u8>) -> Result<Self, KernelError> {
        validate_signing_secret(&signing_secret)?;
        let dir = data_dir.as_ref();
        let repo = Arc::new(WalEntityRepository::open(
            dir.join(format!("{ENTITY_TABLE}.wal")),
        )?);
        let ledger = Arc::new(WalUsageLedger::open(
            dir.join("bi_usage_ledger.wal"),
            DEFAULT_MAX_USAGE_UNITS,
        )?);
        let resilience = Arc::new(TenantResilienceController::new(
            DEFAULT_RATE_CAPACITY,
            DEFAULT_RATE_REFILL_PER_SEC,
        ));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let service = BiAnalyticsService::new(repo, ledger, resilience, otel, signing_secret)?;
        Ok(Self { service })
    }

    pub fn create_or_replay(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: ReportScheduleRequest,
    ) -> Result<(ReportScheduleResponse, bool), KernelError> {
        self.service
            .create_or_replay(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<ReportScheduleResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<ReportScheduleResponse> {
        self.service.list(tenant_id)
    }

    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        req: ReportScheduleUpdateRequest,
    ) -> Result<ReportScheduleResponse, KernelError> {
        self.service.update_optimistic(tenant_id, id, req)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        self.service.soft_delete(tenant_id, id)
    }

    pub fn verify_embed_token(
        &self,
        token: &str,
        expected_tenant_id: &str,
        now_epoch_secs: u64,
    ) -> Result<EmbedTokenClaims, KernelError> {
        self.service
            .verify_embed_token(token, expected_tenant_id, now_epoch_secs)
    }

    pub fn set_tenant_degraded(&self, tenant_id: &str, degraded: bool) {
        self.service.set_tenant_degraded(tenant_id, degraded);
    }

    #[must_use]
    pub fn usage_units(&self, tenant_id: &str) -> u64 {
        self.service.usage_units(tenant_id)
    }

    #[must_use]
    pub fn otel_snapshot(&self) -> Vec<OtelEvent> {
        self.service.otel_snapshot()
    }

    pub fn build_sse_events(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Vec<CloudEventEnvelope>, KernelError> {
        self.service.build_sse_events(tenant_id, id)
    }
}
