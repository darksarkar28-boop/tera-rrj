//! Thin adapter for `R34-F27` SSO (SAML/OIDC), SCIM & Immutable Audit Log.

use crate::sso_saml_oidc_scim_immutable_audit_log_schema::{
    ENTITY_TABLE, SsoAssertionClaims, SsoScimConfigRequest, SsoScimConfigResponse,
    SsoScimConfigUpdateRequest, validate_signing_secret,
};
use crate::sso_saml_oidc_scim_immutable_audit_log_service::EnterpriseSsoService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OTEL_RING_CAPACITY, OtelEvent,
    OtelRingBuffer, TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

const DEFAULT_MAX_USAGE_UNITS: u64 = 10_000;
const DEFAULT_RATE_CAPACITY: f64 = 100.0;
const DEFAULT_RATE_REFILL_PER_SEC: f64 = 50.0;

pub struct EnterpriseSsoAdapter {
    pub service: EnterpriseSsoService,
}

impl EnterpriseSsoAdapter {
    pub fn open(data_dir: impl AsRef<Path>, signing_secret: Vec<u8>) -> Result<Self, KernelError> {
        validate_signing_secret(&signing_secret)?;
        let dir = data_dir.as_ref();
        let repo = Arc::new(WalEntityRepository::open(
            dir.join(format!("{ENTITY_TABLE}.wal")),
        )?);
        let ledger = Arc::new(WalUsageLedger::open(
            dir.join("sso_usage_ledger.wal"),
            DEFAULT_MAX_USAGE_UNITS,
        )?);
        let resilience = Arc::new(TenantResilienceController::new(
            DEFAULT_RATE_CAPACITY,
            DEFAULT_RATE_REFILL_PER_SEC,
        ));
        let otel = Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY));
        let service = EnterpriseSsoService::new(repo, ledger, resilience, otel, signing_secret)?;
        Ok(Self { service })
    }

    pub fn create_or_replay(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: SsoScimConfigRequest,
    ) -> Result<(SsoScimConfigResponse, bool), KernelError> {
        self.service
            .create_or_replay(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<SsoScimConfigResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<SsoScimConfigResponse> {
        self.service.list(tenant_id)
    }

    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        req: SsoScimConfigUpdateRequest,
    ) -> Result<SsoScimConfigResponse, KernelError> {
        self.service.update_optimistic(tenant_id, id, req)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        self.service.soft_delete(tenant_id, id)
    }

    pub fn verify_assertion(
        &self,
        token: &str,
        expected_tenant_id: &str,
        now_epoch_secs: u64,
    ) -> Result<SsoAssertionClaims, KernelError> {
        self.service
            .verify_assertion(token, expected_tenant_id, now_epoch_secs)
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
