//! Thin persistent adapter for `R34-F26` R25 Branded Email Edge & Inbound Reply Pipe.

use crate::r25_branded_email_edge_inbound_reply_pipe_schema::{
    CommsEmailRequest, CommsEmailResponse, CommsEmailUpdateRequest, ENTITY_TABLE,
};
use crate::r25_branded_email_edge_inbound_reply_pipe_service::CommsEmailService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct CommsEmailAdapter {
    pub service: CommsEmailService,
}

impl CommsEmailAdapter {
    pub fn open(
        data_dir: impl AsRef<Path>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
    ) -> Result<Self, KernelError> {
        let repo = Arc::new(WalEntityRepository::open(
            data_dir.as_ref().join(format!("{ENTITY_TABLE}.wal")),
        )?);
        Ok(Self {
            service: CommsEmailService::new(repo, ledger, resilience, otel),
        })
    }

    pub fn create_or_replay(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CommsEmailRequest,
    ) -> Result<(CommsEmailResponse, bool), KernelError> {
        self.service
            .create_or_replay(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<CommsEmailResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<CommsEmailResponse> {
        self.service.list(tenant_id)
    }

    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        req: CommsEmailUpdateRequest,
    ) -> Result<CommsEmailResponse, KernelError> {
        self.service.update_optimistic(tenant_id, id, req)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        self.service.soft_delete(tenant_id, id)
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
