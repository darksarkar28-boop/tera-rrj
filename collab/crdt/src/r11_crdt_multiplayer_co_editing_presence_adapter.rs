//! Thin persistent adapter for `R34-F22` R11 CRDT Multiplayer Co-Editing & Presence.

use crate::r11_crdt_multiplayer_co_editing_presence_schema::{
    CrdtSnapshotRequest, CrdtSnapshotResponse, CrdtSnapshotUpdateRequest, ENTITY_TABLE,
};
use crate::r11_crdt_multiplayer_co_editing_presence_service::CrdtCollabService;
use std::path::Path;
use std::sync::Arc;
use tera_rrj_kernel::{
    CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger,
};

pub struct CrdtCollabAdapter {
    pub service: CrdtCollabService,
}

impl CrdtCollabAdapter {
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
            service: CrdtCollabService::new(repo, ledger, resilience, otel),
        })
    }

    pub fn create_or_replay(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: CrdtSnapshotRequest,
    ) -> Result<(CrdtSnapshotResponse, bool), KernelError> {
        self.service
            .create_or_replay(tenant_id, idempotency_key, req)
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<CrdtSnapshotResponse, KernelError> {
        self.service.get(tenant_id, id)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<CrdtSnapshotResponse> {
        self.service.list(tenant_id)
    }

    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        req: CrdtSnapshotUpdateRequest,
    ) -> Result<CrdtSnapshotResponse, KernelError> {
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
