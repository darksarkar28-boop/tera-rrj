//! Embedded analytics schedules and explicitly scoped RS256 issuance for `R34-F23`.

use crate::embed_jwt::{EmbedGrant, EmbedJwtSigner, EmbedJwtVerifier};

use crate::r37_embedded_analytics_executive_dashboards_schema::{
    EVENT_TYPE, FEATURE_ID, RENDER_P95_SLA_MS, ROUTE_SHORT, ReportScheduleRequest,
    ReportScheduleResponse, ReportScheduleUpdateRequest, validate_allowed_widgets,
    validate_cron_schedule, validate_embed_ttl, validate_identifier, validate_request,
};
use std::sync::{Arc, Mutex};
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

pub struct BiAnalyticsService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
    creates: Mutex<()>,
}

impl BiAnalyticsService {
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
            creates: Mutex::new(()),
        }
    }

    pub fn create_or_replay(
        &self,
        tenant_id: &str,
        idempotency_key: &str,
        req: ReportScheduleRequest,
    ) -> Result<(ReportScheduleResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_identifier("tenant_id", tenant_id)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "widget_filter_validate".into(),
                "report_schedule_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f23-{}", &request_digest[..12]));

        validate_identifier("schedule_id", &id)?;
        let storage_id = Self::storage_id(tenant_id, &id)?;
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let sla_met = req.render_p95_ms < RENDER_P95_SLA_MS;
        let status = if degraded {
            "degraded_cached_dashboard".to_string()
        } else if sla_met {
            "active".to_string()
        } else {
            "sla_warning".to_string()
        };

        let schedule_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{}:{}",
                tenant_id,
                req.dashboard_id,
                req.allowed_widgets.join(","),
                req.cron_schedule,
                req.render_p95_ms
            )
            .as_bytes(),
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push("INIT", "VALIDATED", "dashboard_schedule_validated");
        chain.push("VALIDATED", &status, "report_schedule_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = ReportScheduleResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            dashboard_id: req.dashboard_id,
            allowed_widgets: req.allowed_widgets,
            cron_schedule: req.cron_schedule,
            render_p95_ms: req.render_p95_ms,
            sla_met,
            embed_ttl_secs: req.embed_ttl_secs,
            schedule_digest_blake3,
            degraded_mode: degraded,
            execution_plan,
            latency_ms,
            audit_checksum: chain.head().to_string(),
            created_at_ms: ts,
            updated_at_ms: ts,
        };

        let payload_json = serde_json::to_string(&response)?;
        let guard = self.creates.lock().expect("schedule create lock poisoned");
        if let Some(existing) = self.find_schedule(tenant_id, &id)?
            && existing.idempotency_key != idempotency_key
        {
            return Err(KernelError::IdempotencyConflict(
                "Dashboard schedule ID already exists".into(),
            ));
        }
        let (record, replayed) = self.repo.create_idempotent(FeatureStateRecord {
            id: storage_id,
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

        drop(guard);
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

        Self::to_response(record).map(|out| (out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<ReportScheduleResponse, KernelError> {
        let rec = self
            .find_schedule(tenant_id, id)?
            .ok_or_else(|| KernelError::NotFound(format!("Report schedule '{id}' not found")))?;
        Self::to_response(rec)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<ReportScheduleResponse> {
        self.repo
            .list_for_tenant(tenant_id)
            .into_iter()
            .filter_map(|rec| Self::to_response(rec).ok())
            .collect()
    }

    pub fn update_optimistic(
        &self,
        tenant_id: &str,
        id: &str,
        req: ReportScheduleUpdateRequest,
    ) -> Result<ReportScheduleResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let existing = self
            .find_schedule(tenant_id, id)?
            .ok_or_else(|| KernelError::NotFound(format!("Report schedule '{id}' not found")))?;
        let mut resp: ReportScheduleResponse = serde_json::from_str(&existing.payload_json)?;

        let next_widgets = match req.allowed_widgets {
            Some(w) => {
                validate_allowed_widgets(&w)?;
                w
            }
            None => resp.allowed_widgets,
        };
        let next_cron = match req.cron_schedule {
            Some(c) => {
                validate_cron_schedule(&c)?;
                c
            }
            None => resp.cron_schedule,
        };
        let next_render_p95_ms = match req.render_p95_ms {
            Some(ms) if ms > 0 => ms,
            Some(_) => {
                return Err(KernelError::Validation(
                    "render_p95_ms must be greater than 0".into(),
                ));
            }
            None => resp.render_p95_ms,
        };
        let next_ttl = match req.embed_ttl_secs {
            Some(ttl) => {
                validate_embed_ttl(ttl)?;
                ttl
            }
            None => resp.embed_ttl_secs,
        };

        let sla_met = next_render_p95_ms < RENDER_P95_SLA_MS;
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let next_status = if degraded {
            "degraded_cached_dashboard".to_string()
        } else if sla_met {
            "active".to_string()
        } else {
            "sla_warning".to_string()
        };

        resp.allowed_widgets = next_widgets;
        resp.cron_schedule = next_cron;
        resp.render_p95_ms = next_render_p95_ms;
        resp.sla_met = sla_met;
        resp.embed_ttl_secs = next_ttl;
        resp.degraded_mode = degraded;
        resp.schedule_digest_blake3 = blake3_hex(
            format!(
                "{}:{}:{}:{}:{}",
                tenant_id,
                resp.dashboard_id,
                resp.allowed_widgets.join(","),
                resp.cron_schedule,
                resp.render_p95_ms
            )
            .as_bytes(),
        );
        resp.status = next_status.clone();
        resp.updated_at_ms = ts;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &existing.idempotency_key);
        chain.push(&existing.status, &next_status, "report_schedule_updated");
        resp.audit_checksum = chain.head().to_string();
        let next_payload = serde_json::to_string(&resp)?;

        let updated = self.repo.update_optimistic(
            tenant_id,
            &existing.id,
            req.expected_version,
            next_status,
            next_payload,
            chain.head().to_string(),
        )?;

        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f23-upd-{}", updated.id),
            action: "update".to_string(),
            latency_ms: start.elapsed().as_millis() as u64,
            degraded,
            timestamp_ms: ts,
        });

        Self::to_response(updated)
    }

    pub fn soft_delete(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<FeatureStateRecord, KernelError> {
        let existing = self
            .find_schedule(tenant_id, id)?
            .ok_or_else(|| KernelError::NotFound("Report schedule not found".into()))?;
        let mut deleted = self.repo.soft_delete(tenant_id, &existing.id)?;
        deleted.id = id.to_string();
        // Do not expose legacy WAL payloads, which may contain retired preview tokens.
        deleted.payload_json.clear();
        self.otel.push(OtelEvent {
            feature_id: FEATURE_ID.to_string(),
            tenant_id: tenant_id.to_string(),
            correlation_id: format!("corr-f23-del-{}", deleted.id),
            action: "soft_delete".to_string(),
            latency_ms: 0,
            degraded: false,
            timestamp_ms: deleted.updated_at_ms,
        });
        Ok(deleted)
    }

    /// Only call after the host has authorized this subject for the requested schedule.
    pub fn issue_embed_grant(
        &self,
        signer: &EmbedJwtSigner,
        tenant: &str,
        subject: &str,
        id: &str,
        widgets: &[String],
    ) -> Result<EmbedGrant, KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant, ts)?;
        let schedule = self.embed_schedule(tenant, id, ts)?;
        signer.issue(&schedule, subject, widgets)
    }

    /// Validate a token against the current schedule and an independently authenticated subject.
    pub fn verify_embed_widget(
        &self,
        verifier: &EmbedJwtVerifier,
        token: &str,
        tenant: &str,
        subject: &str,
        id: &str,
        widget: &str,
    ) -> Result<(), KernelError> {
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant, ts)?;
        let schedule = self.embed_schedule(tenant, id, ts)?;
        verifier.verify(token, &schedule, subject, widget)
    }

    fn embed_schedule(
        &self,
        tenant: &str,
        id: &str,
        ts: u64,
    ) -> Result<ReportScheduleResponse, KernelError> {
        validate_identifier("tenant_id", tenant)?;
        validate_identifier("schedule_id", id)?;
        if self.resilience.is_tenant_degraded(tenant) || self.resilience.is_circuit_open(tenant, ts)
        {
            return Err(KernelError::RateLimited(
                "Embedded analytics temporarily unavailable".into(),
            ));
        }
        self.get(tenant, id)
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
        let resp = self.get(tenant_id, id)?;
        Ok(vec![
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &resp.id,
                tenant_id,
                &format!("corr-f23-sse-1-{}", resp.id),
                &resp.audit_checksum,
                resp.degraded_mode,
                serde_json::json!({
                    "phase": "dashboard_schedule_validated",
                    "id": resp.id,
                    "dashboard_id": resp.dashboard_id,
                    "embed_ttl_secs": resp.embed_ttl_secs,
                }),
            ),
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &resp.id,
                tenant_id,
                &format!("corr-f23-sse-2-{}", resp.id),
                &resp.audit_checksum,
                resp.degraded_mode,
                serde_json::json!({
                    "phase": "dashboard_schedule_ready",
                    "id": resp.id,
                    "render_p95_ms": resp.render_p95_ms,
                    "sla_met": resp.sla_met,
                    "status": resp.status,
                    "version": resp.version,
                }),
            ),
        ])
    }

    fn storage_id(tenant_id: &str, id: &str) -> Result<String, KernelError> {
        Ok(blake3_hex(&serde_json::to_vec(&(
            FEATURE_ID, tenant_id, id,
        ))?))
    }

    fn find_schedule(
        &self,
        tenant_id: &str,
        id: &str,
    ) -> Result<Option<FeatureStateRecord>, KernelError> {
        let storage_id = Self::storage_id(tenant_id, id)?;
        if let Some(record) = self.repo.get_for_tenant(tenant_id, &storage_id) {
            return Ok(Some(record));
        }
        // Legacy rows used the public ID as the WAL primary key. Match the decoded
        // public ID as well, so an internal storage address cannot become an alias.
        if let Some(record) = self.repo.get_for_tenant(tenant_id, id) {
            let schedule: ReportScheduleResponse = serde_json::from_str(&record.payload_json)?;
            if schedule.id == id {
                return Ok(Some(record));
            }
        }
        Ok(None)
    }

    fn to_response(rec: FeatureStateRecord) -> Result<ReportScheduleResponse, KernelError> {
        let mut out: ReportScheduleResponse = serde_json::from_str(&rec.payload_json)?;
        out.version = rec.version;
        out.status = rec.status;
        out.audit_checksum = rec.audit_checksum;
        out.updated_at_ms = rec.updated_at_ms;
        Ok(out)
    }
}
