//! Embedded analytics, HMAC-SHA256 signed embed token minting, and WAL CRUD service for `R34-F23`.

use crate::r37_embedded_analytics_executive_dashboards_schema::{
    EVENT_TYPE, EmbedTokenClaims, FEATURE_ID, MAX_EMBED_TOKEN_TTL_SECS, RENDER_P95_SLA_MS,
    ROUTE_SHORT, ReportScheduleRequest, ReportScheduleResponse, ReportScheduleUpdateRequest,
    validate_allowed_widgets, validate_cron_schedule, validate_embed_ttl, validate_identifier,
    validate_request, validate_signing_secret,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger, compile_bounded_dag,
};

type HmacSha256 = Hmac<Sha256>;

const EMBED_TOKEN_VERSION: &str = "emb1";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn now_epoch_secs() -> u64 {
    now_ms() / 1_000
}

fn blake3_hex(bytes: &[u8]) -> String {
    hex::encode(blake3::hash(bytes).as_bytes())
}

fn compute_hmac_sha256(secret: &[u8], data: &[u8]) -> Result<[u8; 32], KernelError> {
    validate_signing_secret(secret)?;
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|_| KernelError::Validation("invalid HMAC signing key".into()))?;
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    Ok(out)
}

/// Mints a short-lived HMAC-SHA256 signed embed token (`emb1.<payload_hex>.<sig_hex>`).
///
/// Fails closed if `secret.len() < 32`, `ttl_secs == 0 || ttl_secs > 900`, or identifiers are invalid.
pub fn mint_signed_embed_token(
    secret: &[u8],
    tenant_id: &str,
    dashboard_id: &str,
    ttl_secs: u64,
    now_epoch_secs: u64,
) -> Result<String, KernelError> {
    validate_signing_secret(secret)?;
    validate_identifier("tenant_id", tenant_id)?;
    validate_identifier("dashboard_id", dashboard_id)?;
    validate_embed_ttl(ttl_secs)?;

    let expires_at_epoch_secs = now_epoch_secs
        .checked_add(ttl_secs)
        .ok_or_else(|| KernelError::Validation("embed token expiration overflow".into()))?;
    let claims = EmbedTokenClaims {
        tenant_id: tenant_id.trim().to_string(),
        dashboard_id: dashboard_id.trim().to_string(),
        issued_at_epoch_secs: now_epoch_secs,
        expires_at_epoch_secs,
    };
    let payload_bytes = serde_json::to_vec(&claims)?;
    let payload_hex = hex::encode(payload_bytes);
    let signing_input = format!("{EMBED_TOKEN_VERSION}.{payload_hex}");
    let sig = compute_hmac_sha256(secret, signing_input.as_bytes())?;
    let sig_hex = hex::encode(sig);
    Ok(format!("{signing_input}.{sig_hex}"))
}

/// Verifies a signed embed token using HMAC-SHA256 and `subtle::ConstantTimeEq`.
///
/// Rejects short secrets (`< 32` bytes), malformed tokens, bad signatures, expired tokens,
/// tokens exceeding the 900s TTL cap, and cross-tenant reuse.
pub fn verify_signed_embed_token(
    secret: &[u8],
    token: &str,
    expected_tenant_id: &str,
    now_epoch_secs: u64,
) -> Result<EmbedTokenClaims, KernelError> {
    validate_signing_secret(secret)?;
    validate_identifier("expected_tenant_id", expected_tenant_id)?;

    let mut parts = token.split('.');
    let version = parts
        .next()
        .ok_or_else(|| KernelError::Validation("embed token missing version segment".into()))?;
    let payload_hex = parts
        .next()
        .ok_or_else(|| KernelError::Validation("embed token missing payload segment".into()))?;
    let sig_hex = parts
        .next()
        .ok_or_else(|| KernelError::Validation("embed token missing signature segment".into()))?;
    if parts.next().is_some() || version != EMBED_TOKEN_VERSION {
        return Err(KernelError::Validation(
            "invalid embed token format or version".into(),
        ));
    }

    let provided_sig = hex::decode(sig_hex)
        .map_err(|_| KernelError::Validation("embed token signature is not valid hex".into()))?;
    if provided_sig.len() != 32 {
        return Err(KernelError::Validation(
            "embed token signature length mismatch".into(),
        ));
    }

    let signing_input = format!("{version}.{payload_hex}");
    let expected_sig = compute_hmac_sha256(secret, signing_input.as_bytes())?;
    if !bool::from(expected_sig.as_slice().ct_eq(&provided_sig)) {
        return Err(KernelError::Validation(
            "embed token signature verification failed".into(),
        ));
    }

    let payload_bytes = hex::decode(payload_hex)
        .map_err(|_| KernelError::Validation("embed token payload is not valid hex".into()))?;
    let claims: EmbedTokenClaims = serde_json::from_slice(&payload_bytes)?;

    if claims.expires_at_epoch_secs <= claims.issued_at_epoch_secs {
        return Err(KernelError::Validation(
            "embed token has invalid lifetime bounds".into(),
        ));
    }
    let ttl = claims.expires_at_epoch_secs - claims.issued_at_epoch_secs;
    if ttl > MAX_EMBED_TOKEN_TTL_SECS {
        return Err(KernelError::Validation(format!(
            "embed token ttl {ttl}s exceeds max {MAX_EMBED_TOKEN_TTL_SECS}s"
        )));
    }
    if claims.expires_at_epoch_secs <= now_epoch_secs {
        return Err(KernelError::Validation("embed token has expired".into()));
    }
    if !bool::from(
        claims
            .tenant_id
            .as_bytes()
            .ct_eq(expected_tenant_id.trim().as_bytes()),
    ) {
        return Err(KernelError::Validation(
            "embed token tenant mismatch (cross-tenant reuse rejected)".into(),
        ));
    }

    Ok(claims)
}

pub struct BiAnalyticsService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
    signing_secret: Vec<u8>,
}

impl BiAnalyticsService {
    pub fn new(
        repo: Arc<WalEntityRepository>,
        ledger: Arc<WalUsageLedger>,
        resilience: Arc<TenantResilienceController>,
        otel: Arc<OtelRingBuffer>,
        signing_secret: Vec<u8>,
    ) -> Result<Self, KernelError> {
        validate_signing_secret(&signing_secret)?;
        Ok(Self {
            repo,
            ledger,
            resilience,
            otel,
            signing_secret,
        })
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
                "embed_token_mint".into(),
                "report_schedule_persist".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f23-{}", &request_digest[..12]));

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

        let issued_secs = now_epoch_secs();
        let embed_token = mint_signed_embed_token(
            &self.signing_secret,
            tenant_id,
            &req.dashboard_id,
            req.embed_ttl_secs,
            issued_secs,
        )?;
        let embed_token_expires_at_epoch_secs = issued_secs.saturating_add(req.embed_ttl_secs);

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
        chain.push("INIT", "TOKEN_MINTED", "embed_token_signed_hmac_sha256");
        chain.push("TOKEN_MINTED", &status, "report_schedule_persisted");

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
            embed_token,
            embed_ttl_secs: req.embed_ttl_secs,
            embed_token_expires_at_epoch_secs,
            schedule_digest_blake3,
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

        Self::to_response(record).map(|out| (out, replayed))
    }

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<ReportScheduleResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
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
            .repo
            .get_for_tenant(tenant_id, id)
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

        let issued_secs = now_epoch_secs();
        let next_token = mint_signed_embed_token(
            &self.signing_secret,
            tenant_id,
            &resp.dashboard_id,
            next_ttl,
            issued_secs,
        )?;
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
        resp.embed_token = next_token;
        resp.embed_token_expires_at_epoch_secs = issued_secs.saturating_add(next_ttl);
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
            id,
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
        let deleted = self.repo.soft_delete(tenant_id, id)?;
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

    pub fn verify_embed_token(
        &self,
        token: &str,
        expected_tenant_id: &str,
        now_epoch_secs: u64,
    ) -> Result<EmbedTokenClaims, KernelError> {
        verify_signed_embed_token(
            &self.signing_secret,
            token,
            expected_tenant_id,
            now_epoch_secs,
        )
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
                    "phase": "embed_token_minted",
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

    fn to_response(rec: FeatureStateRecord) -> Result<ReportScheduleResponse, KernelError> {
        let mut out: ReportScheduleResponse = serde_json::from_str(&rec.payload_json)?;
        out.version = rec.version;
        out.status = rec.status;
        out.audit_checksum = rec.audit_checksum;
        out.updated_at_ms = rec.updated_at_ms;
        Ok(out)
    }
}
