//! Enterprise SSO (SAML 2.0 / OIDC), atomic SCIM 2.0 group-to-role sync, HMAC-SHA256 signed
//! assertions, and WAL-backed immutable audit log service for `R34-F27`.

use crate::sso_saml_oidc_scim_immutable_audit_log_schema::{
    EVENT_TYPE, FEATURE_ID, MAX_ASSERTION_TTL_SECS, ROUTE_SHORT, SsoAssertionClaims,
    SsoScimConfigRequest, SsoScimConfigResponse, SsoScimConfigUpdateRequest,
    default_assertion_ttl_secs, validate_assertion_ttl, validate_identifier,
    validate_idp_entity_id, validate_issuer_url, validate_protocol, validate_request,
    validate_scim_group_mappings, validate_scim_members_count, validate_signing_secret,
    validate_subject,
};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tera_rrj_kernel::{
    AuditChain, CloudEventEnvelope, FeatureStateRecord, KernelError, OtelEvent, OtelRingBuffer,
    TenantResilienceController, WalEntityRepository, WalUsageLedger, compile_bounded_dag,
};

type HmacSha256 = Hmac<Sha256>;

const ASSERTION_TOKEN_VERSION: &str = "sso1";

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

fn compute_config_digest(
    tenant_id: &str,
    protocol: &str,
    issuer_url: &str,
    idp_entity_id: &str,
    scim_group_mappings: &BTreeMap<String, String>,
    scim_members_count: u64,
) -> String {
    let pairs = scim_group_mappings
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",");
    blake3_hex(
        format!("{tenant_id}:{protocol}:{issuer_url}:{idp_entity_id}:{pairs}:{scim_members_count}")
            .as_bytes(),
    )
}

/// Signs an SSO assertion token (`sso1.<payload_hex>.<sig_hex>`) with HMAC-SHA256.
///
/// Fails closed if `secret.len() < 32`, `ttl_secs == 0 || ttl_secs > 3600`, or fields are invalid.
pub fn sign_sso_assertion(
    secret: &[u8],
    tenant_id: &str,
    issuer: &str,
    subject: &str,
    ttl_secs: u64,
    now_epoch_secs: u64,
) -> Result<String, KernelError> {
    validate_signing_secret(secret)?;
    validate_identifier("tenant_id", tenant_id)?;
    validate_issuer_url(issuer)?;
    validate_subject(subject)?;
    validate_assertion_ttl(ttl_secs)?;

    let expires_at_epoch_secs = now_epoch_secs
        .checked_add(ttl_secs)
        .ok_or_else(|| KernelError::Validation("SSO assertion expiration overflow".into()))?;
    let claims = SsoAssertionClaims {
        tenant_id: tenant_id.trim().to_string(),
        issuer: issuer.trim().to_string(),
        subject: subject.trim().to_string(),
        issued_at_epoch_secs: now_epoch_secs,
        expires_at_epoch_secs,
    };
    let payload_bytes = serde_json::to_vec(&claims)?;
    let payload_hex = hex::encode(payload_bytes);
    let signing_input = format!("{ASSERTION_TOKEN_VERSION}.{payload_hex}");
    let sig = compute_hmac_sha256(secret, signing_input.as_bytes())?;
    let sig_hex = hex::encode(sig);
    Ok(format!("{signing_input}.{sig_hex}"))
}

/// Verifies an SSO assertion token using HMAC-SHA256 and `subtle::ConstantTimeEq`.
///
/// Rejects short secrets (`< 32` bytes), malformed tokens, tampered signatures, expired tokens,
/// tokens exceeding the 3600s TTL cap, and cross-tenant reuse.
pub fn verify_sso_assertion(
    secret: &[u8],
    token: &str,
    expected_tenant_id: &str,
    now_epoch_secs: u64,
) -> Result<SsoAssertionClaims, KernelError> {
    validate_signing_secret(secret)?;
    validate_identifier("expected_tenant_id", expected_tenant_id)?;

    let mut parts = token.split('.');
    let version = parts
        .next()
        .ok_or_else(|| KernelError::Validation("SSO assertion missing version segment".into()))?;
    let payload_hex = parts
        .next()
        .ok_or_else(|| KernelError::Validation("SSO assertion missing payload segment".into()))?;
    let sig_hex = parts
        .next()
        .ok_or_else(|| KernelError::Validation("SSO assertion missing signature segment".into()))?;
    if parts.next().is_some() || version != ASSERTION_TOKEN_VERSION {
        return Err(KernelError::Validation(
            "invalid SSO assertion format or version".into(),
        ));
    }

    let provided_sig = hex::decode(sig_hex)
        .map_err(|_| KernelError::Validation("SSO assertion signature is not valid hex".into()))?;
    if provided_sig.len() != 32 {
        return Err(KernelError::Validation(
            "SSO assertion signature length mismatch".into(),
        ));
    }

    let signing_input = format!("{version}.{payload_hex}");
    let expected_sig = compute_hmac_sha256(secret, signing_input.as_bytes())?;
    if !bool::from(expected_sig.as_slice().ct_eq(&provided_sig)) {
        return Err(KernelError::Validation(
            "SSO assertion signature verification failed".into(),
        ));
    }

    let payload_bytes = hex::decode(payload_hex)
        .map_err(|_| KernelError::Validation("SSO assertion payload is not valid hex".into()))?;
    let claims: SsoAssertionClaims = serde_json::from_slice(&payload_bytes)?;

    if claims.expires_at_epoch_secs <= claims.issued_at_epoch_secs {
        return Err(KernelError::Validation(
            "SSO assertion has invalid lifetime bounds".into(),
        ));
    }
    let ttl = claims.expires_at_epoch_secs - claims.issued_at_epoch_secs;
    if ttl > MAX_ASSERTION_TTL_SECS {
        return Err(KernelError::Validation(format!(
            "SSO assertion ttl {ttl}s exceeds max {MAX_ASSERTION_TTL_SECS}s"
        )));
    }
    if claims.expires_at_epoch_secs <= now_epoch_secs {
        return Err(KernelError::Validation("SSO assertion has expired".into()));
    }
    if !bool::from(
        claims
            .tenant_id
            .as_bytes()
            .ct_eq(expected_tenant_id.trim().as_bytes()),
    ) {
        return Err(KernelError::Validation(
            "SSO assertion tenant mismatch (cross-tenant reuse rejected)".into(),
        ));
    }

    Ok(claims)
}

pub struct EnterpriseSsoService {
    repo: Arc<WalEntityRepository>,
    ledger: Arc<WalUsageLedger>,
    resilience: Arc<TenantResilienceController>,
    otel: Arc<OtelRingBuffer>,
    signing_secret: Vec<u8>,
}

impl EnterpriseSsoService {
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
        req: SsoScimConfigRequest,
    ) -> Result<(SsoScimConfigResponse, bool), KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;
        validate_identifier("tenant_id", tenant_id)?;
        validate_request(&req)?;

        let execution_plan = if let Some(dag) = &req.dag {
            compile_bounded_dag(dag)?.execution_order
        } else {
            vec![
                "sso_metadata_validate".into(),
                "scim_group_role_sync".into(),
                "audit_chain_append".into(),
            ]
        };

        let request_digest = blake3_hex(&serde_json::to_vec(&req)?);
        let id = req
            .id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("f27-{}", &request_digest[..12]));

        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let status = if degraded {
            "degraded_local_rbac_cache".to_string()
        } else {
            "active".to_string()
        };

        let protocol = req.protocol.trim().to_string();
        let issuer_url = req.issuer_url.trim().to_string();
        let idp_entity_id = req.idp_entity_id.trim().to_string();
        let assertion_subject = req
            .assertion_subject
            .as_deref()
            .map(str::trim)
            .unwrap_or(&idp_entity_id);
        let assertion_ttl_secs = req
            .assertion_ttl_secs
            .unwrap_or_else(default_assertion_ttl_secs);
        let issued_secs = now_epoch_secs();
        let sso_assertion = sign_sso_assertion(
            &self.signing_secret,
            tenant_id,
            &issuer_url,
            assertion_subject,
            assertion_ttl_secs,
            issued_secs,
        )?;
        let assertion_expires_at_epoch_secs = issued_secs.saturating_add(assertion_ttl_secs);

        let config_digest_blake3 = compute_config_digest(
            tenant_id,
            &protocol,
            &issuer_url,
            &idp_entity_id,
            &req.scim_group_mappings,
            req.scim_members_count,
        );

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, &id, idempotency_key);
        chain.push(
            "INIT",
            "ASSERTION_SIGNED",
            "sso_assertion_signed_hmac_sha256",
        );
        chain.push("ASSERTION_SIGNED", &status, "scim_group_sync_persisted");

        let latency_ms = start.elapsed().as_millis() as u64;
        let response = SsoScimConfigResponse {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            feature_id: FEATURE_ID.to_string(),
            version: 1,
            status: status.clone(),
            protocol,
            issuer_url,
            idp_entity_id,
            scim_group_mappings: req.scim_group_mappings,
            scim_members_count: req.scim_members_count,
            sso_assertion,
            assertion_ttl_secs,
            assertion_expires_at_epoch_secs,
            config_digest_blake3,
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

    pub fn get(&self, tenant_id: &str, id: &str) -> Result<SsoScimConfigResponse, KernelError> {
        let rec = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("SSO/SCIM config '{id}' not found")))?;
        Self::to_response(rec)
    }

    #[must_use]
    pub fn list(&self, tenant_id: &str) -> Vec<SsoScimConfigResponse> {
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
        req: SsoScimConfigUpdateRequest,
    ) -> Result<SsoScimConfigResponse, KernelError> {
        let start = Instant::now();
        let ts = now_ms();
        self.resilience.check_rate_limit(tenant_id, ts)?;

        let existing = self
            .repo
            .get_for_tenant(tenant_id, id)
            .ok_or_else(|| KernelError::NotFound(format!("SSO/SCIM config '{id}' not found")))?;
        let mut resp: SsoScimConfigResponse = serde_json::from_str(&existing.payload_json)?;

        let next_protocol = match req.protocol {
            Some(p) => {
                validate_protocol(&p)?;
                p.trim().to_string()
            }
            None => resp.protocol,
        };
        let next_issuer = match req.issuer_url {
            Some(u) => {
                validate_issuer_url(&u)?;
                u.trim().to_string()
            }
            None => resp.issuer_url,
        };
        let next_entity_id = match req.idp_entity_id {
            Some(e) => {
                validate_idp_entity_id(&e)?;
                e.trim().to_string()
            }
            None => resp.idp_entity_id,
        };
        let next_mappings = match req.scim_group_mappings {
            Some(m) => {
                validate_scim_group_mappings(&m)?;
                m
            }
            None => resp.scim_group_mappings,
        };
        let next_members_count = match req.scim_members_count {
            Some(c) => {
                validate_scim_members_count(c)?;
                c
            }
            None => resp.scim_members_count,
        };
        let next_ttl = match req.assertion_ttl_secs {
            Some(ttl) => {
                validate_assertion_ttl(ttl)?;
                ttl
            }
            None => resp.assertion_ttl_secs,
        };

        let issued_secs = now_epoch_secs();
        let next_assertion = sign_sso_assertion(
            &self.signing_secret,
            tenant_id,
            &next_issuer,
            &next_entity_id,
            next_ttl,
            issued_secs,
        )?;
        let degraded = self.resilience.is_tenant_degraded(tenant_id)
            || self.resilience.is_circuit_open(tenant_id, ts);
        let next_status = if degraded {
            "degraded_local_rbac_cache".to_string()
        } else {
            "active".to_string()
        };

        resp.protocol = next_protocol;
        resp.issuer_url = next_issuer;
        resp.idp_entity_id = next_entity_id;
        resp.scim_group_mappings = next_mappings;
        resp.scim_members_count = next_members_count;
        resp.assertion_ttl_secs = next_ttl;
        resp.sso_assertion = next_assertion;
        resp.assertion_expires_at_epoch_secs = issued_secs.saturating_add(next_ttl);
        resp.degraded_mode = degraded;
        resp.config_digest_blake3 = compute_config_digest(
            tenant_id,
            &resp.protocol,
            &resp.issuer_url,
            &resp.idp_entity_id,
            &resp.scim_group_mappings,
            resp.scim_members_count,
        );
        resp.status = next_status.clone();
        resp.updated_at_ms = ts;

        let mut chain = AuditChain::new(FEATURE_ID, tenant_id, id, &existing.idempotency_key);
        chain.push(&existing.status, &next_status, "scim_group_sync_updated");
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
            correlation_id: format!("corr-f27-upd-{}", updated.id),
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
            correlation_id: format!("corr-f27-del-{}", deleted.id),
            action: "soft_delete".to_string(),
            latency_ms: 0,
            degraded: false,
            timestamp_ms: deleted.updated_at_ms,
        });
        Ok(deleted)
    }

    pub fn verify_assertion(
        &self,
        token: &str,
        expected_tenant_id: &str,
        now_epoch_secs: u64,
    ) -> Result<SsoAssertionClaims, KernelError> {
        verify_sso_assertion(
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
                &format!("corr-f27-sse-1-{}", resp.id),
                &resp.audit_checksum,
                resp.degraded_mode,
                serde_json::json!({
                    "phase": "sso_assertion_signed",
                    "id": resp.id,
                    "protocol": resp.protocol,
                    "issuer_url": resp.issuer_url,
                    "assertion_ttl_secs": resp.assertion_ttl_secs,
                }),
            ),
            CloudEventEnvelope::new(
                EVENT_TYPE,
                ROUTE_SHORT,
                &resp.id,
                tenant_id,
                &format!("corr-f27-sse-2-{}", resp.id),
                &resp.audit_checksum,
                resp.degraded_mode,
                serde_json::json!({
                    "phase": "scim_group_sync_committed",
                    "id": resp.id,
                    "idp_entity_id": resp.idp_entity_id,
                    "scim_members_count": resp.scim_members_count,
                    "status": resp.status,
                    "version": resp.version,
                }),
            ),
        ])
    }

    fn to_response(rec: FeatureStateRecord) -> Result<SsoScimConfigResponse, KernelError> {
        let mut out: SsoScimConfigResponse = serde_json::from_str(&rec.payload_json)?;
        out.version = rec.version;
        out.status = rec.status;
        out.audit_checksum = rec.audit_checksum;
        out.updated_at_ms = rec.updated_at_ms;
        Ok(out)
    }
}
