//! Local short-lived RS256 dashboard grants. The R37 gateway must negotiate this profile.
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use tera_rrj_kernel::KernelError;

use crate::r37_embedded_analytics_executive_dashboards_schema::{
    MAX_EMBED_TOKEN_TTL_SECS, ReportScheduleResponse, validate_allowed_widgets, validate_embed_ttl,
    validate_identifier,
};

const PROFILE: &str = "tera-rrj-r37-embed+jwt";
const MAX_TOKEN_BYTES: usize = 24 * 1024;

#[derive(Clone)]
pub struct EmbedJwtProfile {
    key_id: String,
    issuer: String,
    audience: String,
}

impl EmbedJwtProfile {
    pub fn new(key_id: &str, issuer: &str, audience: &str) -> Result<Self, KernelError> {
        validate_identifier("key_id", key_id)?;
        if [key_id, issuer, audience].into_iter().any(|s| {
            s.is_empty() || s.len() > 256 || s.trim() != s || s.chars().any(char::is_control)
        }) {
            return Err(KernelError::Validation(
                "Invalid embed JWT configuration".into(),
            ));
        }
        Ok(Self {
            key_id: key_id.into(),
            issuer: issuer.into(),
            audience: audience.into(),
        })
    }
}

#[derive(Serialize, Deserialize)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    tenant: String,
    dashboard: String,
    schedule: String,
    version: u64,
    widgets: Vec<String>,
    iat: u64,
    nbf: u64,
    exp: u64,
}

/// An ephemeral result. Deliberately has no Debug or automatic serialization.
pub struct EmbedGrant {
    pub token: String,
    pub expires_at_epoch_secs: u64,
}

pub struct EmbedJwtSigner {
    profile: EmbedJwtProfile,
    key: EncodingKey,
}

impl EmbedJwtSigner {
    /// PEM supplied by the host secret manager, not by a tenant or request body.
    pub fn from_rsa_pem(profile: EmbedJwtProfile, private_key: &[u8]) -> Result<Self, KernelError> {
        let key = EncodingKey::from_rsa_pem(private_key).map_err(|_| {
            KernelError::Validation("Invalid embed signing key configuration".into())
        })?;
        Ok(Self { profile, key })
    }

    pub(crate) fn issue(
        &self,
        schedule: &ReportScheduleResponse,
        subject: &str,
        widgets: &[String],
    ) -> Result<EmbedGrant, KernelError> {
        validate_identifier("embed_subject", subject)?;
        if subject.trim() != subject {
            return Err(KernelError::Validation("Invalid embed subject".into()));
        }
        validate_embed_ttl(schedule.embed_ttl_secs)?;
        validate_allowed_widgets(widgets)?;
        if widgets
            .iter()
            .any(|widget| !schedule.allowed_widgets.contains(widget))
        {
            return Err(KernelError::Validation(
                "Widget is not permitted for this schedule".into(),
            ));
        }
        let now = jsonwebtoken::get_current_timestamp();
        let exp = now
            .checked_add(schedule.embed_ttl_secs)
            .ok_or_else(|| KernelError::Validation("Invalid embed grant expiry".into()))?;
        let claims = Claims {
            iss: self.profile.issuer.clone(),
            aud: self.profile.audience.clone(),
            sub: subject.into(),
            tenant: schedule.tenant_id.clone(),
            dashboard: schedule.dashboard_id.clone(),
            schedule: schedule.id.clone(),
            version: schedule.version,
            widgets: widgets.to_vec(),
            iat: now,
            nbf: now,
            exp,
        };
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(self.profile.key_id.clone());
        header.typ = Some(PROFILE.into());
        let token = jsonwebtoken::encode(&header, &claims, &self.key)
            .map_err(|_| KernelError::Io(std::io::Error::other("Embed signing failed")))?;
        if token.len() > MAX_TOKEN_BYTES {
            return Err(KernelError::Validation("Embed grant is too large".into()));
        }
        Ok(EmbedGrant {
            token,
            expires_at_epoch_secs: exp,
        })
    }
}

pub struct EmbedJwtVerifier {
    profile: EmbedJwtProfile,
    key: DecodingKey,
    validation: Validation,
}

impl EmbedJwtVerifier {
    /// Accept only an independently configured RSA public key. Never fetch a key from the JWT header.
    pub fn from_rsa_pem(profile: EmbedJwtProfile, public_key: &[u8]) -> Result<Self, KernelError> {
        let key = DecodingKey::from_rsa_pem(public_key).map_err(|_| {
            KernelError::Validation("Invalid embed verification key configuration".into())
        })?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&profile.issuer]);
        validation.set_audience(&[&profile.audience]);
        validation.set_required_spec_claims(&["iss", "aud", "sub", "nbf", "exp"]);
        validation.leeway = 0;
        validation.validate_nbf = true;
        Ok(Self {
            profile,
            key,
            validation,
        })
    }

    pub(crate) fn verify(
        &self,
        token: &str,
        schedule: &ReportScheduleResponse,
        subject: &str,
        widget: &str,
    ) -> Result<(), KernelError> {
        let invalid = || KernelError::Validation("Invalid or unauthorized embed grant".into());
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(invalid());
        }
        let token = jsonwebtoken::decode::<Claims>(token, &self.key, &self.validation)
            .map_err(|_| invalid())?;
        if token.header.kid.as_deref() != Some(self.profile.key_id.as_str())
            || token.header.typ.as_deref() != Some(PROFILE)
        {
            return Err(invalid());
        }
        let c = token.claims;
        let now = jsonwebtoken::get_current_timestamp();
        if c.iat > now
            || c.nbf != c.iat
            || c.exp <= now
            || !c
                .exp
                .checked_sub(c.iat)
                .is_some_and(|ttl| (1..=MAX_EMBED_TOKEN_TTL_SECS).contains(&ttl))
            || c.sub != subject
            || c.tenant != schedule.tenant_id
            || c.dashboard != schedule.dashboard_id
            || c.schedule != schedule.id
            || c.version != schedule.version
            || !c.widgets.iter().any(|w| w == widget)
            || !schedule.allowed_widgets.iter().any(|w| w == widget)
        {
            return Err(invalid());
        }
        Ok(())
    }
}
