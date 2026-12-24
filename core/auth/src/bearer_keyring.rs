//! Reloadable bearer keys supplied by an operator-managed secret file.
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::Mac;
use serde::Deserialize;

use crate::{
    AuthConfigError, AuthErrorResponse, HmacSha256, SignedTokenClaims, ValidatedEnvConfig,
    current_time_ms, sign_bearer_token, verify_bearer_token,
};

pub const KEYRING_FILE_ENV: &str = "TERA_RRJ_BEARER_KEYRING_FILE";
const MAX_FILE_BYTES: u64 = 16 * 1024;
const MAX_KEYS: usize = 8;
const MAX_TOKEN_BYTES: usize = 8192;
const MAX_ISSUED_LIFETIME_MS: u64 = 15 * 60 * 1000;

#[derive(Clone)]
pub enum BearerConfig {
    Static(ValidatedEnvConfig),
    Reloading(FileBearerKeyring),
}

impl From<ValidatedEnvConfig> for BearerConfig {
    fn from(config: ValidatedEnvConfig) -> Self {
        Self::Static(config)
    }
}

impl BearerConfig {
    /// If the keyring variable is set, any error is fatal instead of falling back.
    pub fn from_env() -> Result<Self, AuthConfigError> {
        match std::env::var_os(KEYRING_FILE_ENV) {
            Some(path) => Ok(Self::Reloading(FileBearerKeyring::open(path)?)),
            None => Ok(Self::Static(ValidatedEnvConfig::from_env()?)),
        }
    }

    pub fn verify(&self, token: &str, now_ms: u64) -> Result<SignedTokenClaims, AuthErrorResponse> {
        match self {
            Self::Static(config) => verify_bearer_token(token, config, now_ms),
            Self::Reloading(keyring) => keyring.verify(token, now_ms),
        }
    }

    pub fn sign(&self, claims: &SignedTokenClaims) -> Result<String, AuthConfigError> {
        match self {
            Self::Static(config) => sign_bearer_token(claims, config),
            Self::Reloading(keyring) => keyring.sign_at(claims, current_time_ms()),
        }
    }
}

#[derive(Clone)]
pub struct FileBearerKeyring {
    path: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRing {
    active_key_id: String,
    keys: Vec<RawKey>,
    legacy: Option<Legacy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKey {
    id: String,
    secret_b64url: String,
    verify_until_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Legacy {
    key_id: String,
    verify_until_ms: u64,
}

struct Key {
    secret: ValidatedEnvConfig,
    verify_until_ms: Option<u64>,
}

struct Ring {
    active_key_id: String,
    keys: BTreeMap<String, Key>,
    legacy: Option<Legacy>,
}

fn valid_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn invalid() -> AuthErrorResponse {
    AuthErrorResponse::unauthenticated("invalid or expired bearer token")
}

impl Ring {
    fn read(path: &Path) -> Result<Self, AuthConfigError> {
        let file =
            File::open(path).map_err(|_| AuthConfigError::Keyring("cannot open secret file"))?;
        let metadata = file
            .metadata()
            .map_err(|_| AuthConfigError::Keyring("cannot inspect secret file"))?;
        if !metadata.is_file() || metadata.len() > MAX_FILE_BYTES {
            return Err(AuthConfigError::Keyring("invalid secret file type or size"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o037 != 0 {
                return Err(AuthConfigError::Keyring(
                    "secret file permissions are too broad",
                ));
            }
        }
        let mut bytes = Vec::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| AuthConfigError::Keyring("cannot read secret file"))?;
        if bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(AuthConfigError::Keyring("secret file exceeds size limit"));
        }
        let raw: RawRing = serde_json::from_slice(&bytes)
            .map_err(|_| AuthConfigError::Keyring("invalid secret file structure"))?;
        if raw.keys.is_empty() || raw.keys.len() > MAX_KEYS || !valid_id(&raw.active_key_id) {
            return Err(AuthConfigError::Keyring("invalid active key or key count"));
        }
        let mut keys = BTreeMap::new();
        for item in raw.keys {
            if !valid_id(&item.id) || keys.contains_key(&item.id) {
                return Err(AuthConfigError::Keyring("invalid or duplicate key ID"));
            }
            let is_active = item.id == raw.active_key_id;
            if is_active != item.verify_until_ms.is_none() || item.verify_until_ms == Some(0) {
                return Err(AuthConfigError::Keyring(
                    "only the active key may omit a retirement deadline",
                ));
            }
            let secret = URL_SAFE_NO_PAD
                .decode(item.secret_b64url)
                .map_err(|_| AuthConfigError::Keyring("invalid key encoding"))?;
            let secret = ValidatedEnvConfig::from_secret(&secret)?;
            keys.insert(
                item.id,
                Key {
                    secret,
                    verify_until_ms: item.verify_until_ms,
                },
            );
        }
        if !keys.contains_key(&raw.active_key_id) {
            return Err(AuthConfigError::Keyring("active key not present"));
        }
        if raw
            .legacy
            .as_ref()
            .is_some_and(|legacy| legacy.verify_until_ms == 0 || !keys.contains_key(&legacy.key_id))
        {
            return Err(AuthConfigError::Keyring("invalid legacy transition key"));
        }
        Ok(Self {
            active_key_id: raw.active_key_id,
            keys,
            legacy: raw.legacy,
        })
    }

    fn verification_key(&self, id: &str, now_ms: u64) -> Result<&Key, AuthErrorResponse> {
        self.keys
            .get(id)
            .filter(|key| key.verify_until_ms.is_none_or(|deadline| now_ms < deadline))
            .ok_or_else(invalid)
    }
}

impl FileBearerKeyring {
    /// Validate a protected file on startup and re-open its path for each sign or verify.
    /// Publish updates with an atomic rename or a secret-manager projected-file swap.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, AuthConfigError> {
        let path = path.into();
        Ring::read(&path)?;
        Ok(Self { path })
    }

    pub fn sign_at(
        &self,
        claims: &SignedTokenClaims,
        now_ms: u64,
    ) -> Result<String, AuthConfigError> {
        if claims.exp_ms <= now_ms
            || claims.exp_ms.saturating_sub(now_ms) > MAX_ISSUED_LIFETIME_MS
            || claims.tenant_id.trim().is_empty()
            || claims.sub.trim().is_empty()
        {
            return Err(AuthConfigError::Keyring(
                "invalid bearer claims or token lifetime",
            ));
        }
        let ring = Ring::read(&self.path)?;
        let encoded_payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
        let content = format!("v2.{}.{encoded_payload}", ring.active_key_id);
        let key = &ring.keys[&ring.active_key_id].secret;
        let mut mac = HmacSha256::new_from_slice(key.signing_secret()).expect("validated HMAC key");
        mac.update(content.as_bytes());
        let token = format!(
            "{content}.{}",
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        );
        if token.len() > MAX_TOKEN_BYTES {
            return Err(AuthConfigError::Keyring("bearer token exceeds size limit"));
        }
        Ok(token)
    }

    pub fn verify(&self, token: &str, now_ms: u64) -> Result<SignedTokenClaims, AuthErrorResponse> {
        if token.is_empty() || token.len() > MAX_TOKEN_BYTES {
            return Err(invalid());
        }
        let ring = Ring::read(&self.path)
            .map_err(|_| AuthErrorResponse::unauthenticated("bearer keys unavailable"))?;
        let mut fields = token.split('.');
        if let (Some("v2"), Some(id), Some(payload), Some(signature), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) {
            let key = ring.verification_key(id, now_ms)?;
            let tag = URL_SAFE_NO_PAD.decode(signature).map_err(|_| invalid())?;
            let prefix = token.rsplit_once('.').ok_or_else(invalid)?.0;
            let mut mac = HmacSha256::new_from_slice(key.secret.signing_secret())
                .expect("validated HMAC key");
            mac.update(prefix.as_bytes());
            mac.verify_slice(&tag).map_err(|_| invalid())?;
            let bytes = URL_SAFE_NO_PAD.decode(payload).map_err(|_| invalid())?;
            let claims: SignedTokenClaims =
                serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if claims.exp_ms <= now_ms
                || claims.tenant_id.trim().is_empty()
                || claims.sub.trim().is_empty()
            {
                return Err(invalid());
            }
            return Ok(claims);
        }
        let legacy = ring
            .legacy
            .as_ref()
            .filter(|legacy| now_ms < legacy.verify_until_ms)
            .ok_or_else(invalid)?;
        let key = ring.verification_key(&legacy.key_id, now_ms)?;
        verify_bearer_token(token, &key.secret, now_ms)
    }
}
