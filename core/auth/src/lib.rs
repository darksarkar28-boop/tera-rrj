//! Centralized fail-closed server-side authentication, tenant isolation, and RBAC guard
//! for `tera-rrj` (`OWN-02`).
//!
//! Security guarantees:
//! - Real credential extraction only: `X-API-Key` (SHA-256 lookup in persistent store),
//!   `Cookie: tera_rrj_session=<token>` (SHA-256 lookup in persistent store), or
//!   `Authorization: Bearer <token>` (HMAC-SHA256 signed payload verified in constant time
//!   against validated `TERA_RRJ_SIGNING_SECRET`).
//! - Never trusts spoofable headers (`x-actor-roles`, `x-actor-permissions`, `x-token-tenant`,
//!   or unverified `x-tenant-id` / `x-actor-id`).
//! - Fail-closed HTTP semantics: `401 UNAUTHENTICATED`, `403 TENANT_HEADER_MISMATCH`,
//!   `403 TENANT_MISMATCH`, `403 FORBIDDEN_ROLE`, all paired with `Cache-Control: no-store`.

#[cfg(feature = "postgres")]
pub mod pg;

mod bearer_keyring;
pub use bearer_keyring::{BearerConfig, FileBearerKeyring, KEYRING_FILE_ENV};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Environment variable storing the production HMAC-SHA256 signing secret (>= 32 bytes).
pub const SIGNING_SECRET_ENV: &str = "TERA_RRJ_SIGNING_SECRET";

/// Minimum required length for the HMAC signing secret in bytes.
pub const MIN_SIGNING_SECRET_BYTES: usize = 32;

/// Mandatory cache control header for all auth responses.
pub const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// Validated runtime configuration loaded strictly from environment variables or explicit injection.
#[derive(Clone)]
pub struct ValidatedEnvConfig {
    signing_secret: Vec<u8>,
}

impl std::fmt::Debug for ValidatedEnvConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ValidatedEnvConfig").finish_non_exhaustive()
    }
}

impl ValidatedEnvConfig {
    /// Loads and validates `TERA_RRJ_SIGNING_SECRET` from process environment.
    pub fn from_env() -> Result<Self, AuthConfigError> {
        let raw = std::env::var(SIGNING_SECRET_ENV)
            .map_err(|_| AuthConfigError::MissingSigningSecret(SIGNING_SECRET_ENV))?;
        Self::from_secret(raw.as_bytes())
    }

    /// Validates an explicitly supplied signing secret (for tests or composition roots).
    pub fn from_secret(secret: &[u8]) -> Result<Self, AuthConfigError> {
        if secret.len() < MIN_SIGNING_SECRET_BYTES {
            return Err(AuthConfigError::WeakSigningSecret {
                min_bytes: MIN_SIGNING_SECRET_BYTES,
                actual_bytes: secret.len(),
            });
        }
        Ok(Self {
            signing_secret: secret.to_vec(),
        })
    }

    /// Returns the validated signing secret bytes.
    #[must_use]
    pub fn signing_secret(&self) -> &[u8] {
        &self.signing_secret
    }
}

/// Configuration errors when initializing the centralized auth guard.
#[derive(Debug, Error)]
pub enum AuthConfigError {
    #[cfg(feature = "postgres")]
    #[error("PostgreSQL auth storage error: {0}")]
    PostgresStorage(&'static str),
    #[error("required environment variable `{0}` is not set")]
    MissingSigningSecret(&'static str),
    #[error("bearer keyring error: {0}")]
    Keyring(&'static str),
    #[error("signing secret must be at least {min_bytes} bytes, got {actual_bytes}")]
    WeakSigningSecret {
        min_bytes: usize,
        actual_bytes: usize,
    },
    #[error("persistent auth store I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("persistent auth store serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Canonical RBAC permission tiers enforced across `tera-rrj`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequiredRole {
    Read,
    Write,
    Admin,
}

impl RequiredRole {
    /// Returns true if the principal's verified roles satisfy this required tier.
    #[must_use]
    pub fn is_satisfied_by(self, roles: &[String]) -> bool {
        if roles.is_empty() {
            return false;
        }
        roles.iter().any(|r| {
            let norm = r.trim().to_ascii_lowercase();
            match self {
                RequiredRole::Read => {
                    matches!(
                        norm.as_str(),
                        "admin" | "operator" | "ocr:write" | "ocr:read" | "viewer"
                    )
                }
                RequiredRole::Write => {
                    matches!(norm.as_str(), "admin" | "operator" | "ocr:write")
                }
                RequiredRole::Admin => norm == "admin",
            }
        })
    }
}

/// Authenticated principal resolved strictly from verified server-side credentials.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthenticatedPrincipal {
    pub tenant_id: String,
    pub actor_id: String,
    pub roles: Vec<String>,
    pub auth_method: String,
}

/// Persistent API key record stored by SHA-256 hash (raw API keys are never persisted).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApiKeyRecord {
    pub id: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub key_hash_sha256: String,
    pub roles: Vec<String>,
    pub revoked_at_ms: Option<u64>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

/// Persistent session record stored by SHA-256 hash.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub tenant_id: String,
    pub actor_id: String,
    pub session_hash_sha256: String,
    pub roles: Vec<String>,
    pub expires_at_ms: u64,
    pub revoked_at_ms: Option<u64>,
    pub created_at_ms: u64,
}

/// Signed Bearer token claims verified via HMAC-SHA256.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignedTokenClaims {
    pub sub: String,
    pub tenant_id: String,
    pub roles: Vec<String>,
    pub exp_ms: u64,
}

/// Structured fail-closed error returned by `AuthGuard`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthErrorResponse {
    pub status_code: u16,
    pub code: String,
    pub message: String,
    pub cache_control: String,
}

impl AuthErrorResponse {
    #[must_use]
    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self {
            status_code: 401,
            code: "UNAUTHENTICATED".to_string(),
            message: message.into(),
            cache_control: CACHE_CONTROL_NO_STORE.to_string(),
        }
    }

    #[must_use]
    pub fn forbidden(code: &str, message: impl Into<String>) -> Self {
        Self {
            status_code: 403,
            code: code.to_string(),
            message: message.into(),
            cache_control: CACHE_CONTROL_NO_STORE.to_string(),
        }
    }
}

/// Incoming HTTP auth headers extracted from any transport (Axum, Actix, CLI, tests).
#[derive(Clone, Debug, Default)]
pub struct IncomingAuthHeaders {
    pub authorization: Option<String>,
    pub api_key: Option<String>,
    pub cookie: Option<String>,
    pub tenant_header: Option<String>,
}

/// Trait abstracting persistent storage of API keys and sessions (WAL file, SQLite, PostgreSQL).
pub trait AuthStore: Send + Sync {
    fn lookup_api_key_by_hash(&self, key_hash_sha256: &str) -> Option<ApiKeyRecord>;
    fn lookup_session_by_hash(&self, session_hash_sha256: &str) -> Option<SessionRecord>;
    fn upsert_api_key(&self, record: ApiKeyRecord) -> Result<(), AuthConfigError>;
    fn revoke_api_key(&self, key_hash_sha256: &str, now_ms: u64) -> Result<bool, AuthConfigError>;
    fn upsert_session(&self, record: SessionRecord) -> Result<(), AuthConfigError>;
    fn revoke_session(
        &self,
        session_hash_sha256: &str,
        now_ms: u64,
    ) -> Result<bool, AuthConfigError>;
}

#[derive(Default, Serialize, Deserialize)]
struct PersistedAuthSnapshot {
    api_keys: BTreeMap<String, ApiKeyRecord>,
    sessions: BTreeMap<String, SessionRecord>,
}

/// File-backed atomic persistent auth repository (`tera_rrj_auth_store.json` + fsync rename).
pub struct PersistentFileAuthStore {
    path: PathBuf,
    state: RwLock<PersistedAuthSnapshot>,
}

impl PersistentFileAuthStore {
    /// Opens or initializes the persistent auth store on disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthConfigError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let snapshot = if path.exists() {
            let bytes = fs::read(&path)?;
            if bytes.is_empty() {
                PersistedAuthSnapshot::default()
            } else {
                serde_json::from_slice(&bytes)?
            }
        } else {
            PersistedAuthSnapshot::default()
        };
        Ok(Self {
            path,
            state: RwLock::new(snapshot),
        })
    }

    fn flush_locked(&self, snapshot: &PersistedAuthSnapshot) -> Result<(), AuthConfigError> {
        let tmp_path = self.path.with_extension("json.tmp");
        let payload = serde_json::to_vec_pretty(snapshot)?;
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        fs::rename(&tmp_path, &self.path)?;
        Ok(())
    }
}

impl AuthStore for PersistentFileAuthStore {
    fn lookup_api_key_by_hash(&self, key_hash_sha256: &str) -> Option<ApiKeyRecord> {
        let guard = self.state.read().ok()?;
        guard.api_keys.get(key_hash_sha256).cloned()
    }

    fn lookup_session_by_hash(&self, session_hash_sha256: &str) -> Option<SessionRecord> {
        let guard = self.state.read().ok()?;
        guard.sessions.get(session_hash_sha256).cloned()
    }

    fn upsert_api_key(&self, record: ApiKeyRecord) -> Result<(), AuthConfigError> {
        let mut guard = self.state.write().expect("auth store write lock poisoned");
        guard
            .api_keys
            .insert(record.key_hash_sha256.clone(), record);
        self.flush_locked(&guard)
    }

    fn revoke_api_key(&self, key_hash_sha256: &str, now_ms: u64) -> Result<bool, AuthConfigError> {
        let mut guard = self.state.write().expect("auth store write lock poisoned");
        if let Some(rec) = guard.api_keys.get_mut(key_hash_sha256) {
            rec.revoked_at_ms = Some(now_ms);
            rec.updated_at_ms = now_ms;
            self.flush_locked(&guard)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn upsert_session(&self, record: SessionRecord) -> Result<(), AuthConfigError> {
        let mut guard = self.state.write().expect("auth store write lock poisoned");
        guard
            .sessions
            .insert(record.session_hash_sha256.clone(), record);
        self.flush_locked(&guard)
    }

    fn revoke_session(
        &self,
        session_hash_sha256: &str,
        now_ms: u64,
    ) -> Result<bool, AuthConfigError> {
        let mut guard = self.state.write().expect("auth store write lock poisoned");
        if let Some(rec) = guard.sessions.get_mut(session_hash_sha256) {
            rec.revoked_at_ms = Some(now_ms);
            self.flush_locked(&guard)?;
            return Ok(true);
        }
        Ok(false)
    }
}

/// Computes lowercase hex SHA-256 digest of a raw secret (API key or session token).
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Signs [`SignedTokenClaims`] into a compact `<base64url(payload)>.<base64url(hmac_sha256)>` token.
pub fn sign_bearer_token(
    claims: &SignedTokenClaims,
    config: &ValidatedEnvConfig,
) -> Result<String, AuthConfigError> {
    let payload_bytes = serde_json::to_vec(claims)?;
    let encoded_payload = URL_SAFE_NO_PAD.encode(&payload_bytes);
    let mut mac =
        HmacSha256::new_from_slice(config.signing_secret()).expect("HMAC accepts any key size");
    mac.update(encoded_payload.as_bytes());
    let sig = mac.finalize().into_bytes();
    let encoded_sig = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{encoded_payload}.{encoded_sig}"))
}

/// Verifies a signed Bearer token using constant-time HMAC-SHA256 comparison and checks expiry.
pub fn verify_bearer_token(
    token: &str,
    config: &ValidatedEnvConfig,
    now_ms: u64,
) -> Result<SignedTokenClaims, AuthErrorResponse> {
    let (encoded_payload, encoded_sig) = token
        .split_once('.')
        .ok_or_else(|| AuthErrorResponse::unauthenticated("malformed bearer token"))?;
    if encoded_payload.is_empty() || encoded_sig.is_empty() || encoded_sig.contains('.') {
        return Err(AuthErrorResponse::unauthenticated("malformed bearer token"));
    }

    let provided_sig = URL_SAFE_NO_PAD
        .decode(encoded_sig)
        .map_err(|_| AuthErrorResponse::unauthenticated("invalid bearer signature encoding"))?;

    let mut mac =
        HmacSha256::new_from_slice(config.signing_secret()).expect("HMAC accepts any key size");
    mac.update(encoded_payload.as_bytes());
    let expected_sig = mac.finalize().into_bytes();

    if provided_sig.len() != expected_sig.len()
        || !bool::from(provided_sig.ct_eq(expected_sig.as_slice()))
    {
        return Err(AuthErrorResponse::unauthenticated(
            "invalid bearer token signature",
        ));
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(encoded_payload)
        .map_err(|_| AuthErrorResponse::unauthenticated("invalid bearer payload encoding"))?;
    let claims: SignedTokenClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| AuthErrorResponse::unauthenticated("invalid bearer token claims"))?;

    if claims.tenant_id.trim().is_empty() || claims.sub.trim().is_empty() {
        return Err(AuthErrorResponse::unauthenticated(
            "bearer token missing required tenant_id or sub",
        ));
    }
    if now_ms >= claims.exp_ms {
        return Err(AuthErrorResponse::unauthenticated(
            "bearer token has expired",
        ));
    }
    Ok(claims)
}

/// Returns current UNIX timestamp in milliseconds.
#[must_use]
pub fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn extract_session_cookie(cookie_header: &str) -> Option<String> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("tera_rrj_session=") {
            let v = val.trim();
            if !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Centralized fail-closed authentication, tenant-isolation, and RBAC guard.
pub struct AuthGuard<S: AuthStore> {
    store: Arc<S>,
    config: BearerConfig,
}

impl<S: AuthStore> AuthGuard<S> {
    #[must_use]
    pub fn new(store: Arc<S>, config: ValidatedEnvConfig) -> Self {
        Self::with_bearer_config(store, config.into())
    }

    pub fn with_bearer_config(store: Arc<S>, config: BearerConfig) -> Self {
        Self { store, config }
    }

    /// Authenticates credentials and enforces tenant isolation and required role.
    pub fn authorize(
        &self,
        headers: &IncomingAuthHeaders,
        expected_resource_tenant: Option<&str>,
        required_role: RequiredRole,
        now_ms: u64,
    ) -> Result<AuthenticatedPrincipal, AuthErrorResponse> {
        let principal = self.authenticate(headers, now_ms)?;

        // If the client also supplied an x-tenant-id header, it MUST match the verified principal.
        if let Some(raw_tenant_hdr) = headers.tenant_header.as_deref() {
            let hdr_trimmed = raw_tenant_hdr.trim();
            if !hdr_trimmed.is_empty() && hdr_trimmed != principal.tenant_id {
                return Err(AuthErrorResponse::forbidden(
                    "TENANT_HEADER_MISMATCH",
                    "x-tenant-id header does not match authenticated credential tenant",
                ));
            }
        }

        // If the route targets a specific tenant resource, enforce strict tenant isolation.
        if let Some(target_tenant) = expected_resource_tenant
            && target_tenant != principal.tenant_id
        {
            return Err(AuthErrorResponse::forbidden(
                "TENANT_MISMATCH",
                "cross-tenant access denied",
            ));
        }

        // Fail closed on empty roles or insufficient RBAC tier.
        if !required_role.is_satisfied_by(&principal.roles) {
            return Err(AuthErrorResponse::forbidden(
                "FORBIDDEN_ROLE",
                "authenticated principal lacks required role",
            ));
        }

        Ok(principal)
    }

    fn authenticate(
        &self,
        headers: &IncomingAuthHeaders,
        now_ms: u64,
    ) -> Result<AuthenticatedPrincipal, AuthErrorResponse> {
        // 1. X-API-Key header -> SHA-256 lookup in persistent store
        if let Some(raw_key) = headers
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let hash = sha256_hex(raw_key);
            let record = self
                .store
                .lookup_api_key_by_hash(&hash)
                .ok_or_else(|| AuthErrorResponse::unauthenticated("invalid API key"))?;
            if record.revoked_at_ms.is_some() {
                return Err(AuthErrorResponse::unauthenticated(
                    "API key has been revoked",
                ));
            }
            return Ok(AuthenticatedPrincipal {
                tenant_id: record.tenant_id,
                actor_id: record.actor_id,
                roles: record.roles,
                auth_method: "api_key".to_string(),
            });
        }

        // 2. Authorization: Bearer <signed-hmac-token>
        if let Some(auth_hdr) = headers
            .authorization
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let token = auth_hdr
                .strip_prefix("Bearer ")
                .or_else(|| auth_hdr.strip_prefix("bearer "))
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AuthErrorResponse::unauthenticated("unsupported authorization scheme")
                })?;
            let claims = self.config.verify(token, now_ms)?;
            return Ok(AuthenticatedPrincipal {
                tenant_id: claims.tenant_id,
                actor_id: claims.sub,
                roles: claims.roles,
                auth_method: "bearer_hmac".to_string(),
            });
        }

        // 3. Verified session cookie -> SHA-256 lookup in persistent store
        if let Some(cookie_hdr) = headers.cookie.as_deref()
            && let Some(raw_session) = extract_session_cookie(cookie_hdr)
        {
            let hash = sha256_hex(&raw_session);
            let session = self
                .store
                .lookup_session_by_hash(&hash)
                .ok_or_else(|| AuthErrorResponse::unauthenticated("invalid session cookie"))?;
            if session.revoked_at_ms.is_some() || now_ms >= session.expires_at_ms {
                return Err(AuthErrorResponse::unauthenticated(
                    "session cookie expired or revoked",
                ));
            }
            return Ok(AuthenticatedPrincipal {
                tenant_id: session.tenant_id,
                actor_id: session.actor_id,
                roles: session.roles,
                auth_method: "session_cookie".to_string(),
            });
        }

        // Fail closed when no real credential is provided (even if x-tenant-id is present).
        Err(AuthErrorResponse::unauthenticated(
            "missing valid authentication credentials",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn test_config() -> ValidatedEnvConfig {
        ValidatedEnvConfig::from_secret(b"0123456789abcdef0123456789abcdef-prod-secret")
            .expect("valid 44-byte secret")
    }

    fn setup_guard() -> (
        tempfile::TempDir,
        Arc<PersistentFileAuthStore>,
        AuthGuard<PersistentFileAuthStore>,
    ) {
        let dir = tempdir().expect("tempdir");
        let store = Arc::new(
            PersistentFileAuthStore::open(dir.path().join("auth_store.json")).expect("open store"),
        );
        let guard = AuthGuard::new(Arc::clone(&store), test_config());
        (dir, store, guard)
    }

    #[test]
    fn rejects_weak_signing_secret() {
        let err = ValidatedEnvConfig::from_secret(b"too-short").unwrap_err();
        assert!(matches!(err, AuthConfigError::WeakSigningSecret { .. }));
    }

    #[test]
    fn rejects_missing_or_spoofed_only_headers_with_401() {
        let (_dir, _store, guard) = setup_guard();
        let headers = IncomingAuthHeaders {
            tenant_header: Some("tenant-alpha".to_string()),
            ..Default::default()
        };
        let err = guard
            .authorize(&headers, Some("tenant-alpha"), RequiredRole::Read, 1_000)
            .unwrap_err();
        assert_eq!(err.status_code, 401);
        assert_eq!(err.code, "UNAUTHENTICATED");
        assert_eq!(err.cache_control, "no-store");
    }

    #[test]
    fn authenticates_persistent_sha256_api_key_and_reloads_from_disk() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("auth_store.json");
        let raw_key = "trrj_live_secret_api_key_001";
        {
            let store = PersistentFileAuthStore::open(&db_path).expect("open");
            store
                .upsert_api_key(ApiKeyRecord {
                    id: "key-1".to_string(),
                    tenant_id: "tenant-alpha".to_string(),
                    actor_id: "svc-ocr".to_string(),
                    key_hash_sha256: sha256_hex(raw_key),
                    roles: vec!["ocr:write".to_string()],
                    revoked_at_ms: None,
                    created_at_ms: 100,
                    updated_at_ms: 100,
                })
                .expect("upsert");
        }
        // Reload from disk to prove persistence across restarts
        let reloaded = Arc::new(PersistentFileAuthStore::open(&db_path).expect("reload"));
        let guard = AuthGuard::new(reloaded, test_config());
        let headers = IncomingAuthHeaders {
            api_key: Some(raw_key.to_string()),
            tenant_header: Some("tenant-alpha".to_string()),
            ..Default::default()
        };
        let principal = guard
            .authorize(&headers, Some("tenant-alpha"), RequiredRole::Write, 200)
            .expect("authorized");
        assert_eq!(principal.tenant_id, "tenant-alpha");
        assert_eq!(principal.actor_id, "svc-ocr");
        assert_eq!(principal.auth_method, "api_key");
    }

    #[test]
    fn rejects_revoked_api_key_with_401() {
        let (_dir, store, guard) = setup_guard();
        let raw_key = "trrj_revoked_key";
        let hash = sha256_hex(raw_key);
        store
            .upsert_api_key(ApiKeyRecord {
                id: "key-rev".to_string(),
                tenant_id: "tenant-a".to_string(),
                actor_id: "u1".to_string(),
                key_hash_sha256: hash.clone(),
                roles: vec!["admin".to_string()],
                revoked_at_ms: None,
                created_at_ms: 10,
                updated_at_ms: 10,
            })
            .expect("upsert");
        assert!(store.revoke_api_key(&hash, 50).expect("revoke"));
        let err = guard
            .authorize(
                &IncomingAuthHeaders {
                    api_key: Some(raw_key.to_string()),
                    ..Default::default()
                },
                None,
                RequiredRole::Read,
                60,
            )
            .unwrap_err();
        assert_eq!(err.status_code, 401);
    }

    #[test]
    fn verifies_signed_bearer_token_and_rejects_tampering_and_expiry() {
        let (_dir, _store, guard) = setup_guard();
        let cfg = test_config();
        let token = sign_bearer_token(
            &SignedTokenClaims {
                sub: "user-42".to_string(),
                tenant_id: "tenant-alpha".to_string(),
                roles: vec!["ocr:write".to_string()],
                exp_ms: 5_000,
            },
            &cfg,
        )
        .expect("sign");

        // Valid
        let ok = guard
            .authorize(
                &IncomingAuthHeaders {
                    authorization: Some(format!("Bearer {token}")),
                    ..Default::default()
                },
                Some("tenant-alpha"),
                RequiredRole::Write,
                4_000,
            )
            .expect("valid token");
        assert_eq!(ok.actor_id, "user-42");

        // Tampered signature -> 401
        let tampered = format!("{token}x");
        let err = guard
            .authorize(
                &IncomingAuthHeaders {
                    authorization: Some(format!("Bearer {tampered}")),
                    ..Default::default()
                },
                None,
                RequiredRole::Read,
                4_000,
            )
            .unwrap_err();
        assert_eq!(err.status_code, 401);

        // Expired -> 401
        let exp_err = guard
            .authorize(
                &IncomingAuthHeaders {
                    authorization: Some(format!("Bearer {token}")),
                    ..Default::default()
                },
                None,
                RequiredRole::Read,
                5_000,
            )
            .unwrap_err();
        assert_eq!(exp_err.status_code, 401);
    }

    #[test]
    fn rejects_cross_tenant_header_mismatch_and_resource_mismatch_with_403() {
        let (_dir, _store, guard) = setup_guard();
        let token = sign_bearer_token(
            &SignedTokenClaims {
                sub: "u1".to_string(),
                tenant_id: "tenant-alpha".to_string(),
                roles: vec!["admin".to_string()],
                exp_ms: 10_000,
            },
            &test_config(),
        )
        .expect("sign");

        let hdr_err = guard
            .authorize(
                &IncomingAuthHeaders {
                    authorization: Some(format!("Bearer {token}")),
                    tenant_header: Some("tenant-beta".to_string()),
                    ..Default::default()
                },
                None,
                RequiredRole::Read,
                1_000,
            )
            .unwrap_err();
        assert_eq!(hdr_err.status_code, 403);
        assert_eq!(hdr_err.code, "TENANT_HEADER_MISMATCH");

        let res_err = guard
            .authorize(
                &IncomingAuthHeaders {
                    authorization: Some(format!("Bearer {token}")),
                    ..Default::default()
                },
                Some("tenant-beta"),
                RequiredRole::Read,
                1_000,
            )
            .unwrap_err();
        assert_eq!(res_err.status_code, 403);
        assert_eq!(res_err.code, "TENANT_MISMATCH");
    }

    #[test]
    fn rejects_empty_roles_and_insufficient_role_with_403() {
        let (_dir, _store, guard) = setup_guard();
        let empty_role_token = sign_bearer_token(
            &SignedTokenClaims {
                sub: "u-empty".to_string(),
                tenant_id: "tenant-alpha".to_string(),
                roles: vec![],
                exp_ms: 10_000,
            },
            &test_config(),
        )
        .expect("sign");
        let err1 = guard
            .authorize(
                &IncomingAuthHeaders {
                    authorization: Some(format!("Bearer {empty_role_token}")),
                    ..Default::default()
                },
                None,
                RequiredRole::Read,
                1_000,
            )
            .unwrap_err();
        assert_eq!(err1.status_code, 403);
        assert_eq!(err1.code, "FORBIDDEN_ROLE");

        let reader_token = sign_bearer_token(
            &SignedTokenClaims {
                sub: "u-read".to_string(),
                tenant_id: "tenant-alpha".to_string(),
                roles: vec!["ocr:read".to_string()],
                exp_ms: 10_000,
            },
            &test_config(),
        )
        .expect("sign");
        let err2 = guard
            .authorize(
                &IncomingAuthHeaders {
                    authorization: Some(format!("Bearer {reader_token}")),
                    ..Default::default()
                },
                None,
                RequiredRole::Write,
                1_000,
            )
            .unwrap_err();
        assert_eq!(err2.status_code, 403);
        assert_eq!(err2.code, "FORBIDDEN_ROLE");
    }

    #[test]
    fn authenticates_persistent_session_cookie_and_rejects_expired_session() {
        let (_dir, store, guard) = setup_guard();
        let raw_sess = "sess_token_abc123";
        store
            .upsert_session(SessionRecord {
                id: "s-1".to_string(),
                tenant_id: "tenant-alpha".to_string(),
                actor_id: "web-user-1".to_string(),
                session_hash_sha256: sha256_hex(raw_sess),
                roles: vec!["ocr:read".to_string()],
                expires_at_ms: 2_000,
                revoked_at_ms: None,
                created_at_ms: 100,
            })
            .expect("upsert");

        let ok = guard
            .authorize(
                &IncomingAuthHeaders {
                    cookie: Some(format!("theme=dark; tera_rrj_session={raw_sess}")),
                    ..Default::default()
                },
                Some("tenant-alpha"),
                RequiredRole::Read,
                1_500,
            )
            .expect("session valid");
        assert_eq!(ok.auth_method, "session_cookie");

        let exp = guard
            .authorize(
                &IncomingAuthHeaders {
                    cookie: Some(format!("tera_rrj_session={raw_sess}")),
                    ..Default::default()
                },
                None,
                RequiredRole::Read,
                2_000,
            )
            .unwrap_err();
        assert_eq!(exp.status_code, 401);
    }
}
