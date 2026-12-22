//! R34-F55: scoped encrypted PostgreSQL result cache.
//! The server supplies authorized scope and retention settings. The caller owns
//! OCR execution and must impose its own bounded subprocess/worker deadline.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
};
use hmac::{Hmac, Mac};
use r2d2_postgres::{
    postgres::Client,
    r2d2::{ManageConnection, Pool},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io, num::NonZeroU64, time::Duration};
use tera_rrj_kernel::{FeatureStateRecord, KernelError, pg_state::PgFeatureStore};
use zeroize::Zeroizing;

pub mod s3;
use s3::{Pointer, S3ResultStore};

pub const FEATURE_ID: &str = "R34-F55";
const MAX_PAGE: usize = 16 * 1024 * 1024;
const MAX_RESULT: usize = 256 * 1024;
const MAX_TTL: u64 = 86_400;
const MIN_TTL: u64 = 60;

#[derive(Clone)]
pub struct Scope {
    pub tenant_id: String,
    /// Server-authorized ACL namespace and revision, not user input.
    pub access_scope: String,
    pub model_sha256: [u8; 32],
    pub config_sha256: [u8; 32],
    pub schema_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum Retention {
    Disabled,
    Cache { ttl_seconds: u64 },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Source {
    Fresh,
    Hit,
    Bypassed,
}

pub struct ResultPage {
    pub bytes: Vec<u8>,
    pub source: Source,
    /// Only populated for a durably metered publication. Bypassed work
    /// must be metered by the caller; cache hits never write usage.
    pub charged_units: Option<u64>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Encrypted {
    nonce: String,
    ciphertext: String,
    expires_ms: u64,
}

pub struct SmartCache<M: ManageConnection<Connection = Client>> {
    store: PgFeatureStore<M>,
    locks: Pool<M>,
    key: Zeroizing<[u8; 32]>,
    key_epoch: String,
    objects: Option<S3ResultStore>,
    max_entries: u32,
}

fn invalid(message: &str) -> KernelError {
    KernelError::Validation(message.into())
}
fn unavailable(message: &str) -> KernelError {
    KernelError::Io(io::Error::other(message))
}
fn corrupt() -> KernelError {
    KernelError::Corruption("cache integrity verification failed".into())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}
fn validate_scope(s: &Scope, page: &[u8]) -> Result<(), KernelError> {
    if !valid_id(&s.tenant_id)
        || !valid_id(&s.access_scope)
        || page.is_empty()
        || page.len() > MAX_PAGE
    {
        return Err(invalid("invalid authorized scope or page bounds"));
    }
    Ok(())
}
fn hmac(key: &[u8], domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts 32-byte keys");
    mac.update(domain);
    mac.update(data);
    mac.finalize().into_bytes().into()
}
fn identity(
    key: &[u8],
    epoch: &str,
    s: &Scope,
    page: &[u8],
    ttl: u64,
) -> Result<[u8; 32], KernelError> {
    // Typed canonical tuple binds the actual page hash, all artifact revisions
    // and authorization scope. HMAC prevents offline low-entropy page probing.
    let page_hash = Sha256::digest(page);
    let tuple = serde_json::to_vec(&(
        s.tenant_id.as_str(),
        s.access_scope.as_str(),
        epoch,
        hex::encode(page_hash),
        hex::encode(s.model_sha256),
        hex::encode(s.config_sha256),
        hex::encode(s.schema_sha256),
        ttl,
    ))?;
    Ok(hmac(key, b"tera-rrj-f55/content-v1\0", &tuple))
}
fn generation(key: &[u8], identity: &[u8; 32], bucket: u64) -> String {
    let mut data = identity.to_vec();
    data.extend(bucket.to_be_bytes());
    format!(
        "f55-{}",
        hex::encode(hmac(key, b"tera-rrj-f55/generation-v1\0", &data))
    )
}
fn aad(s: &Scope, id: &str, expiry: u64) -> Result<Vec<u8>, KernelError> {
    Ok(serde_json::to_vec(&(
        FEATURE_ID,
        s.tenant_id.as_str(),
        s.access_scope.as_str(),
        id,
        expiry,
    ))?)
}
fn cipher(key: &[u8], scope: &Scope) -> Aes256Gcm {
    let derived = Zeroizing::new(hmac(
        key,
        b"tera-rrj-f55/encryption-v1\0",
        scope.tenant_id.as_bytes(),
    ));
    Aes256Gcm::new_from_slice(&*derived).expect("AES-256 key length")
}
fn encrypt(
    key: &[u8],
    s: &Scope,
    id: &str,
    expiry: u64,
    result: &[u8],
) -> Result<Encrypted, KernelError> {
    if result.is_empty() || result.len() > MAX_RESULT {
        return Err(invalid("OCR result outside cache bounds"));
    }
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let bytes = cipher(key, s)
        .encrypt(
            &nonce,
            Payload {
                msg: result,
                aad: &aad(s, id, expiry)?,
            },
        )
        .map_err(|_| corrupt())?;
    Ok(Encrypted {
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(bytes),
        expires_ms: expiry,
    })
}
fn decrypt(
    key: &[u8],
    s: &Scope,
    id: &str,
    expiry: u64,
    payload: &str,
) -> Result<Vec<u8>, KernelError> {
    if payload.len() > (MAX_RESULT + 16) * 2 + 256 {
        return Err(corrupt());
    }
    let stored: Encrypted = serde_json::from_str(payload).map_err(|_| corrupt())?;
    if stored.expires_ms != expiry
        || stored.nonce.len() != 24
        || stored.ciphertext.len() > (MAX_RESULT + 16) * 2
    {
        return Err(corrupt());
    }
    let nonce = hex::decode(stored.nonce).map_err(|_| corrupt())?;
    let bytes = hex::decode(stored.ciphertext).map_err(|_| corrupt())?;
    let output = cipher(key, s)
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &bytes,
                aad: &aad(s, id, expiry)?,
            },
        )
        .map_err(|_| corrupt())?;
    if output.is_empty() || output.len() > MAX_RESULT {
        return Err(corrupt());
    }
    Ok(output)
}

impl<M: ManageConnection<Connection = Client>> SmartCache<M> {
    /// Use separate bounded pools: the lock transaction holds one connection
    /// while PgFeatureStore performs its atomic state + ledger transaction.
    /// Production callers must configure verified TLS for both.
    pub fn new(
        state_pool: Pool<M>,
        lock_pool: Pool<M>,
        key: [u8; 32],
        key_epoch: String,
    ) -> Result<Self, KernelError> {
        if !valid_id(&key_epoch) || key == [0; 32] {
            return Err(invalid("invalid cache key or epoch"));
        }
        Ok(Self {
            store: PgFeatureStore::from_pool(state_pool, FEATURE_ID)?,
            locks: lock_pool,
            key: Zeroizing::new(key),
            key_epoch,
            objects: None,
            max_entries: 256,
        })
    }

    /// Opt in to object-backed cache results. Inline PostgreSQL cache generations
    /// remain compatible and distinct. This is trusted composition, not request input.
    pub fn with_s3(mut self, backend: S3ResultStore) -> Self {
        self.objects = Some(backend);
        self
    }

    /// Server-owned cap for retained results in one tenant/backend namespace.
    /// Includes expired rows until maintenance clears them.
    pub fn with_max_entries(mut self, max: u32) -> Result<Self, KernelError> {
        if !(1..=4096).contains(&max) {
            return Err(invalid("invalid cache capacity"));
        }
        self.max_entries = max;
        Ok(self)
    }

    fn decode_payload(
        &self,
        scope: &Scope,
        id: &str,
        expiry: u64,
        payload: &str,
    ) -> Result<Vec<u8>, KernelError> {
        match &self.objects {
            None => decrypt(&*self.key, scope, id, expiry, payload),
            Some(backend) => {
                if payload.len() > 1024 {
                    return Err(corrupt());
                }
                let pointer: Pointer = serde_json::from_str(payload).map_err(|_| corrupt())?;
                if pointer.expires_ms != expiry {
                    return Err(corrupt());
                }
                let encrypted = backend.get(&*self.key, &scope.tenant_id, id, &pointer)?;
                decrypt(&*self.key, scope, id, expiry, &encrypted)
            }
        }
    }

    fn cleanup_payload(&self, tenant: &str, id: &str, payload: &str) -> Result<(), KernelError> {
        if let Some(backend) = &self.objects {
            let pointer: Pointer = serde_json::from_str(payload).map_err(|_| corrupt())?;
            backend.delete(&*self.key, tenant, id, &pointer)?;
        }
        Ok(())
    }

    /// A cache-disabled request never computes a digest, queries cache storage,
    /// or charges this cache ledger. The caller meters bypassed OCR separately.
    pub fn get_or_compute(
        &self,
        scope: &Scope,
        retention: Retention,
        page: &[u8],
        compute: impl FnOnce(&[u8]) -> Result<Vec<u8>, KernelError>,
    ) -> Result<ResultPage, KernelError> {
        validate_scope(scope, page)?;
        let Retention::Cache { ttl_seconds } = retention else {
            let bytes = compute(page)?;
            if bytes.is_empty() || bytes.len() > MAX_RESULT {
                return Err(invalid("OCR result outside cache bounds"));
            }
            return Ok(ResultPage {
                bytes,
                source: Source::Bypassed,
                charged_units: None,
            });
        };
        if !(MIN_TTL..=MAX_TTL).contains(&ttl_seconds) {
            return Err(invalid("cache TTL out of bounds"));
        }
        let mut key = identity(&*self.key, &self.key_epoch, scope, page, ttl_seconds)?;
        if let Some(backend) = &self.objects {
            let data = serde_json::to_vec(&(hex::encode(key), backend.namespace()))?;
            key = hmac(&*self.key, b"tera-rrj-f55/object-identity-v1\0", &data);
        }
        let lock_id = i64::from_be_bytes(key[..8].try_into().expect("eight bytes"));
        let mut connection = self
            .locks
            .get_timeout(Duration::from_secs(5))
            .map_err(|_| unavailable("cache lock pool unavailable"))?;
        let mut tx = connection
            .transaction()
            .map_err(|_| unavailable("cache lock transaction unavailable"))?;
        tx.batch_execute("SET LOCAL statement_timeout = '5s'; SET LOCAL idle_in_transaction_session_timeout = '30s'")
            .map_err(|_|unavailable("cannot bound cache lock"))?;
        let acquired: bool = tx
            .query_one("SELECT pg_try_advisory_xact_lock($1)", &[&lock_id])
            .map_err(|_| unavailable("cache lock unavailable"))?
            .get(0);
        if !acquired {
            return Err(KernelError::RateLimited(
                "cache miss in progress; retry later".into(),
            ));
        }
        fn db_now(tx: &mut r2d2_postgres::postgres::Transaction<'_>) -> Result<u64, KernelError> {
            let ms: i64 = tx
                .query_one(
                    "SELECT floor(extract(epoch FROM clock_timestamp())*1000)::bigint",
                    &[],
                )
                .map_err(|_| unavailable("cache database clock unavailable"))?
                .get(0);
            u64::try_from(ms).map_err(|_| corrupt())
        }
        let now = db_now(&mut tx)?;
        let window = ttl_seconds * 1000;
        let bucket = now / window;
        let expiry = (bucket + 1) * window;
        let id = generation(&*self.key, &key, bucket);
        if let Some(record) = self.store.get_for_tenant(&scope.tenant_id, &id)? {
            if record.status != "cached"
                || record.request_fingerprint != id
                || record.audit_checksum
                    != hex::encode(Sha256::digest(record.payload_json.as_bytes()))
            {
                return Err(corrupt());
            }
            let bytes = self.decode_payload(scope, &id, expiry, &record.payload_json)?;
            if db_now(&mut tx)? >= expiry {
                return Err(unavailable("cache generation expired; retry"));
            }
            tx.commit()
                .map_err(|_| unavailable("cache lock release failed"))?;
            return Ok(ResultPage {
                bytes,
                source: Source::Hit,
                charged_units: Some(0),
            });
        }
        // Distinct keyspace from per-content bigint locks. Serialize only
        // cache misses within a tenant/backend so capacity cannot race.
        let namespace = self.objects.as_ref().map(|o| o.namespace());
        let cap_scope = serde_json::to_string(&(&scope.tenant_id, namespace))?;
        let admitted: bool = tx
            .query_one(
                "SELECT pg_try_advisory_xact_lock(55755,pg_catalog.hashtext($1))",
                &[&cap_scope],
            )
            .map_err(|_| unavailable("cache capacity lock unavailable"))?
            .get(0);
        if !admitted {
            return Err(KernelError::RateLimited(
                "tenant cache publication in progress; retry later".into(),
            ));
        }
        let entries: i64 = tx
            .query_one(
                "SELECT count(*) FROM tera_rrj.tera_rrj_feature_state
            WHERE feature_id=$1 AND tenant_id=$2 AND status='cached' AND deleted_at_ms IS NULL
            AND (payload_json::jsonb->>'backend_namespace') IS NOT DISTINCT FROM $3::text",
                &[&FEATURE_ID, &scope.tenant_id, &namespace],
            )
            .map_err(|_| unavailable("cache capacity check unavailable"))?
            .get(0);
        if entries >= i64::from(self.max_entries) {
            return Err(KernelError::RateLimited(
                "tenant cache capacity reached".into(),
            ));
        }
        let bytes = compute(page)?;
        let encrypted = serde_json::to_string(&encrypt(&*self.key, scope, &id, expiry, &bytes)?)?;
        let payload = match &self.objects {
            None => encrypted,
            Some(backend) => serde_json::to_string(&backend.put(
                &*self.key,
                &scope.tenant_id,
                &id,
                expiry,
                encrypted,
            )?)?,
        };
        let finished = db_now(&mut tx)?;
        if finished >= expiry {
            self.cleanup_payload(&scope.tenant_id, &id, &payload)?;
            return Err(unavailable(
                "cache generation expired before publication; retry",
            ));
        }
        let record = FeatureStateRecord {
            id: id.clone(),
            tenant_id: scope.tenant_id.clone(),
            idempotency_key: id.clone(),
            request_fingerprint: id.clone(),
            status: "cached".into(),
            audit_checksum: hex::encode(Sha256::digest(payload.as_bytes())),
            payload_json: payload.clone(),
            version: 1,
            deleted_at_ms: None,
            created_at_ms: finished,
            updated_at_ms: finished,
        };
        let (stored, replay) = match self
            .store
            .create_metered(record, NonZeroU64::new(1).expect("one credit"))
        {
            Ok(pair) => pair,
            // A quota rejection definitely rolls back the transaction. An
            // ambiguous commit/storage error must not delete a possibly live object.
            Err(e @ KernelError::RateLimited(_)) => {
                self.cleanup_payload(&scope.tenant_id, &id, &payload)?;
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        if replay && stored.payload_json != payload {
            self.cleanup_payload(&scope.tenant_id, &id, &payload)?;
        }
        if stored.status != "cached"
            || stored.request_fingerprint != id
            || stored.audit_checksum != hex::encode(Sha256::digest(stored.payload_json.as_bytes()))
        {
            return Err(corrupt());
        }
        let bytes = if replay {
            self.decode_payload(scope, &id, expiry, &stored.payload_json)?
        } else {
            // Fresh output was already encrypted and uploaded by this request;
            // avoid a second object read after committing the charge.
            bytes
        };
        if replay && db_now(&mut tx)? >= expiry {
            return Err(unavailable(
                "cache generation expired before delivery; retry",
            ));
        }
        tx.commit()
            .map_err(|_| unavailable("cache lock release failed"))?;
        Ok(ResultPage {
            bytes,
            source: if replay { Source::Hit } else { Source::Fresh },
            charged_units: Some(if replay { 0 } else { 1 }),
        })
    }
    /// Clear expired ciphertext from a bounded batch of this tenant's active
    /// cache rows. This is logical cleanup, not secure deletion of backups/WAL.
    pub fn purge_expired(&self, tenant: &str, limit: u32) -> Result<usize, KernelError> {
        if !valid_id(tenant) || !(1..=100).contains(&limit) {
            return Err(invalid("invalid purge scope or limit"));
        }
        let mut conn = self
            .locks
            .get_timeout(Duration::from_secs(5))
            .map_err(|_| unavailable("cache pool unavailable"))?;
        let mut tx = conn
            .transaction()
            .map_err(|_| unavailable("cache maintenance transaction unavailable"))?;
        tx.batch_execute("SET LOCAL statement_timeout = '5s'")
            .map_err(|_| unavailable("cannot bound maintenance"))?;
        let namespace = self.objects.as_ref().map(|o| o.namespace());
        let rows=tx.query("SELECT id,version,payload_json FROM tera_rrj.tera_rrj_feature_state
            WHERE feature_id=$1 AND tenant_id=$2 AND status='cached' AND deleted_at_ms IS NULL
              AND (payload_json::jsonb->>'expires_ms')::bigint <= floor(extract(epoch FROM clock_timestamp())*1000)::bigint
              AND (payload_json::jsonb->>'backend_namespace') IS NOT DISTINCT FROM $4::text
            ORDER BY id LIMIT $3",&[&FEATURE_ID,&tenant,&i64::from(limit),&namespace])
            .map_err(|_|unavailable("cannot discover expired cache records"))?;
        tx.commit()
            .map_err(|_| unavailable("cache maintenance read failed"))?;
        drop(conn);
        let mut removed = 0;
        for row in rows {
            let id: String = row.get(0);
            let version = u64::try_from(row.get::<_, i64>(1)).map_err(|_| corrupt())?;
            let payload: String = row.get(2);
            self.cleanup_payload(tenant, &id, &payload)?;
            let checksum = hex::encode(Sha256::digest(
                format!("f55-expired:{id}:{version}").as_bytes(),
            ));
            match self
                .store
                .update_optimistic(tenant, &id, version, "expired", "{}", &checksum)
            {
                Ok(_) => removed += 1,
                Err(KernelError::VersionConflict { .. } | KernelError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scope() -> Scope {
        Scope {
            tenant_id: "a".into(),
            access_scope: "acl-v1".into(),
            model_sha256: [1; 32],
            config_sha256: [2; 32],
            schema_sha256: [3; 32],
        }
    }
    #[test]
    fn page_and_all_versions_and_scope_bind_identity() {
        let key = [7; 32];
        let s = scope();
        let id = identity(&key, "v1", &s, b"page", 60).unwrap();
        for modified in [
            Scope {
                tenant_id: "b".into(),
                ..s.clone()
            },
            Scope {
                access_scope: "acl-v2".into(),
                ..s.clone()
            },
            Scope {
                model_sha256: [9; 32],
                ..s.clone()
            },
            Scope {
                config_sha256: [9; 32],
                ..s.clone()
            },
            Scope {
                schema_sha256: [9; 32],
                ..s.clone()
            },
        ] {
            assert_ne!(identity(&key, "v1", &modified, b"page", 60).unwrap(), id);
        }
        assert_ne!(identity(&key, "v1", &s, b"other", 60).unwrap(), id);
        assert_ne!(identity(&key, "v2", &s, b"page", 60).unwrap(), id);
        assert_ne!(identity(&key, "v1", &s, b"page", 120).unwrap(), id);
        assert_ne!(generation(&key, &id, 1), generation(&key, &id, 2));
    }
    #[test]
    fn encrypted_result_bound_to_scope_epoch_and_generation() {
        let key = [7; 32];
        let s = scope();
        let ct = encrypt(&key, &s, "id", 10, b"private synthetic text").unwrap();
        let payload = serde_json::to_string(&ct).unwrap();
        assert!(!payload.contains("private synthetic text"));
        assert_eq!(
            decrypt(&key, &s, "id", 10, &payload).unwrap(),
            b"private synthetic text"
        );
        assert!(decrypt(&key, &s, "id", 11, &payload).is_err());
        assert!(decrypt(&key, &s, "other", 10, &payload).is_err());
        assert!(decrypt(&[8; 32], &s, "id", 10, &payload).is_err());
        let other = Scope {
            access_scope: "different".into(),
            ..s.clone()
        };
        assert!(decrypt(&key, &other, "id", 10, &payload).is_err());
        let other = Scope {
            tenant_id: "b".into(),
            ..s.clone()
        };
        assert!(decrypt(&key, &other, "id", 10, &payload).is_err());
        let mut tampered = ct;
        tampered.ciphertext.replace_range(..2, "00");
        if serde_json::to_string(&tampered).unwrap() == payload {
            tampered.ciphertext.replace_range(..2, "01");
        }
        assert!(
            decrypt(
                &key,
                &s,
                "id",
                10,
                &serde_json::to_string(&tampered).unwrap()
            )
            .is_err()
        );
    }
    #[test]
    fn disabled_retention_does_not_touch_unavailable_database() {
        use r2d2_postgres::{
            PostgresConnectionManager,
            postgres::{Config, NoTls},
        };
        let config: Config = "host=127.0.0.1 port=1 connect_timeout=1".parse().unwrap();
        let make = || {
            Pool::builder()
                .max_size(1)
                .min_idle(Some(0))
                .build_unchecked(PostgresConnectionManager::new(config.clone(), NoTls))
        };
        let cache = SmartCache::new(make(), make(), [7; 32], "v1".into()).unwrap();
        let page = cache
            .get_or_compute(&scope(), Retention::Disabled, b"page", |p| {
                assert_eq!(p, b"page");
                Ok(b"result".to_vec())
            })
            .unwrap();
        assert_eq!(page.source, Source::Bypassed);
        assert_eq!(page.charged_units, None);
        assert_eq!(page.bytes, b"result");
    }
}
