//! Bounded S3 object backing for the result cache. Call only on blocking
//! server worker threads; the caller configures a private, approved bucket.
use super::{MAX_RESULT, corrupt, hmac, invalid, unavailable, valid_id};
use futures_util::TryStreamExt;
use hmac::{Hmac, Mac};
use object_store::{ObjectStore, PutMode, aws::AmazonS3, path::Path};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use tera_rrj_kernel::KernelError;

const MAX_OBJECT: usize = (MAX_RESULT + 16) * 2 + 256;
const IO_LIMIT: Duration = Duration::from_secs(5);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pointer {
    pub backend_namespace: String,
    pub expires_ms: u64,
    size: usize,
    sha256: String,
    mac: String,
}

pub struct S3ResultStore {
    store: Arc<dyn ObjectStore>,
    runtime: tokio::runtime::Runtime,
    namespace: String,
}

impl S3ResultStore {
    /// The server owns bucket/credentials/endpoint/TLS/IAM policy. Do not
    /// accept these from a public request. Change namespace on bucket rotation.
    pub fn new(store: AmazonS3, namespace: String) -> Result<Self, KernelError> {
        Self::with_store(Arc::new(store), namespace)
    }
    fn with_store(store: Arc<dyn ObjectStore>, namespace: String) -> Result<Self, KernelError> {
        Self::ensure_blocking()?;
        if !valid_id(&namespace) {
            return Err(invalid("invalid object backend namespace"));
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| unavailable("object runtime unavailable"))?;
        Ok(Self {
            store,
            runtime,
            namespace,
        })
    }
    pub(crate) fn namespace(&self) -> &str {
        &self.namespace
    }
    fn message(tenant: &str, id: &str, p: &Pointer) -> Result<Vec<u8>, KernelError> {
        Ok(serde_json::to_vec(&(
            tenant,
            id,
            &p.backend_namespace,
            p.expires_ms,
            p.size,
            &p.sha256,
        ))?)
    }
    fn object_path(id: &str, p: &Pointer) -> Result<Path, KernelError> {
        fn hash(s: &str) -> bool {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
        }
        if !id.strip_prefix("f55-").is_some_and(hash) || !hash(&p.sha256) {
            return Err(corrupt());
        }
        Ok(Path::from(format!("f55/{id}/{}.json", p.sha256)))
    }
    fn checked(
        &self,
        key: &[u8],
        tenant: &str,
        id: &str,
        p: &Pointer,
    ) -> Result<Path, KernelError> {
        if p.backend_namespace != self.namespace
            || p.size == 0
            || p.size > MAX_OBJECT
            || p.mac.len() != 64
        {
            return Err(corrupt());
        }
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC key");
        mac.update(b"tera-rrj-f55/object-pointer-v1\0");
        mac.update(&Self::message(tenant, id, p)?);
        mac.verify_slice(&hex::decode(&p.mac).map_err(|_| corrupt())?)
            .map_err(|_| corrupt())?;
        Self::object_path(id, p)
    }
    fn ensure_blocking() -> Result<(), KernelError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(invalid("object cache must run on a blocking worker"));
        }
        Ok(())
    }
    pub(crate) fn put(
        &self,
        key: &[u8],
        tenant: &str,
        id: &str,
        expiry: u64,
        bytes: String,
    ) -> Result<Pointer, KernelError> {
        Self::ensure_blocking()?;
        if bytes.is_empty() || bytes.len() > MAX_OBJECT {
            return Err(invalid("encrypted object outside bounds"));
        }
        let mut p = Pointer {
            backend_namespace: self.namespace.clone(),
            expires_ms: expiry,
            size: bytes.len(),
            sha256: hex::encode(Sha256::digest(bytes.as_bytes())),
            mac: String::new(),
        };
        p.mac = hex::encode(hmac(
            key,
            b"tera-rrj-f55/object-pointer-v1\0",
            &Self::message(tenant, id, &p)?,
        ));
        let path = self.checked(key, tenant, id, &p)?;
        // Conditional immutable write. Never overwrite an existing object.
        let result = self.runtime.block_on(async {
            tokio::time::timeout(
                IO_LIMIT,
                self.store
                    .put_opts(&path, bytes.into_bytes().into(), PutMode::Create.into()),
            )
            .await
        });
        match result {
            Ok(Ok(_)) => Ok(p),
            Ok(Err(
                object_store::Error::AlreadyExists { .. }
                | object_store::Error::Precondition { .. },
            )) => {
                // A retry can only reuse the exact same authenticated bytes.
                self.get(key, tenant, id, &p)?;
                Ok(p)
            }
            _ => Err(unavailable("encrypted object write failed")),
        }
    }
    pub(crate) fn get(
        &self,
        key: &[u8],
        tenant: &str,
        id: &str,
        p: &Pointer,
    ) -> Result<String, KernelError> {
        Self::ensure_blocking()?;
        let path = self.checked(key, tenant, id, p)?;
        let bytes = self.runtime.block_on(async {
            tokio::time::timeout(IO_LIMIT, async {
                let result = self
                    .store
                    .get(&path)
                    .await
                    .map_err(|_| unavailable("encrypted object read failed"))?;
                if result.meta.size != p.size as u64 {
                    return Err(corrupt());
                }
                let mut stream = result.into_stream();
                let mut bytes = Vec::with_capacity(p.size);
                while let Some(chunk) = stream
                    .try_next()
                    .await
                    .map_err(|_| unavailable("encrypted object read failed"))?
                {
                    if bytes.len().saturating_add(chunk.len()) > p.size {
                        return Err(corrupt());
                    }
                    bytes.extend_from_slice(&chunk);
                }
                Ok::<_, KernelError>(bytes)
            })
            .await
            .map_err(|_| unavailable("encrypted object read timed out"))?
        })?;
        if bytes.len() != p.size || hex::encode(Sha256::digest(&bytes)) != p.sha256 {
            return Err(corrupt());
        }
        String::from_utf8(bytes).map_err(|_| corrupt())
    }
    pub(crate) fn delete(
        &self,
        key: &[u8],
        tenant: &str,
        id: &str,
        p: &Pointer,
    ) -> Result<(), KernelError> {
        Self::ensure_blocking()?;
        let path = self.checked(key, tenant, id, p)?;
        match self
            .runtime
            .block_on(async { tokio::time::timeout(IO_LIMIT, self.store.delete(&path)).await })
        {
            Ok(Ok(())) | Ok(Err(object_store::Error::NotFound { .. })) => Ok(()),
            _ => Err(unavailable("encrypted object cleanup failed")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_pointer_rejects_wrong_tenant_namespace_and_object_mutation() {
        let store = Arc::new(object_store::memory::InMemory::new());
        let backend = S3ResultStore::with_store(store.clone(), "test".into()).unwrap();
        let key = [8; 32];
        let id = format!("f55-{}", "a".repeat(64));
        let mut p = backend
            .put(&key, "tenant", &id, 99, "synthetic ciphertext".into())
            .unwrap();
        assert_eq!(
            backend.get(&key, "tenant", &id, &p).unwrap(),
            "synthetic ciphertext"
        );
        assert!(backend.get(&key, "different", &id, &p).is_err());
        assert!(backend.delete(&key, "different", &id, &p).is_err());
        let path = S3ResultStore::object_path(&id, &p).unwrap();
        backend
            .runtime
            .block_on(store.put(&path, "modified ciphertext".into()))
            .unwrap();
        assert!(backend.get(&key, "tenant", &id, &p).is_err());
        p.expires_ms = 1;
        assert!(backend.delete(&key, "tenant", &id, &p).is_err());
    }
}

#[cfg(all(test, feature = "live-db"))]
mod live_s3_tests {
    use super::*;
    use crate::{FEATURE_ID, Retention, Scope, SmartCache, Source};
    use object_store::aws::AmazonS3Builder;
    use r2d2_postgres::{
        PostgresConnectionManager,
        postgres::{Config, NoTls},
        r2d2::Pool,
    };
    use tera_rrj_kernel::pg_usage::PgUsageLedger;
    fn pool(dsn: &str) -> Pool<PostgresConnectionManager<NoTls>> {
        Pool::builder()
            .max_size(4)
            .connection_timeout(Duration::from_secs(5))
            .build(PostgresConnectionManager::new(
                dsn.parse::<Config>().unwrap(),
                NoTls,
            ))
            .unwrap()
    }
    fn fixture() -> AmazonS3 {
        AmazonS3Builder::new()
            .with_bucket_name("f55-fixture")
            .with_region("us-east-1")
            .with_endpoint("http://127.0.0.1:5000")
            .with_allow_http(true)
            .with_access_key_id("synthetic-fixture-access")
            .with_secret_access_key("synthetic-fixture-secret")
            .build()
            .unwrap()
    }
    fn count_objects() -> usize {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            fixture()
                .list(None)
                .try_collect::<Vec<_>>()
                .await
                .unwrap()
                .len()
        })
    }
    #[test]
    fn real_postgres_and_s3_http_cache_with_measured_synthetic_savings() {
        let dsn = std::env::var("TERA_RRJ_F55_TEST_DSN").expect("explicit disposable PG required");
        let state = pool(&dsn);
        let ledger = PgUsageLedger::from_pool(state.clone());
        let suffix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tenant = format!("s3-a-{suffix}");
        let other = format!("s3-b-{suffix}");
        let quota = format!("s3-q-{suffix}");
        let mut conn = state.get().unwrap();
        for (id, max) in [(&tenant, 10_i64), (&other, 10), (&quota, 0)] {
            conn.execute(
                "INSERT INTO tera_rrj.tera_rrj_usage_quotas(tenant_id,max_units) VALUES($1,$2)",
                &[id, &max],
            )
            .unwrap();
        }
        let key = [8; 32];
        let scope = Scope {
            tenant_id: tenant.clone(),
            access_scope: "acl-v1".into(),
            model_sha256: [1; 32],
            config_sha256: [2; 32],
            schema_sha256: [3; 32],
        };
        let cache = SmartCache::new(state.clone(), pool(&dsn), key, "fixture".into())
            .unwrap()
            .with_s3(S3ResultStore::new(fixture(), "s3-fixture".into()).unwrap())
            .with_max_entries(3)
            .unwrap();
        let second = SmartCache::new(pool(&dsn), pool(&dsn), key, "fixture".into())
            .unwrap()
            .with_s3(S3ResultStore::new(fixture(), "s3-fixture".into()).unwrap())
            .with_max_entries(3)
            .unwrap();
        let before = count_objects();
        let retention = Retention::Cache { ttl_seconds: 86400 };
        // Independently specified workload, every page would use one credit
        // without cache; actual result count comes from the shared ledger.
        let workload = [b"page1", b"page2", b"page1", b"page3", b"page2"];
        let mut fresh = 0;
        for (i, page) in workload.iter().enumerate() {
            let replica = if i % 2 == 0 { &cache } else { &second };
            let result = replica
                .get_or_compute(&scope, retention, *page, |p| {
                    fresh += 1;
                    Ok([b"synthetic private OCR ".as_slice(), p].concat())
                })
                .unwrap();
            assert_eq!(
                result.bytes,
                [b"synthetic private OCR ".as_slice(), *page].concat()
            );
        }
        let charged = ledger.tenant_total_units(&tenant).unwrap();
        assert_eq!(fresh, 3);
        assert_eq!(charged, 3);
        assert_eq!(count_objects(), before + 3);
        assert_eq!(5 - charged, 2);
        println!("Fixed synthetic workload: baseline 5 credits, actual {charged}, saved 40%");
        // Capacity blocks a new miss before any computation/upload; hits still work.
        assert_eq!(
            cache
                .get_or_compute(&scope, retention, b"page4", |_| panic!("capacity exceeded"))
                .err()
                .unwrap()
                .status_code(),
            429
        );
        assert_eq!(
            cache
                .get_or_compute(&scope, retention, b"page1", |_| panic!("cache hit"))
                .unwrap()
                .source,
            Source::Hit
        );
        // Quota rollback must remove the newly staged ciphertext object.
        let qscope = Scope {
            tenant_id: quota,
            ..scope.clone()
        };
        assert_eq!(
            cache
                .get_or_compute(&qscope, retention, b"new", |_| Ok(b"denied".to_vec()))
                .err()
                .unwrap()
                .status_code(),
            429
        );
        assert_eq!(count_objects(), before + 3);
        assert_eq!(
            cache
                .get_or_compute(&scope, Retention::Disabled, b"bypass", |_| Ok(
                    b"bypass".to_vec()
                ))
                .unwrap()
                .source,
            Source::Bypassed
        );
        assert_eq!(count_objects(), before + 3);
        // Pointer rows contain no raw result or inline ciphertext; S3 bytes are encrypted.
        let row=conn.query_one("SELECT id,payload_json FROM tera_rrj.tera_rrj_feature_state WHERE feature_id=$1 AND tenant_id=$2 ORDER BY id LIMIT 1",&[&FEATURE_ID,&tenant]).unwrap();
        let id: String = row.get(0);
        let data: String = row.get(1);
        assert!(!data.contains("ciphertext"));
        let pointer: Pointer = serde_json::from_str(&data).unwrap();
        let backend = S3ResultStore::new(fixture(), "s3-fixture".into()).unwrap();
        assert!(
            !backend
                .get(&key, &tenant, &id, &pointer)
                .unwrap()
                .contains("synthetic private OCR")
        );
        assert!(backend.get(&key, &other, &id, &pointer).is_err());
        // Seed authentic expired pointers in two tenants, then clear only one.
        let id_a = format!("f55-{}", "a".repeat(64));
        let id_b = format!("f55-{}", "b".repeat(64));
        for (owner, row_id) in [(&tenant, &id_a), (&other, &id_b)] {
            let p = backend
                .put(
                    &key,
                    owner,
                    row_id,
                    1,
                    "synthetic expired ciphertext".into(),
                )
                .unwrap();
            let payload = serde_json::to_string(&p).unwrap();
            conn.execute("INSERT INTO tera_rrj.tera_rrj_feature_state(feature_id,tenant_id,id,idempotency_key,request_fingerprint,status,payload_json,audit_checksum,version,created_at_ms,updated_at_ms) VALUES($1,$2,$3,$3,$3,'cached',$4,'fixture',1,1,1)",&[&FEATURE_ID,owner,row_id,&payload]).unwrap();
        }
        assert_eq!(count_objects(), before + 5);
        assert_eq!(cache.purge_expired(&tenant, 10).unwrap(), 1);
        assert_eq!(count_objects(), before + 4);
        let row=conn.query_one("SELECT status,payload_json FROM tera_rrj.tera_rrj_feature_state WHERE feature_id=$1 AND tenant_id=$2 AND id=$3",&[&FEATURE_ID,&tenant,&id_a]).unwrap();
        assert_eq!(row.get::<_, String>(0), "expired");
        assert_eq!(row.get::<_, String>(1), "{}");
        assert_eq!(ledger.tenant_total_units(&tenant).unwrap(), 3);
    }
}
