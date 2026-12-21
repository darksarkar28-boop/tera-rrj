#![cfg(feature = "postgres")]

use std::sync::Arc;
use std::time::Duration;

use r2d2_postgres::{PostgresConnectionManager, postgres::NoTls, r2d2::Pool};
use tera_rrj_auth::{
    ApiKeyRecord, AuthGuard, AuthStore, IncomingAuthHeaders, RequiredRole, SessionRecord,
    ValidatedEnvConfig, pg::PgAuthStore, sha256_hex,
};

fn store() -> PgAuthStore<PostgresConnectionManager<NoTls>> {
    // Test database only: the GitHub Actions service binds only a job-local port.
    let dsn = std::env::var("TERA_RRJ_TEST_DATABASE_URL").expect("disposable database DSN");
    let manager = PostgresConnectionManager::new(dsn.parse().expect("valid database DSN"), NoTls);
    PgAuthStore::from_pool(
        Pool::builder()
            .max_size(2)
            .connection_timeout(Duration::from_secs(3))
            .build(manager)
            .expect("reachable test database"),
    )
}

#[test]
fn api_key_ownership_roles_and_revocation_are_enforced_across_pools() {
    let writer = store();
    let reader = Arc::new(store());
    let guard = AuthGuard::new(
        reader.clone(),
        ValidatedEnvConfig::from_secret(&[42; 32]).unwrap(),
    );
    let credentials = IncomingAuthHeaders {
        api_key: Some("temporary-test-api-key".into()),
        ..Default::default()
    };
    let mut record = ApiKeyRecord {
        id: "pg-test-key".into(),
        tenant_id: "tenant-a".into(),
        actor_id: "actor-a".into(),
        key_hash_sha256: sha256_hex(credentials.api_key.as_deref().unwrap()),
        roles: vec!["viewer".into()],
        revoked_at_ms: None,
        created_at_ms: 1,
        updated_at_ms: 1,
    };
    writer.upsert_api_key(record.clone()).unwrap();
    assert_eq!(
        reader.lookup_api_key_by_hash(&record.key_hash_sha256),
        Some(record.clone())
    );
    assert!(
        guard
            .authorize(&credentials, Some("tenant-a"), RequiredRole::Read, 2)
            .is_ok()
    );
    let denied = guard
        .authorize(&credentials, Some("tenant-b"), RequiredRole::Read, 2)
        .unwrap_err();
    assert_eq!(denied.status_code, 403);
    assert_eq!(
        guard
            .authorize(&credentials, None, RequiredRole::Write, 2)
            .unwrap_err()
            .status_code,
        403
    );

    let mut different_owner = record.clone();
    different_owner.tenant_id = "tenant-b".into();
    assert!(writer.upsert_api_key(different_owner).is_err());
    assert!(writer.revoke_api_key(&record.key_hash_sha256, 3).unwrap());
    assert!(writer.upsert_api_key(record.clone()).is_err());
    record.updated_at_ms = 4;
    writer.upsert_api_key(record).unwrap();
    assert_eq!(
        guard
            .authorize(&credentials, None, RequiredRole::Read, 4)
            .unwrap_err()
            .status_code,
        401
    );
}

#[test]
fn session_expiry_and_revocation_are_not_erased_by_an_upsert() {
    let writer = store();
    let reader = Arc::new(store());
    let guard = AuthGuard::new(
        reader.clone(),
        ValidatedEnvConfig::from_secret(&[42; 32]).unwrap(),
    );
    let credentials = IncomingAuthHeaders {
        cookie: Some("tera_rrj_session=temporary-test-session".into()),
        ..Default::default()
    };
    let record = SessionRecord {
        id: "pg-test-session".into(),
        tenant_id: "tenant-a".into(),
        actor_id: "actor-a".into(),
        session_hash_sha256: sha256_hex("temporary-test-session"),
        roles: vec!["viewer".into()],
        expires_at_ms: 10,
        revoked_at_ms: None,
        created_at_ms: 1,
    };
    writer.upsert_session(record.clone()).unwrap();
    assert_eq!(
        reader.lookup_session_by_hash(&record.session_hash_sha256),
        Some(record.clone())
    );
    assert!(
        guard
            .authorize(&credentials, Some("tenant-a"), RequiredRole::Read, 2)
            .is_ok()
    );
    assert_eq!(
        guard
            .authorize(&credentials, None, RequiredRole::Read, 11)
            .unwrap_err()
            .status_code,
        401
    );
    assert!(
        writer
            .revoke_session(&record.session_hash_sha256, 4)
            .unwrap()
    );
    writer.upsert_session(record).unwrap();
    assert_eq!(
        guard
            .authorize(&credentials, None, RequiredRole::Read, 5)
            .unwrap_err()
            .status_code,
        401
    );
}
