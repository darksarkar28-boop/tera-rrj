#![cfg(feature = "serve")]

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use r2d2_postgres::{
    PostgresConnectionManager,
    postgres::{Client, NoTls},
    r2d2::Pool,
};
use serde_json::{Value, json};
use tera_rrj_auth::{ApiKeyRecord, AuthStore, ValidatedEnvConfig, pg::PgAuthStore, sha256_hex};
use tera_rrj_kernel::pg_usage::PgUsageLedger;
use tower::ServiceExt;

async fn request(
    app: &Router,
    method: &str,
    path: &str,
    key: Option<&str>,
    idem: Option<&str>,
    value: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(key) = key {
        builder = builder.header("x-api-key", key);
    }
    if let Some(idem) = idem {
        builder = builder.header("idempotency-key", idem);
    }
    let body = if let Some(value) = value {
        builder = builder.header("content-type", "application/json");
        Body::from(value.to_string())
    } else {
        Body::empty()
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 512 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn postgres_api_enforces_auth_scope_and_lifecycle() {
    // PostgreSQL clients are synchronous; pool and fixture initialization must be off the reactor.
    let app = tokio::task::spawn_blocking(|| {
        let dsn = std::env::var("TERA_RRJ_TEST_DATABASE_URL").expect("disposable PostgreSQL database DSN");
        let pool = Pool::builder().max_size(4)
            .build(PostgresConnectionManager::new(dsn.parse().unwrap(), NoTls)).unwrap();
        let auth = PgAuthStore::from_pool(pool.clone());
        for (key, tenant, role) in [("runtime-key-a", "runtime-a", "operator"), ("runtime-key-b", "runtime-b", "operator"), ("runtime-view", "runtime-a", "viewer")] {
            auth.upsert_api_key(ApiKeyRecord {
                id: key.into(), tenant_id: tenant.into(), actor_id: "test-actor".into(),
                key_hash_sha256: sha256_hex(key), roles: vec![role.into()], revoked_at_ms: None,
                created_at_ms: 1, updated_at_ms: 1,
            }).unwrap();
        }
        Client::connect(&dsn, NoTls).unwrap().execute(
            "INSERT INTO tera_rrj.tera_rrj_usage_quotas (tenant_id, max_units) VALUES ('runtime-a',10)",
            &[],
        ).unwrap();
        PgUsageLedger::from_pool(pool.clone()).record_usage_once("runtime-a", "test", "initial", 3).unwrap();
        tera_rrj_runtime::router(pool, ValidatedEnvConfig::from_secret(&[99; 32]).unwrap(), ["test".into()].into(), 4).unwrap()
    }).await.unwrap();

    let collection = "/api/v1/features/test/state";
    let item = "/api/v1/features/test/state/id";
    let body = json!({"id":"id","payload":{"x":1}});
    assert_eq!(
        request(&app, "GET", item, None, None, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &app,
            "POST",
            collection,
            Some("runtime-view"),
            Some("token"),
            Some(body.clone())
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &app,
            "POST",
            collection,
            Some("runtime-key-a"),
            Some("token"),
            Some(body.clone())
        )
        .await
        .0,
        StatusCode::CREATED
    );
    assert_eq!(
        request(
            &app,
            "POST",
            collection,
            Some("runtime-key-a"),
            Some("token"),
            Some(body.clone())
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            &app,
            "POST",
            collection,
            Some("runtime-key-a"),
            Some("token"),
            Some(json!({"id":"id","payload":{"x":2}}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(&app, "GET", item, Some("runtime-key-b"), None, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/features/disabled/state/id",
            Some("runtime-key-a"),
            None,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(
            &app,
            "PUT",
            item,
            Some("runtime-key-a"),
            None,
            Some(json!({"version":1,"payload":{"x":2}}))
        )
        .await
        .1["version"],
        2
    );
    assert_eq!(
        request(
            &app,
            "PUT",
            item,
            Some("runtime-key-a"),
            None,
            Some(json!({"version":1,"payload":{"x":3}}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/usage",
            Some("runtime-key-a"),
            None,
            None
        )
        .await
        .1["units"],
        3
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/usage",
            Some("runtime-key-b"),
            None,
            None
        )
        .await
        .1["units"],
        0
    );
    assert_eq!(
        request(&app, "DELETE", item, Some("runtime-key-a"), None, None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(
            &app,
            "POST",
            collection,
            Some("runtime-key-a"),
            Some("token"),
            Some(body)
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
}
