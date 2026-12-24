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
            "INSERT INTO tera_rrj.tera_rrj_usage_quotas (tenant_id, max_units) VALUES ('runtime-a',3)",
            &[],
        ).unwrap();
        PgUsageLedger::from_pool(pool.clone()).record_usage_once("runtime-a", "test", "initial", 1).unwrap();
        tera_rrj_runtime::router(pool, ValidatedEnvConfig::from_secret(&[99; 32]).unwrap(), ["test".into()].into(), 4).unwrap()
    }).await.unwrap();

    for probe in ["/healthz", "/readyz"] {
        assert_eq!(
            request(&app, "GET", probe, None, None, None).await,
            (StatusCode::NO_CONTENT, Value::Null)
        );
    }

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
    // An authenticated tenant without a quota cannot create state.
    let denied = request(
        &app,
        "POST",
        collection,
        Some("runtime-key-b"),
        Some("missing-quota"),
        Some(json!({"id":"blocked","payload":null})),
    )
    .await;
    assert_eq!(
        denied,
        (
            StatusCode::TOO_MANY_REQUESTS,
            json!({"code":"QUOTA_EXCEEDED"})
        )
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/features/test/state/blocked",
            Some("runtime-key-b"),
            None,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND,
    );
    // An existing legacy charge without state must not create an uncharged row.
    assert_eq!(
        request(
            &app,
            "POST",
            collection,
            Some("runtime-key-a"),
            Some("existing-charge"),
            Some(json!({"id":"initial","payload":null}))
        )
        .await
        .0,
        StatusCode::CONFLICT,
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/api/v1/features/test/state/initial",
            Some("runtime-key-a"),
            None,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND,
    );

    // Only one of two concurrent operations can reserve the last unit.
    let left = json!({"id":"race-1","payload":null});
    let right = json!({"id":"race-2","payload":null});
    let (a, b) = tokio::join!(
        request(
            &app,
            "POST",
            collection,
            Some("runtime-key-a"),
            Some("race-1"),
            Some(left.clone())
        ),
        request(
            &app,
            "POST",
            collection,
            Some("runtime-key-a"),
            Some("race-2"),
            Some(right.clone())
        ),
    );
    let (winner, loser, winning_body) = match (a.0, b.0) {
        (StatusCode::CREATED, StatusCode::TOO_MANY_REQUESTS) => ("race-1", "race-2", left),
        (StatusCode::TOO_MANY_REQUESTS, StatusCode::CREATED) => ("race-2", "race-1", right),
        outcome => panic!("expected one admitted job and one quota denial: {outcome:?}"),
    };
    assert_eq!(
        request(
            &app,
            "GET",
            &format!("{collection}/{loser}"),
            Some("runtime-key-a"),
            None,
            None
        )
        .await
        .0,
        StatusCode::NOT_FOUND,
    );
    assert_eq!(
        request(
            &app,
            "POST",
            collection,
            Some("runtime-key-a"),
            Some(winner),
            Some(winning_body)
        )
        .await
        .0,
        StatusCode::OK,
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
    for suffix in [
        "",
        "?version=0",
        "?version=-1",
        "?version=2&version=1",
        "?version=2&extra=1",
        "?version=18446744073709551616",
    ] {
        let url = format!("{item}{suffix}");
        assert_eq!(
            request(&app, "DELETE", &url, Some("runtime-key-a"), None, None).await,
            (StatusCode::BAD_REQUEST, json!({"code":"INVALID_VERSION"})),
            "{url}"
        );
    }
    let current = format!("{item}?version=2");
    for (key, status) in [
        (None, StatusCode::UNAUTHORIZED),
        (Some("runtime-view"), StatusCode::FORBIDDEN),
        (Some("runtime-key-b"), StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            request(&app, "DELETE", &current, key, None, None).await.0,
            status
        );
    }
    let owner = Some("runtime-key-a");
    assert_eq!(
        request(
            &app,
            "DELETE",
            &format!("{item}?version=1"),
            owner,
            None,
            None
        )
        .await,
        (StatusCode::CONFLICT, json!({"code":"VERSION_CONFLICT"}))
    );
    let live = request(&app, "GET", item, owner, None, None).await;
    assert_eq!(live.0, StatusCode::OK);
    assert_eq!(live.1["version"], 2);
    assert_eq!(live.1["payload_json"], r#"{"x":2}"#);
    for status in [StatusCode::NO_CONTENT, StatusCode::NOT_FOUND] {
        assert_eq!(
            request(&app, "DELETE", &current, owner, None, None).await.0,
            status
        );
    }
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
        3,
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
