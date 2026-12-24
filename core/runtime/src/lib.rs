//! Opt-in HTTP composition root for the PostgreSQL foundation.
#![cfg(feature = "serve")]
pub mod console;
use std::{collections::BTreeSet, num::NonZeroU64, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use r2d2_postgres::{
    postgres::Client,
    r2d2::{ManageConnection, Pool},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tera_rrj_auth::{AuthGuard, BearerConfig, IncomingAuthHeaders, RequiredRole, pg::PgAuthStore};
use tera_rrj_kernel::{
    FeatureStateRecord, KernelError, blake3_hex, now_ms, pg_state::PgFeatureStore,
    pg_usage::PgUsageLedger,
};
use tokio::sync::Semaphore;

struct Resources<M: ManageConnection<Connection = Client>> {
    pool: Pool<M>,
    auth: AuthGuard<PgAuthStore<M>>,
}

struct Runtime<M: ManageConnection<Connection = Client>> {
    db: Option<Resources<M>>,
    features: BTreeSet<String>,
    slots: Arc<Semaphore>,
}

impl<M: ManageConnection<Connection = Client>> Drop for Runtime<M> {
    fn drop(&mut self) {
        // Closing the synchronous driver's pooled connections can itself block.
        if let Some(db) = self.db.take() {
            std::thread::spawn(move || drop(db));
        }
    }
}

#[derive(Debug)]
struct ApiError(StatusCode, &'static str);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"code": self.1}))).into_response()
    }
}

fn failure(error: KernelError) -> ApiError {
    match error {
        KernelError::Validation(_) => ApiError(StatusCode::BAD_REQUEST, "INVALID_STATE"),
        KernelError::NotFound(_) => ApiError(StatusCode::NOT_FOUND, "STATE_NOT_FOUND"),
        KernelError::IdempotencyConflict(_) => {
            ApiError(StatusCode::CONFLICT, "IDEMPOTENCY_CONFLICT")
        }
        KernelError::VersionConflict { .. } => ApiError(StatusCode::CONFLICT, "VERSION_CONFLICT"),
        KernelError::RateLimited(_) => ApiError(StatusCode::TOO_MANY_REQUESTS, "QUOTA_EXCEEDED"),
        _ => ApiError(StatusCode::SERVICE_UNAVAILABLE, "STORAGE_UNAVAILABLE"),
    }
}

fn ident(value: &str) -> bool {
    !matches!(value, "" | "." | "..")
        && value.len() <= 128
        && value
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'-' | b'_' | b'.'))
}

fn header_value(headers: &HeaderMap, name: &'static str) -> Result<Option<String>, ApiError> {
    let mut values = headers.get_all(name).iter();
    let value = values
        .next()
        .map(|value| value.to_str().map(str::to_owned))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "INVALID_HEADER"))?;
    if values.next().is_some() || value.as_ref().is_some_and(|v| v.len() > 8192) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "INVALID_HEADER"));
    }
    Ok(value)
}

impl<M: ManageConnection<Connection = Client>> Runtime<M> {
    fn db(&self) -> &Resources<M> {
        self.db.as_ref().expect("runtime resources are live")
    }

    async fn run<T: Send + 'static>(
        self: Arc<Self>,
        headers: HeaderMap,
        role: RequiredRole,
        action: impl FnOnce(&Self, &str) -> Result<T, ApiError> + Send + 'static,
    ) -> Result<T, ApiError> {
        let api_key = header_value(&headers, "x-api-key")?;
        let authorization = header_value(&headers, "authorization")?;
        if api_key.is_some() && authorization.is_some() {
            return Err(ApiError(StatusCode::BAD_REQUEST, "MULTIPLE_CREDENTIALS"));
        }
        // This API accepts explicit credentials only. Browser cookies cannot authorize mutations.
        let headers = IncomingAuthHeaders {
            api_key,
            authorization,
            cookie: None,
            tenant_header: header_value(&headers, "x-tenant-id")?,
        };
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "SERVER_BUSY"))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let principal = self
                .db()
                .auth
                .authorize(&headers, None, role, now_ms())
                .map_err(|error| {
                    let status =
                        StatusCode::from_u16(error.status_code).unwrap_or(StatusCode::UNAUTHORIZED);
                    ApiError(
                        status,
                        if status == StatusCode::FORBIDDEN {
                            "FORBIDDEN"
                        } else {
                            "UNAUTHENTICATED"
                        },
                    )
                })?;
            action(&self, &principal.tenant_id)
        })
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "WORKER_UNAVAILABLE"))?
    }

    fn store(&self, feature: &str) -> Result<PgFeatureStore<M>, ApiError> {
        if !self.features.contains(feature) {
            return Err(ApiError(StatusCode::NOT_FOUND, "FEATURE_NOT_ENABLED"));
        }
        PgFeatureStore::from_pool(self.db().pool.clone(), feature).map_err(failure)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateState {
    id: String,
    payload: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateState {
    version: u64,
    payload: Value,
}

async fn create<M: ManageConnection<Connection = Client>>(
    State(runtime): State<Arc<Runtime<M>>>,
    Path(feature): Path<String>,
    headers: HeaderMap,
    Json(body): Json<CreateState>,
) -> Result<(StatusCode, Json<FeatureStateRecord>), ApiError> {
    let key = header_value(&headers, "idempotency-key")?
        .filter(|value| ident(value))
        .ok_or(ApiError(StatusCode::BAD_REQUEST, "INVALID_IDEMPOTENCY_KEY"))?;
    if !ident(&body.id) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "INVALID_RECORD_ID"));
    }
    runtime
        .run(headers, RequiredRole::Write, move |runtime, tenant| {
            let ts = now_ms();
            let payload_json = body.payload.to_string();
            let fingerprint = serde_json::to_vec(&(&body.id, &body.payload))
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "INVALID_PAYLOAD"))?;
            let state = FeatureStateRecord {
                id: body.id,
                tenant_id: tenant.into(),
                idempotency_key: key,
                request_fingerprint: blake3_hex(&fingerprint),
                status: "created".into(),
                audit_checksum: blake3_hex(payload_json.as_bytes()),
                payload_json,
                version: 1,
                deleted_at_ms: None,
                created_at_ms: ts,
                updated_at_ms: ts,
            };
            let (record, replay) = runtime
                .store(&feature)?
                .create_metered(state, NonZeroU64::MIN)
                .map_err(failure)?;
            Ok((
                if replay {
                    StatusCode::OK
                } else {
                    StatusCode::CREATED
                },
                Json(record),
            ))
        })
        .await
}

async fn get_state<M: ManageConnection<Connection = Client>>(
    State(runtime): State<Arc<Runtime<M>>>,
    Path((feature, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<FeatureStateRecord>, ApiError> {
    runtime
        .run(headers, RequiredRole::Read, move |runtime, tenant| {
            runtime
                .store(&feature)?
                .get_for_tenant(tenant, &id)
                .map_err(failure)?
                .map(Json)
                .ok_or(ApiError(StatusCode::NOT_FOUND, "STATE_NOT_FOUND"))
        })
        .await
}

async fn update<M: ManageConnection<Connection = Client>>(
    State(runtime): State<Arc<Runtime<M>>>,
    Path((feature, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<UpdateState>,
) -> Result<Json<FeatureStateRecord>, ApiError> {
    runtime
        .run(headers, RequiredRole::Write, move |runtime, tenant| {
            let payload = body.payload.to_string();
            let checksum = blake3_hex(payload.as_bytes());
            runtime
                .store(&feature)?
                .update_optimistic(tenant, &id, body.version, "updated", &payload, &checksum)
                .map(Json)
                .map_err(failure)
        })
        .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteState {
    version: NonZeroU64,
}

async fn delete_state<M: ManageConnection<Connection = Client>>(
    State(runtime): State<Arc<Runtime<M>>>,
    Path((feature, id)): Path<(String, String)>,
    headers: HeaderMap,
    query: Result<Query<DeleteState>, QueryRejection>,
) -> Result<StatusCode, ApiError> {
    runtime
        .run(headers, RequiredRole::Write, move |runtime, tenant| {
            let Query(input) =
                query.map_err(|_| ApiError(StatusCode::BAD_REQUEST, "INVALID_VERSION"))?;
            runtime
                .store(&feature)?
                .soft_delete(tenant, &id, input.version.get())
                .map_err(failure)?;
            Ok(StatusCode::NO_CONTENT)
        })
        .await
}

async fn usage<M: ManageConnection<Connection = Client>>(
    State(runtime): State<Arc<Runtime<M>>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    runtime
        .run(headers, RequiredRole::Read, move |runtime, tenant| {
            let total = PgUsageLedger::from_pool(runtime.db().pool.clone())
                .tenant_total_units(tenant)
                .map_err(failure)?;
            Ok(Json(json!({"units": total})))
        })
        .await
}

/// Verify the runtime's usable database surface without reading or changing tenant rows.
pub fn check_database(connection: &mut Client) -> Result<(), &'static str> {
    // The actual projections are checked even though LIMIT 0 reads no rows.
    connection
        .batch_execute(
            "SELECT id, tenant_id, actor_id, key_hash_sha256, roles_json, revoked_at_ms,
                created_at_ms, updated_at_ms FROM tera_rrj.tera_rrj_auth_api_keys LIMIT 0;
         SELECT id, tenant_id, actor_id, session_hash_sha256, roles_json, expires_at_ms,
                revoked_at_ms, created_at_ms FROM tera_rrj.tera_rrj_auth_sessions LIMIT 0;
         SELECT entry_id, tenant_id, feature_id, job_id, units_consumed, recorded_at_ms,
                entry_checksum FROM tera_rrj.tera_rrj_usage_ledger LIMIT 0;
         SELECT tenant_id, max_units FROM tera_rrj.tera_rrj_usage_quotas LIMIT 0;
         SELECT feature_id, tenant_id, id, idempotency_key, request_fingerprint, status,
                payload_json, audit_checksum, version, deleted_at_ms, created_at_ms,
                updated_at_ms FROM tera_rrj.tera_rrj_feature_state LIMIT 0;",
        )
        .map_err(|_| "required PostgreSQL schema or read grants are unavailable")?;

    // Probe exactly the columns written by admission/update/tombstone operations.
    // This intentionally accepts column-scoped grants and performs no write.
    let writable: bool = connection.query_one(
        "SELECT NOT EXISTS (
           SELECT 1
           FROM (VALUES
             ('tera_rrj.tera_rrj_usage_ledger', 'INSERT',
                ARRAY['entry_id','tenant_id','feature_id','job_id','units_consumed','recorded_at_ms','entry_checksum']),
             ('tera_rrj.tera_rrj_feature_state', 'INSERT',
                ARRAY['feature_id','tenant_id','id','idempotency_key','request_fingerprint','status',
                      'payload_json','audit_checksum','version','deleted_at_ms','created_at_ms','updated_at_ms']),
             ('tera_rrj.tera_rrj_feature_state', 'UPDATE',
                ARRAY['status','payload_json','audit_checksum','version','deleted_at_ms','updated_at_ms'])
           ) AS grants(relation_name, permission, column_names)
           CROSS JOIN LATERAL pg_catalog.unnest(grants.column_names) AS columns(column_name)
           WHERE NOT COALESCE(pg_catalog.has_column_privilege(
               grants.relation_name, columns.column_name, grants.permission), false)
         )",
        &[],
    ).and_then(|row| row.try_get(0))
     .map_err(|_| "cannot verify required PostgreSQL write grants")?;
    if !writable {
        return Err("required PostgreSQL write grants are unavailable");
    }
    Ok(())
}

async fn ready<M: ManageConnection<Connection = Client>>(
    State(runtime): State<Arc<Runtime<M>>>,
) -> StatusCode {
    let Ok(permit) = runtime.slots.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    let worker = tokio::task::spawn_blocking(move || {
        // Keep the permit until the synchronous client returns, even when the HTTP probe times out.
        let _permit = permit;
        let mut connection = runtime
            .db()
            .pool
            .get_timeout(Duration::from_millis(900))
            .map_err(|_| "database connection unavailable")?;
        check_database(&mut connection)
    });
    match tokio::time::timeout(Duration::from_secs(2), worker).await {
        Ok(Ok(Ok(()))) => StatusCode::NO_CONTENT,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// Build the HTTP API. The caller owns transport security for the supplied pool.
pub fn router<M: ManageConnection<Connection = Client>>(
    pool: Pool<M>,
    auth: impl Into<BearerConfig>,
    features: BTreeSet<String>,
    max_blocking: usize,
) -> Result<Router, &'static str> {
    if features.is_empty()
        || features.iter().any(|value| !ident(value))
        || !(1..=256).contains(&max_blocking)
    {
        std::thread::spawn(move || drop(pool));
        return Err("invalid feature allowlist or blocking worker limit");
    }
    let state = Arc::new(Runtime {
        db: Some(Resources {
            auth: AuthGuard::with_bearer_config(
                Arc::new(PgAuthStore::from_pool(pool.clone())),
                auth.into(),
            ),
            pool,
        }),
        features,
        slots: Arc::new(Semaphore::new(max_blocking)),
    });
    Ok(Router::new()
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route("/readyz", get(ready::<M>))
        .route("/api/v1/features/{feature}/state", post(create::<M>))
        .route(
            "/api/v1/features/{feature}/state/{id}",
            get(get_state::<M>)
                .put(update::<M>)
                .delete(delete_state::<M>),
        )
        .route("/api/v1/usage", get(usage::<M>))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .layer(axum::middleware::map_response(
            |mut response: Response| async move {
                response.headers_mut().insert(
                    header::CACHE_CONTROL,
                    "no-store".parse().expect("static value"),
                );
                response
            },
        ))
        .with_state(state))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_survive_browser_path_normalization() {
        for bad in [
            "",
            ".",
            "..",
            "/",
            "a/b",
            "%2e",
            "space here",
            &"x".repeat(129),
        ] {
            assert!(!ident(bad), "{bad}");
        }
        assert!(ident("test.v2_name-1"));
        assert!(ident(&"x".repeat(128)));
    }

    #[test]
    fn delete_query_requires_a_single_positive_version() {
        for query in [
            "",
            "?version=0",
            "?version=3&version=4",
            "?version=x",
            "?version=2&tenant=t",
            "?version=-3",
        ] {
            let uri = format!("/record{query}").parse().unwrap();
            assert!(Query::<DeleteState>::try_from_uri(&uri).is_err(), "{query}");
        }
        let uri = "/record?version=2".parse().unwrap();
        assert_eq!(
            Query::<DeleteState>::try_from_uri(&uri)
                .unwrap()
                .version
                .get(),
            2
        );
    }
}
