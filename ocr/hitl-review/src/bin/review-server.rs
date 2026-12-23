use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
};
use image::{GenericImageView, ImageFormat, ImageReader};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read},
    path::PathBuf,
    sync::Arc,
};
use tera_rrj_auth::{
    AuthGuard, AuthenticatedPrincipal, IncomingAuthHeaders, PersistentFileAuthStore, RequiredRole,
    ValidatedEnvConfig,
};
use tera_rrj_hitl_review::{
    FieldDecisionInput, HitlReviewRequest, HitlReviewService, HitlReviewUpdateRequest,
};
use tera_rrj_kernel::{
    KernelError, OTEL_RING_CAPACITY, OtelRingBuffer, TenantResilienceController,
    WalEntityRepository, WalUsageLedger, now_ms, sha256_hex,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    index: u32,
    file: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Queue {
    tenant: String,
    request: HitlReviewRequest,
    pages: Vec<Page>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    queues: Vec<Queue>,
}

type CropRegistry = BTreeMap<(String, String, String), Vec<u8>>;

struct Runtime {
    auth: AuthGuard<PersistentFileAuthStore>,
    review: HitlReviewService,
    crops: CropRegistry,
    bundle: Vec<u8>,
}

#[derive(Debug)]
struct ApiError(StatusCode, &'static str);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"code":self.1}))).into_response()
    }
}
fn error(e: KernelError) -> ApiError {
    let code = StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    ApiError(
        code,
        match code {
            StatusCode::CONFLICT => "VERSION_OR_IDEMPOTENCY_CONFLICT",
            StatusCode::NOT_FOUND => "NOT_FOUND",
            StatusCode::BAD_REQUEST => "INVALID_DECISION",
            StatusCode::TOO_MANY_REQUESTS => "RATE_LIMIT",
            _ => "UNAVAILABLE",
        },
    )
}
fn ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
fn credential(h: &HeaderMap, name: &'static str) -> Result<Option<String>, ApiError> {
    let mut values = h.get_all(name).iter();
    let value = values
        .next()
        .map(|v| v.to_str().map(str::to_owned))
        .transpose()
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "INVALID_HEADER"))?;
    if values.next().is_some() || value.as_ref().is_some_and(|v| v.len() > 8192) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "INVALID_HEADER"));
    }
    Ok(value)
}
impl Runtime {
    fn authorize(
        &self,
        h: &HeaderMap,
        role: RequiredRole,
    ) -> Result<AuthenticatedPrincipal, ApiError> {
        let api_key = credential(h, "x-api-key")?;
        let authorization = credential(h, "authorization")?;
        if api_key.is_some() && authorization.is_some() {
            return Err(ApiError(StatusCode::BAD_REQUEST, "MULTIPLE_CREDENTIALS"));
        }
        let headers = IncomingAuthHeaders {
            api_key,
            authorization,
            cookie: None,
            tenant_header: credential(h, "x-tenant-id")?,
        };
        self.auth
            .authorize(&headers, None, role, now_ms())
            .map_err(|e| {
                ApiError(
                    StatusCode::from_u16(e.status_code).unwrap_or(StatusCode::UNAUTHORIZED),
                    "AUTH_DENIED",
                )
            })
    }
}
async fn queue(
    State(runtime): State<Arc<Runtime>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let actor = runtime.authorize(&headers, RequiredRole::Read)?;
    if !ident(&id) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "INVALID_QUEUE"));
    }
    let result = runtime.review.get(&actor.tenant_id, &id).map_err(error)?;
    Ok(Json(
        json!({"queue":result,"actor":actor.actor_id,"can_edit":RequiredRole::Write.is_satisfied_by(&actor.roles),
                  "can_resolve":RequiredRole::Admin.is_satisfied_by(&actor.roles)}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    expected_version: u64,
    field_id: String,
    action: tera_rrj_hitl_review::ReviewAction,
    corrected_value: Option<String>,
    notes: Option<String>,
}

async fn decide(
    State(runtime): State<Arc<Runtime>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(change): Json<Change>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let actor = runtime.authorize(&headers, RequiredRole::Write)?;
    if !ident(&id) || !ident(&change.field_id) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "INVALID_QUEUE"));
    }
    if !runtime
        .crops
        .contains_key(&(actor.tenant_id.clone(), id.clone(), change.field_id.clone()))
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "CROP_NOT_FOUND"));
    }
    let copy = runtime.clone();
    let principal = actor.clone();
    let changed = tokio::task::spawn_blocking(move || {
        copy.review.update_as(
            &principal,
            &id,
            HitlReviewUpdateRequest {
                expected_version: change.expected_version,
                reviewer_actor_id: None,
                confidence_threshold: None,
                auto_sort_lowest_conf: None,
                decisions: vec![FieldDecisionInput {
                    field_id: change.field_id,
                    action: change.action,
                    corrected_value: change.corrected_value,
                    notes: change.notes,
                    review_latency_ms: 0,
                }],
            },
        )
    })
    .await
    .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "WORKER_UNAVAILABLE"))?
    .map_err(error)?;
    Ok(Json(
        json!({"queue":changed,"actor":actor.actor_id,"can_edit":true,"can_resolve":RequiredRole::Admin.is_satisfied_by(&actor.roles)}),
    ))
}
async fn crop(
    State(runtime): State<Arc<Runtime>>,
    Path((id, field)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let actor = runtime.authorize(&headers, RequiredRole::Read)?;
    if !ident(&id) || !ident(&field) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "INVALID_CROP"));
    }
    let queue = runtime.review.get(&actor.tenant_id, &id).map_err(error)?;
    if !queue.fields.iter().any(|f| f.field_id == field) {
        return Err(ApiError(StatusCode::NOT_FOUND, "NOT_FOUND"));
    }
    let bytes = runtime
        .crops
        .get(&(actor.tenant_id, id, field))
        .ok_or(ApiError(StatusCode::NOT_FOUND, "CROP_NOT_FOUND"))?;
    Ok(([(header::CONTENT_TYPE, "image/png")], bytes.clone()).into_response())
}
async fn web() -> Response {
    (
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        include_str!("../../web/index.html"),
    )
        .into_response()
}
async fn css() -> Response {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("../../web/style.css"),
    )
        .into_response()
}
async fn app(State(runtime): State<Arc<Runtime>>) -> Response {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        runtime.bundle.clone(),
    )
        .into_response()
}
async fn security(req: axum::extract::Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CONTENT_SECURITY_POLICY,HeaderValue::from_static("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' blob:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    res
}

fn bounded(path: &std::path::Path, max: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !std::fs::metadata(path)?.is_file() {
        return Err("regular file required".into());
    }
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take((max + 1) as u64)
        .read_to_end(&mut data)?;
    if data.len() > max {
        return Err("file exceeds configured bound".into());
    }
    Ok(data)
}
fn page_image(
    path: &std::path::Path,
    expected: &str,
) -> Result<image::DynamicImage, Box<dyn std::error::Error>> {
    let data = bounded(path, 8 * 1024 * 1024)?;
    if sha256_hex(&data) != expected {
        return Err("page digest mismatch".into());
    }
    let mut reader = ImageReader::with_format(Cursor::new(data), ImageFormat::Png);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(2048);
    limits.max_image_height = Some(2048);
    limits.max_alloc = Some(24 * 1024 * 1024);
    reader.limits(limits);
    Ok(reader.decode()?)
}
fn prepare(
    config: Config,
    root: &std::path::Path,
    review: &HitlReviewService,
) -> Result<CropRegistry, Box<dyn std::error::Error>> {
    if config.queues.is_empty() || config.queues.len() > 32 {
        return Err("invalid operator queues".into());
    }
    let mut crops = BTreeMap::new();
    let mut registered = BTreeSet::new();
    let mut bytes = 0usize;
    for mut queue in config.queues {
        let id = queue
            .request
            .id
            .clone()
            .filter(|s| ident(s))
            .ok_or("operator queue requires ID")?;
        if !ident(&queue.tenant)
            || !registered.insert((queue.tenant.clone(), id.clone()))
            || queue.pages.len() > 8
        {
            return Err("invalid operator queue registry".into());
        }
        tera_rrj_hitl_review::validate_request(&queue.request)?;
        let mut pages = BTreeMap::new();
        for p in queue.pages {
            if pages.contains_key(&p.index)
                || p.file.is_absolute()
                || p.file
                    .components()
                    .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                return Err("invalid operator page".into());
            }
            pages.insert(
                p.index,
                (page_image(&root.join(p.file), &p.sha256)?, p.sha256),
            );
        }
        for f in &mut queue.request.fields {
            if !ident(&f.field_id) {
                return Err("invalid field ID".into());
            }
            let (page, digest) = pages.get(&f.page_index).ok_or("missing immutable page")?;
            f.crop_ref = format!("operator-png:{digest}:{}", f.page_index);
            let (pw, ph) = page.dimensions();
            let [x, y, w, h] = f.bbox_xywh;
            let left = (x * pw as f64).floor() as u32;
            let top = (y * ph as f64).floor() as u32;
            let right = ((x + w) * pw as f64).ceil().min(pw as f64) as u32;
            let bottom = ((y + h) * ph as f64).ceil().min(ph as f64) as u32;
            if right <= left
                || bottom <= top
                || (right - left) as u64 * (bottom - top) as u64 > 1_000_000
            {
                return Err("invalid or oversized source crop".into());
            }
            let mut out = Cursor::new(Vec::new());
            page.crop_imm(left, top, right - left, bottom - top)
                .write_to(&mut out, ImageFormat::Png)?;
            let out = out.into_inner();
            bytes = bytes.checked_add(out.len()).ok_or("crop budget overflow")?;
            if bytes > 32 * 1024 * 1024 {
                return Err("crop registry budget exceeded".into());
            }
            crops.insert((queue.tenant.clone(), id.clone(), f.field_id.clone()), out);
        }
        // Existing idempotent operator provision; changed source/request refuses
        // startup rather than silently changing a review under an existing ID.
        review.create(&queue.tenant, &format!("operator-{id}"), queue.request)?;
    }
    Ok(crops)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let registry = PathBuf::from(args.next().ok_or("registry.json required")?);
    let storage = PathBuf::from(args.next().ok_or("review store required")?);
    let auth_file = PathBuf::from(args.next().ok_or("central auth store required")?);
    let bundle = PathBuf::from(args.next().ok_or("built client bundle required")?);
    let port: u16 = args.next().ok_or("loopback port required")?.parse()?;
    if args.next().is_some() || !auth_file.is_file() || !storage.is_dir() || port == 0 {
        return Err("invalid operator configuration".into());
    }
    let auth = AuthGuard::new(
        Arc::new(PersistentFileAuthStore::open(auth_file)?),
        ValidatedEnvConfig::from_env()?,
    );
    let review = HitlReviewService::new(
        Arc::new(WalEntityRepository::open(storage.join("review.wal"))?),
        Arc::new(WalUsageLedger::open(
            storage.join("review-usage.wal"),
            10000,
        )?),
        Arc::new(TenantResilienceController::new(60.0, 60.0)),
        Arc::new(OtelRingBuffer::new(OTEL_RING_CAPACITY)),
    );
    let config = serde_json::from_slice(&bounded(&registry, 1024 * 1024)?)?;
    let crops = prepare(
        config,
        registry.parent().unwrap_or(std::path::Path::new(".")),
        &review,
    )?;
    let runtime = Arc::new(Runtime {
        auth,
        review,
        crops,
        bundle: bounded(&bundle, 1024 * 1024)?,
    });
    let app = Router::new()
        .route("/", get(web))
        .route("/app.js", get(app))
        .route("/style.css", get(css))
        .route("/api/queues/{id}", get(queue).patch(decide))
        .route("/api/queues/{id}/crop/{field}", get(crop))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn(security))
        .with_state(runtime);
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
