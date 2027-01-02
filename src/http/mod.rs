pub mod handlers;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use sqlx::PgPool;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use uuid::Uuid;

use crate::auth::{dummy_hash, extract_bearer, hash_token, hashes_equal};
use crate::config::Config;
use crate::db::tokens;
use crate::error::{set_scim_headers, AppError};

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<Config>,
}

pub fn router(state: AppState) -> Router {
    let max_body = state.config.max_body_bytes;
    let scim = Router::new()
        .route(
            "/ServiceProviderConfig",
            get(handlers::service_provider_config),
        )
        .route("/Schemas", get(handlers::list_schemas))
        .route("/Schemas/{id}", get(handlers::get_schema))
        .route("/ResourceTypes", get(handlers::list_resource_types))
        .route("/ResourceTypes/{name}", get(handlers::get_resource_type))
        .route(
            "/Users",
            get(handlers::list_users).post(handlers::create_user),
        )
        .route(
            "/Users/{id}",
            get(handlers::get_user)
                .put(handlers::replace_user)
                .patch(handlers::patch_user)
                .delete(handlers::delete_user),
        )
        .route(
            "/Groups",
            get(handlers::list_groups).post(handlers::create_group),
        )
        .route(
            "/Groups/{id}",
            get(handlers::get_group)
                .put(handlers::replace_group)
                .patch(handlers::patch_group)
                .delete(handlers::delete_group),
        )
        .fallback(handlers::not_found)
        .layer(middleware::from_fn_with_state(state.clone(), require_auth));

    Router::new()
        .route("/healthz", get(handlers::healthz))
        .route("/readyz", get(handlers::readyz))
        .nest("/scim/v2", scim)
        .fallback(handlers::not_found)
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(state.config.request_timeout_secs),
        ))
        .layer(middleware::from_fn(security_headers))
        .layer(middleware::from_fn(map_framework_errors))
        .layer(middleware::from_fn(access_log))
        .layer(middleware::from_fn(assign_request_id))
        .with_state(state)
}

async fn assign_request_id(mut request: Request, next: Next) -> Response {
    let request_id = request
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| is_safe_request_id(value))
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    request
        .extensions_mut()
        .insert(RequestId(request_id.clone()));
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert("x-request-id", value);
    }
    response
}

#[derive(Clone)]
struct RequestId(String);

async fn access_log(request: Request, next: Next) -> Response {
    let start = Instant::now();
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    let request_id = request
        .extensions()
        .get::<RequestId>()
        .map(|value| value.0.clone())
        .unwrap_or_default();
    let response = next.run(request).await;
    let status = response.status();
    let latency_ms = start.elapsed().as_millis() as u64;
    if path == "/healthz" || path == "/readyz" {
        tracing::debug!(
            request_id,
            method = %method,
            route = %path,
            status = status.as_u16(),
            latency_ms,
            "request"
        );
    } else {
        tracing::info!(
            request_id,
            method = %method,
            route = %path,
            status = status.as_u16(),
            latency_ms,
            "request"
        );
    }
    response
}

async fn require_auth(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let header = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let Some(token) = extract_bearer(header) else {
        return unauthorized();
    };
    let hash = match hash_token(token, &state.config.token_pepper) {
        Ok(hash) => hash,
        Err(_) => return unauthorized(),
    };
    match tokens::find_by_hash(&state.pool, &hash).await {
        Ok(Some(record))
            if record.is_usable(time::OffsetDateTime::now_utc())
                && hashes_equal(&record.token_hash, &hash) =>
        {
            let reads = matches!(*request.method(), Method::GET | Method::HEAD);
            if record.read_only && !reads {
                return AppError::scim(StatusCode::FORBIDDEN, None, "Token is read-only")
                    .into_response();
            }
            if let Err(err) = tokens::touch(&state.pool, record.id).await {
                tracing::warn!(error = %err, token_id = %record.id, "failed to update token last_used_at");
            }
            next.run(request).await
        }
        Ok(Some(record)) => {
            let _ = hashes_equal(&record.token_hash, &hash);
            unauthorized()
        }
        Ok(None) => {
            let _ = hashes_equal(&dummy_hash(), &hash);
            unauthorized()
        }
        Err(err) => err.into_response(),
    }
}

fn is_safe_request_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

async fn security_headers(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn map_framework_errors(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if content_type.starts_with("application/scim+json") {
        return response;
    }
    match status {
        StatusCode::PAYLOAD_TOO_LARGE => AppError::PayloadTooLarge.into_response(),
        StatusCode::REQUEST_TIMEOUT => {
            AppError::scim(StatusCode::REQUEST_TIMEOUT, None, "Request timed out").into_response()
        }
        StatusCode::UNSUPPORTED_MEDIA_TYPE => AppError::invalid_syntax(
            "Content-Type must be application/scim+json or application/json",
        )
        .into_response(),
        StatusCode::BAD_REQUEST if content_type.starts_with("text/plain") => {
            AppError::invalid_syntax("Request body or query string is invalid").into_response()
        }
        StatusCode::UNPROCESSABLE_ENTITY => {
            AppError::invalid_syntax("Request body or query string is invalid").into_response()
        }
        _ => response,
    }
}

fn unauthorized() -> Response {
    AppError::Unauthorized.into_response()
}

pub fn scim_json(status: StatusCode, body: serde_json::Value, etag: Option<String>) -> Response {
    let mut response = (status, axum::Json(body)).into_response();
    set_scim_headers(response.headers_mut());
    if let Some(etag) = etag {
        if let Ok(value) = HeaderValue::from_str(&etag) {
            response.headers_mut().insert(header::ETAG, value);
        }
    }
    response
}

pub fn parse_if_match(headers: &axum::http::HeaderMap) -> Result<Option<i64>, AppError> {
    match headers
        .get(header::IF_MATCH)
        .and_then(|value| value.to_str().ok())
    {
        None => Ok(None),
        Some(value) => crate::scim::parse_etag(value)
            .map(Some)
            .ok_or(AppError::PreconditionFailed),
    }
}

pub fn check_if_none_match(
    headers: &axum::http::HeaderMap,
    version: i64,
    etag: &str,
) -> Result<(), AppError> {
    if let Some(value) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
    {
        if crate::scim::etag_matches(value, version) {
            return Err(AppError::NotModified {
                etag: etag.to_string(),
            });
        }
    }
    Ok(())
}
