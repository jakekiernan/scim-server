pub mod handlers;

use std::sync::Arc;
use std::time::Instant;

use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use sqlx::PgPool;
use tower_http::limit::RequestBodyLimitLayer;
use uuid::Uuid;

use crate::auth::{extract_bearer, hash_token, hashes_equal, looks_like_token};
use crate::config::Config;
use crate::db::tokens;
use crate::error::{set_scim_headers, AppError};

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub config: Arc<Config>,
}

#[derive(Clone, Debug)]
pub struct AuthContext {
    pub token_id: Uuid,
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
        .layer(middleware::from_fn_with_state(state.clone(), require_auth));

    Router::new()
        .route("/healthz", get(handlers::healthz))
        .route("/readyz", get(handlers::readyz))
        .nest("/scim/v2", scim)
        .layer(RequestBodyLimitLayer::new(max_body))
        .layer(middleware::from_fn(access_log))
        .layer(middleware::from_fn(assign_request_id))
        .with_state(state)
}

async fn assign_request_id(mut request: Request, next: Next) -> Response {
    let request_id = request
        .headers()
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 128)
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

async fn require_auth(State(state): State<AppState>, mut request: Request, next: Next) -> Response {
    let header = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    let Some(token) = extract_bearer(header) else {
        return unauthorized();
    };
    if !looks_like_token(token) {
        return unauthorized();
    }
    let hash = match hash_token(token, &state.config.token_pepper) {
        Ok(hash) => hash,
        Err(_) => return unauthorized(),
    };
    match tokens::find_by_hash(&state.pool, &hash).await {
        Ok(Some(record))
            if record.revoked_at.is_none() && hashes_equal(&record.token_hash, &hash) =>
        {
            let pool = state.pool.clone();
            let token_id = record.id;
            tokio::spawn(async move {
                let _ = tokens::touch(&pool, token_id).await;
            });
            request.extensions_mut().insert(AuthContext { token_id });
            next.run(request).await
        }
        Ok(_) => unauthorized(),
        Err(err) => err.into_response(),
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
