use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

use super::{check_if_none_match, parse_if_match, scim_json, AppState};
use crate::db::{groups, users};
use crate::error::{AppError, AppResult};
use crate::scim::discovery;
use crate::scim::filter::{compile_filter, parse_filter, sort_sql, ResourceKind};
use crate::scim::patch::{apply_patch, parse_patch, PatchResource};
use crate::scim::resource::{
    apply_sparse, group_to_json, list_response, parse_group_write, parse_user_write, user_to_json,
};
use crate::scim::{etag_for, GROUP_SCHEMA, USER_SCHEMA};

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub filter: Option<String>,
    #[serde(rename = "startIndex")]
    pub start_index: Option<i64>,
    pub count: Option<i64>,
    #[serde(rename = "sortBy")]
    pub sort_by: Option<String>,
    #[serde(rename = "sortOrder")]
    pub sort_order: Option<String>,
    pub attributes: Option<String>,
    #[serde(rename = "excludedAttributes")]
    pub excluded_attributes: Option<String>,
}

pub async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

pub async fn not_found() -> Response {
    AppError::not_found("Endpoint not found").into_response()
}

pub async fn readyz(State(state): State<AppState>) -> Response {
    match sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.pool)
        .await
    {
        Ok(_) => (StatusCode::OK, "ok").into_response(),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable").into_response(),
    }
}

pub async fn service_provider_config(State(state): State<AppState>) -> Response {
    scim_json(
        StatusCode::OK,
        discovery::service_provider_config(&state.config),
        None,
    )
}

pub async fn list_schemas(State(state): State<AppState>) -> Response {
    scim_json(
        StatusCode::OK,
        discovery::list_response(discovery::schemas(&state.config)),
        None,
    )
}

pub async fn get_schema(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match discovery::schema(&id, &state.config) {
        Some(schema) => scim_json(StatusCode::OK, schema, None),
        None => AppError::not_found("Schema not found").into_response(),
    }
}

pub async fn list_resource_types(State(state): State<AppState>) -> Response {
    scim_json(
        StatusCode::OK,
        discovery::list_response(discovery::resource_types(&state.config)),
        None,
    )
}

pub async fn get_resource_type(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Response {
    match discovery::resource_type(&name, &state.config) {
        Some(resource) => scim_json(StatusCode::OK, resource, None),
        None => AppError::not_found("ResourceType not found").into_response(),
    }
}

pub async fn list_users(State(state): State<AppState>, Query(query): Query<ListQuery>) -> Response {
    match list_users_inner(&state, query).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn list_users_inner(state: &AppState, query: ListQuery) -> AppResult<Response> {
    let (start_index, count) = pagination(&query, state);
    let compiled = compile_optional_filter(query.filter.as_deref(), ResourceKind::User, state)?;
    let sort = sort_sql(
        ResourceKind::User,
        query.sort_by.as_deref(),
        query.sort_order.as_deref(),
    )?;
    let (records, total) =
        users::list(&state.pool, compiled.as_ref(), &sort, start_index, count).await?;
    let resources = records
        .iter()
        .map(|user| {
            apply_sparse(
                user_to_json(user, &state.config),
                query.attributes.as_deref(),
                query.excluded_attributes.as_deref(),
            )
        })
        .collect();
    Ok(scim_json(
        StatusCode::OK,
        list_response(resources, total, start_index),
        None,
    ))
}

pub async fn create_user(State(state): State<AppState>, Json(body): Json<Value>) -> Response {
    match create_user_inner(&state, body).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn create_user_inner(state: &AppState, body: Value) -> AppResult<Response> {
    let write = parse_user_write(body, &state.config, true)?;
    let user = users::insert(&state.pool, &write).await?;
    let etag = etag_for(user.version);
    let mut response = scim_json(
        StatusCode::CREATED,
        user_to_json(&user, &state.config),
        Some(etag),
    );
    if let Ok(location) = state
        .config
        .scim_location(&format!("/scim/v2/Users/{}", user.id))
        .parse()
    {
        response
            .headers_mut()
            .insert(axum::http::header::LOCATION, location);
    }
    tracing::info!(user_id = %user.id, "created user");
    Ok(response)
}

pub async fn get_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    match get_user_inner(&state, &id, &headers, query).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn get_user_inner(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
    query: ListQuery,
) -> AppResult<Response> {
    let id = parse_id(id)?;
    let user = users::get(&state.pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    let etag = etag_for(user.version);
    check_if_none_match(headers, user.version, &etag)?;
    let body = apply_sparse(
        user_to_json(&user, &state.config),
        query.attributes.as_deref(),
        query.excluded_attributes.as_deref(),
    );
    Ok(scim_json(StatusCode::OK, body, Some(etag)))
}

pub async fn replace_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    match replace_user_inner(&state, &id, &headers, body).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn replace_user_inner(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
    body: Value,
) -> AppResult<Response> {
    let id = parse_id(id)?;
    if let Some(body_id) = body.get("id").and_then(Value::as_str) {
        if body_id != id.to_string() {
            return Err(AppError::bad_request(
                crate::error::ScimType::Mutability,
                "id is immutable",
            ));
        }
    }
    let write = parse_user_write(body, &state.config, true)?;
    let current = users::get(&state.pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    let expected = parse_if_match(headers)?.unwrap_or(current.version);
    let user = users::replace(&state.pool, id, &write, Some(expected)).await?;
    tracing::info!(user_id = %user.id, "replaced user");
    Ok(scim_json(
        StatusCode::OK,
        user_to_json(&user, &state.config),
        Some(etag_for(user.version)),
    ))
}

pub async fn patch_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    match patch_user_inner(&state, &id, &headers, body).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn patch_user_inner(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
    body: Value,
) -> AppResult<Response> {
    let id = parse_id(id)?;
    let current = users::get(&state.pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    let expected = parse_if_match(headers)?;
    if let Some(expected) = expected {
        if expected != current.version {
            return Err(AppError::PreconditionFailed);
        }
    }
    let request = parse_patch(body, state.config.max_patch_ops)?;
    let mut resource = user_to_json(&current, &state.config);
    apply_patch(&mut resource, &request, PatchResource::User)?;
    if resource.get("userName").and_then(Value::as_str).is_none() {
        if let Some(obj) = resource.as_object_mut() {
            obj.insert("userName".into(), Value::String(current.user_name.clone()));
        }
    }
    if resource.get("schemas").is_none() {
        if let Some(obj) = resource.as_object_mut() {
            obj.insert("schemas".into(), serde_json::json!([USER_SCHEMA]));
        }
    }
    let write = parse_user_write(resource, &state.config, true)?;
    let user = users::replace(&state.pool, id, &write, Some(current.version)).await?;
    tracing::info!(user_id = %user.id, "patched user");
    Ok(scim_json(
        StatusCode::OK,
        user_to_json(&user, &state.config),
        Some(etag_for(user.version)),
    ))
}

pub async fn delete_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    match delete_user_inner(&state, &id, &headers).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn delete_user_inner(state: &AppState, id: &str, headers: &HeaderMap) -> AppResult<Response> {
    let id = parse_id(id)?;
    let expected = parse_if_match(headers)?;
    users::delete(&state.pool, id, expected).await?;
    tracing::info!(user_id = %id, "deleted user");
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn list_groups(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> Response {
    match list_groups_inner(&state, query).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn list_groups_inner(state: &AppState, query: ListQuery) -> AppResult<Response> {
    let (start_index, count) = pagination(&query, state);
    let compiled = compile_optional_filter(query.filter.as_deref(), ResourceKind::Group, state)?;
    let sort = sort_sql(
        ResourceKind::Group,
        query.sort_by.as_deref(),
        query.sort_order.as_deref(),
    )?;
    let (records, total) =
        groups::list(&state.pool, compiled.as_ref(), &sort, start_index, count).await?;
    let resources = records
        .iter()
        .map(|group| {
            apply_sparse(
                group_to_json(group, &state.config),
                query.attributes.as_deref(),
                query.excluded_attributes.as_deref(),
            )
        })
        .collect();
    Ok(scim_json(
        StatusCode::OK,
        list_response(resources, total, start_index),
        None,
    ))
}

pub async fn create_group(State(state): State<AppState>, Json(body): Json<Value>) -> Response {
    match create_group_inner(&state, body).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn create_group_inner(state: &AppState, body: Value) -> AppResult<Response> {
    let write = parse_group_write(body, &state.config, true)?;
    let group = groups::insert(&state.pool, &write).await?;
    let etag = etag_for(group.version);
    let mut response = scim_json(
        StatusCode::CREATED,
        group_to_json(&group, &state.config),
        Some(etag),
    );
    if let Ok(location) = state
        .config
        .scim_location(&format!("/scim/v2/Groups/{}", group.id))
        .parse()
    {
        response
            .headers_mut()
            .insert(axum::http::header::LOCATION, location);
    }
    tracing::info!(group_id = %group.id, "created group");
    Ok(response)
}

pub async fn get_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    match get_group_inner(&state, &id, &headers, query).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn get_group_inner(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
    query: ListQuery,
) -> AppResult<Response> {
    let id = parse_id(id)?;
    let group = groups::get(&state.pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("Group not found"))?;
    let etag = etag_for(group.version);
    check_if_none_match(headers, group.version, &etag)?;
    let body = apply_sparse(
        group_to_json(&group, &state.config),
        query.attributes.as_deref(),
        query.excluded_attributes.as_deref(),
    );
    Ok(scim_json(StatusCode::OK, body, Some(etag)))
}

pub async fn replace_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    match replace_group_inner(&state, &id, &headers, body).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn replace_group_inner(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
    body: Value,
) -> AppResult<Response> {
    let id = parse_id(id)?;
    if let Some(body_id) = body.get("id").and_then(Value::as_str) {
        if body_id != id.to_string() {
            return Err(AppError::bad_request(
                crate::error::ScimType::Mutability,
                "id is immutable",
            ));
        }
    }
    let write = parse_group_write(body, &state.config, true)?;
    let current = groups::get(&state.pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("Group not found"))?;
    let expected = parse_if_match(headers)?.unwrap_or(current.version);
    let group = groups::replace(&state.pool, id, &write, Some(expected)).await?;
    tracing::info!(group_id = %group.id, "replaced group");
    Ok(scim_json(
        StatusCode::OK,
        group_to_json(&group, &state.config),
        Some(etag_for(group.version)),
    ))
}

pub async fn patch_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    match patch_group_inner(&state, &id, &headers, body).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn patch_group_inner(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
    body: Value,
) -> AppResult<Response> {
    let id = parse_id(id)?;
    let current = groups::get(&state.pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("Group not found"))?;
    let expected = parse_if_match(headers)?;
    if let Some(expected) = expected {
        if expected != current.version {
            return Err(AppError::PreconditionFailed);
        }
    }
    let request = parse_patch(body, state.config.max_patch_ops)?;
    let mut resource = group_to_json(&current, &state.config);
    apply_patch(&mut resource, &request, PatchResource::Group)?;
    if resource
        .get("displayName")
        .and_then(Value::as_str)
        .is_none()
    {
        if let Some(obj) = resource.as_object_mut() {
            obj.insert(
                "displayName".into(),
                Value::String(current.display_name.clone()),
            );
        }
    }
    if resource.get("schemas").is_none() {
        if let Some(obj) = resource.as_object_mut() {
            obj.insert("schemas".into(), serde_json::json!([GROUP_SCHEMA]));
        }
    }
    let write = parse_group_write(resource, &state.config, true)?;
    let group = groups::replace(&state.pool, id, &write, Some(current.version)).await?;
    tracing::info!(group_id = %group.id, "patched group");
    Ok(scim_json(
        StatusCode::OK,
        group_to_json(&group, &state.config),
        Some(etag_for(group.version)),
    ))
}

pub async fn delete_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    match delete_group_inner(&state, &id, &headers).await {
        Ok(response) => response,
        Err(err) => err.into_response(),
    }
}

async fn delete_group_inner(
    state: &AppState,
    id: &str,
    headers: &HeaderMap,
) -> AppResult<Response> {
    let id = parse_id(id)?;
    let expected = parse_if_match(headers)?;
    groups::delete(&state.pool, id, expected).await?;
    tracing::info!(group_id = %id, "deleted group");
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn parse_id(id: &str) -> AppResult<Uuid> {
    Uuid::parse_str(id).map_err(|_| AppError::not_found("Resource not found"))
}

fn pagination(query: &ListQuery, state: &AppState) -> (i64, i64) {
    let start_index = query
        .start_index
        .unwrap_or(1)
        .max(1)
        .min(state.config.max_start_index);
    let count = match query.count {
        Some(value) if value < 0 => 0,
        Some(value) => value.min(state.config.max_page_size),
        None => state
            .config
            .default_page_size
            .min(state.config.max_page_size),
    };
    (start_index, count)
}

fn compile_optional_filter(
    filter: Option<&str>,
    kind: ResourceKind,
    state: &AppState,
) -> AppResult<Option<crate::scim::filter::CompiledFilter>> {
    match filter {
        None => Ok(None),
        Some(filter) if filter.trim().is_empty() => Ok(None),
        Some(filter) => {
            let parsed = parse_filter(filter, state.config.max_filter_len)?;
            Ok(Some(compile_filter(&parsed, kind)?))
        }
    }
}
