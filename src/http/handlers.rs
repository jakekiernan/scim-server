use std::time::Duration;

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
use crate::scim::cursor::{
    decode_cursor, encode_cursor, group_sort_value, query_fingerprint, user_sort_value,
    CursorBound, CursorContext, CursorDirection,
};
use crate::scim::discovery;
use crate::scim::filter::{compile_filter, parse_filter, sort_sql, ResourceKind, SortSpec};
use crate::scim::patch::{apply_patch, parse_patch, PatchRequest, PatchResource};
use crate::scim::resource::{
    apply_sparse, cursor_list_response, group_to_json, list_response, parse_group_write,
    parse_user_write, user_to_json, GroupRecord, UserRecord,
};
use crate::scim::{etag_for, GROUP_SCHEMA, USER_SCHEMA};
use time::OffsetDateTime;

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
    pub cursor: Option<String>,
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

pub async fn list_users(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> AppResult<Response> {
    let compiled = compile_optional_filter(query.filter.as_deref(), ResourceKind::User, &state)?;
    let sort = sort_sql(
        ResourceKind::User,
        query.sort_by.as_deref(),
        query.sort_order.as_deref(),
    )?;
    match page_mode(&query, &state, ResourceKind::User, &sort)? {
        PageMode::Index { start_index, count } => {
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
        PageMode::Cursor {
            bound,
            count,
            query_key,
        } => {
            let (mut records, total) =
                users::list_seek(&state.pool, compiled.as_ref(), &sort, bound.as_ref(), count)
                    .await?;
            let (next, previous) = cursor_links(
                &state,
                ResourceKind::User,
                bound.as_ref(),
                count,
                &query_key,
                |user| (user_sort_value(user, &sort), user.id),
                &records,
            )?;
            trim_seek_page(&mut records, bound.as_ref(), count);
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
                cursor_list_response(resources, total, next, previous),
                None,
            ))
        }
    }
}

pub async fn create_user(
    State(state): State<AppState>,
    Json(body): Json<Value>,
) -> AppResult<Response> {
    let write = parse_user_write(body, &state.config)?;
    let user = users::insert(&state.pool, &write).await?;
    let mut response = scim_json(
        StatusCode::CREATED,
        user_to_json(&user, &state.config),
        Some(etag_for(user.version)),
    );
    set_location(
        &mut response,
        &state
            .config
            .scim_location(&format!("/scim/v2/Users/{}", user.id)),
    );
    tracing::info!(user_id = %user.id, "created user");
    Ok(response)
}

pub async fn get_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> AppResult<Response> {
    let id = parse_id(&id)?;
    let user = users::get(&state.pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    let etag = etag_for(user.version);
    check_if_none_match(&headers, user.version, &etag)?;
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
) -> AppResult<Response> {
    let id = parse_id(&id)?;
    reject_mismatched_id(&body, id)?;
    let write = parse_user_write(body, &state.config)?;
    let expected = parse_if_match(&headers)?;
    let mut attempt = 0;
    let user = loop {
        match users::replace(&state.pool, id, &write, expected).await {
            Err(err) if retry_write(&err, expected, &mut attempt).await => {}
            result => break result?,
        }
    };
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
) -> AppResult<Response> {
    let id = parse_id(&id)?;
    let expected = parse_if_match(&headers)?;
    let request = parse_patch(body, state.config.max_patch_ops)?;
    let mut attempt = 0;
    let user = loop {
        match apply_user_patch(&state, id, &request, expected).await {
            Err(err) if retry_write(&err, expected, &mut attempt).await => {}
            result => break result?,
        }
    };
    tracing::info!(user_id = %user.id, "patched user");
    Ok(scim_json(
        StatusCode::OK,
        user_to_json(&user, &state.config),
        Some(etag_for(user.version)),
    ))
}

async fn apply_user_patch(
    state: &AppState,
    id: Uuid,
    request: &PatchRequest,
    expected: Option<i64>,
) -> AppResult<UserRecord> {
    let current = users::get(&state.pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    if expected.is_some_and(|version| version != current.version) {
        return Err(AppError::PreconditionFailed);
    }
    let mut resource = user_to_json(&current, &state.config);
    apply_patch(&mut resource, request, PatchResource::User)?;
    restore_required(&mut resource, "userName", &current.user_name);
    restore_schema(&mut resource, USER_SCHEMA);
    let write = parse_user_write(resource, &state.config)?;
    users::replace(&state.pool, id, &write, Some(current.version)).await
}

pub async fn delete_user(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let id = parse_id(&id)?;
    let expected = parse_if_match(&headers)?;
    let mut attempt = 0;
    loop {
        match users::delete(&state.pool, id, expected).await {
            Err(err) if retry_write(&err, expected, &mut attempt).await => {}
            result => break result?,
        }
    }
    tracing::info!(user_id = %id, "deleted user");
    Ok(StatusCode::NO_CONTENT.into_response())
}

pub async fn list_groups(
    State(state): State<AppState>,
    Query(query): Query<ListQuery>,
) -> AppResult<Response> {
    let compiled = compile_optional_filter(query.filter.as_deref(), ResourceKind::Group, &state)?;
    let sort = sort_sql(
        ResourceKind::Group,
        query.sort_by.as_deref(),
        query.sort_order.as_deref(),
    )?;
    match page_mode(&query, &state, ResourceKind::Group, &sort)? {
        PageMode::Index { start_index, count } => {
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
        PageMode::Cursor {
            bound,
            count,
            query_key,
        } => {
            let (mut records, total) =
                groups::list_seek(&state.pool, compiled.as_ref(), &sort, bound.as_ref(), count)
                    .await?;
            let (next, previous) = cursor_links(
                &state,
                ResourceKind::Group,
                bound.as_ref(),
                count,
                &query_key,
                |group| (group_sort_value(group, &sort), group.id),
                &records,
            )?;
            trim_seek_page(&mut records, bound.as_ref(), count);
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
                cursor_list_response(resources, total, next, previous),
                None,
            ))
        }
    }
}

pub async fn create_group(
    State(state): State<AppState>,
    Json(body): Json<Value>,
) -> AppResult<Response> {
    let write = parse_group_write(body, &state.config)?;
    let group = groups::insert(&state.pool, &write).await?;
    let mut response = scim_json(
        StatusCode::CREATED,
        group_to_json(&group, &state.config),
        Some(etag_for(group.version)),
    );
    set_location(
        &mut response,
        &state
            .config
            .scim_location(&format!("/scim/v2/Groups/{}", group.id)),
    );
    tracing::info!(group_id = %group.id, "created group");
    Ok(response)
}

pub async fn get_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> AppResult<Response> {
    let id = parse_id(&id)?;
    let group = groups::get(&state.pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("Group not found"))?;
    let etag = etag_for(group.version);
    check_if_none_match(&headers, group.version, &etag)?;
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
) -> AppResult<Response> {
    let id = parse_id(&id)?;
    reject_mismatched_id(&body, id)?;
    let write = parse_group_write(body, &state.config)?;
    let expected = parse_if_match(&headers)?;
    let mut attempt = 0;
    let group = loop {
        match groups::replace(&state.pool, id, &write, expected).await {
            Err(err) if retry_write(&err, expected, &mut attempt).await => {}
            result => break result?,
        }
    };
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
) -> AppResult<Response> {
    let id = parse_id(&id)?;
    let expected = parse_if_match(&headers)?;
    let request = parse_patch(body, state.config.max_patch_ops)?;
    let mut attempt = 0;
    let group = loop {
        match apply_group_patch(&state, id, &request, expected).await {
            Err(err) if retry_write(&err, expected, &mut attempt).await => {}
            result => break result?,
        }
    };
    tracing::info!(group_id = %group.id, "patched group");
    Ok(scim_json(
        StatusCode::OK,
        group_to_json(&group, &state.config),
        Some(etag_for(group.version)),
    ))
}

async fn apply_group_patch(
    state: &AppState,
    id: Uuid,
    request: &PatchRequest,
    expected: Option<i64>,
) -> AppResult<GroupRecord> {
    let current = groups::get(&state.pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("Group not found"))?;
    if expected.is_some_and(|version| version != current.version) {
        return Err(AppError::PreconditionFailed);
    }
    let mut resource = group_to_json(&current, &state.config);
    apply_patch(&mut resource, request, PatchResource::Group)?;
    restore_required(&mut resource, "displayName", &current.display_name);
    restore_schema(&mut resource, GROUP_SCHEMA);
    let write = parse_group_write(resource, &state.config)?;
    groups::replace(&state.pool, id, &write, Some(current.version)).await
}

pub async fn delete_group(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let id = parse_id(&id)?;
    let expected = parse_if_match(&headers)?;
    let mut attempt = 0;
    loop {
        match groups::delete(&state.pool, id, expected).await {
            Err(err) if retry_write(&err, expected, &mut attempt).await => {}
            result => break result?,
        }
    }
    tracing::info!(group_id = %id, "deleted group");
    Ok(StatusCode::NO_CONTENT.into_response())
}

const MAX_WRITE_ATTEMPTS: u32 = 20;

/// Decides whether to run a write again after another one got in first, and
/// waits before the next attempt. Okta and Entra ID send no `If-Match`, and may
/// not retry a 412, so a conflict they cannot see is resolved here. A client
/// that sent `If-Match` asked to be told.
async fn retry_write(err: &AppError, expected: Option<i64>, attempt: &mut u32) -> bool {
    let stale = matches!(err, AppError::PreconditionFailed);
    if !err.is_write_conflict() || (stale && expected.is_some()) {
        return false;
    }
    *attempt += 1;
    if *attempt >= MAX_WRITE_ATTEMPTS {
        return false;
    }
    let jitter = rand::random::<u64>() % 10;
    tokio::time::sleep(Duration::from_millis(u64::from(*attempt) * 5 + jitter)).await;
    true
}

fn parse_id(id: &str) -> AppResult<Uuid> {
    Uuid::parse_str(id).map_err(|_| AppError::not_found("Resource not found"))
}

fn reject_mismatched_id(body: &Value, id: Uuid) -> AppResult<()> {
    if let Some(body_id) = body.get("id").and_then(Value::as_str) {
        if body_id != id.to_string() {
            return Err(AppError::bad_request(
                crate::error::ScimType::Mutability,
                "id is immutable",
            ));
        }
    }
    Ok(())
}

fn restore_required(resource: &mut Value, key: &str, value: &str) {
    if resource.get(key).and_then(Value::as_str).is_none() {
        if let Some(obj) = resource.as_object_mut() {
            obj.insert(key.into(), Value::String(value.to_string()));
        }
    }
}

fn restore_schema(resource: &mut Value, schema: &str) {
    if resource.get("schemas").is_none() {
        if let Some(obj) = resource.as_object_mut() {
            obj.insert("schemas".into(), serde_json::json!([schema]));
        }
    }
}

fn set_location(response: &mut Response, location: &str) {
    if let Ok(value) = location.parse() {
        response
            .headers_mut()
            .insert(axum::http::header::LOCATION, value);
    }
}

enum PageMode {
    Index {
        start_index: i64,
        count: i64,
    },
    Cursor {
        bound: Option<CursorBound>,
        count: i64,
        query_key: String,
    },
}

fn pagination(query: &ListQuery, state: &AppState) -> (i64, i64) {
    let start_index = query
        .start_index
        .unwrap_or(1)
        .max(1)
        .min(state.config.max_start_index);
    (start_index, page_count(query, state))
}

fn page_count(query: &ListQuery, state: &AppState) -> i64 {
    match query.count {
        Some(value) if value < 0 => 0,
        Some(value) => value.min(state.config.max_page_size),
        None => state
            .config
            .default_page_size
            .min(state.config.max_page_size),
    }
}

fn page_mode(
    query: &ListQuery,
    state: &AppState,
    kind: ResourceKind,
    sort: &SortSpec,
) -> AppResult<PageMode> {
    let count = page_count(query, state);
    if query.cursor.is_none() {
        let (start_index, count) = pagination(query, state);
        return Ok(PageMode::Index { start_index, count });
    }
    // RFC 9865 §2.4: startIndex and cursor select different pagination methods.
    if query.start_index.is_some() {
        return Err(AppError::invalid_value(
            "startIndex cannot be combined with cursor",
        ));
    }
    let query_key = query_fingerprint(
        kind,
        query.filter.as_deref(),
        query.sort_by.as_deref(),
        query.sort_order.as_deref(),
    );
    let raw = query.cursor.as_deref().unwrap_or("");
    let bound = if raw.is_empty() {
        None
    } else {
        Some(decode_cursor(
            &CursorContext {
                pepper: &state.config.token_pepper,
                kind,
                query: &query_key,
                count,
                timeout_secs: state.config.cursor_timeout_secs,
                now: OffsetDateTime::now_utc(),
            },
            raw,
            sort,
        )?)
    };
    Ok(PageMode::Cursor {
        bound,
        count,
        query_key,
    })
}

fn trim_seek_page<T>(records: &mut Vec<T>, bound: Option<&CursorBound>, count: i64) {
    let count = count.max(0) as usize;
    if records.len() <= count {
        return;
    }
    if bound.is_some_and(|value| value.direction == CursorDirection::Previous) {
        records.remove(0);
    } else {
        records.truncate(count);
    }
}

fn cursor_links<T>(
    state: &AppState,
    kind: ResourceKind,
    bound: Option<&CursorBound>,
    count: i64,
    query_key: &str,
    key_of: impl Fn(&T) -> (crate::scim::cursor::SortValue, Uuid),
    records: &[T],
) -> AppResult<(Option<String>, Option<String>)> {
    if count == 0 || records.is_empty() {
        return Ok((None, None));
    }
    let count_usize = count as usize;
    let backward = bound.is_some_and(|value| value.direction == CursorDirection::Previous);
    let extra = records.len() > count_usize;
    let page = if extra && backward {
        &records[1..]
    } else if extra {
        &records[..count_usize]
    } else {
        records
    };
    if page.is_empty() {
        return Ok((None, None));
    }
    let ctx = CursorContext {
        pepper: &state.config.token_pepper,
        kind,
        query: query_key,
        count,
        timeout_secs: state.config.cursor_timeout_secs,
        now: OffsetDateTime::now_utc(),
    };
    let has_next = if backward { true } else { extra };
    let has_previous = if backward { extra } else { bound.is_some() };
    let next = if has_next {
        let (sort_value, id) = key_of(page.last().expect("page is non-empty"));
        Some(encode_cursor(&ctx, CursorDirection::Next, &sort_value, id)?)
    } else {
        None
    };
    let previous = if has_previous {
        let (sort_value, id) = key_of(&page[0]);
        Some(encode_cursor(
            &ctx,
            CursorDirection::Previous,
            &sort_value,
            id,
        )?)
    } else {
        None
    };
    Ok((next, previous))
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
