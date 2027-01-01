use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use super::{etag_for, ENTERPRISE_USER_SCHEMA, GROUP_SCHEMA, LIST_SCHEMA, USER_SCHEMA};
use crate::config::Config;
use crate::error::{AppError, AppResult, ScimType};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Meta {
    pub resource_type: String,
    pub created: String,
    pub last_modified: String,
    pub location: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Name {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub family_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub given_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub middle_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub honorific_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub honorific_suffix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MultiValue {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Address {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatted: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub street_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GroupRef {
    pub value: String,
    #[serde(rename = "$ref", skip_serializing_if = "Option::is_none")]
    pub ref_: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Member {
    pub value: String,
    #[serde(rename = "$ref", skip_serializing_if = "Option::is_none")]
    pub ref_: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub type_: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EnterpriseUser {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub employee_number: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_center: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub division: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub department: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manager: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: Uuid,
    pub external_id: Option<String>,
    pub user_name: String,
    pub display_name: Option<String>,
    pub nick_name: Option<String>,
    pub profile_url: Option<String>,
    pub title: Option<String>,
    pub user_type: Option<String>,
    pub preferred_language: Option<String>,
    pub locale: Option<String>,
    pub timezone: Option<String>,
    pub active: bool,
    pub name: Value,
    pub emails: Value,
    pub phone_numbers: Value,
    pub ims: Value,
    pub photos: Value,
    pub addresses: Value,
    pub entitlements: Value,
    pub roles: Value,
    pub x509_certificates: Value,
    pub enterprise: Option<Value>,
    pub extra: Value,
    pub password_hash: Option<String>,
    pub version: i64,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub groups: Vec<GroupRef>,
}

#[derive(Debug, Clone)]
pub struct GroupRecord {
    pub id: Uuid,
    pub external_id: Option<String>,
    pub display_name: String,
    pub extra: Value,
    pub version: i64,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub members: Vec<Member>,
}

#[derive(Debug, Clone, Default)]
pub struct UserWrite {
    pub external_id: Option<String>,
    pub user_name: String,
    pub display_name: Option<String>,
    pub nick_name: Option<String>,
    pub profile_url: Option<String>,
    pub title: Option<String>,
    pub user_type: Option<String>,
    pub preferred_language: Option<String>,
    pub locale: Option<String>,
    pub timezone: Option<String>,
    pub active: bool,
    pub name: Value,
    pub emails: Value,
    pub phone_numbers: Value,
    pub ims: Value,
    pub photos: Value,
    pub addresses: Value,
    pub entitlements: Value,
    pub roles: Value,
    pub x509_certificates: Value,
    pub enterprise: Option<Value>,
    pub extra: Value,
    pub password: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct GroupWrite {
    pub external_id: Option<String>,
    pub display_name: String,
    pub extra: Value,
    pub members: Vec<Member>,
}

pub fn format_ts(ts: OffsetDateTime) -> String {
    ts.format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

pub fn user_to_json(user: &UserRecord, config: &Config) -> Value {
    let mut schemas = vec![USER_SCHEMA.to_string()];
    if user.enterprise.is_some() {
        schemas.push(ENTERPRISE_USER_SCHEMA.to_string());
    }

    let mut obj = Map::new();
    obj.insert("schemas".into(), json!(schemas));
    obj.insert("id".into(), json!(user.id.to_string()));
    if let Some(external_id) = &user.external_id {
        obj.insert("externalId".into(), json!(external_id));
    }
    obj.insert("userName".into(), json!(user.user_name));
    insert_opt(&mut obj, "displayName", user.display_name.as_deref());
    insert_opt(&mut obj, "nickName", user.nick_name.as_deref());
    insert_opt(&mut obj, "profileUrl", user.profile_url.as_deref());
    insert_opt(&mut obj, "title", user.title.as_deref());
    insert_opt(&mut obj, "userType", user.user_type.as_deref());
    insert_opt(
        &mut obj,
        "preferredLanguage",
        user.preferred_language.as_deref(),
    );
    insert_opt(&mut obj, "locale", user.locale.as_deref());
    insert_opt(&mut obj, "timezone", user.timezone.as_deref());
    obj.insert("active".into(), json!(user.active));
    if user.name.as_object().is_some_and(|map| !map.is_empty()) {
        obj.insert("name".into(), user.name.clone());
    }
    insert_nonempty_array(&mut obj, "emails", &user.emails);
    insert_nonempty_array(&mut obj, "phoneNumbers", &user.phone_numbers);
    insert_nonempty_array(&mut obj, "ims", &user.ims);
    insert_nonempty_array(&mut obj, "photos", &user.photos);
    insert_nonempty_array(&mut obj, "addresses", &user.addresses);
    insert_nonempty_array(&mut obj, "entitlements", &user.entitlements);
    insert_nonempty_array(&mut obj, "roles", &user.roles);
    insert_nonempty_array(&mut obj, "x509Certificates", &user.x509_certificates);
    if !user.groups.is_empty() {
        obj.insert("groups".into(), json!(user.groups));
    }
    if let Some(enterprise) = &user.enterprise {
        obj.insert(ENTERPRISE_USER_SCHEMA.into(), enterprise.clone());
    }
    if let Some(extra) = user.extra.as_object() {
        for (key, value) in extra {
            obj.entry(key.clone()).or_insert_with(|| value.clone());
        }
    }
    obj.insert(
        "meta".into(),
        json!({
            "resourceType": "User",
            "created": format_ts(user.created_at),
            "lastModified": format_ts(user.updated_at),
            "location": config.scim_location(&format!("/scim/v2/Users/{}", user.id)),
            "version": etag_for(user.version),
        }),
    );
    Value::Object(obj)
}

pub fn group_to_json(group: &GroupRecord, config: &Config) -> Value {
    let mut obj = Map::new();
    obj.insert("schemas".into(), json!([GROUP_SCHEMA]));
    obj.insert("id".into(), json!(group.id.to_string()));
    if let Some(external_id) = &group.external_id {
        obj.insert("externalId".into(), json!(external_id));
    }
    obj.insert("displayName".into(), json!(group.display_name));
    obj.insert("members".into(), json!(group.members));
    if let Some(extra) = group.extra.as_object() {
        for (key, value) in extra {
            obj.entry(key.clone()).or_insert_with(|| value.clone());
        }
    }
    obj.insert(
        "meta".into(),
        json!({
            "resourceType": "Group",
            "created": format_ts(group.created_at),
            "lastModified": format_ts(group.updated_at),
            "location": config.scim_location(&format!("/scim/v2/Groups/{}", group.id)),
            "version": etag_for(group.version),
        }),
    );
    Value::Object(obj)
}

pub fn list_response(resources: Vec<Value>, total: i64, start_index: i64) -> Value {
    json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": resources.len(),
        "Resources": resources,
    })
}

pub fn cursor_list_response(
    resources: Vec<Value>,
    total: i64,
    next_cursor: Option<String>,
    previous_cursor: Option<String>,
) -> Value {
    let mut body = json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "itemsPerPage": resources.len(),
        "Resources": resources,
    });
    if let Some(next_cursor) = next_cursor {
        body["nextCursor"] = json!(next_cursor);
    }
    if let Some(previous_cursor) = previous_cursor {
        body["previousCursor"] = json!(previous_cursor);
    }
    body
}

pub fn parse_user_write(value: Value, config: &Config) -> AppResult<UserWrite> {
    let value = canonicalize_user_resource(value)?;
    let obj = value
        .as_object()
        .ok_or_else(|| AppError::invalid_syntax("User payload must be a JSON object"))?;

    if let Some(schemas) = obj.get("schemas") {
        let schemas = schemas
            .as_array()
            .ok_or_else(|| AppError::invalid_syntax("schemas must be an array"))?;
        let has_user = schemas
            .iter()
            .any(|schema| schema.as_str() == Some(USER_SCHEMA));
        if !has_user {
            return Err(AppError::invalid_syntax(
                "User schemas must include the core User schema",
            ));
        }
    }

    let user_name = match obj.get("userName").and_then(Value::as_str) {
        Some(value) if !value.trim().is_empty() => value.trim().to_string(),
        Some(_) => {
            return Err(AppError::invalid_value("userName must not be empty"));
        }
        None => {
            return Err(AppError::bad_request(
                ScimType::InvalidValue,
                "userName is required",
            ));
        }
    };
    check_len("userName", &user_name, 256.min(config.max_string_len))?;

    let password = match obj.get("password") {
        Some(Value::String(password)) => {
            if password.is_empty() {
                return Err(AppError::invalid_value("password must not be empty"));
            }
            check_len("password", password, config.max_string_len)?;
            Some(password.clone())
        }
        Some(Value::Null) | None => None,
        Some(_) => return Err(AppError::invalid_value("password must be a string")),
    };

    let active = match obj.get("active") {
        None | Some(Value::Null) => true,
        Some(value) => coerce_bool(value)?,
    };

    let extra = collect_extra(
        obj,
        &[
            "schemas",
            "id",
            "externalId",
            "userName",
            "displayName",
            "nickName",
            "profileUrl",
            "title",
            "userType",
            "preferredLanguage",
            "locale",
            "timezone",
            "active",
            "name",
            "emails",
            "phoneNumbers",
            "ims",
            "photos",
            "addresses",
            "groups",
            "entitlements",
            "roles",
            "x509Certificates",
            "password",
            "meta",
            ENTERPRISE_USER_SCHEMA,
        ],
        config,
    )?;

    Ok(UserWrite {
        external_id: optional_string(obj, "externalId", config)?,
        user_name,
        display_name: optional_string(obj, "displayName", config)?,
        nick_name: optional_string(obj, "nickName", config)?,
        profile_url: optional_string(obj, "profileUrl", config)?,
        title: optional_string(obj, "title", config)?,
        user_type: optional_string(obj, "userType", config)?,
        preferred_language: optional_string(obj, "preferredLanguage", config)?,
        locale: optional_string(obj, "locale", config)?,
        timezone: optional_string(obj, "timezone", config)?,
        active,
        name: object_or_empty(obj.get("name"))?,
        emails: array_or_empty(obj.get("emails"), config.max_multivalue)?,
        phone_numbers: array_or_empty(obj.get("phoneNumbers"), config.max_multivalue)?,
        ims: array_or_empty(obj.get("ims"), config.max_multivalue)?,
        photos: array_or_empty(obj.get("photos"), config.max_multivalue)?,
        addresses: array_or_empty(obj.get("addresses"), config.max_multivalue)?,
        entitlements: array_or_empty(obj.get("entitlements"), config.max_multivalue)?,
        roles: array_or_empty(obj.get("roles"), config.max_multivalue)?,
        x509_certificates: array_or_empty(obj.get("x509Certificates"), config.max_multivalue)?,
        enterprise: match obj.get(ENTERPRISE_USER_SCHEMA) {
            None | Some(Value::Null) => None,
            Some(value) if value.is_object() => Some(value.clone()),
            Some(_) => {
                return Err(AppError::invalid_value(
                    "Enterprise User extension must be an object",
                ))
            }
        },
        extra,
        password,
    })
}

pub fn parse_group_write(value: Value, config: &Config) -> AppResult<GroupWrite> {
    let value = canonicalize_group_resource(value)?;
    let obj = value
        .as_object()
        .ok_or_else(|| AppError::invalid_syntax("Group payload must be a JSON object"))?;

    if let Some(schemas) = obj.get("schemas") {
        let schemas = schemas
            .as_array()
            .ok_or_else(|| AppError::invalid_syntax("schemas must be an array"))?;
        let has_group = schemas.iter().any(|schema| {
            matches!(
                schema.as_str(),
                Some(GROUP_SCHEMA) | Some(super::MICROSOFT_GROUP_SCHEMA)
            )
        });
        if !has_group {
            return Err(AppError::invalid_syntax(
                "Group schemas must include the core Group schema",
            ));
        }
    }

    let display_name = match obj.get("displayName").and_then(Value::as_str) {
        Some(value) if !value.trim().is_empty() => value.trim().to_string(),
        Some(_) => return Err(AppError::invalid_value("displayName must not be empty")),
        None => return Err(AppError::invalid_value("displayName is required")),
    };
    check_len("displayName", &display_name, config.max_string_len)?;

    let members = parse_members(obj.get("members"), config.max_group_members)?;
    let extra = collect_extra(
        obj,
        &[
            "schemas",
            "id",
            "externalId",
            "displayName",
            "members",
            "meta",
        ],
        config,
    )?;

    Ok(GroupWrite {
        external_id: optional_string(obj, "externalId", config)?,
        display_name,
        extra,
        members,
    })
}

pub fn parse_members(value: Option<&Value>, max_members: usize) -> AppResult<Vec<Member>> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            if items.len() > max_members {
                return Err(AppError::invalid_value("members exceeds the allowed size"));
            }
            items.iter().map(parse_member).collect()
        }
        Some(_) => Err(AppError::invalid_value("members must be an array")),
    }
}

pub fn parse_member(value: &Value) -> AppResult<Member> {
    match value {
        Value::String(id) => Ok(Member {
            value: id.clone(),
            ..Member::default()
        }),
        Value::Object(obj) => {
            let id = obj
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::invalid_value("member.value is required"))?;
            Ok(Member {
                value: id.to_string(),
                display: obj
                    .get("display")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                type_: obj
                    .get("type")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                ref_: obj
                    .get("$ref")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            })
        }
        _ => Err(AppError::invalid_value("member must be an object or id")),
    }
}

pub fn coerce_bool(value: &Value) -> AppResult<bool> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        Value::String(text) if text.eq_ignore_ascii_case("true") => Ok(true),
        Value::String(text) if text.eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(AppError::invalid_value(
            "Boolean attributes must be true or false",
        )),
    }
}

pub fn apply_sparse(
    mut resource: Value,
    attributes: Option<&str>,
    excluded: Option<&str>,
) -> Value {
    let Some(obj) = resource.as_object_mut() else {
        return resource;
    };
    if let Some(attributes) = attributes {
        let keep: Vec<String> = attributes
            .split(',')
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .collect();
        obj.retain(|key, _| {
            matches!(key.as_str(), "schemas" | "id" | "meta")
                || keep.iter().any(|wanted| key.eq_ignore_ascii_case(wanted))
        });
    }
    if let Some(excluded) = excluded {
        for item in excluded.split(',') {
            let item = item.trim();
            if item.is_empty() || matches!(item, "schemas" | "id") {
                continue;
            }
            let keys: Vec<String> = obj
                .keys()
                .filter(|key| key.eq_ignore_ascii_case(item))
                .cloned()
                .collect();
            for key in keys {
                obj.remove(&key);
            }
        }
    }
    resource
}

pub fn hash_password(password: &str) -> AppResult<String> {
    use argon2::password_hash::{rand_core::OsRng, PasswordHasher, SaltString};
    use argon2::Argon2;
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|_| AppError::Internal(anyhow::anyhow!("password hashing failed")))
}

pub async fn hash_password_async(password: String) -> AppResult<String> {
    tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|_| AppError::Internal(anyhow::anyhow!("password hashing task failed")))?
}

fn insert_opt(obj: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(value) = value {
        obj.insert(key.to_string(), json!(value));
    }
}

fn insert_nonempty_array(obj: &mut Map<String, Value>, key: &str, value: &Value) {
    if value.as_array().is_some_and(|items| !items.is_empty()) {
        obj.insert(key.to_string(), value.clone());
    }
}

fn optional_string(
    obj: &Map<String, Value>,
    key: &str,
    config: &Config,
) -> AppResult<Option<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => {
            check_len(key, value, config.max_string_len)?;
            if value.is_empty() {
                Ok(None)
            } else {
                Ok(Some(value.clone()))
            }
        }
        Some(_) => Err(AppError::invalid_value(format!("{key} must be a string"))),
    }
}

fn object_or_empty(value: Option<&Value>) -> AppResult<Value> {
    match value {
        None | Some(Value::Null) => Ok(json!({})),
        Some(value) if value.is_object() => Ok(value.clone()),
        Some(_) => Err(AppError::invalid_value("name must be an object")),
    }
}

fn array_or_empty(value: Option<&Value>, max: usize) -> AppResult<Value> {
    match value {
        None | Some(Value::Null) => Ok(json!([])),
        Some(Value::Array(items)) => {
            if items.len() > max {
                return Err(AppError::invalid_value(
                    "Multi-valued attribute exceeds the allowed size",
                ));
            }
            Ok(Value::Array(items.clone()))
        }
        Some(_) => Err(AppError::invalid_value(
            "Multi-valued attributes must be arrays",
        )),
    }
}

fn collect_extra(obj: &Map<String, Value>, known: &[&str], config: &Config) -> AppResult<Value> {
    let mut extra = Map::new();
    for (key, value) in obj {
        if known.iter().any(|known_key| key == known_key) {
            continue;
        }
        if key.len() > config.max_string_len {
            return Err(AppError::invalid_value("Attribute name is too long"));
        }
        extra.insert(key.clone(), value.clone());
    }
    Ok(Value::Object(extra))
}

fn check_len(name: &str, value: &str, max: usize) -> AppResult<()> {
    if value.len() > max {
        Err(AppError::invalid_value(format!(
            "{name} exceeds the maximum length"
        )))
    } else {
        Ok(())
    }
}

/// RFC 7643 §2.1: attribute names are case-insensitive. Store camelCase so
/// filters and later PATCH paths hit the same JSON keys the IdP wrote.
pub fn canonicalize_user_resource(value: Value) -> AppResult<Value> {
    let Value::Object(obj) = value else {
        return Ok(value);
    };
    let mut obj = canonicalize_keys(obj, canonical_user_key)?;
    rewrite_complex(&mut obj, "name", canonical_name_key)?;
    for key in [
        "emails",
        "phoneNumbers",
        "ims",
        "photos",
        "entitlements",
        "roles",
        "x509Certificates",
    ] {
        rewrite_multi(&mut obj, key, canonical_multi_key)?;
    }
    rewrite_multi(&mut obj, "addresses", canonical_address_key)?;
    rewrite_multi(&mut obj, "groups", canonical_member_key)?;
    if let Some(enterprise) = obj.remove(ENTERPRISE_USER_SCHEMA) {
        obj.insert(
            ENTERPRISE_USER_SCHEMA.into(),
            canonicalize_enterprise(enterprise)?,
        );
    }
    Ok(Value::Object(obj))
}

pub fn canonicalize_group_resource(value: Value) -> AppResult<Value> {
    let Value::Object(obj) = value else {
        return Ok(value);
    };
    let mut obj = canonicalize_keys(obj, canonical_group_key)?;
    rewrite_multi(&mut obj, "members", canonical_member_key)?;
    Ok(Value::Object(obj))
}

pub fn canonical_sub_attr(attr: &str, sub: &str) -> String {
    match attr {
        "name" => canonical_name_key(sub),
        "emails" | "phoneNumbers" | "ims" | "photos" | "entitlements" | "roles"
        | "x509Certificates" => canonical_multi_key(sub),
        "addresses" => canonical_address_key(sub),
        "members" | "groups" => canonical_member_key(sub),
        "manager" => canonical_manager_key(sub),
        _ => sub.to_string(),
    }
}

fn canonicalize_enterprise(value: Value) -> AppResult<Value> {
    let Value::Object(obj) = value else {
        return Ok(value);
    };
    let mut obj = canonicalize_keys(obj, canonical_enterprise_key)?;
    if let Some(manager) = obj.get("manager").cloned() {
        if manager.is_object() {
            obj.insert(
                "manager".into(),
                canonicalize_complex(manager, canonical_manager_key)?,
            );
        }
    }
    Ok(Value::Object(obj))
}

fn rewrite_complex(
    obj: &mut Map<String, Value>,
    key: &str,
    canon: fn(&str) -> String,
) -> AppResult<()> {
    if let Some(value) = obj.get(key).cloned() {
        obj.insert(key.into(), canonicalize_complex(value, canon)?);
    }
    Ok(())
}

fn rewrite_multi(
    obj: &mut Map<String, Value>,
    key: &str,
    canon: fn(&str) -> String,
) -> AppResult<()> {
    if let Some(value) = obj.get(key).cloned() {
        obj.insert(key.into(), canonicalize_multi(value, canon)?);
    }
    Ok(())
}

fn canonicalize_complex(value: Value, canon: fn(&str) -> String) -> AppResult<Value> {
    match value {
        Value::Object(obj) => Ok(Value::Object(canonicalize_keys(obj, canon)?)),
        other => Ok(other),
    }
}

fn canonicalize_multi(value: Value, canon: fn(&str) -> String) -> AppResult<Value> {
    match value {
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_complex(item, canon)?);
            }
            Ok(Value::Array(out))
        }
        other => Ok(other),
    }
}

fn canonicalize_keys(
    obj: Map<String, Value>,
    canon: fn(&str) -> String,
) -> AppResult<Map<String, Value>> {
    let mut out = Map::new();
    for (key, value) in obj {
        let canonical = canon(&key);
        if out.contains_key(&canonical) {
            return Err(AppError::invalid_syntax("Duplicate attribute names"));
        }
        out.insert(canonical, value);
    }
    Ok(out)
}

fn canonical_known(name: &str, known: &[&str]) -> String {
    known
        .iter()
        .find(|candidate| candidate.eq_ignore_ascii_case(name))
        .map(|candidate| (*candidate).to_string())
        .unwrap_or_else(|| name.to_string())
}

fn canonical_user_key(key: &str) -> String {
    if key.eq_ignore_ascii_case(ENTERPRISE_USER_SCHEMA) {
        return ENTERPRISE_USER_SCHEMA.to_string();
    }
    canonical_known(
        key,
        &[
            "schemas",
            "id",
            "externalId",
            "userName",
            "displayName",
            "nickName",
            "profileUrl",
            "title",
            "userType",
            "preferredLanguage",
            "locale",
            "timezone",
            "active",
            "name",
            "emails",
            "phoneNumbers",
            "ims",
            "photos",
            "addresses",
            "groups",
            "entitlements",
            "roles",
            "x509Certificates",
            "password",
            "meta",
        ],
    )
}

fn canonical_group_key(key: &str) -> String {
    canonical_known(
        key,
        &[
            "schemas",
            "id",
            "externalId",
            "displayName",
            "members",
            "meta",
        ],
    )
}

fn canonical_name_key(key: &str) -> String {
    canonical_known(
        key,
        &[
            "formatted",
            "familyName",
            "givenName",
            "middleName",
            "honorificPrefix",
            "honorificSuffix",
        ],
    )
}

fn canonical_multi_key(key: &str) -> String {
    canonical_known(key, &["value", "display", "type", "primary"])
}

fn canonical_address_key(key: &str) -> String {
    canonical_known(
        key,
        &[
            "formatted",
            "streetAddress",
            "locality",
            "region",
            "postalCode",
            "country",
            "type",
            "primary",
        ],
    )
}

fn canonical_member_key(key: &str) -> String {
    canonical_known(key, &["value", "$ref", "display", "type"])
}

fn canonical_enterprise_key(key: &str) -> String {
    canonical_known(
        key,
        &[
            "employeeNumber",
            "costCenter",
            "organization",
            "division",
            "department",
            "manager",
        ],
    )
}

fn canonical_manager_key(key: &str) -> String {
    canonical_known(key, &["value", "$ref", "displayName"])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn config() -> Config {
        Config {
            database_url: "postgres://scim:scim@localhost/scim".into(),
            bind_addr: "127.0.0.1:8080".parse().unwrap(),
            base_url: "http://localhost:8080".into(),
            token_pepper: "replace-with-a-long-random-pepper-32b".into(),
            bootstrap_token: None,
            max_page_size: 200,
            default_page_size: 100,
            max_body_bytes: 1_048_576,
            max_filter_len: 8_192,
            max_patch_ops: 100,
            max_string_len: 1_024,
            max_multivalue: 100,
            max_group_members: 10_000,
            max_start_index: 1_000_000,
            statement_timeout_ms: 5_000,
            request_timeout_secs: 30,
            cursor_timeout_secs: 3_600,
        }
    }

    #[test]
    fn parse_user_canonicalizes_attribute_case() {
        let write = parse_user_write(
            json!({
                "Schemas": [USER_SCHEMA],
                "Username": "ada.lovelace@example.test",
                "Name": { "GivenName": "Ada", "FamilyName": "Lovelace" },
                "Emails": [{ "Value": "ada.lovelace@example.test", "Type": "work", "Primary": true }]
            }),
            &config(),
        )
        .unwrap();
        assert_eq!(write.user_name, "ada.lovelace@example.test");
        assert_eq!(write.name["givenName"], "Ada");
        assert_eq!(write.name["familyName"], "Lovelace");
        assert_eq!(write.emails[0]["value"], "ada.lovelace@example.test");
        assert_eq!(write.emails[0]["type"], "work");
        assert_eq!(write.emails[0]["primary"], true);
    }

    #[test]
    fn parse_group_canonicalizes_member_keys() {
        let write = parse_group_write(
            json!({
                "Schemas": [GROUP_SCHEMA],
                "DisplayName": "Engineering",
                "Members": [{ "Value": "11111111-1111-1111-1111-111111111111" }]
            }),
            &config(),
        )
        .unwrap();
        assert_eq!(write.display_name, "Engineering");
        assert_eq!(
            write.members[0].value,
            "11111111-1111-1111-1111-111111111111"
        );
    }
}
