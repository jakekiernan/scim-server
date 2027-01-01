use serde::Deserialize;
use serde_json::{Map, Value};

use super::filter::{parse_filter, CompareOp, Filter, FilterValue};
use super::resource::{
    canonical_sub_attr, canonicalize_group_resource, canonicalize_user_resource, coerce_bool,
};
use super::{ENTERPRISE_USER_SCHEMA, PATCH_SCHEMA};
use crate::error::{AppError, AppResult, ScimType};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchResource {
    User,
    Group,
}

#[derive(Debug, Deserialize)]
pub struct PatchRequest {
    #[serde(default)]
    pub schemas: Vec<String>,
    #[serde(alias = "operations", alias = "Operations")]
    #[serde(rename = "Operations")]
    pub operations: Vec<PatchOperation>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PatchOperation {
    pub op: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub value: Option<Value>,
}

pub fn parse_patch(value: Value, max_ops: usize) -> AppResult<PatchRequest> {
    let request: PatchRequest = serde_json::from_value(value)
        .map_err(|_| AppError::invalid_syntax("PATCH body is not a valid PatchOp document"))?;
    if !request.schemas.is_empty() && !request.schemas.iter().any(|schema| schema == PATCH_SCHEMA) {
        return Err(AppError::invalid_syntax(
            "PATCH schemas must include the PatchOp schema",
        ));
    }
    if request.operations.is_empty() {
        return Err(AppError::invalid_syntax(
            "PATCH requires at least one operation",
        ));
    }
    if request.operations.len() > max_ops {
        return Err(AppError::invalid_syntax(
            "PATCH contains too many operations",
        ));
    }
    Ok(request)
}

pub fn apply_patch(
    resource: &mut Value,
    request: &PatchRequest,
    kind: PatchResource,
) -> AppResult<()> {
    for operation in &request.operations {
        apply_operation(resource, operation, kind)?;
    }
    coerce_resource_bools(resource, kind);
    *resource = match kind {
        PatchResource::User => canonicalize_user_resource(resource.clone())?,
        PatchResource::Group => canonicalize_group_resource(resource.clone())?,
    };
    Ok(())
}

fn apply_operation(
    resource: &mut Value,
    operation: &PatchOperation,
    kind: PatchResource,
) -> AppResult<()> {
    let op = operation.op.to_ascii_lowercase();
    match op.as_str() {
        "add" => apply_add(resource, operation, kind),
        "replace" => apply_replace(resource, operation, kind),
        "remove" => apply_remove(resource, operation, kind),
        _ => Err(AppError::invalid_syntax("Unsupported PATCH op")),
    }
}

fn apply_add(
    resource: &mut Value,
    operation: &PatchOperation,
    kind: PatchResource,
) -> AppResult<()> {
    let value = operation
        .value
        .clone()
        .ok_or_else(|| AppError::invalid_syntax("add requires a value"))?;
    match operation.path.as_deref() {
        None | Some("") => merge_object(resource, value, kind, false),
        Some(path) => add_path(resource, path, value, kind),
    }
}

fn apply_replace(
    resource: &mut Value,
    operation: &PatchOperation,
    kind: PatchResource,
) -> AppResult<()> {
    let value = operation
        .value
        .clone()
        .ok_or_else(|| AppError::invalid_syntax("replace requires a value"))?;
    match operation.path.as_deref() {
        None | Some("") => merge_object(resource, value, kind, true),
        Some(path) => replace_path(resource, path, value, kind),
    }
}

fn apply_remove(
    resource: &mut Value,
    operation: &PatchOperation,
    kind: PatchResource,
) -> AppResult<()> {
    let Some(path) = operation.path.as_deref().filter(|path| !path.is_empty()) else {
        return Err(AppError::bad_request(
            ScimType::NoTarget,
            "remove requires a path",
        ));
    };
    remove_path(resource, path, operation.value.clone(), kind)
}

fn merge_object(
    resource: &mut Value,
    value: Value,
    kind: PatchResource,
    replace: bool,
) -> AppResult<()> {
    let incoming = value
        .as_object()
        .ok_or_else(|| AppError::invalid_syntax("Pathless PATCH value must be an object"))?;
    let obj = resource
        .as_object_mut()
        .ok_or_else(|| AppError::invalid_syntax("Resource is not an object"))?;
    for (key, incoming_value) in incoming {
        if is_immutable_key(key) {
            continue;
        }
        if key.eq_ignore_ascii_case("groups") && kind == PatchResource::User {
            return Err(AppError::bad_request(
                ScimType::Mutability,
                "groups is readOnly",
            ));
        }
        let canonical = canonical_key(key, kind);
        let coerced = coerce_attr_value(&canonical, incoming_value.clone())?;
        if replace || !obj.contains_key(&canonical) || coerced.is_array() || coerced.is_object() {
            if coerced.is_array() && !replace {
                append_array(obj, &canonical, coerced)?;
            } else {
                obj.insert(canonical, coerced);
            }
        } else {
            obj.insert(canonical, coerced);
        }
    }
    Ok(())
}

fn add_path(resource: &mut Value, path: &str, value: Value, kind: PatchResource) -> AppResult<()> {
    let parsed = parse_patch_path(path)?;
    reject_readonly(&parsed, kind)?;
    if parsed.attr.eq_ignore_ascii_case("members") && kind == PatchResource::Group {
        return add_members(resource, value);
    }
    if parsed.filter.is_some() {
        return replace_filtered(resource, &parsed, value, kind, true);
    }
    let obj = resource
        .as_object_mut()
        .ok_or_else(|| AppError::invalid_syntax("Resource is not an object"))?;
    if let Some(sub) = parsed.sub.as_deref() {
        let entry = obj
            .entry(parsed.attr.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let nested = entry
            .as_object_mut()
            .ok_or_else(|| AppError::bad_request(ScimType::InvalidPath, "Invalid complex path"))?;
        nested.insert(sub.to_string(), coerce_attr_value(sub, value)?);
        return Ok(());
    }
    if kind == PatchResource::User && is_enterprise_attr(&parsed.attr) {
        return set_enterprise_attr(obj, &parsed.attr, value);
    }
    let coerced = coerce_attr_value(&parsed.attr, value)?;
    if coerced.is_array() {
        append_array(obj, &parsed.attr, coerced)
    } else {
        obj.insert(parsed.attr, coerced);
        Ok(())
    }
}

fn replace_path(
    resource: &mut Value,
    path: &str,
    value: Value,
    kind: PatchResource,
) -> AppResult<()> {
    let parsed = parse_patch_path(path)?;
    reject_readonly(&parsed, kind)?;
    if parsed.filter.is_some() {
        return replace_filtered(resource, &parsed, value, kind, false);
    }
    if parsed.attr.eq_ignore_ascii_case("members") && kind == PatchResource::Group {
        let members = match value {
            Value::Array(_) => value,
            other => Value::Array(vec![other]),
        };
        resource
            .as_object_mut()
            .ok_or_else(|| AppError::invalid_syntax("Resource is not an object"))?
            .insert("members".into(), members);
        return Ok(());
    }
    let obj = resource
        .as_object_mut()
        .ok_or_else(|| AppError::invalid_syntax("Resource is not an object"))?;
    if let Some(sub) = parsed.sub.as_deref() {
        let entry = obj
            .entry(parsed.attr.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let nested = entry
            .as_object_mut()
            .ok_or_else(|| AppError::bad_request(ScimType::InvalidPath, "Invalid complex path"))?;
        nested.insert(sub.to_string(), coerce_attr_value(sub, value)?);
        return Ok(());
    }
    if kind == PatchResource::User && is_enterprise_attr(&parsed.attr) {
        return set_enterprise_attr(obj, &parsed.attr, value);
    }
    obj.insert(parsed.attr.clone(), coerce_attr_value(&parsed.attr, value)?);
    Ok(())
}

fn remove_path(
    resource: &mut Value,
    path: &str,
    value: Option<Value>,
    kind: PatchResource,
) -> AppResult<()> {
    let parsed = parse_patch_path(path)?;
    reject_readonly(&parsed, kind)?;
    if parsed.attr.eq_ignore_ascii_case("userName")
        || parsed.attr.eq_ignore_ascii_case("displayName")
    {
        return Err(AppError::bad_request(
            ScimType::Mutability,
            "Required attributes cannot be removed",
        ));
    }

    // RFC 7644 §3.5.2: remove with no filter clears the attribute. Entra ID
    // sends a value array instead; honor that so a single leave does not empty the group.
    if kind == PatchResource::Group
        && parsed.attr.eq_ignore_ascii_case("members")
        && parsed.filter.is_none()
    {
        if let Some(value) = value {
            return remove_listed_members(resource, value);
        }
    }

    let obj = resource
        .as_object_mut()
        .ok_or_else(|| AppError::invalid_syntax("Resource is not an object"))?;

    if let Some(filter) = parsed.filter.as_ref() {
        let current = obj
            .get(&parsed.attr)
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        let Value::Array(items) = current else {
            return Err(AppError::bad_request(
                ScimType::InvalidPath,
                "Filtered path requires a multi-valued attribute",
            ));
        };
        let kept: Vec<Value> = items
            .into_iter()
            .filter(|item| !value_matches_filter(item, filter))
            .collect();
        obj.insert(parsed.attr, Value::Array(kept));
        return Ok(());
    }

    if let Some(sub) = parsed.sub.as_deref() {
        if let Some(Value::Object(nested)) = obj.get_mut(&parsed.attr) {
            nested.remove(sub);
        }
        return Ok(());
    }

    if kind == PatchResource::User && is_enterprise_attr(&parsed.attr) {
        if let Some(Value::Object(enterprise)) = obj.get_mut(ENTERPRISE_USER_SCHEMA) {
            enterprise.remove(&canonical_attr(&parsed.attr));
        }
        return Ok(());
    }

    obj.remove(&parsed.attr);
    Ok(())
}

fn is_enterprise_attr(name: &str) -> bool {
    matches!(
        canonical_attr(name).as_str(),
        "employeeNumber" | "costCenter" | "organization" | "division" | "department" | "manager"
    )
}

fn set_enterprise_attr(obj: &mut Map<String, Value>, attr: &str, value: Value) -> AppResult<()> {
    let entry = obj
        .entry(ENTERPRISE_USER_SCHEMA.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let enterprise = entry
        .as_object_mut()
        .ok_or_else(|| AppError::invalid_value("Enterprise User extension must be an object"))?;
    enterprise.insert(canonical_attr(attr), value);
    Ok(())
}

fn add_members(resource: &mut Value, value: Value) -> AppResult<()> {
    let incoming = normalize_members(value)?;
    let obj = resource
        .as_object_mut()
        .ok_or_else(|| AppError::invalid_syntax("Resource is not an object"))?;
    let entry = obj
        .entry("members".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let members = entry
        .as_array_mut()
        .ok_or_else(|| AppError::invalid_value("members must be an array"))?;
    for member in incoming {
        let id = member_id(&member);
        if !members.iter().any(|existing| member_id(existing) == id) {
            members.push(member);
        }
    }
    Ok(())
}

fn remove_listed_members(resource: &mut Value, value: Value) -> AppResult<()> {
    let remove = normalize_members(value)?;
    let ids: Vec<String> = remove.iter().map(member_id).collect();
    let obj = resource
        .as_object_mut()
        .ok_or_else(|| AppError::invalid_syntax("Resource is not an object"))?;
    let current = obj
        .get("members")
        .cloned()
        .unwrap_or(Value::Array(Vec::new()));
    let Value::Array(items) = current else {
        return Ok(());
    };
    let kept: Vec<Value> = items
        .into_iter()
        .filter(|item| !ids.iter().any(|id| member_id(item) == *id))
        .collect();
    obj.insert("members".into(), Value::Array(kept));
    Ok(())
}

fn replace_filtered(
    resource: &mut Value,
    parsed: &PatchPath,
    value: Value,
    _kind: PatchResource,
    add: bool,
) -> AppResult<()> {
    let filter = parsed
        .filter
        .as_ref()
        .ok_or_else(|| AppError::bad_request(ScimType::InvalidPath, "Missing path filter"))?;
    let obj = resource
        .as_object_mut()
        .ok_or_else(|| AppError::invalid_syntax("Resource is not an object"))?;
    let entry = obj
        .entry(parsed.attr.clone())
        .or_insert_with(|| Value::Array(Vec::new()));
    let items = entry.as_array_mut().ok_or_else(|| {
        AppError::bad_request(ScimType::InvalidPath, "Filtered path requires an array")
    })?;

    let mut matched = false;
    for item in items.iter_mut() {
        if value_matches_filter(item, filter) {
            matched = true;
            if let Some(sub) = parsed.sub.as_deref() {
                let obj = item.as_object_mut().ok_or_else(|| {
                    AppError::bad_request(ScimType::InvalidPath, "Filtered value is not an object")
                })?;
                obj.insert(sub.to_string(), value.clone());
            } else {
                *item = value.clone();
            }
        }
    }
    if !matched {
        if add {
            items.push(value);
        } else {
            return Err(AppError::bad_request(
                ScimType::NoTarget,
                "PATCH path matched no values",
            ));
        }
    }
    Ok(())
}

fn append_array(obj: &mut Map<String, Value>, key: &str, value: Value) -> AppResult<()> {
    let incoming = match value {
        Value::Array(items) => items,
        other => vec![other],
    };
    let entry = obj
        .entry(key.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let items = entry
        .as_array_mut()
        .ok_or_else(|| AppError::invalid_value("Expected a multi-valued attribute"))?;
    items.extend(incoming);
    Ok(())
}

fn normalize_members(value: Value) -> AppResult<Vec<Value>> {
    match value {
        Value::Array(items) => Ok(items),
        Value::Object(_) | Value::String(_) => Ok(vec![value]),
        _ => Err(AppError::invalid_value("members value is invalid")),
    }
}

fn member_id(value: &Value) -> String {
    match value {
        Value::String(id) => id.clone(),
        Value::Object(obj) => obj
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        _ => String::new(),
    }
}

#[derive(Debug)]
struct PatchPath {
    attr: String,
    sub: Option<String>,
    filter: Option<Filter>,
}

fn parse_patch_path(path: &str) -> AppResult<PatchPath> {
    let path = strip_schema_prefix(path.trim());
    if path.is_empty() {
        return Err(AppError::bad_request(
            ScimType::InvalidPath,
            "PATCH path is empty",
        ));
    }

    if let Some(start) = path.find('[') {
        let end = path.rfind(']').ok_or_else(|| {
            AppError::bad_request(ScimType::InvalidPath, "Unterminated path filter")
        })?;
        let attr = canonical_attr(&path[..start]);
        let filter_src = &path[start + 1..end];
        let filter = parse_filter(filter_src, 8_192)
            .map_err(|_| AppError::bad_request(ScimType::InvalidPath, "Invalid path filter"))?;
        let rest = path[end + 1..].trim_start_matches('.');
        let sub = if rest.is_empty() {
            None
        } else {
            Some(canonical_sub_attr(&attr, rest))
        };
        return Ok(PatchPath {
            attr,
            sub,
            filter: Some(filter),
        });
    }

    if let Some((attr, sub)) = path.split_once('.') {
        let attr = canonical_attr(attr);
        return Ok(PatchPath {
            sub: Some(canonical_sub_attr(&attr, sub)),
            attr,
            filter: None,
        });
    }

    Ok(PatchPath {
        attr: canonical_attr(&path),
        sub: None,
        filter: None,
    })
}

fn strip_schema_prefix(path: &str) -> String {
    if let Some(rest) = path.strip_prefix(&format!("{ENTERPRISE_USER_SCHEMA}:")) {
        return rest.to_string();
    }
    if let Some(rest) = path.strip_prefix(&format!("{ENTERPRISE_USER_SCHEMA}.")) {
        return rest.to_string();
    }
    if let Some(rest) = path.strip_prefix("urn:ietf:params:scim:schemas:core:2.0:User:") {
        return rest.to_string();
    }
    if let Some(rest) = path.strip_prefix("urn:ietf:params:scim:schemas:core:2.0:Group:") {
        return rest.to_string();
    }
    path.to_string()
}

fn canonical_attr(name: &str) -> String {
    match name.to_ascii_lowercase().as_str() {
        "username" => "userName".into(),
        "externalid" => "externalId".into(),
        "displayname" => "displayName".into(),
        "nickname" => "nickName".into(),
        "profileurl" => "profileUrl".into(),
        "usertype" => "userType".into(),
        "preferredlanguage" => "preferredLanguage".into(),
        "phonenumbers" => "phoneNumbers".into(),
        "x509certificates" => "x509Certificates".into(),
        "employeenumber" => "employeeNumber".into(),
        "costcenter" => "costCenter".into(),
        other => {
            if name.contains(':') {
                name.to_string()
            } else {
                match other {
                    "name" | "title" | "locale" | "timezone" | "active" | "emails" | "ims"
                    | "photos" | "addresses" | "groups" | "entitlements" | "roles" | "members"
                    | "password" | "department" | "organization" | "division" | "manager" => {
                        other.to_string()
                    }
                    _ => name.to_string(),
                }
            }
        }
    }
}

fn canonical_key(key: &str, kind: PatchResource) -> String {
    if key == ENTERPRISE_USER_SCHEMA {
        return key.to_string();
    }
    let _ = kind;
    canonical_attr(key)
}

fn reject_readonly(path: &PatchPath, kind: PatchResource) -> AppResult<()> {
    if matches!(
        path.attr.to_ascii_lowercase().as_str(),
        "id" | "meta" | "schemas"
    ) {
        return Err(AppError::bad_request(
            ScimType::Mutability,
            "Attribute is readOnly",
        ));
    }
    if kind == PatchResource::User && path.attr.eq_ignore_ascii_case("groups") {
        return Err(AppError::bad_request(
            ScimType::Mutability,
            "groups is readOnly",
        ));
    }
    Ok(())
}

fn is_immutable_key(key: &str) -> bool {
    matches!(key.to_ascii_lowercase().as_str(), "id" | "meta" | "schemas")
}

fn coerce_attr_value(attr: &str, value: Value) -> AppResult<Value> {
    if attr.eq_ignore_ascii_case("active") {
        return Ok(Value::Bool(coerce_bool(&value)?));
    }
    Ok(value)
}

fn coerce_resource_bools(resource: &mut Value, kind: PatchResource) {
    if kind != PatchResource::User {
        return;
    }
    if let Some(active) = resource.get("active").cloned() {
        if let Ok(flag) = coerce_bool(&active) {
            if let Some(obj) = resource.as_object_mut() {
                obj.insert("active".into(), Value::Bool(flag));
            }
        }
    }
}

fn value_matches_filter(item: &Value, filter: &Filter) -> bool {
    match filter {
        Filter::And(left, right) => {
            value_matches_filter(item, left) && value_matches_filter(item, right)
        }
        Filter::Or(left, right) => {
            value_matches_filter(item, left) || value_matches_filter(item, right)
        }
        Filter::Not(inner) => !value_matches_filter(item, inner),
        Filter::Present { path } => path
            .segments
            .first()
            .and_then(|segment| {
                item.get(segment)
                    .or_else(|| item.get(canonical_attr(segment)))
            })
            .is_some_and(|value| !value.is_null() && value.as_str() != Some("")),
        Filter::Compare { path, op, value } => {
            let Some(segment) = path.segments.first() else {
                return false;
            };
            let actual = item
                .get(segment)
                .or_else(|| item.get(canonical_attr(segment)))
                .or_else(|| {
                    if segment.eq_ignore_ascii_case("value") {
                        item.get("value")
                    } else {
                        None
                    }
                });
            compare_json(actual, *op, value)
        }
        Filter::ValuePath { .. } => false,
    }
}

fn compare_json(actual: Option<&Value>, op: CompareOp, expected: &FilterValue) -> bool {
    let Some(actual) = actual else {
        return matches!(op, CompareOp::Ne);
    };
    let left = match actual {
        Value::String(value) => value.to_lowercase(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        _ => return false,
    };
    let right = match expected {
        FilterValue::String(value) => value.to_lowercase(),
        FilterValue::Bool(value) => value.to_string(),
        FilterValue::Number(value) => value.to_string(),
        FilterValue::Null => {
            return matches!(op, CompareOp::Eq) && actual.is_null();
        }
    };
    match op {
        CompareOp::Eq => left == right,
        CompareOp::Ne => left != right,
        CompareOp::Co => left.contains(&right),
        CompareOp::Sw => left.starts_with(&right),
        CompareOp::Ew => left.ends_with(&right),
        CompareOp::Gt => left > right,
        CompareOp::Ge => left >= right,
        CompareOp::Lt => left < right,
        CompareOp::Le => left <= right,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn okta_pathless_deactivate() {
        let mut user = json!({
            "userName": "ada.lovelace@example.test",
            "active": true
        });
        let request = parse_patch(
            json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [{ "op": "replace", "value": { "active": false } }]
            }),
            100,
        )
        .unwrap();
        apply_patch(&mut user, &request, PatchResource::User).unwrap();
        assert_eq!(user["active"], false);
    }

    #[test]
    fn entra_string_boolean_and_capitalized_op() {
        let mut user = json!({
            "userName": "ada.lovelace@example.test",
            "active": true
        });
        let request = parse_patch(
            json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [{ "op": "Replace", "path": "active", "value": "False" }]
            }),
            100,
        )
        .unwrap();
        apply_patch(&mut user, &request, PatchResource::User).unwrap();
        assert_eq!(user["active"], false);
    }

    #[test]
    fn entra_member_remove_does_not_wipe_group() {
        let mut group = json!({
            "displayName": "Engineering",
            "members": [
                { "value": "11111111-1111-1111-1111-111111111111" },
                { "value": "22222222-2222-2222-2222-222222222222" }
            ]
        });
        let request = parse_patch(
            json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [{
                    "op": "Remove",
                    "path": "members",
                    "value": [{ "value": "11111111-1111-1111-1111-111111111111" }]
                }]
            }),
            100,
        )
        .unwrap();
        apply_patch(&mut group, &request, PatchResource::Group).unwrap();
        let members = group["members"].as_array().unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0]["value"], "22222222-2222-2222-2222-222222222222");
    }

    #[test]
    fn patch_name_and_remove_title() {
        let mut user = json!({
            "userName": "ada.lovelace@example.test",
            "name": { "givenName": "Ada" },
            "title": "Mathematician"
        });
        let request = parse_patch(
            json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [
                    { "op": "replace", "path": "name.givenName", "value": "Augusta" },
                    { "op": "remove", "path": "title" }
                ]
            }),
            100,
        )
        .unwrap();
        apply_patch(&mut user, &request, PatchResource::User).unwrap();
        assert_eq!(user["name"]["givenName"], "Augusta");
        assert!(user.get("title").is_none());
    }

    #[test]
    fn patch_name_sub_attr_is_case_insensitive() {
        let mut user = json!({
            "userName": "ada.lovelace@example.test",
            "name": { "givenName": "Ada", "familyName": "Lovelace" }
        });
        let request = parse_patch(
            json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [
                    { "op": "replace", "path": "name.GivenName", "value": "Augusta" }
                ]
            }),
            100,
        )
        .unwrap();
        apply_patch(&mut user, &request, PatchResource::User).unwrap();
        assert_eq!(user["name"]["givenName"], "Augusta");
        assert!(user["name"].get("GivenName").is_none());
        assert_eq!(user["name"]["familyName"], "Lovelace");
    }

    #[test]
    fn enterprise_path_writes_extension_object() {
        let mut user = json!({
            "userName": "ada.lovelace@example.test",
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"]
        });
        let request = parse_patch(
            json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [{
                    "op": "replace",
                    "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department",
                    "value": "Research"
                }]
            }),
            100,
        )
        .unwrap();
        apply_patch(&mut user, &request, PatchResource::User).unwrap();
        assert_eq!(
            user["urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"]["department"],
            "Research"
        );
        assert!(user.get("department").is_none());
    }

    #[test]
    fn okta_filtered_member_remove() {
        let mut group = json!({
            "displayName": "Engineering",
            "members": [
                { "value": "11111111-1111-1111-1111-111111111111" },
                { "value": "22222222-2222-2222-2222-222222222222" }
            ]
        });
        let request = parse_patch(
            json!({
                "schemas": [PATCH_SCHEMA],
                "Operations": [{
                    "op": "remove",
                    "path": "members[value eq \"11111111-1111-1111-1111-111111111111\"]"
                }]
            }),
            100,
        )
        .unwrap();
        apply_patch(&mut group, &request, PatchResource::Group).unwrap();
        assert_eq!(group["members"].as_array().unwrap().len(), 1);
    }
}
