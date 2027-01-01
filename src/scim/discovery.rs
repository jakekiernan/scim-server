use serde_json::{json, Value};

use super::{
    ENTERPRISE_USER_SCHEMA, GROUP_SCHEMA, LIST_SCHEMA, RESOURCE_TYPE_SCHEMA, SCHEMA_SCHEMA,
    SPC_SCHEMA, USER_SCHEMA,
};
use crate::config::Config;

pub fn service_provider_config(config: &Config) -> Value {
    json!({
        "schemas": [SPC_SCHEMA],
        "documentationUri": "https://github.com/jakekiernan/scim-server",
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": config.max_body_bytes },
        "filter": { "supported": true, "maxResults": config.max_page_size },
        "changePassword": { "supported": false },
        "sort": { "supported": true },
        "etag": { "supported": true },
        "pagination": {
            "cursor": true,
            "index": true,
            "defaultPaginationMethod": "index",
            "defaultPageSize": config.default_page_size,
            "maxPageSize": config.max_page_size,
            "cursorTimeout": config.cursor_timeout_secs
        },
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "OAuth Bearer Token",
            "description": "Authentication using a pre-shared bearer token",
            "specUri": "https://www.rfc-editor.org/info/rfc6750",
            "primary": true
        }],
        "meta": {
            "resourceType": "ServiceProviderConfig",
            "location": config.scim_location("/scim/v2/ServiceProviderConfig")
        }
    })
}

pub fn resource_types(config: &Config) -> Vec<Value> {
    vec![user_resource_type(config), group_resource_type(config)]
}

pub fn resource_type(name: &str, config: &Config) -> Option<Value> {
    match name {
        "User" => Some(user_resource_type(config)),
        "Group" => Some(group_resource_type(config)),
        _ => None,
    }
}

pub fn schemas(config: &Config) -> Vec<Value> {
    vec![
        user_schema(config),
        enterprise_schema(config),
        group_schema(config),
    ]
}

pub fn schema(id: &str, config: &Config) -> Option<Value> {
    schemas(config)
        .into_iter()
        .find(|schema| schema.get("id").and_then(Value::as_str) == Some(id))
}

pub fn list_response(resources: Vec<Value>) -> Value {
    json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": resources.len(),
        "startIndex": 1,
        "itemsPerPage": resources.len(),
        "Resources": resources,
    })
}

fn user_resource_type(config: &Config) -> Value {
    json!({
        "schemas": [RESOURCE_TYPE_SCHEMA],
        "id": "User",
        "name": "User",
        "endpoint": "/Users",
        "description": "User Account",
        "schema": USER_SCHEMA,
        "schemaExtensions": [{
            "schema": ENTERPRISE_USER_SCHEMA,
            "required": false
        }],
        "meta": {
            "resourceType": "ResourceType",
            "location": config.scim_location("/scim/v2/ResourceTypes/User")
        }
    })
}

fn group_resource_type(config: &Config) -> Value {
    json!({
        "schemas": [RESOURCE_TYPE_SCHEMA],
        "id": "Group",
        "name": "Group",
        "endpoint": "/Groups",
        "description": "Group",
        "schema": GROUP_SCHEMA,
        "meta": {
            "resourceType": "ResourceType",
            "location": config.scim_location("/scim/v2/ResourceTypes/Group")
        }
    })
}

fn user_schema(config: &Config) -> Value {
    json!({
        "schemas": [SCHEMA_SCHEMA],
        "id": USER_SCHEMA,
        "name": "User",
        "description": "User Account",
        "attributes": [
            attr("userName", "string", true, "server", "readWrite"),
            attr("name", "complex", false, "none", "readWrite"),
            attr("displayName", "string", false, "none", "readWrite"),
            attr("nickName", "string", false, "none", "readWrite"),
            attr("profileUrl", "reference", false, "none", "readWrite"),
            attr("title", "string", false, "none", "readWrite"),
            attr("userType", "string", false, "none", "readWrite"),
            attr("preferredLanguage", "string", false, "none", "readWrite"),
            attr("locale", "string", false, "none", "readWrite"),
            attr("timezone", "string", false, "none", "readWrite"),
            attr("active", "boolean", false, "none", "readWrite"),
            password_attr(),
            multi("emails"),
            multi("phoneNumbers"),
            multi("ims"),
            multi("photos"),
            {
                "name": "addresses",
                "type": "complex",
                "multiValued": true,
                "required": false,
                "mutability": "readWrite",
                "returned": "default",
                "uniqueness": "none"
            },
            {
                "name": "groups",
                "type": "complex",
                "multiValued": true,
                "required": false,
                "mutability": "readOnly",
                "returned": "default",
                "uniqueness": "none"
            },
            multi("entitlements"),
            multi("roles"),
            multi("x509Certificates")
        ],
        "meta": {
            "resourceType": "Schema",
            "location": config.scim_location(&format!("/scim/v2/Schemas/{USER_SCHEMA}"))
        }
    })
}

fn enterprise_schema(config: &Config) -> Value {
    json!({
        "schemas": [SCHEMA_SCHEMA],
        "id": ENTERPRISE_USER_SCHEMA,
        "name": "EnterpriseUser",
        "description": "Enterprise User",
        "attributes": [
            attr("employeeNumber", "string", false, "none", "readWrite"),
            attr("costCenter", "string", false, "none", "readWrite"),
            attr("organization", "string", false, "none", "readWrite"),
            attr("division", "string", false, "none", "readWrite"),
            attr("department", "string", false, "none", "readWrite"),
            {
                "name": "manager",
                "type": "complex",
                "multiValued": false,
                "required": false,
                "mutability": "readWrite",
                "returned": "default",
                "uniqueness": "none"
            }
        ],
        "meta": {
            "resourceType": "Schema",
            "location": config.scim_location(&format!("/scim/v2/Schemas/{ENTERPRISE_USER_SCHEMA}"))
        }
    })
}

fn group_schema(config: &Config) -> Value {
    json!({
        "schemas": [SCHEMA_SCHEMA],
        "id": GROUP_SCHEMA,
        "name": "Group",
        "description": "Group",
        "attributes": [
            attr("displayName", "string", true, "server", "readWrite"),
            {
                "name": "members",
                "type": "complex",
                "multiValued": true,
                "required": false,
                "mutability": "readWrite",
                "returned": "default",
                "uniqueness": "none",
                "subAttributes": [
                    attr("value", "string", false, "none", "immutable"),
                    attr("display", "string", false, "none", "immutable"),
                    {
                        "name": "$ref",
                        "type": "reference",
                        "multiValued": false,
                        "required": false,
                        "mutability": "immutable",
                        "returned": "default",
                        "uniqueness": "none"
                    },
                    attr("type", "string", false, "none", "immutable")
                ]
            }
        ],
        "meta": {
            "resourceType": "Schema",
            "location": config.scim_location(&format!("/scim/v2/Schemas/{GROUP_SCHEMA}"))
        }
    })
}

fn attr(name: &str, type_: &str, required: bool, uniqueness: &str, mutability: &str) -> Value {
    json!({
        "name": name,
        "type": type_,
        "multiValued": false,
        "required": required,
        "caseExact": name == "externalId",
        "mutability": mutability,
        "returned": "default",
        "uniqueness": uniqueness
    })
}

fn password_attr() -> Value {
    json!({
        "name": "password",
        "type": "string",
        "multiValued": false,
        "required": false,
        "caseExact": true,
        "mutability": "writeOnly",
        "returned": "never",
        "uniqueness": "none"
    })
}

fn multi(name: &str) -> Value {
    json!({
        "name": name,
        "type": "complex",
        "multiValued": true,
        "required": false,
        "mutability": "readWrite",
        "returned": "default",
        "uniqueness": "none",
        "subAttributes": [
            attr("value", "string", false, "none", "readWrite"),
            attr("display", "string", false, "none", "readWrite"),
            attr("type", "string", false, "none", "readWrite"),
            {
                "name": "primary",
                "type": "boolean",
                "multiValued": false,
                "required": false,
                "mutability": "readWrite",
                "returned": "default",
                "uniqueness": "none"
            }
        ]
    })
}
