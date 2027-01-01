pub mod cursor;
pub mod discovery;
pub mod filter;
pub mod patch;
pub mod resource;

pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
pub const ENTERPRISE_USER_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
pub const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
pub const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
pub const SPC_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
pub const RESOURCE_TYPE_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
pub const SCHEMA_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";
pub const MICROSOFT_GROUP_SCHEMA: &str =
    "http://schemas.microsoft.com/2006/11/ResourceManagement/ADSCIM/2.0/Group";

pub fn normalize(value: &str) -> String {
    value.trim().to_lowercase()
}

pub fn etag_for(version: i64) -> String {
    format!("W/\"{version}\"")
}

pub fn parse_etag(value: &str) -> Option<i64> {
    let trimmed = value.trim();
    let inner = trimmed
        .strip_prefix("W/")
        .or_else(|| trimmed.strip_prefix("w/"))
        .unwrap_or(trimmed)
        .trim()
        .trim_matches('"');
    inner.parse().ok()
}

pub fn etag_matches(header: &str, version: i64) -> bool {
    header.split(',').any(|part| {
        let part = part.trim();
        part == "*" || parse_etag(part) == Some(version)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etag_round_trip() {
        assert_eq!(etag_for(7), "W/\"7\"");
        assert_eq!(parse_etag("W/\"7\""), Some(7));
        assert_eq!(parse_etag("\"7\""), Some(7));
        assert!(etag_matches("W/\"7\"", 7));
        assert!(etag_matches("*", 7));
        assert!(!etag_matches("W/\"8\"", 7));
    }
}
