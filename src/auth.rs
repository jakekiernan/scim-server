use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::error::{AppError, AppResult};

type HmacSha256 = Hmac<Sha256>;

pub const TOKEN_PREFIX: &str = "scim_";

#[derive(Clone)]
pub struct IssuedToken {
    pub id: Uuid,
    pub name: String,
    pub raw: String,
    pub prefix: String,
    pub hash: Vec<u8>,
    pub read_only: bool,
    pub expires_at: Option<time::OffsetDateTime>,
}

impl std::fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedToken")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("raw", &"<redacted>")
            .field("prefix", &self.prefix)
            .field("hash", &"<redacted>")
            .field("read_only", &self.read_only)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TokenRecord {
    pub id: Uuid,
    pub name: String,
    pub token_prefix: String,
    pub token_hash: Vec<u8>,
    pub created_at: time::OffsetDateTime,
    pub last_used_at: Option<time::OffsetDateTime>,
    pub revoked_at: Option<time::OffsetDateTime>,
    pub read_only: bool,
    pub expires_at: Option<time::OffsetDateTime>,
}

impl TokenRecord {
    pub fn is_usable(&self, now: time::OffsetDateTime) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|expires| now < expires)
    }
}

pub fn generate_token(name: impl Into<String>, pepper: &str) -> AppResult<IssuedToken> {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    let raw = format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes));
    let hash = hash_token(&raw, pepper)?;
    let prefix = raw.chars().take(12).collect();
    Ok(IssuedToken {
        id: Uuid::new_v4(),
        name: name.into(),
        raw,
        prefix,
        hash,
        read_only: false,
        expires_at: None,
    })
}

pub fn hash_token(token: &str, pepper: &str) -> AppResult<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(pepper.as_bytes())
        .map_err(|_| AppError::Internal(anyhow::anyhow!("invalid token pepper")))?;
    mac.update(token.as_bytes());
    Ok(mac.finalize().into_bytes().to_vec())
}

pub fn hashes_equal(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

pub fn extract_bearer(header: Option<&str>) -> Option<&str> {
    let header = header?;
    let (scheme, token) = header.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let token = token.trim();
        if token.is_empty() {
            None
        } else {
            Some(token)
        }
    } else {
        None
    }
}

/// Used on a token miss so the compare path still runs after HMAC.
pub fn dummy_hash() -> [u8; 32] {
    [0u8; 32]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_round_trip_hmac() {
        let issued = generate_token("okta-dev", "pepper-pepper-pepper").unwrap();
        let hashed = hash_token(&issued.raw, "pepper-pepper-pepper").unwrap();
        assert!(hashes_equal(&issued.hash, &hashed));
        assert!(issued.raw.starts_with(TOKEN_PREFIX));
    }

    #[test]
    fn different_pepper_changes_hash() {
        let issued = generate_token("entra-dev", "pepper-pepper-pepper").unwrap();
        let other = hash_token(&issued.raw, "another-pepper-value").unwrap();
        assert!(!hashes_equal(&issued.hash, &other));
    }

    #[test]
    fn bearer_parser_is_scheme_insensitive() {
        assert_eq!(extract_bearer(Some("Bearer abc")), Some("abc"));
        assert_eq!(extract_bearer(Some("bearer abc")), Some("abc"));
        assert_eq!(extract_bearer(Some("Basic abc")), None);
        assert_eq!(extract_bearer(Some("Bearer ")), None);
    }
}
