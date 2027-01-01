use std::fmt;
use std::net::SocketAddr;

use anyhow::{bail, Context};

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub bind_addr: SocketAddr,
    pub base_url: String,
    pub token_pepper: String,
    pub bootstrap_token: Option<String>,
    pub max_page_size: i64,
    pub default_page_size: i64,
    pub max_body_bytes: usize,
    pub max_filter_len: usize,
    pub max_patch_ops: usize,
    pub max_string_len: usize,
    pub max_multivalue: usize,
    pub max_group_members: usize,
    pub max_start_index: i64,
    pub statement_timeout_ms: u64,
    pub request_timeout_secs: u64,
    pub cursor_timeout_secs: i64,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("database_url", &"<redacted>")
            .field("bind_addr", &self.bind_addr)
            .field("base_url", &self.base_url)
            .field("token_pepper", &"<redacted>")
            .field(
                "bootstrap_token",
                &self.bootstrap_token.as_ref().map(|_| "<redacted>"),
            )
            .field("max_page_size", &self.max_page_size)
            .field("default_page_size", &self.default_page_size)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_filter_len", &self.max_filter_len)
            .field("max_patch_ops", &self.max_patch_ops)
            .field("max_string_len", &self.max_string_len)
            .field("max_multivalue", &self.max_multivalue)
            .field("max_group_members", &self.max_group_members)
            .field("max_start_index", &self.max_start_index)
            .field("statement_timeout_ms", &self.statement_timeout_ms)
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("cursor_timeout_secs", &self.cursor_timeout_secs)
            .finish()
    }
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let database_url = required("DATABASE_URL")?;
        let token_pepper = required("SCIM_TOKEN_PEPPER")?;
        if token_pepper.len() < 32 {
            bail!("SCIM_TOKEN_PEPPER must be at least 32 characters");
        }

        let bind_addr = std::env::var("BIND_ADDR")
            .unwrap_or_else(|_| "0.0.0.0:8080".to_string())
            .parse()
            .context("BIND_ADDR must be a socket address")?;

        let base_url = std::env::var("SCIM_BASE_URL")
            .unwrap_or_else(|_| "http://localhost:8080".to_string())
            .trim_end_matches('/')
            .to_string();

        let bootstrap_token = std::env::var("SCIM_BOOTSTRAP_TOKEN")
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty());

        let config = Self {
            database_url,
            bind_addr,
            base_url,
            token_pepper,
            bootstrap_token,
            max_page_size: parse_i64("SCIM_MAX_PAGE_SIZE", 200)?,
            default_page_size: parse_i64("SCIM_DEFAULT_PAGE_SIZE", 100)?,
            max_body_bytes: parse_usize("SCIM_MAX_BODY_BYTES", 1_048_576)?,
            max_filter_len: parse_usize("SCIM_MAX_FILTER_LEN", 8_192)?,
            max_patch_ops: parse_usize("SCIM_MAX_PATCH_OPS", 100)?,
            max_string_len: parse_usize("SCIM_MAX_STRING_LEN", 1_024)?,
            max_multivalue: parse_usize("SCIM_MAX_MULTIVALUE", 100)?,
            max_group_members: parse_usize("SCIM_MAX_GROUP_MEMBERS", 10_000)?,
            max_start_index: parse_i64("SCIM_MAX_START_INDEX", 1_000_000)?,
            statement_timeout_ms: parse_u64("SCIM_STATEMENT_TIMEOUT_MS", 5_000)?,
            request_timeout_secs: parse_u64("SCIM_REQUEST_TIMEOUT_SECS", 30)?,
            cursor_timeout_secs: parse_i64("SCIM_CURSOR_TIMEOUT_SECS", 3_600)?,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.max_page_size < 1 || self.max_page_size > 1_000 {
            bail!("SCIM_MAX_PAGE_SIZE must be between 1 and 1000");
        }
        if self.default_page_size < 1 || self.default_page_size > self.max_page_size {
            bail!("SCIM_DEFAULT_PAGE_SIZE must be between 1 and SCIM_MAX_PAGE_SIZE");
        }
        if self.max_body_bytes < 1_024 || self.max_body_bytes > 10_485_760 {
            bail!("SCIM_MAX_BODY_BYTES must be between 1KiB and 10MiB");
        }
        if self.max_group_members < 1 || self.max_group_members > 100_000 {
            bail!("SCIM_MAX_GROUP_MEMBERS must be between 1 and 100000");
        }
        if self.max_start_index < 1 {
            bail!("SCIM_MAX_START_INDEX must be at least 1");
        }
        if self.statement_timeout_ms < 100 || self.request_timeout_secs < 1 {
            bail!("timeouts are too small");
        }
        if self.cursor_timeout_secs < 1 || self.cursor_timeout_secs > 86_400 {
            bail!("SCIM_CURSOR_TIMEOUT_SECS must be between 1 and 86400");
        }
        Ok(())
    }

    pub fn scim_location(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }
}

fn required(name: &str) -> anyhow::Result<String> {
    std::env::var(name).with_context(|| format!("{name} is required"))
}

fn parse_i64(name: &str, default: i64) -> anyhow::Result<i64> {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .with_context(|| format!("{name} must be an integer")),
        Err(_) => Ok(default),
    }
}

fn parse_usize(name: &str, default: usize) -> anyhow::Result<usize> {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .with_context(|| format!("{name} must be an integer")),
        Err(_) => Ok(default),
    }
}

fn parse_u64(name: &str, default: u64) -> anyhow::Result<u64> {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .with_context(|| format!("{name} must be an integer")),
        Err(_) => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Config {
        Config {
            database_url: "postgres://scim:scim@localhost/scim".into(),
            bind_addr: "127.0.0.1:8080".parse().unwrap(),
            base_url: "http://localhost:8080".into(),
            token_pepper: "replace-with-a-long-random-pepper-32b".into(),
            bootstrap_token: Some("scim_secret".into()),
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
    fn debug_redacts_secrets() {
        let rendered = format!("{:?}", sample());
        assert!(!rendered.contains("replace-with-a-long-random-pepper-32b"));
        assert!(!rendered.contains("scim_secret"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn rejects_unbounded_page_size() {
        let mut config = sample();
        config.max_page_size = 50_000;
        assert!(config.validate().is_err());
    }
}
