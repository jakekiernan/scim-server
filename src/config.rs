use std::net::SocketAddr;

use anyhow::{bail, Context};

#[derive(Debug, Clone)]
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
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let database_url = required("DATABASE_URL")?;
        let token_pepper = required("SCIM_TOKEN_PEPPER")?;
        if token_pepper.len() < 16 {
            bail!("SCIM_TOKEN_PEPPER must be at least 16 characters");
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

        Ok(Self {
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
        })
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
