pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod http;
pub mod scim;
pub mod telemetry;

use std::sync::Arc;

use sqlx::PgPool;

use crate::config::Config;
use crate::http::{router, AppState};

pub async fn build_state(config: Config) -> anyhow::Result<(AppState, PgPool)> {
    let pool = db::connect_with_timeout(&config.database_url, config.statement_timeout_ms).await?;
    db::migrate(&pool).await?;
    db::bootstrap_token(&pool, &config).await?;
    let state = AppState {
        pool: pool.clone(),
        config: Arc::new(config),
    };
    Ok((state, pool))
}

pub fn app(state: AppState) -> axum::Router {
    router(state)
}
