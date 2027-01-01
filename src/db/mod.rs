pub mod groups;
pub mod tokens;
pub mod users;

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

use crate::auth::IssuedToken;
use crate::config::Config;
use crate::error::AppResult;

pub async fn connect(database_url: &str) -> anyhow::Result<PgPool> {
    connect_with_timeout(database_url, 5_000).await
}

pub async fn connect_with_timeout(
    database_url: &str,
    statement_timeout_ms: u64,
) -> anyhow::Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .after_connect(move |conn, _meta| {
            Box::pin(async move {
                let sql = format!("SET statement_timeout = {statement_timeout_ms}");
                sqlx::query(&sql).execute(conn).await?;
                Ok(())
            })
        })
        .connect(database_url)
        .await?;
    Ok(pool)
}

pub async fn migrate(pool: &PgPool) -> anyhow::Result<()> {
    sqlx::migrate!("./migrations").run(pool).await?;
    Ok(())
}

pub async fn bootstrap_token(pool: &PgPool, config: &Config) -> AppResult<()> {
    let Some(raw) = config.bootstrap_token.as_deref() else {
        return Ok(());
    };
    if tokens::count_active(pool).await? > 0 {
        return Ok(());
    }
    let hash = crate::auth::hash_token(raw, &config.token_pepper)?;
    let prefix: String = raw.chars().take(12).collect();
    let issued = IssuedToken {
        id: uuid::Uuid::new_v4(),
        name: "bootstrap".to_string(),
        raw: raw.to_string(),
        prefix,
        hash,
    };
    tokens::insert(pool, &issued).await?;
    tracing::info!(token_id = %issued.id, "stored bootstrap API token");
    Ok(())
}

pub fn is_unique_violation(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db) => {
            db.constraint().is_some() && db.code().as_deref() == Some("23505")
        }
        _ => false,
    }
}
