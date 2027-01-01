pub mod groups;
pub mod tokens;
pub mod users;

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

use sqlx::{AssertSqlSafe, Postgres, QueryBuilder};

use crate::auth::IssuedToken;
use crate::config::Config;
use crate::error::AppResult;
use crate::scim::filter::{CompiledFilter, SqlValue};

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
                sqlx::query(AssertSqlSafe(sql)).execute(conn).await?;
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

pub fn push_filter(builder: &mut QueryBuilder<Postgres>, filter: Option<&CompiledFilter>) {
    let Some(filter) = filter else {
        return;
    };
    builder.push(" WHERE ");
    let mut remaining = filter.sql.as_str();
    while let Some(pos) = remaining.find('$') {
        builder.push(&remaining[..pos]);
        let after = &remaining[pos + 1..];
        let digits = after.chars().take_while(|c| c.is_ascii_digit()).count();
        let number: usize = after[..digits].parse().unwrap_or(0);
        if number == 0 || number > filter.binds.len() {
            builder.push("$");
            remaining = after;
            continue;
        }
        match &filter.binds[number - 1] {
            SqlValue::Text(value) => {
                builder.push_bind(value.clone());
            }
            SqlValue::Bool(value) => {
                builder.push_bind(*value);
            }
            SqlValue::Uuid(value) => {
                builder.push_bind(*value);
            }
        }
        remaining = &after[digits..];
    }
    builder.push(remaining);
}

pub fn is_unique_violation(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db) => {
            db.constraint().is_some() && db.code().as_deref() == Some("23505")
        }
        _ => false,
    }
}
