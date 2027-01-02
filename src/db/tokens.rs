use sqlx::PgPool;
use uuid::Uuid;

use crate::auth::{IssuedToken, TokenRecord};
use crate::error::AppResult;

pub async fn insert(pool: &PgPool, token: &IssuedToken) -> AppResult<()> {
    sqlx::query(
        r#"
        INSERT INTO api_tokens (id, name, token_prefix, token_hash, read_only, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(token.id)
    .bind(&token.name)
    .bind(&token.prefix)
    .bind(&token.hash)
    .bind(token.read_only)
    .bind(token.expires_at)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn find_by_hash(pool: &PgPool, hash: &[u8]) -> AppResult<Option<TokenRecord>> {
    let record = sqlx::query_as::<_, TokenRecord>(
        r#"
        SELECT id, name, token_prefix, token_hash, created_at, last_used_at, revoked_at,
               read_only, expires_at
        FROM api_tokens
        WHERE token_hash = $1
        "#,
    )
    .bind(hash)
    .fetch_optional(pool)
    .await?;
    Ok(record)
}

/// Records use to the nearest minute. An identity provider sends every request
/// with one token, so an update each time would serialize them on one row.
pub async fn touch(pool: &PgPool, id: Uuid) -> AppResult<()> {
    sqlx::query(
        r#"
        UPDATE api_tokens SET last_used_at = now()
        WHERE id = $1
          AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')
        "#,
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list(pool: &PgPool) -> AppResult<Vec<TokenRecord>> {
    let rows = sqlx::query_as::<_, TokenRecord>(
        r#"
        SELECT id, name, token_prefix, token_hash, created_at, last_used_at, revoked_at,
               read_only, expires_at
        FROM api_tokens
        ORDER BY created_at ASC
        "#,
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn revoke(pool: &PgPool, id: Uuid) -> AppResult<bool> {
    let result = sqlx::query(
        "UPDATE api_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

pub async fn count_active(pool: &PgPool) -> AppResult<i64> {
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM api_tokens WHERE revoked_at IS NULL")
        .fetch_one(pool)
        .await?;
    Ok(count.0)
}
