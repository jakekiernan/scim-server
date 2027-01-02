pub mod groups;
pub mod tokens;
pub mod users;

use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;

use sqlx::{AssertSqlSafe, Postgres, QueryBuilder};

use crate::auth::IssuedToken;
use crate::config::Config;
use crate::error::AppResult;
use crate::scim::cursor::{CursorBound, SortValue};
use crate::scim::filter::{CompiledFilter, SortSpec, SqlValue};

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
    // The hash stays after a token is revoked. Storing it again would fail, and
    // would undo the revocation if it did not.
    if tokens::find_by_hash(pool, &hash).await?.is_some() {
        tracing::warn!("the bootstrap token was revoked; mint a new token instead");
        return Ok(());
    }
    let prefix: String = raw.chars().take(12).collect();
    let issued = IssuedToken {
        id: uuid::Uuid::new_v4(),
        name: "bootstrap".to_string(),
        raw: raw.to_string(),
        prefix,
        hash,
        read_only: false,
        expires_at: None,
    };
    tokens::insert(pool, &issued).await?;
    tracing::info!(token_id = %issued.id, "stored bootstrap API token");
    Ok(())
}

pub fn push_filter(builder: &mut QueryBuilder<Postgres>, filter: Option<&CompiledFilter>) {
    let _ = push_where_filter(builder, filter);
}

pub fn push_where_filter(
    builder: &mut QueryBuilder<Postgres>,
    filter: Option<&CompiledFilter>,
) -> bool {
    let Some(filter) = filter else {
        return false;
    };
    builder.push(" WHERE ");
    push_filter_sql(builder, filter);
    true
}

fn push_filter_sql(builder: &mut QueryBuilder<Postgres>, filter: &CompiledFilter) {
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

/// Seek predicate for keyset pagination. `after` selects rows that sort after
/// the bound in the query's forward order (RFC 9865 next page).
pub fn push_seek(
    builder: &mut QueryBuilder<Postgres>,
    sort: &SortSpec,
    bound: &CursorBound,
    after: bool,
    has_where: bool,
) {
    if has_where {
        builder.push(" AND ");
    } else {
        builder.push(" WHERE ");
    }
    builder.push("(");
    if after {
        push_after(builder, sort, bound);
    } else {
        push_before(builder, sort, bound);
    }
    builder.push(")");
}

fn push_after(builder: &mut QueryBuilder<Postgres>, sort: &SortSpec, bound: &CursorBound) {
    match (&bound.sort_value, sort.descending, sort.nullable) {
        (SortValue::Text(None), false, true) => {
            builder.push(sort.column_sql.as_str());
            builder.push(" IS NULL AND ");
            builder.push(sort.tie_sql);
            builder.push(" > ");
            builder.push_bind(bound.id);
        }
        (SortValue::Text(None), true, true) => {
            builder.push("((");
            builder.push(sort.column_sql.as_str());
            builder.push(" IS NULL AND ");
            builder.push(sort.tie_sql);
            builder.push(" > ");
            builder.push_bind(bound.id);
            builder.push(") OR ");
            builder.push(sort.column_sql.as_str());
            builder.push(" IS NOT NULL)");
        }
        (SortValue::Text(Some(value)), false, nullable) => {
            builder.push("(");
            builder.push(sort.column_sql.as_str());
            builder.push(" > ");
            builder.push_bind(value.clone());
            builder.push(" OR (");
            builder.push(sort.column_sql.as_str());
            builder.push(" = ");
            builder.push_bind(value.clone());
            builder.push(" AND ");
            builder.push(sort.tie_sql);
            builder.push(" > ");
            builder.push_bind(bound.id);
            builder.push(")");
            if nullable {
                builder.push(" OR ");
                builder.push(sort.column_sql.as_str());
                builder.push(" IS NULL");
            }
            builder.push(")");
        }
        (SortValue::Text(Some(value)), true, _) => {
            builder.push("(");
            builder.push(sort.column_sql.as_str());
            builder.push(" < ");
            builder.push_bind(value.clone());
            builder.push(" OR (");
            builder.push(sort.column_sql.as_str());
            builder.push(" = ");
            builder.push_bind(value.clone());
            builder.push(" AND ");
            builder.push(sort.tie_sql);
            builder.push(" > ");
            builder.push_bind(bound.id);
            builder.push("))");
        }
        (SortValue::Uuid(value), descending, _) => {
            push_ordered_after(builder, sort, *value, bound.id, descending);
        }
        (SortValue::Timestamp(value), descending, _) => {
            push_ordered_after(builder, sort, *value, bound.id, descending);
        }
        (SortValue::Text(None), _, false) => {
            builder.push("FALSE");
        }
    }
}

fn push_before(builder: &mut QueryBuilder<Postgres>, sort: &SortSpec, bound: &CursorBound) {
    match (&bound.sort_value, sort.descending, sort.nullable) {
        (SortValue::Text(None), false, true) => {
            builder.push("(");
            builder.push(sort.column_sql.as_str());
            builder.push(" IS NOT NULL OR (");
            builder.push(sort.column_sql.as_str());
            builder.push(" IS NULL AND ");
            builder.push(sort.tie_sql);
            builder.push(" < ");
            builder.push_bind(bound.id);
            builder.push("))");
        }
        (SortValue::Text(None), true, true) => {
            builder.push(sort.column_sql.as_str());
            builder.push(" IS NULL AND ");
            builder.push(sort.tie_sql);
            builder.push(" < ");
            builder.push_bind(bound.id);
        }
        (SortValue::Text(Some(value)), false, _) => {
            builder.push("(");
            builder.push(sort.column_sql.as_str());
            builder.push(" < ");
            builder.push_bind(value.clone());
            builder.push(" OR (");
            builder.push(sort.column_sql.as_str());
            builder.push(" = ");
            builder.push_bind(value.clone());
            builder.push(" AND ");
            builder.push(sort.tie_sql);
            builder.push(" < ");
            builder.push_bind(bound.id);
            builder.push("))");
        }
        (SortValue::Text(Some(value)), true, nullable) => {
            builder.push("(");
            if nullable {
                builder.push(sort.column_sql.as_str());
                builder.push(" IS NULL OR ");
            }
            builder.push(sort.column_sql.as_str());
            builder.push(" > ");
            builder.push_bind(value.clone());
            builder.push(" OR (");
            builder.push(sort.column_sql.as_str());
            builder.push(" = ");
            builder.push_bind(value.clone());
            builder.push(" AND ");
            builder.push(sort.tie_sql);
            builder.push(" < ");
            builder.push_bind(bound.id);
            builder.push("))");
        }
        (SortValue::Uuid(value), descending, _) => {
            push_ordered_before(builder, sort, *value, bound.id, descending);
        }
        (SortValue::Timestamp(value), descending, _) => {
            push_ordered_before(builder, sort, *value, bound.id, descending);
        }
        (SortValue::Text(None), _, false) => {
            builder.push("FALSE");
        }
    }
}

fn push_ordered_after<T>(
    builder: &mut QueryBuilder<Postgres>,
    sort: &SortSpec,
    value: T,
    id: uuid::Uuid,
    descending: bool,
) where
    T: for<'q> sqlx::Encode<'q, Postgres> + sqlx::Type<Postgres> + Clone + Send,
{
    builder.push("(");
    builder.push(sort.column_sql.as_str());
    builder.push(if descending { " < " } else { " > " });
    builder.push_bind(value.clone());
    builder.push(" OR (");
    builder.push(sort.column_sql.as_str());
    builder.push(" = ");
    builder.push_bind(value);
    builder.push(" AND ");
    builder.push(sort.tie_sql);
    builder.push(" > ");
    builder.push_bind(id);
    builder.push("))");
}

fn push_ordered_before<T>(
    builder: &mut QueryBuilder<Postgres>,
    sort: &SortSpec,
    value: T,
    id: uuid::Uuid,
    descending: bool,
) where
    T: for<'q> sqlx::Encode<'q, Postgres> + sqlx::Type<Postgres> + Clone + Send,
{
    builder.push("(");
    builder.push(sort.column_sql.as_str());
    builder.push(if descending { " > " } else { " < " });
    builder.push_bind(value.clone());
    builder.push(" OR (");
    builder.push(sort.column_sql.as_str());
    builder.push(" = ");
    builder.push_bind(value);
    builder.push(" AND ");
    builder.push(sort.tie_sql);
    builder.push(" < ");
    builder.push_bind(id);
    builder.push("))");
}

pub fn is_unique_violation(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db) => {
            db.constraint().is_some() && db.code().as_deref() == Some("23505")
        }
        _ => false,
    }
}
