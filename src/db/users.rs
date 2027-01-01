use serde_json::Value;
use sqlx::{PgPool, Postgres, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

use super::is_unique_violation;
use crate::error::{AppError, AppResult};
use crate::scim::filter::{CompiledFilter, SqlValue};
use crate::scim::normalize;
use crate::scim::resource::{hash_password_async, GroupRef, UserRecord, UserWrite};

#[derive(sqlx::FromRow)]
struct UserRow {
    id: Uuid,
    external_id: Option<String>,
    user_name: String,
    display_name: Option<String>,
    nick_name: Option<String>,
    profile_url: Option<String>,
    title: Option<String>,
    user_type: Option<String>,
    preferred_language: Option<String>,
    locale: Option<String>,
    timezone: Option<String>,
    active: bool,
    name: Value,
    emails: Value,
    phone_numbers: Value,
    ims: Value,
    photos: Value,
    addresses: Value,
    entitlements: Value,
    roles: Value,
    x509_certificates: Value,
    enterprise: Option<Value>,
    extra: Value,
    password_hash: Option<String>,
    version: i64,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Option<UserRecord>> {
    let row = sqlx::query_as::<_, UserRow>(
        r#"
        SELECT id, external_id, user_name, display_name, nick_name, profile_url, title, user_type,
               preferred_language, locale, timezone, active, name, emails, phone_numbers, ims, photos,
               addresses, entitlements, roles, x509_certificates, enterprise, extra, password_hash,
               version, created_at, updated_at
        FROM users
        WHERE id = $1
        "#,
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    match row {
        Some(row) => Ok(Some(hydrate(pool, row).await?)),
        None => Ok(None),
    }
}

pub async fn list(
    pool: &PgPool,
    filter: Option<&CompiledFilter>,
    sort_sql: &str,
    start_index: i64,
    count: i64,
) -> AppResult<(Vec<UserRecord>, i64)> {
    let mut count_builder = QueryBuilder::<Postgres>::new("SELECT COUNT(*) FROM users u");
    push_where(&mut count_builder, filter);
    let total = count_builder
        .build_query_as::<(i64,)>()
        .fetch_one(pool)
        .await?
        .0;

    if count == 0 {
        return Ok((Vec::new(), total));
    }

    let offset = (start_index - 1).max(0);
    let rows = fetch_user_rows(pool, filter, sort_sql, offset, count).await?;
    let users = hydrate_many(pool, rows).await?;
    Ok((users, total))
}

async fn fetch_user_rows(
    pool: &PgPool,
    filter: Option<&CompiledFilter>,
    sort_sql: &str,
    offset: i64,
    count: i64,
) -> AppResult<Vec<UserRow>> {
    let mut builder = QueryBuilder::<Postgres>::new(
        r#"
        SELECT id, external_id, user_name, display_name, nick_name, profile_url, title, user_type,
               preferred_language, locale, timezone, active, name, emails, phone_numbers, ims, photos,
               addresses, entitlements, roles, x509_certificates, enterprise, extra, password_hash,
               version, created_at, updated_at
        FROM users u
        "#,
    );
    push_where(&mut builder, filter);
    builder.push(" ORDER BY ");
    builder.push(sort_sql);
    builder.push(" OFFSET ");
    builder.push_bind(offset);
    builder.push(" LIMIT ");
    builder.push_bind(count);
    let query = builder.build_query_as::<UserRow>();
    let rows = query.fetch_all(pool).await?;
    Ok(rows)
}

fn push_where(builder: &mut QueryBuilder<Postgres>, filter: Option<&CompiledFilter>) {
    if let Some(filter) = filter {
        builder.push(" WHERE ");
        push_sql_with_binds(builder, filter);
    }
}

fn push_sql_with_binds(builder: &mut QueryBuilder<Postgres>, filter: &CompiledFilter) {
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

pub async fn insert(pool: &PgPool, write: &UserWrite) -> AppResult<UserRecord> {
    let id = Uuid::new_v4();
    let password_hash = match write.password.as_ref() {
        Some(password) => Some(hash_password_async(password.clone()).await?),
        None => None,
    };
    let result = sqlx::query(
        r#"
        INSERT INTO users (
            id, external_id, user_name, user_name_normalized, display_name, nick_name, profile_url,
            title, user_type, preferred_language, locale, timezone, active, name, emails, phone_numbers,
            ims, photos, addresses, entitlements, roles, x509_certificates, enterprise, extra, password_hash
        ) VALUES (
            $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25
        )
        "#,
    )
    .bind(id)
    .bind(&write.external_id)
    .bind(&write.user_name)
    .bind(normalize(&write.user_name))
    .bind(&write.display_name)
    .bind(&write.nick_name)
    .bind(&write.profile_url)
    .bind(&write.title)
    .bind(&write.user_type)
    .bind(&write.preferred_language)
    .bind(&write.locale)
    .bind(&write.timezone)
    .bind(write.active)
    .bind(&write.name)
    .bind(&write.emails)
    .bind(&write.phone_numbers)
    .bind(&write.ims)
    .bind(&write.photos)
    .bind(&write.addresses)
    .bind(&write.entitlements)
    .bind(&write.roles)
    .bind(&write.x509_certificates)
    .bind(&write.enterprise)
    .bind(&write.extra)
    .bind(&password_hash)
    .execute(pool)
    .await;

    match result {
        Ok(_) => get(pool, id)
            .await?
            .ok_or_else(|| AppError::Internal(anyhow::anyhow!("inserted user missing"))),
        Err(err) if is_unique_violation(&err) => Err(AppError::conflict_unique(
            "A user with the same unique attribute already exists",
        )),
        Err(err) => Err(err.into()),
    }
}

pub async fn replace(
    pool: &PgPool,
    id: Uuid,
    write: &UserWrite,
    expected_version: Option<i64>,
) -> AppResult<UserRecord> {
    let current = get(pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    if let Some(expected) = expected_version {
        if expected != current.version {
            return Err(AppError::PreconditionFailed);
        }
    }
    let password_hash = match write.password.as_ref() {
        Some(password) => Some(hash_password_async(password.clone()).await?),
        None => current.password_hash.clone(),
    };
    let result = sqlx::query(
        r#"
        UPDATE users SET
            external_id = $2,
            user_name = $3,
            user_name_normalized = $4,
            display_name = $5,
            nick_name = $6,
            profile_url = $7,
            title = $8,
            user_type = $9,
            preferred_language = $10,
            locale = $11,
            timezone = $12,
            active = $13,
            name = $14,
            emails = $15,
            phone_numbers = $16,
            ims = $17,
            photos = $18,
            addresses = $19,
            entitlements = $20,
            roles = $21,
            x509_certificates = $22,
            enterprise = $23,
            extra = $24,
            password_hash = $25,
            version = version + 1,
            updated_at = now()
        WHERE id = $1 AND version = $26
        "#,
    )
    .bind(id)
    .bind(&write.external_id)
    .bind(&write.user_name)
    .bind(normalize(&write.user_name))
    .bind(&write.display_name)
    .bind(&write.nick_name)
    .bind(&write.profile_url)
    .bind(&write.title)
    .bind(&write.user_type)
    .bind(&write.preferred_language)
    .bind(&write.locale)
    .bind(&write.timezone)
    .bind(write.active)
    .bind(&write.name)
    .bind(&write.emails)
    .bind(&write.phone_numbers)
    .bind(&write.ims)
    .bind(&write.photos)
    .bind(&write.addresses)
    .bind(&write.entitlements)
    .bind(&write.roles)
    .bind(&write.x509_certificates)
    .bind(&write.enterprise)
    .bind(&write.extra)
    .bind(&password_hash)
    .bind(current.version)
    .execute(pool)
    .await;

    match result {
        Ok(done) if done.rows_affected() == 0 => Err(AppError::PreconditionFailed),
        Ok(_) => get(pool, id)
            .await?
            .ok_or_else(|| AppError::not_found("User not found")),
        Err(err) if is_unique_violation(&err) => Err(AppError::conflict_unique(
            "A user with the same unique attribute already exists",
        )),
        Err(err) => Err(err.into()),
    }
}

pub async fn delete(pool: &PgPool, id: Uuid, expected_version: Option<i64>) -> AppResult<()> {
    let current = get(pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("User not found"))?;
    if let Some(expected) = expected_version {
        if expected != current.version {
            return Err(AppError::PreconditionFailed);
        }
    }
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM group_members WHERE member_id = $1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let result = sqlx::query("DELETE FROM users WHERE id = $1 AND version = $2")
        .bind(id)
        .bind(current.version)
        .execute(&mut *tx)
        .await?;
    if result.rows_affected() == 0 {
        return Err(AppError::PreconditionFailed);
    }
    tx.commit().await?;
    Ok(())
}

async fn hydrate_many(pool: &PgPool, rows: Vec<UserRow>) -> AppResult<Vec<UserRecord>> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
    let memberships = sqlx::query_as::<_, (Uuid, Uuid, String)>(
        r#"
        SELECT gm.member_id, g.id, g.display_name
        FROM group_members gm
        JOIN groups g ON g.id = gm.group_id
        WHERE gm.member_id = ANY($1)
        ORDER BY g.display_name_normalized
        "#,
    )
    .bind(&ids)
    .fetch_all(pool)
    .await?;

    let mut by_user: std::collections::HashMap<Uuid, Vec<GroupRef>> =
        std::collections::HashMap::new();
    for (member_id, group_id, display) in memberships {
        by_user.entry(member_id).or_default().push(GroupRef {
            value: group_id.to_string(),
            display: Some(display),
            type_: Some("direct".into()),
            ref_: None,
        });
    }

    Ok(rows
        .into_iter()
        .map(|row| {
            let groups = by_user.remove(&row.id).unwrap_or_default();
            user_from_row(row, groups)
        })
        .collect())
}

async fn hydrate(pool: &PgPool, row: UserRow) -> AppResult<UserRecord> {
    let mut users = hydrate_many(pool, vec![row]).await?;
    users
        .pop()
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("user hydrate failed")))
}

fn user_from_row(row: UserRow, groups: Vec<GroupRef>) -> UserRecord {
    UserRecord {
        id: row.id,
        external_id: row.external_id,
        user_name: row.user_name,
        display_name: row.display_name,
        nick_name: row.nick_name,
        profile_url: row.profile_url,
        title: row.title,
        user_type: row.user_type,
        preferred_language: row.preferred_language,
        locale: row.locale,
        timezone: row.timezone,
        active: row.active,
        name: row.name,
        emails: row.emails,
        phone_numbers: row.phone_numbers,
        ims: row.ims,
        photos: row.photos,
        addresses: row.addresses,
        entitlements: row.entitlements,
        roles: row.roles,
        x509_certificates: row.x509_certificates,
        enterprise: row.enterprise,
        extra: row.extra,
        password_hash: row.password_hash,
        version: row.version,
        created_at: row.created_at,
        updated_at: row.updated_at,
        groups,
    }
}
