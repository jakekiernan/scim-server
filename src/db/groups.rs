use std::collections::HashSet;

use serde_json::Value;
use sqlx::{PgPool, Postgres, QueryBuilder};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{is_unique_violation, push_filter, push_seek, push_where_filter};
use crate::error::{AppError, AppResult};
use crate::scim::cursor::{CursorBound, CursorDirection};
use crate::scim::filter::{CompiledFilter, SortSpec};
use crate::scim::normalize;
use crate::scim::resource::{GroupRecord, GroupWrite, Member};

#[derive(sqlx::FromRow)]
struct GroupRow {
    id: Uuid,
    external_id: Option<String>,
    display_name: String,
    extra: Value,
    version: i64,
    created_at: OffsetDateTime,
    updated_at: OffsetDateTime,
}

pub async fn get(pool: &PgPool, id: Uuid) -> AppResult<Option<GroupRecord>> {
    let row = sqlx::query_as::<_, GroupRow>(
        r#"
        SELECT id, external_id, display_name, extra, version, created_at, updated_at
        FROM groups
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
    sort: &SortSpec,
    start_index: i64,
    count: i64,
) -> AppResult<(Vec<GroupRecord>, i64)> {
    let total = count_groups(pool, filter).await?;

    if count == 0 {
        return Ok((Vec::new(), total));
    }

    let offset = (start_index - 1).max(0);
    let rows = fetch_group_rows(pool, filter, sort, None, offset, count).await?;
    let groups = hydrate_many(pool, rows).await?;
    Ok((groups, total))
}

pub async fn list_seek(
    pool: &PgPool,
    filter: Option<&CompiledFilter>,
    sort: &SortSpec,
    bound: Option<&CursorBound>,
    count: i64,
) -> AppResult<(Vec<GroupRecord>, i64)> {
    let total = count_groups(pool, filter).await?;
    if count == 0 {
        return Ok((Vec::new(), total));
    }
    let mut rows = fetch_group_rows(pool, filter, sort, bound, 0, count + 1).await?;
    if bound.is_some_and(|value| value.direction == CursorDirection::Previous) {
        rows.reverse();
    }
    let groups = hydrate_many(pool, rows).await?;
    Ok((groups, total))
}

async fn count_groups(pool: &PgPool, filter: Option<&CompiledFilter>) -> AppResult<i64> {
    let mut count_builder = QueryBuilder::<Postgres>::new("SELECT COUNT(*) FROM groups g");
    push_filter(&mut count_builder, filter);
    Ok(count_builder
        .build_query_as::<(i64,)>()
        .fetch_one(pool)
        .await?
        .0)
}

async fn fetch_group_rows(
    pool: &PgPool,
    filter: Option<&CompiledFilter>,
    sort: &SortSpec,
    bound: Option<&CursorBound>,
    offset: i64,
    count: i64,
) -> AppResult<Vec<GroupRow>> {
    let mut builder = QueryBuilder::<Postgres>::new(
        "SELECT id, external_id, display_name, extra, version, created_at, updated_at FROM groups g",
    );
    let has_where = push_where_filter(&mut builder, filter);
    let reverse = bound.is_some_and(|value| value.direction == CursorDirection::Previous);
    if let Some(bound) = bound {
        let after = bound.direction == CursorDirection::Next;
        push_seek(&mut builder, sort, bound, after, has_where);
    }
    builder.push(" ORDER BY ");
    builder.push(sort.order_sql(reverse));
    if bound.is_none() {
        builder.push(" OFFSET ");
        builder.push_bind(offset);
    }
    builder.push(" LIMIT ");
    builder.push_bind(count);
    Ok(builder.build_query_as::<GroupRow>().fetch_all(pool).await?)
}

pub async fn insert(pool: &PgPool, write: &GroupWrite) -> AppResult<GroupRecord> {
    let id = Uuid::new_v4();
    let mut tx = pool.begin().await?;
    let result = sqlx::query(
        r#"
        INSERT INTO groups (id, external_id, display_name, display_name_normalized, extra)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(id)
    .bind(&write.external_id)
    .bind(&write.display_name)
    .bind(normalize(&write.display_name))
    .bind(&write.extra)
    .execute(&mut *tx)
    .await;
    match result {
        Ok(_) => {}
        Err(err) if is_unique_violation(&err) => {
            return Err(AppError::conflict_unique(
                "A group with the same unique attribute already exists",
            ))
        }
        Err(err) => return Err(err.into()),
    }
    replace_members(&mut tx, id, &write.members).await?;
    tx.commit().await?;
    get(pool, id)
        .await?
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("inserted group missing")))
}

pub async fn replace(
    pool: &PgPool,
    id: Uuid,
    write: &GroupWrite,
    expected_version: Option<i64>,
) -> AppResult<GroupRecord> {
    let current = get(pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("Group not found"))?;
    if let Some(expected) = expected_version {
        if expected != current.version {
            return Err(AppError::PreconditionFailed);
        }
    }
    let mut tx = pool.begin().await?;
    let result = sqlx::query(
        r#"
        UPDATE groups SET
            external_id = $2,
            display_name = $3,
            display_name_normalized = $4,
            extra = $5,
            version = version + 1,
            updated_at = now()
        WHERE id = $1 AND version = $6
        "#,
    )
    .bind(id)
    .bind(&write.external_id)
    .bind(&write.display_name)
    .bind(normalize(&write.display_name))
    .bind(&write.extra)
    .bind(current.version)
    .execute(&mut *tx)
    .await;
    match result {
        Ok(done) if done.rows_affected() == 0 => return Err(AppError::PreconditionFailed),
        Ok(_) => {}
        Err(err) if is_unique_violation(&err) => {
            return Err(AppError::conflict_unique(
                "A group with the same unique attribute already exists",
            ))
        }
        Err(err) => return Err(err.into()),
    }
    replace_members(&mut tx, id, &write.members).await?;
    tx.commit().await?;
    get(pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("Group not found"))
}

pub async fn delete(pool: &PgPool, id: Uuid, expected_version: Option<i64>) -> AppResult<()> {
    let current = get(pool, id)
        .await?
        .ok_or_else(|| AppError::not_found("Group not found"))?;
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
    let result = sqlx::query("DELETE FROM groups WHERE id = $1 AND version = $2")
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

async fn replace_members(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    group_id: Uuid,
    members: &[Member],
) -> AppResult<()> {
    sqlx::query("DELETE FROM group_members WHERE group_id = $1")
        .bind(group_id)
        .execute(&mut **tx)
        .await?;

    let mut seen = HashSet::new();
    for member in members {
        let member_id = Uuid::parse_str(&member.value)
            .map_err(|_| AppError::invalid_value("member.value must be a UUID"))?;
        if !seen.insert(member_id) {
            continue;
        }
        let member_type = resolve_member_type(tx, member_id).await?;
        if member_type == "Group" {
            reject_cycle(tx, group_id, member_id).await?;
        }
        sqlx::query(
            r#"
            INSERT INTO group_members (group_id, member_id, member_type, display)
            VALUES ($1, $2, $3, $4)
            "#,
        )
        .bind(group_id)
        .bind(member_id)
        .bind(member_type)
        .bind(&member.display)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn resolve_member_type(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    member_id: Uuid,
) -> AppResult<&'static str> {
    let user: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM users WHERE id = $1")
        .bind(member_id)
        .fetch_optional(&mut **tx)
        .await?;
    if user.is_some() {
        return Ok("User");
    }
    let group: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM groups WHERE id = $1")
        .bind(member_id)
        .fetch_optional(&mut **tx)
        .await?;
    if group.is_some() {
        return Ok("Group");
    }
    Err(AppError::invalid_value("Group member does not exist"))
}

async fn reject_cycle(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    group_id: Uuid,
    member_id: Uuid,
) -> AppResult<()> {
    if group_id == member_id {
        return Err(AppError::invalid_value("A group cannot contain itself"));
    }
    let cycle: Option<(i32,)> = sqlx::query_as(
        r#"
        WITH RECURSIVE walk AS (
            SELECT member_id
            FROM group_members
            WHERE group_id = $1 AND member_type = 'Group'
            UNION
            SELECT gm.member_id
            FROM group_members gm
            JOIN walk w ON gm.group_id = w.member_id
            WHERE gm.member_type = 'Group'
        )
        SELECT 1 FROM walk WHERE member_id = $2
        "#,
    )
    .bind(member_id)
    .bind(group_id)
    .fetch_optional(&mut **tx)
    .await?;
    if cycle.is_some() {
        return Err(AppError::invalid_value(
            "Group membership would create a cycle",
        ));
    }
    Ok(())
}

async fn hydrate_many(pool: &PgPool, rows: Vec<GroupRow>) -> AppResult<Vec<GroupRecord>> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
    let memberships = sqlx::query_as::<_, (Uuid, Uuid, String, Option<String>)>(
        r#"
        SELECT group_id, member_id, member_type, display
        FROM group_members
        WHERE group_id = ANY($1)
        ORDER BY member_type, member_id
        "#,
    )
    .bind(&ids)
    .fetch_all(pool)
    .await?;

    let mut by_group: std::collections::HashMap<Uuid, Vec<Member>> =
        std::collections::HashMap::new();
    for (group_id, member_id, member_type, display) in memberships {
        by_group.entry(group_id).or_default().push(Member {
            value: member_id.to_string(),
            display,
            type_: Some(member_type),
            ref_: None,
        });
    }

    Ok(rows
        .into_iter()
        .map(|row| {
            let members = by_group.remove(&row.id).unwrap_or_default();
            group_from_row(row, members)
        })
        .collect())
}

async fn hydrate(pool: &PgPool, row: GroupRow) -> AppResult<GroupRecord> {
    let mut groups = hydrate_many(pool, vec![row]).await?;
    groups
        .pop()
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("group hydrate failed")))
}

fn group_from_row(row: GroupRow, members: Vec<Member>) -> GroupRecord {
    GroupRecord {
        id: row.id,
        external_id: row.external_id,
        display_name: row.display_name,
        extra: row.extra,
        version: row.version,
        created_at: row.created_at,
        updated_at: row.updated_at,
        members,
    }
}
