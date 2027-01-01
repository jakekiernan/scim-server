use aes_gcm::aead::{Aead, OsRng};
use aes_gcm::{AeadCore, Aes256Gcm, KeyInit};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use super::filter::{ResourceKind, SortField, SortSpec, SortValueKind};
use super::resource::{GroupRecord, UserRecord};
use crate::error::{AppError, AppResult};

const CURSOR_VERSION: u8 = 1;
const MAX_CURSOR_LEN: usize = 2048;
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SortValue {
    Text(Option<String>),
    Uuid(Uuid),
    Timestamp(OffsetDateTime),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CursorDirection {
    Next,
    Previous,
}

#[derive(Debug, Clone)]
pub struct CursorBound {
    pub direction: CursorDirection,
    pub sort_value: SortValue,
    pub id: Uuid,
    pub count: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct CursorPayload {
    v: u8,
    k: String,
    d: String,
    s: SortValueWire,
    i: String,
    q: String,
    c: i64,
    e: i64,
}

#[derive(Debug, Serialize, Deserialize)]
struct SortValueWire {
    t: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    v: Option<String>,
}

pub fn query_fingerprint(
    kind: ResourceKind,
    filter: Option<&str>,
    sort_by: Option<&str>,
    sort_order: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(match kind {
        ResourceKind::User => b"user".as_slice(),
        ResourceKind::Group => b"group".as_slice(),
    });
    hasher.update([0xff]);
    hasher.update(filter.unwrap_or("").as_bytes());
    hasher.update([0xff]);
    hasher.update(sort_by.unwrap_or("").to_ascii_lowercase().as_bytes());
    hasher.update([0xff]);
    hasher.update(sort_order.unwrap_or("").to_ascii_lowercase().as_bytes());
    URL_SAFE_NO_PAD.encode(&hasher.finalize()[..16])
}

pub struct CursorContext<'a> {
    pub pepper: &'a str,
    pub kind: ResourceKind,
    pub query: &'a str,
    pub count: i64,
    pub timeout_secs: i64,
    pub now: OffsetDateTime,
}

pub fn encode_cursor(
    ctx: &CursorContext<'_>,
    direction: CursorDirection,
    sort_value: &SortValue,
    id: Uuid,
) -> AppResult<String> {
    let payload = CursorPayload {
        v: CURSOR_VERSION,
        k: kind_code(ctx.kind).to_string(),
        d: match direction {
            CursorDirection::Next => "n".into(),
            CursorDirection::Previous => "p".into(),
        },
        s: encode_sort_value(sort_value)?,
        i: id.to_string(),
        q: ctx.query.to_string(),
        c: ctx.count,
        e: ctx.now.unix_timestamp() + ctx.timeout_secs,
    };
    let plaintext = serde_json::to_vec(&payload)
        .map_err(|_| AppError::Internal(anyhow::anyhow!("cursor encode failed")))?;
    seal(ctx.pepper, &plaintext)
}

pub fn decode_cursor(
    ctx: &CursorContext<'_>,
    raw: &str,
    sort: &SortSpec,
) -> AppResult<CursorBound> {
    if raw.is_empty() || raw.len() > MAX_CURSOR_LEN || !is_unreserved(raw) {
        return Err(AppError::invalid_cursor());
    }
    let plaintext = open(ctx.pepper, raw)?;
    let payload: CursorPayload =
        serde_json::from_slice(&plaintext).map_err(|_| AppError::invalid_cursor())?;
    if payload.v != CURSOR_VERSION || payload.k != kind_code(ctx.kind) || payload.q != ctx.query {
        return Err(AppError::invalid_cursor());
    }
    if payload.c != ctx.count {
        return Err(AppError::invalid_count(
            "Count value must equal the count of the initial query",
        ));
    }
    if ctx.now.unix_timestamp() > payload.e {
        return Err(AppError::expired_cursor());
    }
    let direction = match payload.d.as_str() {
        "n" => CursorDirection::Next,
        "p" => CursorDirection::Previous,
        _ => return Err(AppError::invalid_cursor()),
    };
    let id = Uuid::parse_str(&payload.i).map_err(|_| AppError::invalid_cursor())?;
    let sort_value = decode_sort_value(&payload.s, sort)?;
    Ok(CursorBound {
        direction,
        sort_value,
        id,
        count: payload.c,
    })
}

pub fn user_sort_value(user: &UserRecord, sort: &SortSpec) -> SortValue {
    match sort.field {
        SortField::UserName => SortValue::Text(Some(super::normalize(&user.user_name))),
        SortField::DisplayName => {
            SortValue::Text(user.display_name.as_ref().map(|value| value.to_lowercase()))
        }
        SortField::Id => SortValue::Uuid(user.id),
        SortField::Created => SortValue::Timestamp(user.created_at),
        SortField::LastModified => SortValue::Timestamp(user.updated_at),
    }
}

pub fn group_sort_value(group: &GroupRecord, sort: &SortSpec) -> SortValue {
    match sort.field {
        SortField::DisplayName => SortValue::Text(Some(super::normalize(&group.display_name))),
        SortField::Id => SortValue::Uuid(group.id),
        SortField::UserName | SortField::Created | SortField::LastModified => {
            SortValue::Uuid(group.id)
        }
    }
}

fn kind_code(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::User => "u",
        ResourceKind::Group => "g",
    }
}

fn encode_sort_value(value: &SortValue) -> AppResult<SortValueWire> {
    Ok(match value {
        SortValue::Text(None) => SortValueWire {
            t: "n".into(),
            v: None,
        },
        SortValue::Text(Some(text)) => SortValueWire {
            t: "t".into(),
            v: Some(text.clone()),
        },
        SortValue::Uuid(id) => SortValueWire {
            t: "u".into(),
            v: Some(id.to_string()),
        },
        SortValue::Timestamp(ts) => SortValueWire {
            t: "s".into(),
            v: Some(
                ts.format(&Rfc3339)
                    .map_err(|_| AppError::Internal(anyhow::anyhow!("cursor timestamp failed")))?,
            ),
        },
    })
}

fn decode_sort_value(wire: &SortValueWire, sort: &SortSpec) -> AppResult<SortValue> {
    match (sort.value_kind, wire.t.as_str()) {
        (SortValueKind::Text, "n") if sort.nullable && wire.v.is_none() => {
            Ok(SortValue::Text(None))
        }
        (SortValueKind::Text, "t") => {
            let text = wire.v.clone().ok_or_else(AppError::invalid_cursor)?;
            Ok(SortValue::Text(Some(text)))
        }
        (SortValueKind::Uuid, "u") => {
            let raw = wire.v.as_deref().ok_or_else(AppError::invalid_cursor)?;
            let id = Uuid::parse_str(raw).map_err(|_| AppError::invalid_cursor())?;
            Ok(SortValue::Uuid(id))
        }
        (SortValueKind::Timestamp, "s") => {
            let raw = wire.v.as_deref().ok_or_else(AppError::invalid_cursor)?;
            let ts =
                OffsetDateTime::parse(raw, &Rfc3339).map_err(|_| AppError::invalid_cursor())?;
            Ok(SortValue::Timestamp(ts))
        }
        _ => Err(AppError::invalid_cursor()),
    }
}

fn is_unreserved(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

fn cursor_key(pepper: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"scim-server cursor v1");
    hasher.update([0xff]);
    hasher.update(pepper.as_bytes());
    hasher.finalize().into()
}

fn seal(pepper: &str, plaintext: &[u8]) -> AppResult<String> {
    let cipher = Aes256Gcm::new_from_slice(&cursor_key(pepper))
        .map_err(|_| AppError::Internal(anyhow::anyhow!("invalid cursor key")))?;
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| AppError::Internal(anyhow::anyhow!("cursor seal failed")))?;
    let mut packed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    packed.extend_from_slice(&nonce);
    packed.extend_from_slice(&ciphertext);
    Ok(URL_SAFE_NO_PAD.encode(packed))
}

fn open(pepper: &str, raw: &str) -> AppResult<Vec<u8>> {
    let packed = URL_SAFE_NO_PAD
        .decode(raw.as_bytes())
        .map_err(|_| AppError::invalid_cursor())?;
    if packed.len() <= NONCE_LEN {
        return Err(AppError::invalid_cursor());
    }
    let (nonce, ciphertext) = packed.split_at(NONCE_LEN);
    let cipher = Aes256Gcm::new_from_slice(&cursor_key(pepper))
        .map_err(|_| AppError::Internal(anyhow::anyhow!("invalid cursor key")))?;
    cipher
        .decrypt(nonce.into(), ciphertext)
        .map_err(|_| AppError::invalid_cursor())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scim::filter::sort_sql;

    fn spec() -> SortSpec {
        sort_sql(ResourceKind::User, None, None).unwrap()
    }

    fn ctx<'a>(query: &'a str, timeout_secs: i64, now: OffsetDateTime) -> CursorContext<'a> {
        CursorContext {
            pepper: "replace-with-a-long-random-pepper-32b",
            kind: ResourceKind::User,
            query,
            count: 2,
            timeout_secs,
            now,
        }
    }

    fn sample_cursor(query: &str, timeout_secs: i64, now: OffsetDateTime) -> String {
        encode_cursor(
            &ctx(query, timeout_secs, now),
            CursorDirection::Next,
            &SortValue::Text(Some("ada@example.test".into())),
            Uuid::nil(),
        )
        .unwrap()
    }

    #[test]
    fn cursor_round_trip() {
        let now = OffsetDateTime::now_utc();
        let query = query_fingerprint(ResourceKind::User, None, None, None);
        let encoded = sample_cursor(&query, 3600, now);
        assert!(encoded
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')));
        let decoded = decode_cursor(&ctx(&query, 3600, now), &encoded, &spec()).unwrap();
        assert_eq!(decoded.direction, CursorDirection::Next);
        assert_eq!(decoded.id, Uuid::nil());
        assert_eq!(
            decoded.sort_value,
            SortValue::Text(Some("ada@example.test".into()))
        );
    }

    #[test]
    fn tampered_cursor_is_rejected() {
        let now = OffsetDateTime::now_utc();
        let query = query_fingerprint(ResourceKind::User, None, None, None);
        let mut encoded = sample_cursor(&query, 3600, now);
        encoded.replace_range(0..1, if encoded.starts_with('A') { "B" } else { "A" });
        let err = decode_cursor(&ctx(&query, 3600, now), &encoded, &spec()).unwrap_err();
        match err {
            AppError::Scim {
                scim_type: Some(crate::error::ScimType::InvalidCursor),
                ..
            } => {}
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn expired_cursor_is_rejected() {
        let now = OffsetDateTime::now_utc();
        let query = query_fingerprint(ResourceKind::User, None, None, None);
        let encoded = sample_cursor(&query, 1, now);
        let err = decode_cursor(
            &ctx(&query, 1, now + time::Duration::seconds(2)),
            &encoded,
            &spec(),
        )
        .unwrap_err();
        match err {
            AppError::Scim {
                scim_type: Some(crate::error::ScimType::ExpiredCursor),
                ..
            } => {}
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn cursor_rejects_query_mismatch() {
        let now = OffsetDateTime::now_utc();
        let query = query_fingerprint(ResourceKind::User, None, None, None);
        let encoded = sample_cursor(&query, 3600, now);
        let other = query_fingerprint(
            ResourceKind::User,
            Some("userName eq \"bea@example.test\""),
            None,
            None,
        );
        assert!(decode_cursor(&ctx(&other, 3600, now), &encoded, &spec()).is_err());
    }
}
