use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::json;

pub const SCIM_CONTENT_TYPE: &str = "application/scim+json";
pub const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScimType {
    InvalidFilter,
    TooMany,
    Uniqueness,
    Mutability,
    InvalidSyntax,
    InvalidPath,
    NoTarget,
    InvalidValue,
    InvalidVers,
    Sensitive,
    InvalidCursor,
    ExpiredCursor,
    InvalidCount,
}

impl ScimType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidFilter => "invalidFilter",
            Self::TooMany => "tooMany",
            Self::Uniqueness => "uniqueness",
            Self::Mutability => "mutability",
            Self::InvalidSyntax => "invalidSyntax",
            Self::InvalidPath => "invalidPath",
            Self::NoTarget => "noTarget",
            Self::InvalidValue => "invalidValue",
            Self::InvalidVers => "invalidVers",
            Self::Sensitive => "sensitive",
            Self::InvalidCursor => "invalidCursor",
            Self::ExpiredCursor => "expiredCursor",
            Self::InvalidCount => "invalidCount",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{detail}")]
    Scim {
        status: StatusCode,
        scim_type: Option<ScimType>,
        detail: String,
    },
    #[error("unauthorized")]
    Unauthorized,
    #[error("not found")]
    NotFound { detail: String },
    #[error("precondition failed")]
    PreconditionFailed,
    #[error("not modified")]
    NotModified { etag: String },
    #[error("payload too large")]
    PayloadTooLarge,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Internal(#[from] anyhow::Error),
}

impl AppError {
    pub fn scim(
        status: StatusCode,
        scim_type: Option<ScimType>,
        detail: impl Into<String>,
    ) -> Self {
        Self::Scim {
            status,
            scim_type,
            detail: detail.into(),
        }
    }

    pub fn bad_request(scim_type: ScimType, detail: impl Into<String>) -> Self {
        Self::scim(StatusCode::BAD_REQUEST, Some(scim_type), detail)
    }

    pub fn conflict_unique(detail: impl Into<String>) -> Self {
        Self::scim(StatusCode::CONFLICT, Some(ScimType::Uniqueness), detail)
    }

    pub fn not_found(detail: impl Into<String>) -> Self {
        Self::NotFound {
            detail: detail.into(),
        }
    }

    pub fn invalid_syntax(detail: impl Into<String>) -> Self {
        Self::bad_request(ScimType::InvalidSyntax, detail)
    }

    pub fn invalid_value(detail: impl Into<String>) -> Self {
        Self::bad_request(ScimType::InvalidValue, detail)
    }

    /// Another write got in first, and running this one again may succeed.
    pub fn is_write_conflict(&self) -> bool {
        match self {
            Self::PreconditionFailed => true,
            Self::Database(err) => err
                .as_database_error()
                .and_then(|err| err.code())
                .is_some_and(|code| matches!(code.as_ref(), "40001" | "40P01")),
            _ => false,
        }
    }

    pub fn invalid_cursor() -> Self {
        Self::bad_request(ScimType::InvalidCursor, "Cursor value is invalid")
    }

    pub fn expired_cursor() -> Self {
        Self::bad_request(ScimType::ExpiredCursor, "Cursor has expired")
    }

    pub fn invalid_count(detail: impl Into<String>) -> Self {
        Self::bad_request(ScimType::InvalidCount, detail)
    }
}

#[derive(Serialize)]
struct ErrorBody {
    schemas: [&'static str; 1],
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(rename = "scimType")]
    scim_type: Option<&'static str>,
    detail: String,
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        match self {
            Self::NotModified { etag } => {
                let mut response = StatusCode::NOT_MODIFIED.into_response();
                if let Ok(value) = HeaderValue::from_str(&etag) {
                    response.headers_mut().insert(header::ETAG, value);
                }
                response
            }
            other => {
                let (status, scim_type, detail) = match other {
                    Self::Scim {
                        status,
                        scim_type,
                        detail,
                    } => (status, scim_type, detail),
                    Self::Unauthorized => (
                        StatusCode::UNAUTHORIZED,
                        None,
                        "Authentication required".to_string(),
                    ),
                    Self::NotFound { detail } => (StatusCode::NOT_FOUND, None, detail),
                    Self::PreconditionFailed => (
                        StatusCode::PRECONDITION_FAILED,
                        None,
                        "Resource version does not match".to_string(),
                    ),
                    Self::PayloadTooLarge => (
                        StatusCode::PAYLOAD_TOO_LARGE,
                        None,
                        "Payload too large".to_string(),
                    ),
                    Self::Database(err) => {
                        tracing::error!(error = %err, "database error");
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            None,
                            "Internal server error".to_string(),
                        )
                    }
                    Self::Internal(err) => {
                        tracing::error!(error = %err, "internal error");
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            None,
                            "Internal server error".to_string(),
                        )
                    }
                    Self::NotModified { .. } => unreachable!(),
                };

                if status == StatusCode::UNAUTHORIZED {
                    let body = json!({
                        "schemas": [ERROR_SCHEMA],
                        "status": "401",
                        "detail": detail,
                    });
                    let mut response = (status, axum::Json(body)).into_response();
                    set_scim_headers(response.headers_mut());
                    response.headers_mut().insert(
                        header::WWW_AUTHENTICATE,
                        HeaderValue::from_static("Bearer realm=\"scim\""),
                    );
                    return response;
                }

                let body = ErrorBody {
                    schemas: [ERROR_SCHEMA],
                    status: status.as_u16().to_string(),
                    scim_type: scim_type.map(ScimType::as_str),
                    detail,
                };
                let mut response = (status, axum::Json(body)).into_response();
                set_scim_headers(response.headers_mut());
                response
            }
        }
    }
}

pub fn set_scim_headers(headers: &mut axum::http::HeaderMap) {
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/scim+json"),
    );
}

pub type AppResult<T> = Result<T, AppError>;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::response::IntoResponse;

    #[tokio::test]
    async fn error_status_is_a_string() {
        let response = AppError::conflict_unique("userName already exists").into_response();
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let bytes = to_bytes(response.into_body(), 1024 * 16).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["status"], "409");
        assert_eq!(value["scimType"], "uniqueness");
        assert_eq!(value["schemas"][0], ERROR_SCHEMA);
    }
}
