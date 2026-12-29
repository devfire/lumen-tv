//! Errors of the admin web UI, rendered as plain-text responses.

use std::borrow::Cow;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use super::response::plain_error;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug)]
pub(super) enum WebError {
    BadRequest(Cow<'static, str>),
    Unauthorized,
    CsrfMismatch,
    CrossOrigin,
    NotFound(&'static str),
    UnsupportedMediaType,
    /// Unexpected failure. The cause is logged, never sent to the client.
    Internal {
        context: Cow<'static, str>,
        source: BoxError,
    },
}

impl WebError {
    pub(super) fn bad_request(msg: impl Into<Cow<'static, str>>) -> Self {
        Self::BadRequest(msg.into())
    }

    pub(super) fn internal(
        context: impl Into<Cow<'static, str>>,
        source: impl Into<BoxError>,
    ) -> Self {
        Self::Internal {
            context: context.into(),
            source: source.into(),
        }
    }
}

/// `?` support for calls whose every failure is unexpected.
pub(super) trait InternalContext<T> {
    fn internal(self, context: &'static str) -> Result<T, WebError>;
}

impl<T, E: Into<BoxError>> InternalContext<T> for Result<T, E> {
    fn internal(self, context: &'static str) -> Result<T, WebError> {
        self.map_err(|source| WebError::internal(context, source))
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        match self {
            Self::BadRequest(msg) => plain_error(StatusCode::BAD_REQUEST, msg),
            Self::Unauthorized => plain_error(
                StatusCode::UNAUTHORIZED,
                "Admin session required; please sign in.",
            ),
            Self::CsrfMismatch => plain_error(
                StatusCode::FORBIDDEN,
                "Invalid or missing CSRF token. Reload the page and try again.",
            ),
            Self::CrossOrigin => {
                plain_error(StatusCode::FORBIDDEN, "Cross-origin request rejected.")
            }
            Self::NotFound(msg) => plain_error(StatusCode::NOT_FOUND, msg),
            Self::UnsupportedMediaType => plain_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Content-Type must be application/x-www-form-urlencoded.",
            ),
            Self::Internal { context, source } => {
                tracing::error!(error = %source, "{context}");
                plain_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        }
    }
}

/// Lets extractors, whose rejection is a [`Response`], use `?`.
impl From<WebError> for Response {
    fn from(err: WebError) -> Self {
        err.into_response()
    }
}
