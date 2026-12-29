//! Bounded diagnostics from failed responses and untrusted error-body
//! sanitization.

use crate::providers::http::{Call, HttpError, ReadError};

/// Cap on bytes read from a failed response body for diagnostics.
pub(super) const MAX_ERROR_BODY: usize = 16 * 1024;
/// Maximum characters of an untrusted error body kept in an error message.
pub(super) const ERROR_EXCERPT_CHARS: usize = 200;

/// Read a failed response body for the error message, never letting a slow or
/// oversized error body delay the failure past the request deadline.
pub(super) async fn error_body_detail(
    call: &Call<'_>,
    resp: reqwest::Response,
) -> Result<String, HttpError> {
    Ok(match call.read_capped(resp, MAX_ERROR_BODY).await {
        Ok(bytes) => body_excerpt(&bytes),
        Err(ReadError::TooLarge) => {
            format!("body exceeds the {MAX_ERROR_BODY}-byte diagnostic cap")
        }
        Err(ReadError::Cancelled) => return Err(HttpError::Cancelled),
        Err(ReadError::TimedOut | ReadError::Transport(_)) => "unreadable body".to_string(),
    })
}

/// Render an untrusted error body as one bounded, single-line excerpt.
pub(super) fn body_excerpt(bytes: &[u8]) -> String {
    let mut chars: Vec<char> = String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if c.is_control() || c.is_whitespace() {
                ' '
            } else {
                c
            }
        })
        .collect();
    chars.dedup_by(|current, previous| *previous == ' ' && *current == ' ');
    if chars.len() > ERROR_EXCERPT_CHARS {
        chars.truncate(ERROR_EXCERPT_CHARS);
        chars.push('…');
    }
    let excerpt: String = chars.into_iter().collect();
    let excerpt = excerpt.trim();
    if excerpt.is_empty() {
        "empty body".to_string()
    } else {
        excerpt.to_string()
    }
}
