//! Bounded HTTP response body reading and untrusted error-body sanitization.

use std::time::Duration;

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::AppError;
use crate::providers::OriginError;

use super::retry::{CancellableTimeout, remaining_until, run_cancellable_timeout};

/// Cap on bytes read from a failed response body for diagnostics.
pub(super) const MAX_ERROR_BODY: usize = 16 * 1024;
/// Maximum characters of an untrusted error body kept in an error message.
pub(super) const ERROR_EXCERPT_CHARS: usize = 200;

pub(super) enum ReadCappedError {
    TooLarge,
    Timeout,
    Cancelled,
    Transport(reqwest::Error),
}

/// Read a response body with a hard cap and per-chunk/overall deadline
/// (counted as chunks arrive, never trusting Content-Length).
pub(super) async fn read_capped(
    mut resp: reqwest::Response,
    max: usize,
    deadline: Instant,
    per_attempt_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Vec<u8>, ReadCappedError> {
    let mut body: Vec<u8> = Vec::new();
    loop {
        if cancel.is_cancelled() {
            return Err(ReadCappedError::Cancelled);
        }
        let Some(remaining) = remaining_until(deadline) else {
            return Err(ReadCappedError::Timeout);
        };
        let chunk_timeout = remaining.min(per_attempt_timeout);
        let chunk = match run_cancellable_timeout(chunk_timeout, cancel, resp.chunk()).await {
            CancellableTimeout::Ready(res) => res.map_err(ReadCappedError::Transport)?,
            CancellableTimeout::TimedOut => return Err(ReadCappedError::Timeout),
            CancellableTimeout::Cancelled => return Err(ReadCappedError::Cancelled),
        };
        let Some(chunk) = chunk else { break };
        if body.len().saturating_add(chunk.len()) > max {
            return Err(ReadCappedError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Returned by [`error_body_detail`] when the request is cancelled while
/// reading a diagnostic error body.
pub(super) struct Cancelled;

impl From<Cancelled> for OriginError {
    fn from(_: Cancelled) -> Self {
        Self::Cancelled
    }
}

impl From<Cancelled> for AppError {
    fn from(_: Cancelled) -> Self {
        Self::Cancelled
    }
}

/// Read a failed response body for the error message, never letting a slow or
/// oversized error body delay the failure past the request deadline.
pub(super) async fn error_body_detail(
    resp: reqwest::Response,
    deadline: Instant,
    per_attempt_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<String, Cancelled> {
    Ok(
        match read_capped(resp, MAX_ERROR_BODY, deadline, per_attempt_timeout, cancel).await {
            Ok(bytes) => body_excerpt(&bytes),
            Err(ReadCappedError::TooLarge) => {
                format!("body exceeds the {MAX_ERROR_BODY}-byte diagnostic cap")
            }
            Err(ReadCappedError::Cancelled) => return Err(Cancelled),
            Err(ReadCappedError::Timeout | ReadCappedError::Transport(_)) => {
                "unreadable body".to_string()
            }
        },
    )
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
