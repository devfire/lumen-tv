//! Google Photos library RPCs (`library_state`, `library_page_init`,
//! `library_page`) over the generic wire codec with committed request templates.

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::error::{AppError, AppResult};

use super::super::auth::AccountAuth;
use super::super::parse::{LibraryPage, parse_library_page};
use super::super::wire::patch_token;
use super::body::{ReadCappedError, read_capped};
use super::retry::{
    BackoffOutcome, BearerError, BearerRefreshState, CancellableTimeout, is_retryable_status,
    remaining_until, retry_after_header, run_cancellable_timeout, sleep_within_deadline,
};
use super::{GoogleApi, PHOTOS_USER_AGENT};

const MAX_LIBRARY_BODY: usize = 32 * 1024 * 1024;

const STATE_TEMPLATE: &[u8] = include_bytes!("../../../../tests/fixtures/get_library_state.bin");
const PAGE_INIT_TEMPLATE: &[u8] =
    include_bytes!("../../../../tests/fixtures/get_library_page_init.bin");
const PAGE_TEMPLATE: &[u8] = include_bytes!("../../../../tests/fixtures/get_library_page.bin");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenPresence {
    Absent,
    Present,
}

impl TokenPresence {
    fn from_non_empty(present: bool) -> Self {
        if present { Self::Present } else { Self::Absent }
    }
}

impl GoogleApi {
    /// First call of a sync run (init or delta): carries the sync token
    /// (empty when uninitialized).
    pub async fn library_state(
        &self,
        auth: &AccountAuth,
        sync_token: &str,
        cancel: &CancellationToken,
    ) -> AppResult<LibraryPage> {
        let body = patch_token(STATE_TEMPLATE, 6, sync_token)?;
        self.post_library(
            auth,
            body,
            TokenPresence::from_non_empty(!sync_token.is_empty()),
            cancel,
        )
        .await
    }

    /// Init paging: resume token only.
    pub async fn library_page_init(
        &self,
        auth: &AccountAuth,
        resume_token: &str,
        cancel: &CancellationToken,
    ) -> AppResult<LibraryPage> {
        let body = patch_token(PAGE_INIT_TEMPLATE, 4, resume_token)?;
        self.post_library(
            auth,
            body,
            TokenPresence::from_non_empty(!resume_token.is_empty()),
            cancel,
        )
        .await
    }

    /// Delta paging within one cycle: resume + the cycle's sync token.
    pub async fn library_page(
        &self,
        auth: &AccountAuth,
        resume_token: &str,
        sync_token: &str,
        cancel: &CancellationToken,
    ) -> AppResult<LibraryPage> {
        let body = patch_token(PAGE_TEMPLATE, 4, resume_token)?;
        let body = patch_token(&body, 6, sync_token)?;
        let token_presence =
            TokenPresence::from_non_empty(!resume_token.is_empty() || !sync_token.is_empty());
        self.post_library(auth, body, token_presence, cancel).await
    }

    async fn post_library(
        &self,
        auth: &AccountAuth,
        body: Vec<u8>,
        token_presence: TokenPresence,
        cancel: &CancellationToken,
    ) -> AppResult<LibraryPage> {
        let policy = self.library_retry_policy;
        let max_attempts = policy.max_attempts.max(1);
        let deadline = Instant::now() + policy.overall_deadline;
        let mut bearer_state = BearerRefreshState::new();
        let mut attempt = 0usize;

        loop {
            if cancel.is_cancelled() {
                return Err(AppError::Cancelled);
            }
            let remaining = remaining_until(deadline).ok_or_else(|| {
                AppError::Upstream("library RPC exceeded overall deadline".to_string())
            })?;
            let auth_timeout = remaining.min(policy.per_attempt_timeout);

            let bearer = match bearer_state.acquire(auth, auth_timeout, cancel).await {
                Ok(bearer) => bearer,
                Err(BearerError::Auth(err)) => return Err(AppError::from(err)),
                Err(BearerError::TimedOut(op)) => {
                    return Err(AppError::Upstream(op.timeout_message().to_string()));
                }
                Err(BearerError::Cancelled) => return Err(AppError::Cancelled),
            };

            let remaining = remaining_until(deadline).ok_or_else(|| {
                AppError::Upstream("library RPC exceeded overall deadline".to_string())
            })?;
            let attempt_timeout = remaining.min(policy.per_attempt_timeout);

            let send_res = run_cancellable_timeout(
                attempt_timeout,
                cancel,
                self.client
                    .post(&self.endpoints.library)
                    .timeout(remaining)
                    .header("accept-encoding", "gzip")
                    .header("Accept-Language", "en_US")
                    .header("content-type", "application/x-protobuf")
                    .header("User-Agent", PHOTOS_USER_AGENT)
                    .header("Authorization", format!("Bearer {}", bearer.expose()))
                    .header("x-goog-ext-173412678-bin", "CgcIAhClARgC")
                    .header("x-goog-ext-174067345-bin", "CgIIAg==")
                    .body(body.clone())
                    .send(),
            )
            .await;

            let resp = match send_res {
                CancellableTimeout::Cancelled => return Err(AppError::Cancelled),
                CancellableTimeout::Ready(Ok(resp)) => resp,
                CancellableTimeout::Ready(Err(e)) => {
                    if attempt + 1 < max_attempts {
                        let delay = policy.backoff_delay(attempt);
                        match sleep_within_deadline(delay, deadline, cancel).await {
                            BackoffOutcome::Slept => {
                                attempt += 1;
                                continue;
                            }
                            BackoffOutcome::Cancelled => return Err(AppError::Cancelled),
                            BackoffOutcome::DeadlineExceeded => {
                                return Err(AppError::Upstream(format!(
                                    "library request failed before deadline: {e}"
                                )));
                            }
                        }
                    }
                    return Err(AppError::Upstream(format!("library request failed: {e}")));
                }
                CancellableTimeout::TimedOut => {
                    if attempt + 1 < max_attempts {
                        let delay = policy.backoff_delay(attempt);
                        match sleep_within_deadline(delay, deadline, cancel).await {
                            BackoffOutcome::Slept => {
                                attempt += 1;
                                continue;
                            }
                            BackoffOutcome::Cancelled => return Err(AppError::Cancelled),
                            BackoffOutcome::DeadlineExceeded => {
                                return Err(AppError::Upstream(
                                    "library request exceeded overall deadline".to_string(),
                                ));
                            }
                        }
                    }
                    return Err(AppError::Upstream("library request timed out".to_string()));
                }
            };

            let status = resp.status();
            if status.as_u16() == 401 && bearer_state.on_unauthorized(bearer) {
                continue;
            }
            if is_retryable_status(status) && attempt + 1 < max_attempts {
                let delay =
                    retry_after_header(&resp).unwrap_or_else(|| policy.backoff_delay(attempt));
                match sleep_within_deadline(delay, deadline, cancel).await {
                    BackoffOutcome::Slept => {
                        attempt += 1;
                        continue;
                    }
                    BackoffOutcome::Cancelled => return Err(AppError::Cancelled),
                    BackoffOutcome::DeadlineExceeded => {
                        return Err(AppError::Upstream(format!(
                            "library RPC returned HTTP {status} (Retry-After exceeds deadline)"
                        )));
                    }
                }
            }

            if !status.is_success() {
                if status.as_u16() == 401 && bearer_state.has_refreshed() {
                    return Err(AppError::Upstream(
                        "library RPC still unauthorized after bearer refresh".to_string(),
                    ));
                }
                let detail = match read_capped(
                    resp,
                    MAX_LIBRARY_BODY,
                    deadline,
                    policy.per_attempt_timeout,
                    cancel,
                )
                .await
                {
                    Ok(bytes) => format!("{} bytes", bytes.len()),
                    Err(ReadCappedError::TooLarge) => {
                        return Err(AppError::Upstream(format!(
                            "response exceeded the {MAX_LIBRARY_BODY}-byte cap"
                        )));
                    }
                    Err(ReadCappedError::Cancelled) => return Err(AppError::Cancelled),
                    Err(ReadCappedError::Timeout | ReadCappedError::Transport(_)) => {
                        "unreadable body".to_string()
                    }
                };
                let msg = format!(
                    "library RPC returned HTTP {status} ({detail}); token may be stale/revoked or RPC shape changed"
                );
                if token_presence == TokenPresence::Present
                    && matches!(status.as_u16(), 400 | 410 | 412)
                {
                    return Err(AppError::SyncTokenRejected(msg));
                }
                return Err(AppError::Upstream(msg));
            }

            let bytes = match read_capped(
                resp,
                MAX_LIBRARY_BODY,
                deadline,
                policy.per_attempt_timeout,
                cancel,
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(ReadCappedError::TooLarge) => {
                    return Err(AppError::Upstream(format!(
                        "response exceeded the {MAX_LIBRARY_BODY}-byte cap"
                    )));
                }
                Err(ReadCappedError::Cancelled) => return Err(AppError::Cancelled),
                Err(ReadCappedError::Timeout) => {
                    if attempt + 1 < max_attempts {
                        let delay = policy.backoff_delay(attempt);
                        match sleep_within_deadline(delay, deadline, cancel).await {
                            BackoffOutcome::Slept => {
                                attempt += 1;
                                continue;
                            }
                            BackoffOutcome::Cancelled => return Err(AppError::Cancelled),
                            BackoffOutcome::DeadlineExceeded => {
                                return Err(AppError::Upstream(
                                    "library response body exceeded overall deadline".to_string(),
                                ));
                            }
                        }
                    }
                    return Err(AppError::Upstream(
                        "library response body timed out".to_string(),
                    ));
                }
                Err(ReadCappedError::Transport(e)) => {
                    if attempt + 1 < max_attempts {
                        let delay = policy.backoff_delay(attempt);
                        match sleep_within_deadline(delay, deadline, cancel).await {
                            BackoffOutcome::Slept => {
                                attempt += 1;
                                continue;
                            }
                            BackoffOutcome::Cancelled => return Err(AppError::Cancelled),
                            BackoffOutcome::DeadlineExceeded => {
                                return Err(AppError::Upstream(format!(
                                    "library response read failed before deadline: {e}"
                                )));
                            }
                        }
                    }
                    return Err(AppError::Upstream(format!(
                        "library response read failed: {e}"
                    )));
                }
            };
            return parse_library_page(&bytes).map_err(AppError::from);
        }
    }
}
