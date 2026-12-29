//! Single-refresh bearer authentication for Google Photos upstream calls.

use std::time::Duration;

use reqwest::{RequestBuilder, StatusCode};
use tokio_util::sync::CancellationToken;

use crate::crypto::SecretText;
use crate::providers::http::{
    Call, Exchange, HttpError, Interrupted, Sent, Verdict, run_cancellable,
};

use super::super::auth::{AccountAuth, AuthError};
use super::{GoogleApi, PHOTOS_USER_AGENT};

impl From<AuthError> for HttpError {
    fn from(err: AuthError) -> Self {
        if err.is_relink() {
            Self::NeedsRelink
        } else {
            Self::Upstream(err.to_string())
        }
    }
}

/// Enforces the single-refresh-per-request invariant on HTTP 401 so a request
/// can refresh a stale bearer at most once and never re-mints on later retries.
enum Refresh {
    Unused,
    Due(SecretText),
    Spent,
}

/// An [`Exchange`] that authenticates each request `build` produces.
pub(super) struct BearerExchange<'a, F> {
    auth: &'a AccountAuth,
    cancel: &'a CancellationToken,
    build: F,
    refresh: Refresh,
    /// The bearer the latest request carried.
    sent: Option<SecretText>,
}

impl<'a, F> BearerExchange<'a, F>
where
    F: Fn() -> RequestBuilder + Send,
{
    pub(super) fn new(auth: &'a AccountAuth, cancel: &'a CancellationToken, build: F) -> Self {
        Self {
            auth,
            cancel,
            build,
            refresh: Refresh::Unused,
            sent: None,
        }
    }

    pub(super) fn has_refreshed(&self) -> bool {
        matches!(self.refresh, Refresh::Spent)
    }

    /// Acquire a bearer token (minting or refreshing once) within `timeout`
    /// while honouring cancellation.
    async fn bearer(&mut self, timeout: Duration) -> Result<SecretText, HttpError> {
        let (acquired, timed_out) = match std::mem::replace(&mut self.refresh, Refresh::Spent) {
            Refresh::Due(failed) => (
                run_cancellable(timeout, self.cancel, self.auth.refresh(&failed)).await,
                "bearer refresh timed out",
            ),
            other @ (Refresh::Unused | Refresh::Spent) => {
                self.refresh = other;
                (
                    run_cancellable(timeout, self.cancel, self.auth.bearer()).await,
                    "bearer mint timed out",
                )
            }
        };
        match acquired {
            Ok(bearer) => Ok(bearer?),
            Err(Interrupted::TimedOut) => Err(HttpError::Upstream(timed_out.to_string())),
            Err(Interrupted::Cancelled) => Err(HttpError::Cancelled),
        }
    }
}

impl<F> Exchange for BearerExchange<'_, F>
where
    F: Fn() -> RequestBuilder + Send,
{
    async fn request(&mut self, timeout: Duration) -> Result<RequestBuilder, HttpError> {
        let bearer = self.bearer(timeout).await?;
        let request = (self.build)().header("authorization", format!("Bearer {}", bearer.expose()));
        self.sent = Some(bearer);
        Ok(request)
    }

    fn classify(&mut self, status: StatusCode) -> Result<Verdict, HttpError> {
        if status == StatusCode::UNAUTHORIZED
            && matches!(self.refresh, Refresh::Unused)
            && let Some(bearer) = self.sent.take()
        {
            self.refresh = Refresh::Due(bearer);
            return Ok(Verdict::Resend);
        }
        Ok(Verdict::Proceed)
    }
}

impl GoogleApi {
    /// Authenticated GET under `call`'s retry budget.
    pub(super) async fn send_authenticated_get(
        &self,
        call: &mut Call<'_>,
        auth: &AccountAuth,
        url: &str,
        cancel: &CancellationToken,
    ) -> Result<Sent, HttpError> {
        let mut exchange = BearerExchange::new(auth, cancel, || {
            self.client.get(url).header("user-agent", PHOTOS_USER_AGENT)
        });
        call.send(&mut exchange).await
    }
}
