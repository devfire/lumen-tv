//! Amazon's half of the shared retry layer ([`crate::providers::http`]): which
//! statuses condemn the cookies, and the wording of HTTP failures.

use std::time::Duration;

use reqwest::{RequestBuilder, StatusCode};

use crate::providers::http::{Exchange, HttpError, Verdict};

/// Whether a status condemns the account credential depends on the endpoint.
/// A per-item image `403`/redirect may be one forbidden node, while `401`
/// anywhere, or a sign-in redirect from an account-level endpoint, signals
/// expired cookies (#41).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AuthScope {
    Account,
    PerItem,
}

/// An [`Exchange`] for a cookie-authenticated request.
pub(super) struct CookieExchange<F> {
    scope: AuthScope,
    build: F,
}

impl<F> CookieExchange<F>
where
    F: Fn() -> RequestBuilder + Send,
{
    pub(super) fn new(scope: AuthScope, build: F) -> Self {
        Self { scope, build }
    }
}

impl<F> Exchange for CookieExchange<F>
where
    F: Fn() -> RequestBuilder + Send,
{
    async fn request(&mut self, _timeout: Duration) -> Result<RequestBuilder, HttpError> {
        Ok((self.build)())
    }

    fn classify(&mut self, status: StatusCode) -> Result<Verdict, HttpError> {
        let rejected = match self.scope {
            AuthScope::Account => status == StatusCode::UNAUTHORIZED || status.is_redirection(),
            AuthScope::PerItem => status == StatusCode::UNAUTHORIZED,
        };
        if rejected {
            Err(HttpError::NeedsRelink)
        } else {
            Ok(Verdict::Proceed)
        }
    }
}

pub(super) fn format_http_error(op: &str, status: StatusCode) -> String {
    if status == StatusCode::TOO_MANY_REQUESTS {
        format!("{op} rate-limited (HTTP 429) after retries; sync will resume from saved progress")
    } else {
        format!("{op} returned HTTP {}", status.as_u16())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio_util::sync::CancellationToken;

    use crate::crypto::SecretText;
    use crate::providers::amazon::api::AmazonApi;
    use crate::providers::amazon::auth::AmazonCookies;
    use crate::providers::http::{Jitter, RetryPolicy};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn search_recovers_from_http_429_and_formats_exhausted_429() {
        let server = MockServer::start().await;
        let cookies = AmazonCookies::parse(
            &SecretText::new("session-id=133-1-2; ubid-main=133-3-4; at-main=Atza|tok"),
            None,
        )
        .expect("cookies");
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(5),
            per_attempt_timeout: Duration::from_secs(5),
            overall_deadline: Duration::from_secs(15),
            jitter: Jitter::Disabled,
        };
        let api = AmazonApi::with_base_url(client, server.uri()).with_retry_policy(policy);
        let cancel = CancellationToken::new();

        // Two 429s followed by 200 OK -> recovers automatically.
        Mock::given(method("GET"))
            .and(path("/drive/v1/search"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
            .up_to_n_times(2)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/search"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"count":0,"data":[]}"#))
            .expect(1)
            .mount(&server)
            .await;

        let page = api
            .search_photos(&cookies, 0, 200, &cancel)
            .await
            .expect("recovered from 429");
        assert_eq!(page.raw_count, 0);

        // Persistent 429 exhausts retries with a clear resumable message.
        server.reset().await;
        Mock::given(method("GET"))
            .and(path("/drive/v1/search"))
            .respond_with(ResponseTemplate::new(429))
            .expect(3)
            .mount(&server)
            .await;

        let err = api
            .search_photos(&cookies, 0, 200, &cancel)
            .await
            .expect_err("persistent 429 should fail");
        assert!(
            err.to_string().contains("rate-limited (HTTP 429)"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn deadline_during_an_attempt_is_a_failure_not_a_cancellation() {
        let server = MockServer::start().await;
        let cookies = AmazonCookies::parse(
            &SecretText::new("session-id=133-1-2; ubid-main=133-3-4; at-main=Atza|tok"),
            None,
        )
        .expect("cookies");
        let api = AmazonApi::with_base_url(reqwest::Client::new(), server.uri()).with_retry_policy(
            RetryPolicy {
                overall_deadline: Duration::from_millis(50),
                ..RetryPolicy::default()
            },
        );
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(5)))
            .mount(&server)
            .await;

        let err = api
            .search_photos(&cookies, 0, 200, &CancellationToken::new())
            .await
            .expect_err("deadline must fail the search");
        assert!(
            matches!(err, crate::providers::error::SyncError::Upstream(_)),
            "{err}"
        );
    }
}
