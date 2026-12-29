use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use crate::providers::OriginError;
use crate::providers::error::SyncError;

use super::super::library_retry_policy;
use super::{minimal_library_page_bytes, mount_bearer, setup_api};
use crate::providers::http::{Jitter, RetryPolicy};

#[tokio::test]
async fn post_library_cancels_during_retry_after_sleep() {
    struct NotifyAndRespond {
        notified: Arc<Notify>,
    }
    impl Respond for NotifyAndRespond {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            self.notified.notify_one();
            ResponseTemplate::new(503).insert_header("retry-after", "30")
        }
    }

    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;
    let seen = Arc::new(Notify::new());
    Mock::given(method("POST"))
        .and(path("/library"))
        .respond_with(NotifyAndRespond {
            notified: Arc::clone(&seen),
        })
        .expect(1)
        .mount(&server)
        .await;

    let policy = RetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_secs(30),
        max_delay: Duration::from_secs(30),
        per_attempt_timeout: Duration::from_secs(18),
        overall_deadline: Duration::from_secs(60),
        jitter: Jitter::Disabled,
    };
    let (api, auth) = setup_api(&server, policy).await;
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let seen_wait = Arc::clone(&seen);
    tokio::spawn(async move {
        seen_wait.notified().await;
        // Yield briefly so post_library enters sleep_within_deadline.
        tokio::task::yield_now().await;
        cancel_bg.cancel();
    });

    let started = std::time::Instant::now();
    let err = api
        .library_state(&auth, "", &cancel)
        .await
        .expect_err("must return Cancelled during Retry-After sleep");
    assert!(matches!(err, SyncError::Cancelled), "unexpected: {err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "cancellation took too long: {:?}",
        started.elapsed()
    );
    server.verify().await;
}

#[tokio::test]
async fn post_library_cancels_in_flight_slow_request() {
    struct SlowRespond {
        notified: Arc<Notify>,
    }
    impl Respond for SlowRespond {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            self.notified.notify_one();
            ResponseTemplate::new(200)
                .set_body_bytes(minimal_library_page_bytes("late"))
                .set_delay(Duration::from_secs(30))
        }
    }

    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;
    let seen = Arc::new(Notify::new());
    Mock::given(method("POST"))
        .and(path("/library"))
        .respond_with(SlowRespond {
            notified: Arc::clone(&seen),
        })
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, library_retry_policy()).await;
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let seen_wait = Arc::clone(&seen);
    tokio::spawn(async move {
        seen_wait.notified().await;
        cancel_bg.cancel();
    });

    let started = std::time::Instant::now();
    let err = api
        .library_state(&auth, "", &cancel)
        .await
        .expect_err("must cancel slow in-flight library RPC");
    assert!(matches!(err, SyncError::Cancelled), "unexpected: {err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "cancellation took too long: {:?}",
        started.elapsed()
    );
    server.verify().await;
}

#[tokio::test]
async fn fetch_thumbnail_to_cancels_during_retry_after_sleep() {
    struct NotifyRetryAfter {
        notified: Arc<Notify>,
    }
    impl Respond for NotifyRetryAfter {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            self.notified.notify_one();
            ResponseTemplate::new(429).insert_header("retry-after", "30")
        }
    }

    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;
    let seen = Arc::new(Notify::new());
    Mock::given(method("GET"))
        .respond_with(NotifyRetryAfter {
            notified: Arc::clone(&seen),
        })
        .expect(1)
        .mount(&server)
        .await;

    let policy = RetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_secs(30),
        max_delay: Duration::from_secs(30),
        per_attempt_timeout: Duration::from_secs(18),
        overall_deadline: Duration::from_secs(60),
        jitter: Jitter::Disabled,
    };
    let (api, auth) = setup_api(&server, policy).await;
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let seen_wait = Arc::clone(&seen);
    tokio::spawn(async move {
        seen_wait.notified().await;
        tokio::task::yield_now().await;
        cancel_bg.cancel();
    });

    let started = std::time::Instant::now();
    let mut out = Vec::new();
    let err = api
        .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
        .await
        .expect_err("must cancel during Retry-After sleep");
    assert_eq!(err, OriginError::Cancelled);
    assert!(out.is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "cancellation took too long: {:?}",
        started.elapsed()
    );
    server.verify().await;
}

#[tokio::test]
async fn fetch_thumbnail_to_cancels_in_flight_slow_request() {
    struct SlowImage {
        notified: Arc<Notify>,
    }
    impl Respond for SlowImage {
        fn respond(&self, _req: &Request) -> ResponseTemplate {
            self.notified.notify_one();
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/jpeg")
                .set_body_bytes(b"late-img".to_vec())
                .set_delay(Duration::from_secs(30))
        }
    }

    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;
    let seen = Arc::new(Notify::new());
    Mock::given(method("GET"))
        .respond_with(SlowImage {
            notified: Arc::clone(&seen),
        })
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, RetryPolicy::default()).await;
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let seen_wait = Arc::clone(&seen);
    tokio::spawn(async move {
        seen_wait.notified().await;
        cancel_bg.cancel();
    });

    let started = std::time::Instant::now();
    let mut out = Vec::new();
    let err = api
        .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
        .await
        .expect_err("must cancel slow in-flight thumbnail request");
    assert_eq!(err, OriginError::Cancelled);
    assert!(out.is_empty());
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "cancellation took too long: {:?}",
        started.elapsed()
    );
    server.verify().await;
}
