use std::time::{Duration, SystemTime};

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::super::body::{ERROR_EXCERPT_CHARS, body_excerpt};
use super::super::retry::{BackoffOutcome, RetryPolicy, parse_retry_after, sleep_within_deadline};

#[test]
fn parse_retry_after_handles_seconds_and_http_date() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    assert_eq!(parse_retry_after("42", now), Some(Duration::from_secs(42)));
    let future_date = httpdate::fmt_http_date(now + Duration::from_secs(15));
    assert_eq!(
        parse_retry_after(&future_date, now),
        Some(Duration::from_secs(15))
    );
    assert_eq!(parse_retry_after("nonsense", now), None);
}

#[test]
fn body_excerpt_handles_empty_and_invalid_utf8() {
    assert_eq!(body_excerpt(b""), "empty body");
    assert_eq!(body_excerpt(b" \n\t"), "empty body");
    assert_eq!(body_excerpt(b"\xff\xfe err "), "\u{FFFD}\u{FFFD} err");
    assert_eq!(
        body_excerpt(&[b'a'; ERROR_EXCERPT_CHARS]),
        "a".repeat(ERROR_EXCERPT_CHARS)
    );
}

#[tokio::test(start_paused = true)]
async fn backoff_and_deadline_sleep_are_bounded() {
    let policy = RetryPolicy {
        max_attempts: 4,
        base_delay: Duration::from_millis(200),
        max_delay: Duration::from_secs(1),
        per_attempt_timeout: Duration::from_secs(2),
        overall_deadline: Duration::from_secs(5),
        use_jitter: false,
    };
    assert_eq!(policy.backoff_delay(0), Duration::from_millis(200));
    assert_eq!(policy.backoff_delay(1), Duration::from_millis(400));
    assert_eq!(policy.backoff_delay(2), Duration::from_millis(800));
    assert_eq!(policy.backoff_delay(3), Duration::from_secs(1)); // capped

    let start = Instant::now();
    let deadline = start + Duration::from_secs(2);
    let cancel = CancellationToken::new();
    assert_eq!(
        sleep_within_deadline(Duration::from_secs(1), deadline, &cancel).await,
        BackoffOutcome::Slept
    );
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    // A delay past the remaining 1s must fail immediately without sleeping.
    assert_eq!(
        sleep_within_deadline(Duration::from_secs(5), deadline, &cancel).await,
        BackoffOutcome::DeadlineExceeded
    );
    assert_eq!(start.elapsed(), Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn sleep_within_deadline_wakes_immediately_on_cancel() {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(60);
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        cancel_bg.cancel();
    });
    let outcome = sleep_within_deadline(Duration::from_secs(30), deadline, &cancel).await;
    assert_eq!(outcome, BackoffOutcome::Cancelled);
    assert_eq!(start.elapsed(), Duration::from_millis(10));
}
