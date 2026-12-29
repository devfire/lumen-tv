use super::*;

fn policy() -> RetryPolicy {
    RetryPolicy {
        max_attempts: 4,
        base_delay: Duration::from_millis(200),
        max_delay: Duration::from_secs(1),
        per_attempt_timeout: Duration::from_secs(2),
        overall_deadline: Duration::from_secs(5),
        jitter: Jitter::Disabled,
    }
}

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
fn equal_jitter_on_rate_limit_stays_in_half_to_full_window() {
    let policy = RetryPolicy {
        base_delay: Duration::from_secs(2),
        max_delay: Duration::from_secs(30),
        jitter: Jitter::EqualOnRateLimit,
        ..policy()
    };
    let limited = Some(StatusCode::TOO_MANY_REQUESTS);
    for _ in 0..32 {
        let d0 = policy.backoff_delay(0, limited);
        assert!(d0 >= Duration::from_secs(1) && d0 <= Duration::from_secs(2));
        let d4 = policy.backoff_delay(4, limited);
        assert!(d4 >= Duration::from_secs(15) && d4 <= Duration::from_secs(30));
    }
}

#[tokio::test(start_paused = true)]
async fn backoff_and_deadline_sleep_are_bounded() {
    let policy = policy();
    for (attempt, millis) in [(0, 200), (1, 400), (2, 800), (3, 1000)] {
        assert_eq!(
            policy.backoff_delay(attempt, None),
            Duration::from_millis(millis)
        );
    }

    let start = Instant::now();
    let cancel = CancellationToken::new();
    let mut call = Call::new("test", policy, start + Duration::from_secs(2), &cancel);
    assert_eq!(
        call.back_off(Duration::from_secs(1)).await,
        Ok(Backoff::Slept)
    );
    assert_eq!(start.elapsed(), Duration::from_secs(1));
    // A delay past the remaining 1s must fail immediately without sleeping.
    assert_eq!(
        call.back_off(Duration::from_secs(5)).await,
        Ok(Backoff::DeadlineExceeded)
    );
    assert_eq!(start.elapsed(), Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn back_off_wakes_immediately_on_cancel() {
    let start = Instant::now();
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        cancel_bg.cancel();
    });
    let mut call = Call::new("test", policy(), start + Duration::from_secs(60), &cancel);
    assert_eq!(
        call.back_off(Duration::from_secs(30)).await,
        Err(HttpError::Cancelled)
    );
    assert_eq!(start.elapsed(), Duration::from_millis(10));
}
