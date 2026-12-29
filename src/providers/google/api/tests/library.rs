use std::time::Duration;

use tokio_util::sync::CancellationToken;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::providers::error::SyncError;

use super::super::body::MAX_ERROR_BODY;
use super::{FUTURE_EXPIRY, fast_policy, minimal_library_page_bytes, mount_bearer, setup_api};
use crate::providers::http::{Jitter, RetryPolicy};

#[tokio::test]
async fn post_library_retries_transient_503_and_401_without_reminting() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/bearer"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(format!("Auth=stale-tok\nExpiry={FUTURE_EXPIRY}\n")),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/bearer"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(format!("Auth=fresh-tok\nExpiry={FUTURE_EXPIRY}\n")),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/library"))
        .and(header("authorization", "Bearer stale-tok"))
        .respond_with(ResponseTemplate::new(401))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/library"))
        .and(header("authorization", "Bearer fresh-tok"))
        .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "0"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/library"))
        .and(header("authorization", "Bearer fresh-tok"))
        .respond_with(
            ResponseTemplate::new(200).set_body_bytes(minimal_library_page_bytes("sync-ok")),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let cancel = CancellationToken::new();
    let page = api
        .library_state(&auth, "", &cancel)
        .await
        .expect("library_state should succeed after 401 -> 503 -> 200");
    assert_eq!(page.sync_token, "sync-ok");

    let bearer_calls = server
        .received_requests()
        .await
        .expect("recorded requests")
        .into_iter()
        .filter(|r| r.url.path() == "/bearer")
        .count();
    assert_eq!(bearer_calls, 2);
    server.verify().await;
}

#[tokio::test]
async fn post_library_retries_per_attempt_timeout_and_does_not_retry_400() {
    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;

    // First call: attempt 0 hangs past per_attempt_timeout, attempt 1 succeeds.
    Mock::given(method("POST"))
        .and(path("/library"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_bytes(minimal_library_page_bytes("too-slow"))
                .set_delay(Duration::from_millis(400)),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/library"))
        .respond_with(
            ResponseTemplate::new(200).set_body_bytes(minimal_library_page_bytes("fast-ok")),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    // Second call: non-retryable 400 fails immediately without retry.
    Mock::given(method("POST"))
        .and(path("/library"))
        .respond_with(ResponseTemplate::new(400))
        .expect(1)
        .mount(&server)
        .await;

    let policy = RetryPolicy {
        max_attempts: 3,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(5),
        per_attempt_timeout: Duration::from_millis(100),
        overall_deadline: Duration::from_secs(5),
        jitter: Jitter::Disabled,
    };
    let (api, auth) = setup_api(&server, policy).await;
    let cancel = CancellationToken::new();
    let page = api
        .library_state(&auth, "", &cancel)
        .await
        .expect("retry after timeout should succeed");
    assert_eq!(page.sync_token, "fast-ok");

    let err = api
        .library_state(&auth, "", &cancel)
        .await
        .expect_err("400 must not be retried");
    assert!(matches!(err, SyncError::Upstream(_)), "{err:?}");
    server.verify().await;
}

#[tokio::test]
async fn post_library_maps_400_and_410_with_token_to_sync_token_rejected() {
    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;

    Mock::given(method("POST"))
        .and(path("/library"))
        .respond_with(ResponseTemplate::new(400))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/library"))
        .respond_with(ResponseTemplate::new(410))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/library"))
        .respond_with(ResponseTemplate::new(400))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let cancel = CancellationToken::new();

    // Non-empty sync_token + 400 -> SyncTokenRejected.
    let err = api
        .library_state(&auth, "STALE_SYNC", &cancel)
        .await
        .expect_err("stale sync token must fail");
    assert!(
        matches!(err, SyncError::TokenRejected(_)),
        "expected SyncTokenRejected, got {err:?}"
    );

    // Non-empty resume_token + 410 -> SyncTokenRejected.
    let err = api
        .library_page_init(&auth, "STALE_RESUME", &cancel)
        .await
        .expect_err("stale resume token must fail");
    assert!(
        matches!(err, SyncError::TokenRejected(_)),
        "expected SyncTokenRejected, got {err:?}"
    );

    // Empty sync_token (fresh init) + 400 -> plain Upstream (no token was sent).
    let err = api
        .library_state(&auth, "", &cancel)
        .await
        .expect_err("fresh init 400 must fail");
    assert!(
        matches!(err, SyncError::Upstream(_)),
        "expected Upstream for empty token, got {err:?}"
    );
    server.verify().await;
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Wrap `payload` (<= 65535 bytes) in a valid RFC 1952 gzip frame using a
/// single stored DEFLATE block (RFC 1951).
fn gzip_stored(payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(payload.len()).expect("test payload fits in one stored block");
    let nlen = !len;
    let crc = crc32_ieee(payload);
    let isize_val = u32::from(len);

    let mut out = Vec::with_capacity(10 + 5 + payload.len() + 8);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
    out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&nlen.to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&isize_val.to_le_bytes());
    out
}

#[tokio::test]
async fn post_library_decompresses_gzip_response() {
    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;

    let compressed = gzip_stored(&minimal_library_page_bytes("sync-gzip-ok"));
    Mock::given(method("POST"))
        .and(path("/library"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-encoding", "gzip")
                .set_body_bytes(compressed),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let cancel = CancellationToken::new();
    let page = api
        .library_state(&auth, "", &cancel)
        .await
        .expect("gzipped library response must decompress and parse");
    assert_eq!(page.sync_token, "sync-gzip-ok");
    server.verify().await;
}

#[tokio::test]
async fn post_library_error_response_is_bounded_by_diagnostic_cap() {
    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;

    Mock::given(method("POST"))
        .and(path("/library"))
        .respond_with(ResponseTemplate::new(403).set_body_string("z".repeat(MAX_ERROR_BODY + 1)))
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let cancel = CancellationToken::new();
    let err = api
        .library_state(&auth, "", &cancel)
        .await
        .expect_err("403 must fail");
    assert!(matches!(err, SyncError::Upstream(_)), "unexpected: {err:?}");
    let msg = err.to_string();
    assert!(
        msg.contains("403 Forbidden")
            && msg.contains(&format!(
                "body exceeds the {MAX_ERROR_BODY}-byte diagnostic cap"
            )),
        "expected bounded 16 KiB diagnostic cap message, got: {msg}"
    );
    server.verify().await;
}
