use std::time::Duration;

use tokio_util::sync::CancellationToken;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::providers::OriginError;

use super::super::body::{ERROR_EXCERPT_CHARS, MAX_ERROR_BODY};
use super::super::thumbnail::{MAX_MEDIA_KEY_LEN, thumbnail_url};
use super::{FUTURE_EXPIRY, fast_policy, mount_bearer, setup_api};
use crate::providers::http::{Jitter, RetryPolicy};

#[test]
fn thumbnail_url_shape() {
    assert_eq!(
        thumbnail_url("https://ap2.googleusercontent.com/gpa", "KEY", 512, 384, 0)
            .expect("valid key"),
        "https://ap2.googleusercontent.com/gpa/KEY=k-sg-w512-h384-rj-no"
    );
    assert_eq!(
        thumbnail_url("https://x/gpa/", "AF1Qip_abc-123", 512, 384, 9).expect("valid key"),
        "https://x/gpa/AF1Qip_abc-123=k-sg-w512-h384-rj-iv9-no"
    );
}

#[test]
fn thumbnail_url_rejects_malicious_media_keys() {
    let bad_keys = [
        "",
        "a/b",
        "../secret",
        "..",
        ".",
        "key?foo=1",
        "key#frag",
        "key=d",
        "key%2fother",
        "key\\other",
        "key with space",
        "key\r\nX-Injected: 1",
    ];
    for bad in bad_keys {
        assert!(
            thumbnail_url("https://ap2.googleusercontent.com/gpa", bad, 512, 384, 0).is_err(),
            "expected invalid media_key {bad:?} to be rejected"
        );
    }
    let oversize = "a".repeat(MAX_MEDIA_KEY_LEN + 1);
    assert!(
        thumbnail_url(
            "https://ap2.googleusercontent.com/gpa",
            &oversize,
            512,
            384,
            0
        )
        .is_err()
    );
}

#[tokio::test]
async fn fetch_thumbnail_to_streams_valid_image() {
    let server = MockServer::start().await;
    mount_bearer(&server, "tok-1", 1).await;
    Mock::given(method("GET"))
        .and(path("/gpa/KEY=k-sg-w1920-h1080-rj-iv2-no"))
        .and(header("authorization", "Bearer tok-1"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/jpeg; charset=binary")
                .set_body_bytes(b"\xff\xd8\xff\xe0jpeg-bytes".to_vec()),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let mut out = Vec::new();
    let cancel = CancellationToken::new();
    let meta = api
        .fetch_thumbnail_to(&auth, "KEY", 1920, 1080, 2, 1024, &mut out, &cancel)
        .await
        .expect("fetch");
    assert_eq!(meta.content_type, "image/jpeg");
    assert_eq!(meta.bytes, 14);
    assert_eq!(out, b"\xff\xd8\xff\xe0jpeg-bytes");
    server.verify().await;
}

#[tokio::test]
async fn fetch_thumbnail_to_refreshes_bearer_once_on_401() {
    let server = MockServer::start().await;
    mount_bearer(&server, "stale-tok", 1).await;
    mount_bearer(&server, "fresh-tok", 1).await;
    Mock::given(method("GET"))
        .and(header("authorization", "Bearer stale-tok"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(header("authorization", "Bearer fresh-tok"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/jpeg")
                .set_body_bytes(b"ok-img".to_vec()),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let mut out = Vec::new();
    let cancel = CancellationToken::new();
    let meta = api
        .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
        .await
        .expect("refreshed");
    assert_eq!(meta.bytes, 6);
    assert_eq!(out, b"ok-img");
    server.verify().await;
}

#[tokio::test]
async fn fetch_thumbnail_to_retries_503_with_retry_after_and_succeeds() {
    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "0"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/webp")
                .set_body_bytes(b"RIFFwebp".to_vec()),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let mut out = Vec::new();
    let cancel = CancellationToken::new();
    let meta = api
        .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
        .await
        .expect("retried ok");
    assert_eq!(meta.content_type, "image/webp");
    assert_eq!(out, b"RIFFwebp");
    server.verify().await;
}

#[tokio::test]
async fn fetch_thumbnail_to_fails_fast_when_retry_after_exceeds_deadline() {
    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "3600"))
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let mut out = Vec::new();
    let cancel = CancellationToken::new();
    let err = api
        .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
        .await
        .expect_err("must fail fast");
    assert!(matches!(err, OriginError::Upstream(_)), "{err:?}");
    assert!(out.is_empty());
    server.verify().await;
}

#[tokio::test]
async fn fetch_thumbnail_to_does_not_retry_404_or_redirect() {
    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;
    Mock::given(method("GET"))
        .and(path("/gpa/MISSING=k-sg-w100-h100-rj-no"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/gpa/REDIR=k-sg-w100-h100-rj-no"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/other"))
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let mut out = Vec::new();
    let cancel = CancellationToken::new();
    assert_eq!(
        api.fetch_thumbnail_to(&auth, "MISSING", 100, 100, 0, 1024, &mut out, &cancel)
            .await,
        Err(OriginError::NotFound)
    );
    let err = api
        .fetch_thumbnail_to(&auth, "REDIR", 100, 100, 0, 1024, &mut out, &cancel)
        .await
        .expect_err("redirect rejected");
    assert!(matches!(err, OriginError::Upstream(_)));
    server.verify().await;
}

#[tokio::test]
async fn fetch_thumbnail_to_error_names_media_key_and_single_line_body_excerpt() {
    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;
    let body = format!(
        "<html>\n\t\x1b[31mGoogle Error {}\r\n</html>",
        "x".repeat(400)
    );
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500).set_body_string(body))
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let mut out = Vec::new();
    let cancel = CancellationToken::new();
    let err = api
        .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
        .await
        .expect_err("500 must fail");
    let msg = match err {
        OriginError::Upstream(msg) => Some(msg),
        OriginError::NotFound
        | OriginError::NeedsRelink
        | OriginError::InvalidContentType(_)
        | OriginError::TooLarge { .. }
        | OriginError::Cancelled => None,
    }
    .expect("500 must be an Upstream error");
    let excerpt = msg
        .strip_prefix("thumbnail fetch returned HTTP 500 Internal Server Error for media key KEY: ")
        .expect("message must carry the media key");
    assert!(excerpt.starts_with("<html> [31mGoogle Error "), "{excerpt}");
    assert_eq!(excerpt.chars().count(), ERROR_EXCERPT_CHARS + 1);
    assert!(excerpt.ends_with('…'));
    assert!(!excerpt.chars().any(char::is_control), "{excerpt}");
    assert!(!excerpt.contains("  "), "{excerpt}");
    assert!(out.is_empty());
}

#[tokio::test]
async fn fetch_thumbnail_to_error_reports_oversized_body_without_excerpt() {
    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(500).set_body_string("y".repeat(MAX_ERROR_BODY + 1)))
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let mut out = Vec::new();
    let cancel = CancellationToken::new();
    let err = api
        .fetch_thumbnail_to(&auth, "BIG", 100, 100, 0, 1024, &mut out, &cancel)
        .await
        .expect_err("500 must fail");
    assert_eq!(
        err,
        OriginError::Upstream(format!(
            "thumbnail fetch returned HTTP 500 Internal Server Error for media key BIG: body exceeds the {MAX_ERROR_BODY}-byte diagnostic cap"
        ))
    );
}

#[tokio::test]
async fn fetch_thumbnail_to_rejects_non_image_and_oversize() {
    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;
    Mock::given(method("GET"))
        .and(path("/gpa/HTML=k-sg-w100-h100-rj-no"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/html")
                .set_body_string("<html>nope</html>"),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/gpa/BIG=k-sg-w100-h100-rj-no"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/jpeg")
                .set_body_bytes(vec![0xAA; 101]),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let mut out = Vec::new();
    let cancel = CancellationToken::new();
    assert!(matches!(
        api.fetch_thumbnail_to(&auth, "HTML", 100, 100, 0, 100, &mut out, &cancel)
            .await,
        Err(OriginError::InvalidContentType(_))
    ));
    assert!(out.is_empty());

    assert_eq!(
        api.fetch_thumbnail_to(&auth, "BIG", 100, 100, 0, 100, &mut out, &cancel)
            .await,
        Err(OriginError::TooLarge { max_bytes: 100 })
    );
    server.verify().await;
}

#[tokio::test]
async fn fetch_thumbnail_to_rejects_invalid_media_key_before_auth_or_http() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/bearer"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let mut out = Vec::new();
    let cancel = CancellationToken::new();
    let err = api
        .fetch_thumbnail_to(&auth, "../other?x=1", 100, 100, 0, 1024, &mut out, &cancel)
        .await
        .expect_err("invalid media_key must be rejected");
    assert!(matches!(err, OriginError::Upstream(_)), "{err:?}");
    assert!(out.is_empty());
    server.verify().await;
}

#[tokio::test]
async fn fetch_thumbnail_to_does_not_remint_bearer_on_post_401_retry() {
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

    Mock::given(method("GET"))
        .and(header("authorization", "Bearer stale-tok"))
        .respond_with(ResponseTemplate::new(401))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(header("authorization", "Bearer fresh-tok"))
        .respond_with(ResponseTemplate::new(503).insert_header("retry-after", "0"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(header("authorization", "Bearer fresh-tok"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/jpeg")
                .set_body_bytes(b"retried-after-401".to_vec()),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (api, auth) = setup_api(&server, fast_policy()).await;
    let mut out = Vec::new();
    let cancel = CancellationToken::new();
    let meta = api
        .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
        .await
        .expect("should succeed after 401 -> 503 -> 200");
    assert_eq!(meta.bytes, 17);
    assert_eq!(out, b"retried-after-401");

    let bearer_calls = server
        .received_requests()
        .await
        .expect("recorded requests")
        .into_iter()
        .filter(|r| r.url.path() == "/bearer")
        .count();
    assert_eq!(
        bearer_calls, 2,
        "expected initial mint + single refresh, got {bearer_calls}"
    );
    server.verify().await;
}

#[tokio::test]
async fn fetch_thumbnail_to_retries_after_per_attempt_timeout_and_succeeds() {
    let server = MockServer::start().await;
    mount_bearer(&server, "tok", 1).await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/jpeg")
                .set_body_bytes(b"slow-first".to_vec())
                .set_delay(Duration::from_millis(400)),
        )
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/jpeg")
                .set_body_bytes(b"fast-second".to_vec()),
        )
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
    let mut out = Vec::new();
    let cancel = CancellationToken::new();
    let meta = api
        .fetch_thumbnail_to(&auth, "KEY", 100, 100, 0, 1024, &mut out, &cancel)
        .await
        .expect("second attempt should succeed after first times out");
    assert_eq!(meta.content_type, "image/jpeg");
    assert_eq!(out, b"fast-second");
    server.verify().await;
}
