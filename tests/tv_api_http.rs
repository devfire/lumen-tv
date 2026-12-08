//! End-to-end HTTP integration tests for Step 5:
//! - Device-code pairing (`POST /v1/pair`, `POST /v1/pair/poll`, rate limit,
//!   expiry, single-use, brute-force lockout)
//! - Device authentication & account scoping
//! - `GET /v1/me`
//! - Deterministic slideshow (`next`, `prev`, `peek`, dedup, deleted-item skip,
//!   wrap-around, size-independence, background prefetch, image MISS then HIT).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN, RETRY_AFTER, WWW_AUTHENTICATE,
};
use axum::http::{Request, StatusCode};
use lumen_tv::cache::{Clock, PassThroughCache};
use lumen_tv::config::CacheConfig;
use lumen_tv::db::Db;
use lumen_tv::db::accounts::AccountStatus;
use lumen_tv::db::devices::{PAIRING_MAX_ATTEMPTS, PAIRING_TTL_SECS};
use lumen_tv::error::AppError;
use lumen_tv::http::pair::{
    MAX_START_PER_IP_PER_WINDOW, MAX_TRACKED_POLL_KEYS, PairingRateLimiter,
};
use lumen_tv::http::{AppState, router};
use lumen_tv::providers::{FetchMeta, ImageOrigin, MediaRef, OriginError, SizeBucket};
use serde_json::{Value, json};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tower::ServiceExt;

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).expect("rng");
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("lumen-tv-api-test-{label}-{hex}"));
        std::fs::create_dir_all(&path).expect("mkdir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

struct ManualClock(AtomicI64);

impl ManualClock {
    fn new(start_ms: i64) -> Self {
        Self(AtomicI64::new(start_ms))
    }

    fn advance_secs(&self, secs: i64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Deterministic origin that returns `"img:<provider_key>:<bucket>"` for any item.
struct EchoOrigin {
    calls: AtomicUsize,
    fetched: Mutex<Vec<(String, SizeBucket)>>,
}

impl EchoOrigin {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
            fetched: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ImageOrigin for EchoOrigin {
    async fn fetch_image(
        &self,
        item: &MediaRef,
        size: SizeBucket,
        _max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
        _cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<FetchMeta, OriginError> {
        let payload = format!("img:{}:{}", item.provider_key, size.as_str()).into_bytes();
        out.write_all(&payload)
            .await
            .map_err(|e| OriginError::Upstream(e.to_string()))?;
        self.fetched
            .lock()
            .expect("lock")
            .push((item.provider_key.clone(), size));
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(FetchMeta {
            content_type: "image/jpeg".to_string(),
            bytes: u64::try_from(payload.len()).expect("len"),
        })
    }
}

fn test_cache_config() -> CacheConfig {
    CacheConfig {
        ttl_secs: 300,
        grace_secs: 600,
        neg_ttl_secs: 30,
        max_bytes: 1024 * 1024,
        max_object_bytes: 64 * 1024,
    }
}

async fn body_bytes(resp: axum::response::Response) -> Vec<u8> {
    axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body")
        .to_vec()
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = body_bytes(resp).await;
    serde_json::from_slice(&bytes).expect("valid json")
}

async fn insert_account(db: &Db, email: &str) -> i64 {
    sqlx::query("INSERT INTO accounts (provider, email, created_at) VALUES ('google', ?, 0)")
        .bind(email)
        .execute(db.pool())
        .await
        .expect("acct")
        .last_insert_rowid()
}

async fn insert_photo(
    db: &Db,
    account_id: i64,
    key: &str,
    dedup: &str,
    taken_at: i64,
    location: Option<&str>,
) -> i64 {
    sqlx::query(
        "INSERT INTO media_items \
         (account_id, provider, provider_key, dedup_key, kind, width, height, \
          taken_at, tz_offset, content_version, location_name) \
         VALUES (?, 'google', ?, ?, 'photo', 4000, 3000, ?, -18000000, 1, ?)",
    )
    .bind(account_id)
    .bind(key)
    .bind(dedup)
    .bind(taken_at)
    .bind(location)
    .execute(db.pool())
    .await
    .expect("photo")
    .last_insert_rowid()
}

fn make_state(db: Db, dir: &TestDir, clock: Arc<ManualClock>, origin: Arc<EchoOrigin>) -> AppState {
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        test_cache_config(),
        clock,
    );
    AppState::new(db, cache)
}

#[tokio::test]
async fn pairing_end_to_end_rate_limit_single_use_and_device_token_auth() {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let acct = insert_account(&db, "family@example.com").await;
    let photo_id = insert_photo(&db, acct, "MK1", "D1", 1_700_000_000_000, Some("Kyoto")).await;

    let dir = TestDir::new("pair-e2e");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(EchoOrigin::new());
    let state = make_state(db.clone(), &dir, clock.clone(), origin);

    // 1. TV starts pairing with empty body (like `curl -X POST :8080/v1/pair`).
    let res = router(state.clone())
        .oneshot(
            Request::post("/v1/pair")
                .header(HOST, "192.168.1.42:8080")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("pair start");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[CACHE_CONTROL], "no-store");
    let started = body_json(res).await;
    let device_code = started["device_code"]
        .as_str()
        .expect("device_code")
        .to_string();
    let user_code = started["user_code"]
        .as_str()
        .expect("user_code")
        .to_string();
    assert_eq!(device_code.len(), 43);
    assert_eq!(user_code.len(), 9);
    assert_eq!(started["verify_url"], "http://192.168.1.42:8080/pair");
    assert_eq!(
        started["verify_url_complete"],
        format!("http://192.168.1.42:8080/pair?code={user_code}")
    );
    assert_eq!(started["expires_in"], PAIRING_TTL_SECS);
    assert_eq!(started["interval"], 5);

    // 2. First poll before approval -> 200 pending.
    let poll_body = json!({ "device_code": device_code }).to_string();
    let res = router(state.clone())
        .oneshot(
            Request::post("/v1/pair/poll")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(poll_body.clone()))
                .expect("req"),
        )
        .await
        .expect("poll 1");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(body_json(res).await["status"], "pending");

    // 3. Immediate second poll hits rate limit -> 429 + Retry-After.
    let res = router(state.clone())
        .oneshot(
            Request::post("/v1/pair/poll")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(poll_body.clone()))
                .expect("req"),
        )
        .await
        .expect("poll fast");
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(res.headers().contains_key(RETRY_AFTER));
    assert_eq!(body_json(res).await["error"]["code"], "rate_limited");

    // 4. User approves pairing; advance clock past poll interval.
    clock.advance_secs(5);
    db.approve_pairing(&user_code, "Living Room TV", &[acct], clock.now_ms())
        .await
        .expect("approve");

    // 5. Next poll returns the opaque device token.
    let res = router(state.clone())
        .oneshot(
            Request::post("/v1/pair/poll")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(poll_body.clone()))
                .expect("req"),
        )
        .await
        .expect("poll approved");
    assert_eq!(res.status(), StatusCode::OK);
    let approved = body_json(res).await;
    assert_eq!(approved["status"], "approved");
    assert_eq!(approved["device_name"], "Living Room TV");
    let token = approved["device_token"]
        .as_str()
        .expect("device_token")
        .to_string();
    assert_eq!(token.len(), 43);

    // 6. Replaying poll with the same device_code fails (single-use claim).
    clock.advance_secs(10);
    let res = router(state.clone())
        .oneshot(
            Request::post("/v1/pair/poll")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(poll_body))
                .expect("req"),
        )
        .await
        .expect("poll replay");
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(res).await["error"]["code"], "not_found");

    // 7. Token authenticates `/v1/me` and image fetch.
    let auth_header = format!("Bearer {token}");
    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/me")
                .header(AUTHORIZATION, &auth_header)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("me");
    assert_eq!(res.status(), StatusCode::OK);
    let me = body_json(res).await;
    assert_eq!(me["device_name"], "Living Room TV");
    assert_eq!(me["item_count"], 1);
    assert_eq!(me["accounts"][0]["email"], "family@example.com");
    assert_eq!(me["accounts"][0]["status"], "ok");

    // Fetch slide -> follow image_url -> MISS then HIT.
    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/slideshow/next?size=1080p")
                .header(AUTHORIZATION, &auth_header)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("next");
    assert_eq!(res.status(), StatusCode::OK);
    let slide = body_json(res).await;
    assert_eq!(slide["position"], 0);
    assert_eq!(slide["item"]["id"], photo_id);
    assert_eq!(slide["item"]["location"], "Kyoto");
    let image_url = slide["item"]["image_url"]
        .as_str()
        .expect("image_url")
        .to_string();
    assert_eq!(image_url, format!("/v1/media/{photo_id}/image?size=1080p"));

    let img1 = router(state.clone())
        .oneshot(
            Request::get(&image_url)
                .header(AUTHORIZATION, &auth_header)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("img1");
    assert_eq!(img1.status(), StatusCode::OK);
    assert_eq!(img1.headers()["x-cache"], "MISS");
    assert_eq!(body_bytes(img1).await, b"img:MK1:1080p");

    let img2 = router(state)
        .oneshot(
            Request::get(&image_url)
                .header(AUTHORIZATION, &auth_header)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("img2");
    assert_eq!(img2.status(), StatusCode::OK);
    assert_eq!(img2.headers()["x-cache"], "HIT");
    assert_eq!(body_bytes(img2).await, b"img:MK1:1080p");
}

#[tokio::test]
async fn pairing_expiry_brute_force_and_malformed_requests_are_rejected() {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let acct = insert_account(&db, "a@example.com").await;

    let dir = TestDir::new("pair-errors");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(EchoOrigin::new());
    let state = make_state(db.clone(), &dir, clock.clone(), origin);

    // Unknown field in POST /v1/pair rejected.
    let res = router(state.clone())
        .oneshot(
            Request::post("/v1/pair")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"evil":true}"#))
                .expect("req"),
        )
        .await
        .expect("bad pair body");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(res).await["error"]["code"], "bad_request");

    // 1. Expiry over HTTP.
    let res = router(state.clone())
        .oneshot(Request::post("/v1/pair").body(Body::empty()).expect("req"))
        .await
        .expect("start 1");
    let p1 = body_json(res).await;
    let dc1 = p1["device_code"].as_str().expect("dc1").to_string();
    clock.advance_secs(i64::try_from(PAIRING_TTL_SECS).unwrap() + 1);
    let res = router(state.clone())
        .oneshot(
            Request::post("/v1/pair/poll")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "device_code": dc1 }).to_string()))
                .expect("req"),
        )
        .await
        .expect("poll expired");
    assert_eq!(res.status(), StatusCode::GONE);
    assert_eq!(body_json(res).await["error"]["code"], "pairing_expired");

    // 2. Brute-force 5 bad user_code guesses lock out the active pairing over HTTP poll.
    let res = router(state.clone())
        .oneshot(Request::post("/v1/pair").body(Body::empty()).expect("req"))
        .await
        .expect("start 2");
    let p2 = body_json(res).await;
    let dc2 = p2["device_code"].as_str().expect("dc2").to_string();
    for _ in 0..PAIRING_MAX_ATTEMPTS {
        let err = db
            .approve_pairing("WWWW-WWWW", "Attacker", &[acct], clock.now_ms())
            .await
            .expect_err("wrong user code must fail");
        assert!(matches!(err, AppError::NotFound | AppError::PairingLocked));
    }
    let res = router(state)
        .oneshot(
            Request::post("/v1/pair/poll")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "device_code": dc2 }).to_string()))
                .expect("req"),
        )
        .await
        .expect("poll locked");
    assert_eq!(res.status(), StatusCode::GONE);
    assert_eq!(body_json(res).await["error"]["code"], "pairing_locked");
}

#[tokio::test]
async fn unknown_device_code_polls_cannot_lock_out_legitimate_tv() {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let acct = insert_account(&db, "family@example.com").await;

    let dir = TestDir::new("pair-dos");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(EchoOrigin::new());
    let state = make_state(db.clone(), &dir, clock.clone(), origin);

    // Start a legitimate TV pairing first.
    let res = router(state.clone())
        .oneshot(Request::post("/v1/pair").body(Body::empty()).expect("req"))
        .await
        .expect("start");
    assert_eq!(res.status(), StatusCode::OK);
    let started = body_json(res).await;
    let legit_device_code = started["device_code"]
        .as_str()
        .expect("device_code")
        .to_string();
    let legit_user_code = started["user_code"]
        .as_str()
        .expect("user_code")
        .to_string();

    // Flood `/v1/pair/poll` with more than MAX_TRACKED_POLL_KEYS unknown codes.
    for i in 0..(MAX_TRACKED_POLL_KEYS + 32) {
        let bogus_body =
            json!({ "device_code": format!("bogus-attacker-code-{i:06}") }).to_string();
        let res = router(state.clone())
            .oneshot(
                Request::post("/v1/pair/poll")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(bogus_body))
                    .expect("req"),
            )
            .await
            .expect("bogus poll");
        assert_eq!(
            res.status(),
            StatusCode::NOT_FOUND,
            "unknown device_code #{i} should return 404, not 429"
        );
    }

    // Legitimate TV poll must still succeed immediately.
    let legit_body = json!({ "device_code": legit_device_code }).to_string();
    let res = router(state.clone())
        .oneshot(
            Request::post("/v1/pair/poll")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(legit_body.clone()))
                .expect("req"),
        )
        .await
        .expect("legit poll");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_json(res).await["status"], "pending");

    // Per-device-code poll interval is still enforced for the legitimate TV.
    let res = router(state.clone())
        .oneshot(
            Request::post("/v1/pair/poll")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(legit_body.clone()))
                .expect("req"),
        )
        .await
        .expect("legit fast poll");
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);

    // Approve and claim after poll interval.
    clock.advance_secs(5);
    db.approve_pairing(&legit_user_code, "Den TV", &[acct], clock.now_ms())
        .await
        .expect("approve");
    let res = router(state)
        .oneshot(
            Request::post("/v1/pair/poll")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(legit_body))
                .expect("req"),
        )
        .await
        .expect("legit claim");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_json(res).await["status"], "approved");
}

#[tokio::test]
async fn unauthorized_and_cross_account_requests_are_rejected() {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let acct1 = insert_account(&db, "one@example.com").await;
    let acct2 = insert_account(&db, "two@example.com").await;
    let photo1 = insert_photo(&db, acct1, "K1", "D1", 100, None).await;
    let photo2 = insert_photo(&db, acct2, "K2", "D2", 200, None).await;

    let (_dev1, tok1) = db
        .create_device_direct("TV One", &[acct1], 0)
        .await
        .expect("dev1");
    let auth1 = format!("Bearer {}", tok1.expose());

    let dir = TestDir::new("auth-scope");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(EchoOrigin::new());
    let state = make_state(db.clone(), &dir, clock, origin.clone());

    // Missing or invalid Bearer token rejected with 401 + RFC 9110 / RFC 6750
    // `WWW-Authenticate` challenge on every protected route.
    for uri in [
        "/v1/me",
        "/v1/slideshow/next",
        "/v1/slideshow/prev",
        "/v1/slideshow/peek",
        &format!("/v1/media/{photo1}/image"),
    ] {
        let res = router(state.clone())
            .oneshot(Request::get(uri).body(Body::empty()).expect("req"))
            .await
            .expect("no auth");
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "uri={uri}");
        assert_eq!(
            res.headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer"),
            "missing auth must emit plain Bearer challenge for uri={uri}"
        );
        assert_eq!(body_json(res).await["error"]["code"], "unauthorized");

        let res = router(state.clone())
            .oneshot(
                Request::get(uri)
                    .header(AUTHORIZATION, "Basic dXNlcjpwYXNz")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("wrong scheme");
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "uri={uri}");
        assert_eq!(
            res.headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer"),
            "unsupported auth scheme must emit plain Bearer challenge for uri={uri}"
        );

        let res = router(state.clone())
            .oneshot(
                Request::get(uri)
                    .header(AUTHORIZATION, "Bearer bogus-token-not-in-db")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("bad auth");
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "uri={uri}");
        assert_eq!(
            res.headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some(r#"Bearer error="invalid_token""#),
            "presented unknown token must emit invalid_token challenge for uri={uri}"
        );

        let res = router(state.clone())
            .oneshot(
                Request::get(uri)
                    .header(AUTHORIZATION, "Bearer malformed extra-segment")
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("malformed bearer");
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "uri={uri}");
        assert_eq!(
            res.headers()
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some(r#"Bearer error="invalid_token""#),
            "malformed bearer token must emit invalid_token challenge for uri={uri}"
        );
    }

    // Device 1 cannot fetch photo2 (belongs to unlinked account 2) -> 404, origin untouched.
    let res = router(state.clone())
        .oneshot(
            Request::get(format!("/v1/media/{photo2}/image"))
                .header(AUTHORIZATION, &auth1)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("cross acct");
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(origin.calls(), 0);

    // Account status change (`needs_relink`) is surfaced in `/v1/me`.
    db.set_account_status(acct1, AccountStatus::NeedsRelink)
        .await
        .expect("status");
    let res = router(state)
        .oneshot(
            Request::get("/v1/me")
                .header(AUTHORIZATION, &auth1)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("me");
    assert_eq!(res.status(), StatusCode::OK);
    let me = body_json(res).await;
    assert_eq!(me["accounts"][0]["status"], "needs_relink");
    assert_eq!(me["item_count"], 1);
}

#[tokio::test]
async fn slideshow_next_prev_peek_wrap_dedup_deleted_skip_and_prefetch() {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let acct = insert_account(&db, "slides@example.com").await;

    // Insert 5 unique photos + 1 duplicate copy (same dedup_key) + 1 trashed photo.
    let mut unique_ids = Vec::new();
    for i in 0..5 {
        let id = insert_photo(
            &db,
            acct,
            &format!("MK_{i}"),
            &format!("DEDUP_{i}"),
            1_700_000_000_000 + i * 1000,
            None,
        )
        .await;
        unique_ids.push(id);
    }
    // Duplicate of MK_0 with higher id and same content_version/res -> loses to MK_0
    // until MK_0 is trashed.
    let dup_id = insert_photo(&db, acct, "MK_0_DUP", "DEDUP_0", 1_700_000_000_000, None).await;
    // Trashed item must never appear.
    sqlx::query(
        "INSERT INTO media_items \
         (account_id, provider, provider_key, dedup_key, kind, is_trashed) \
         VALUES (?, 'google', 'MK_TRASH', 'DEDUP_TRASH', 'photo', 1)",
    )
    .bind(acct)
    .execute(db.pool())
    .await
    .expect("trash");

    let (_dev, tok) = db
        .create_device_direct_with_seed("Den TV", &[acct], 0, 0x5EED_CAFE_1234_5678)
        .await
        .expect("dev");
    let auth = format!("Bearer {}", tok.expose());

    let dir = TestDir::new("slideshow");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(EchoOrigin::new());
    let state = make_state(db.clone(), &dir, clock, origin.clone());

    // 1. Walk a full cycle via `next`: visits all 5 unique photos once, then wraps to pos 0.
    let mut cycle_ids = Vec::new();
    let mut pos: Option<u64> = None;
    for expected_pos in 0..5u64 {
        let uri = match pos {
            None => "/v1/slideshow/next?size=720p".to_string(),
            Some(p) => format!("/v1/slideshow/next?position={p}&size=720p"),
        };
        let res = router(state.clone())
            .oneshot(
                Request::get(&uri)
                    .header(AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("next");
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["position"], expected_pos);
        assert_eq!(body["total"], 5);
        let id = body["item"]["id"].as_i64().expect("id");
        assert_eq!(
            body["item"]["image_url"],
            format!("/v1/media/{id}/image?size=720p")
        );
        cycle_ids.push(id);
        pos = Some(expected_pos);
    }
    let unique_set: HashSet<i64> = unique_ids.iter().copied().collect();
    let visited_set: HashSet<i64> = cycle_ids.iter().copied().collect();
    assert_eq!(
        visited_set, unique_set,
        "must visit every eligible photo once"
    );

    // Wrap from position 4 -> position 0 with the exact same item as first slide.
    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/slideshow/next?position=4&size=4k")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("wrap");
    let wrapped = body_json(res).await;
    assert_eq!(wrapped["position"], 0);
    assert_eq!(wrapped["item"]["id"], cycle_ids[0]);
    // Size parameter only changes image_url, never ordering.
    assert_eq!(
        wrapped["item"]["image_url"],
        format!("/v1/media/{}/image?size=4k", cycle_ids[0])
    );

    // 2. Drain all background prefetches spawned by `next?size=720p`, then
    //    confirm the upcoming slide is already cached (X-Cache: HIT).
    state.cache.drain_prefetches().await;
    let prefetched_uri = format!("/v1/media/{}/image?size=720p", cycle_ids[1]);
    let res = router(state.clone())
        .oneshot(
            Request::get(&prefetched_uri)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("prefetched");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["x-cache"], "HIT");

    // 3. `prev` steps backwards and wraps 0 -> 4.
    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/slideshow/prev?position=2")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("prev 2");
    let prev1 = body_json(res).await;
    assert_eq!(prev1["position"], 1);
    assert_eq!(prev1["item"]["id"], cycle_ids[1]);

    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/slideshow/prev?position=0")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("prev 0");
    let prev_wrap = body_json(res).await;
    assert_eq!(prev_wrap["position"], 4);
    assert_eq!(prev_wrap["item"]["id"], cycle_ids[4]);

    // 4. `peek` wraps around end of library and caps `n` server-side at 8 (and <= total).
    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/slideshow/peek?position=3&n=3&size=1080p")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("peek wrap");
    let peek = body_json(res).await;
    assert_eq!(peek["total"], 5);
    let peek_items = peek["items"].as_array().expect("items");
    assert_eq!(peek_items.len(), 3);
    assert_eq!(peek_items[0]["position"], 4);
    assert_eq!(peek_items[0]["item"]["id"], cycle_ids[4]);
    assert_eq!(peek_items[1]["position"], 0);
    assert_eq!(peek_items[1]["item"]["id"], cycle_ids[0]);
    assert_eq!(peek_items[2]["position"], 1);
    assert_eq!(peek_items[2]["item"]["id"], cycle_ids[1]);

    // 5. Delete (trash) a photo without a duplicate; it vanishes naturally and total shrinks to 4.
    let deleted_id = *cycle_ids
        .iter()
        .find(|&&id| id != unique_ids[0])
        .expect("non-duplicated photo");
    sqlx::query("UPDATE media_items SET is_trashed = 1 WHERE id = ?")
        .bind(deleted_id)
        .execute(db.pool())
        .await
        .expect("trash item");

    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/slideshow/peek?position=0&n=100")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("peek after delete");
    let after_del = body_json(res).await;
    assert_eq!(after_del["total"], 4);
    let remaining: Vec<i64> = after_del["items"]
        .as_array()
        .expect("arr")
        .iter()
        .map(|e| e["item"]["id"].as_i64().expect("id"))
        .collect();
    assert_eq!(remaining.len(), 4);
    assert!(!remaining.contains(&deleted_id));
    assert!(!remaining.contains(&dup_id));

    // 6. Delete (trash) the photo that has a duplicate (`unique_ids[0]`); its
    //    non-trashed duplicate (`dup_id`) is promoted as the representative for
    //    `DEDUP_0`, so `total` stays 4.
    sqlx::query("UPDATE media_items SET is_trashed = 1 WHERE id = ?")
        .bind(unique_ids[0])
        .execute(db.pool())
        .await
        .expect("trash duplicated item");

    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/slideshow/peek?position=0&n=100")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("peek after duplicate promotion");
    let after_promote = body_json(res).await;
    assert_eq!(after_promote["total"], 4);
    let promoted_remaining: Vec<i64> = after_promote["items"]
        .as_array()
        .expect("arr")
        .iter()
        .map(|e| e["item"]["id"].as_i64().expect("id"))
        .collect();
    assert_eq!(promoted_remaining.len(), 4);
    assert!(!promoted_remaining.contains(&unique_ids[0]));
    assert!(promoted_remaining.contains(&dup_id));

    // Stale high position wraps cleanly to 0 on next.
    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/slideshow/next?position=99")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("stale pos");
    let stale = body_json(res).await;
    assert_eq!(stale["position"], 0);
    assert_eq!(stale["total"], 4);

    // Negative position and unknown query parameter rejected with 400.
    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/slideshow/next?position=-1")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("neg pos");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(res).await["error"]["code"], "bad_request");

    let res = router(state)
        .oneshot(
            Request::get("/v1/slideshow/peek?foo=bar")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("unknown query");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(res).await["error"]["code"], "bad_request");
}

#[tokio::test]
async fn slideshow_peek_caps_n_at_8_and_handles_empty_library() {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let acct = insert_account(&db, "many@example.com").await;
    let (_dev, tok) = db
        .create_device_direct_with_seed("Big TV", &[acct], 0, 0x0000_0000_0000_002A)
        .await
        .expect("dev");
    let auth = format!("Bearer {}", tok.expose());

    let dir = TestDir::new("peek-cap");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(EchoOrigin::new());
    let state = make_state(db.clone(), &dir, clock, origin);

    // Empty library: next/prev -> 404, peek -> 200 with empty items.
    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/slideshow/next")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("empty next");
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(res).await["error"]["code"], "not_found");

    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/slideshow/prev")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("empty prev");
    assert_eq!(res.status(), StatusCode::NOT_FOUND);

    let res = router(state.clone())
        .oneshot(
            Request::get("/v1/slideshow/peek?n=5")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("empty peek");
    assert_eq!(res.status(), StatusCode::OK);
    let empty_peek = body_json(res).await;
    assert_eq!(empty_peek["total"], 0);
    assert_eq!(empty_peek["items"].as_array().expect("items").len(), 0);

    // Populate 12 photos -> peek?n=50 must cap at 8.
    for i in 0..12 {
        insert_photo(
            &db,
            acct,
            &format!("K_{i}"),
            &format!("D_{i}"),
            i * 1000,
            None,
        )
        .await;
    }
    let res = router(state)
        .oneshot(
            Request::get("/v1/slideshow/peek?n=50")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("capped peek");
    assert_eq!(res.status(), StatusCode::OK);
    let capped = body_json(res).await;
    assert_eq!(capped["total"], 12);
    assert_eq!(capped["items"].as_array().expect("items").len(), 8);
}

fn pair_start_req_from(peer: SocketAddr, spoofed_xff: Option<&str>) -> Request<Body> {
    let mut builder = Request::post("/v1/pair");
    if let Some(xff) = spoofed_xff {
        builder = builder.header("x-forwarded-for", xff);
    }
    let mut req = builder.body(Body::empty()).expect("req");
    req.extensions_mut().insert(ConnectInfo(peer));
    req
}

#[tokio::test]
async fn pairing_start_rate_limiter_isolates_peer_ips_and_enforces_global_backstop() {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let dir = TestDir::new("pair-ip-limit");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(EchoOrigin::new());
    let state = make_state(db.clone(), &dir, clock.clone(), origin.clone());

    let attacker = SocketAddr::from(([192, 168, 1, 99], 41000));
    let real_tv = SocketAddr::from(([192, 168, 1, 50], 42000));

    // Attacker floods POST /v1/pair with rotating spoofed X-Forwarded-For headers.
    for i in 0..MAX_START_PER_IP_PER_WINDOW {
        let res = router(state.clone())
            .oneshot(pair_start_req_from(attacker, Some(&format!("10.99.0.{i}"))))
            .await
            .expect("attacker within burst");
        assert_eq!(res.status(), StatusCode::OK, "attempt #{i}");
    }

    // Attacker is now rate-limited even with a new spoofed X-Forwarded-For.
    let blocked = router(state.clone())
        .oneshot(pair_start_req_from(attacker, Some("10.99.0.250")))
        .await
        .expect("attacker blocked");
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().contains_key(RETRY_AFTER));
    assert_eq!(body_json(blocked).await["error"]["code"], "rate_limited");

    // IPv4-mapped IPv6 for the same attacker IP shares the canonical IPv4 bucket.
    let attacker_v6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 99,
        ])),
        41001,
    );
    let mapped_blocked = router(state.clone())
        .oneshot(pair_start_req_from(attacker_v6, None))
        .await
        .expect("mapped attacker blocked");
    assert_eq!(mapped_blocked.status(), StatusCode::TOO_MANY_REQUESTS);

    // Real TV on a different peer IP is unaffected and starts pairing cleanly.
    let tv_res = router(state.clone())
        .oneshot(pair_start_req_from(real_tv, None))
        .await
        .expect("real tv");
    assert_eq!(tv_res.status(), StatusCode::OK);

    // Global backstop still caps total starts across many distinct peer IPs.
    let backstop_state = make_state(db, &dir, clock.clone(), origin)
        .with_pair_limiter(PairingRateLimiter::with_start_limits(5, 2, 4, 60_000));
    for host in [10u8, 11u8] {
        let peer = SocketAddr::from(([192, 168, 2, host], 43000));
        for _ in 0..2 {
            let r = router(backstop_state.clone())
                .oneshot(pair_start_req_from(peer, None))
                .await
                .expect("global slot");
            assert_eq!(r.status(), StatusCode::OK);
        }
        // Further requests from the same capped IP must not affect global slots.
        let r = router(backstop_state.clone())
            .oneshot(pair_start_req_from(peer, None))
            .await
            .expect("per-ip cap");
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
    }
    let third_tv = SocketAddr::from(([192, 168, 2, 12], 43000));
    let global_blocked = router(backstop_state.clone())
        .oneshot(pair_start_req_from(third_tv, None))
        .await
        .expect("global backstop");
    assert_eq!(global_blocked.status(), StatusCode::TOO_MANY_REQUESTS);

    // After the window slides, the 3rd TV succeeds.
    clock.advance_secs(61);
    let recovered = router(backstop_state)
        .oneshot(pair_start_req_from(third_tv, None))
        .await
        .expect("recovered");
    assert_eq!(recovered.status(), StatusCode::OK);
}

#[tokio::test]
async fn albums_list_and_album_scoped_slideshow() {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let acct = insert_account(&db, "albums@example.com").await;
    let other = insert_account(&db, "other@example.com").await;

    // Library: 3 photos outside any album; album ALB1 holds copies of two
    // of them (same dedup keys, album collection_key) plus a dup copy.
    let lib1 = insert_photo(&db, acct, "LIB1", "D1", 1_700_000_000_000, None).await;
    let _lib2 = insert_photo(&db, acct, "LIB2", "D2", 1_700_000_001_000, None).await;
    let _lib3 = insert_photo(&db, acct, "LIB3", "D3", 1_700_000_002_000, None).await;
    async fn album_copy(db: &Db, acct: i64, key: &str, dedup: &str, coll: &str) -> i64 {
        sqlx::query(
            "INSERT INTO media_items \
             (account_id, provider, provider_key, dedup_key, kind, width, height, \
              taken_at, tz_offset, content_version, collection_key) \
             VALUES (?, 'google', ?, ?, 'photo', 4000, 3000, 0, 0, 1, ?)",
        )
        .bind(acct)
        .bind(key)
        .bind(dedup)
        .bind(coll)
        .execute(db.pool())
        .await
        .expect("album copy")
        .last_insert_rowid()
    }
    let copy1 = album_copy(&db, acct, "COPY1", "D1", "ALB1").await;
    let _copy2 = album_copy(&db, acct, "COPY2", "D2", "ALB1").await;
    let _copy_dup = album_copy(&db, acct, "COPY1B", "D1", "ALB1").await;
    let _other_lib = insert_photo(&db, other, "X1", "DX", 1_700_000_000_000, None).await;

    let album_id: i64 = sqlx::query(
        "INSERT INTO albums (account_id, provider_key, title, item_count, collection_type, \
                             sync_generation, created_at, updated_at) \
         VALUES (?, 'ALB1', 'Tokyo', 3, 1, 1, 0, 0)",
    )
    .bind(acct)
    .execute(db.pool())
    .await
    .expect("album")
    .last_insert_rowid();
    let hidden_album_id: i64 = sqlx::query(
        "INSERT INTO albums (account_id, provider_key, title, item_count, collection_type, \
                             sync_generation, created_at, updated_at) \
         VALUES (?, 'ALB9', 'Hidden', 1, 1, 1, 0, 0)",
    )
    .bind(other)
    .execute(db.pool())
    .await
    .expect("hidden album")
    .last_insert_rowid();

    let (_dev, tok) = db
        .create_device_direct_with_seed("Album TV", &[acct], 0, 0xA1B0_1234)
        .await
        .expect("dev");
    let auth = format!("Bearer {}", tok.expose());
    let dir = TestDir::new("albums");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(EchoOrigin::new());
    let state = make_state(db.clone(), &dir, clock, origin.clone());

    let get = |state: AppState, uri: String, auth: &str| {
        let auth = auth.to_string();
        async move {
            router(state)
                .oneshot(
                    Request::get(&uri)
                        .header(AUTHORIZATION, &auth)
                        .body(Body::empty())
                        .expect("req"),
                )
                .await
                .expect("resp")
        }
    };

    // Album list: only the visible album, dedup count 2, cover present.
    let res = get(state.clone(), "/v1/albums".to_string(), &auth).await;
    assert_eq!(res.status(), StatusCode::OK);
    let body = body_json(res).await;
    let albums = body["albums"].as_array().expect("albums");
    assert_eq!(albums.len(), 1);
    assert_eq!(albums[0]["id"], album_id);
    assert_eq!(albums[0]["title"], "Tokyo");
    assert_eq!(albums[0]["item_count"], 2);
    assert_eq!(albums[0]["provider_item_count"], 3);
    assert_eq!(
        albums[0]["cover_image_url"],
        format!("/v1/media/{copy1}/image?size=720p")
    );

    // Whole-library next still sees all 3 dedup groups.
    let res = get(state.clone(), "/v1/slideshow/next".to_string(), &auth).await;
    assert_eq!(body_json(res).await["total"], 3);

    // Album-scoped next: total 2, ids are album representatives (copy rows),
    // never plain library rows of other dedup groups.
    let mut seen = HashSet::new();
    let mut pos: Option<u64> = None;
    for _ in 0..2 {
        let uri = match pos {
            None => format!("/v1/slideshow/next?album_id={album_id}"),
            Some(p) => format!("/v1/slideshow/next?album_id={album_id}&position={p}"),
        };
        let res = get(state.clone(), uri, &auth).await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = body_json(res).await;
        assert_eq!(body["total"], 2);
        seen.insert(body["item"]["id"].as_i64().expect("id"));
        pos = Some(body["position"].as_u64().expect("position"));
    }
    assert_eq!(seen.len(), 2);
    assert!(seen.contains(&copy1));
    assert!(!seen.contains(&lib1));

    // Peek honours the album scope too.
    let uri = format!("/v1/slideshow/peek?album_id={album_id}&n=8");
    let res = get(state.clone(), uri, &auth).await;
    let body = body_json(res).await;
    assert_eq!(body["total"], 2);
    assert_eq!(body["items"].as_array().expect("items").len(), 2);

    // Unknown album and album on an unlinked account are both 404.
    for bad in [999_999i64, hidden_album_id] {
        let uri = format!("/v1/slideshow/next?album_id={bad}");
        let res = get(state.clone(), uri, &auth).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND, "album_id={bad}");
    }
}

#[tokio::test]
async fn v1_framework_rejections_use_json_error_envelope_and_pair_blocks_cross_origin_dos() {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let dir = TestDir::new("v1-hardening");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(EchoOrigin::new());
    let state = make_state(db, &dir, clock, origin);
    let tv_ip = SocketAddr::from(([192, 168, 1, 99], 45678));

    // 1. Cross-origin no-cors POSTs to /v1/pair are rejected with 403 JSON
    //    envelope and do NOT consume rate-limiter slots.
    for _ in 0..(MAX_START_PER_IP_PER_WINDOW + 2) {
        let mut req = Request::post("/v1/pair")
            .header(HOST, "192.168.1.42:8080")
            .header("sec-fetch-site", "cross-site")
            .header(ORIGIN, "https://evil.example")
            .body(Body::empty())
            .expect("req");
        req.extensions_mut().insert(ConnectInfo(tv_ip));
        let res = router(state.clone())
            .oneshot(req)
            .await
            .expect("cross-site");
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let err = body_json(res).await;
        assert_eq!(err["error"]["code"], "forbidden");
    }

    // Non-empty /v1/pair body without application/json -> 415 JSON envelope.
    let mut bad_ct = Request::post("/v1/pair")
        .header(CONTENT_TYPE, "text/plain")
        .body(Body::from("{}"))
        .expect("req");
    bad_ct.extensions_mut().insert(ConnectInfo(tv_ip));
    let res = router(state.clone()).oneshot(bad_ct).await.expect("bad ct");
    assert_eq!(res.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        body_json(res).await["error"]["code"],
        "unsupported_media_type"
    );

    // Legitimate TV start from the same IP still succeeds, and malformed Host
    // falls back cleanly to relative `/pair` + `/pair?code=...`.
    let mut legit = Request::post("/v1/pair")
        .header(HOST, ":::][[")
        .body(Body::empty())
        .expect("req");
    legit.extensions_mut().insert(ConnectInfo(tv_ip));
    let res = router(state.clone()).oneshot(legit).await.expect("legit");
    assert_eq!(res.status(), StatusCode::OK);
    let started = body_json(res).await;
    let user_code = started["user_code"].as_str().expect("user_code");
    assert_eq!(started["verify_url"], "/pair");
    assert_eq!(
        started["verify_url_complete"],
        format!("/pair?code={user_code}")
    );

    // 2. /v1/pair/poll requires application/json and rejects cross-site.
    let res = router(state.clone())
        .oneshot(
            Request::post("/v1/pair/poll")
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from(r#"{"device_code":"abc"}"#))
                .expect("req"),
        )
        .await
        .expect("poll bad ct");
    assert_eq!(res.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(
        body_json(res).await["error"]["code"],
        "unsupported_media_type"
    );

    // 3. Oversized bodies (> 4096 bytes) on /v1/pair and /v1/pair/poll return
    //    413 Payload Too Large with JSON ErrorEnvelope (not plain text).
    let oversized = format!(r#"{{"device_code":"{}"}}"#, "x".repeat(5000));
    for path in ["/v1/pair", "/v1/pair/poll"] {
        let res = router(state.clone())
            .oneshot(
                Request::post(path)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(oversized.clone()))
                    .expect("req"),
            )
            .await
            .expect("oversize");
        assert_eq!(res.status(), StatusCode::PAYLOAD_TOO_LARGE, "path={path}");
        assert!(
            res.headers()[CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("application/json"),
            "path={path}"
        );
        assert_eq!(
            body_json(res).await["error"]["code"],
            "payload_too_large",
            "path={path}"
        );
    }

    // 4. Unmatched /v1/* path -> 404 JSON ErrorEnvelope.
    let r_404 = router(state.clone())
        .oneshot(
            Request::get("/v1/does-not-exist")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("404");
    assert_eq!(r_404.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(r_404).await["error"]["code"], "not_found");

    // 5. Wrong HTTP method on /v1/* -> 405 JSON ErrorEnvelope.
    for req in [
        Request::get("/v1/pair").body(Body::empty()).expect("req"),
        Request::post("/v1/me").body(Body::empty()).expect("req"),
    ] {
        let r_405 = router(state.clone()).oneshot(req).await.expect("405");
        assert_eq!(r_405.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(
            body_json(r_405).await["error"]["code"],
            "method_not_allowed"
        );
    }
}
