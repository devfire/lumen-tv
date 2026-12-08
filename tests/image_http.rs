//! CLI-free end-to-end HTTP tests for Step 4: read-through disk cache +
//! `GET /v1/media/{id}/image` + `/healthz` + `/readyz`, driven directly
//! through Axum's `Router` with `tower::ServiceExt::oneshot` (no sockets,
//! no real sleeps).

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::header::{
    AGE, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_NONE_MATCH,
    X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{Request, StatusCode};
use lumen_tv::cache::{Clock, PassThroughCache, cache_key};
use lumen_tv::config::CacheConfig;
use lumen_tv::crypto::{MasterKey, SecretText};
use lumen_tv::db::Db;
use lumen_tv::db::accounts::AccountStatus;
use lumen_tv::http::{AppState, router, serve};
use lumen_tv::providers::google::GoogleImageOrigin;
use lumen_tv::providers::google::api::{ApiEndpoints, GoogleApi, RetryPolicy, http_client};
use lumen_tv::providers::google::auth::{AuthEndpoints, GoogleAuth};
use lumen_tv::providers::{FetchMeta, ImageOrigin, MediaRef, OriginError, SizeBucket};
use serde_json::Value;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{Notify, oneshot};
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).expect("rng");
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("lumen-http-test-{label}-{hex}"));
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

enum FakeReply {
    Bytes {
        bytes: Vec<u8>,
        content_type: String,
    },
    Gated {
        started: Arc<Notify>,
        release: Arc<Notify>,
        bytes: Vec<u8>,
        content_type: String,
    },
    Error(OriginError),
}

struct FakeOrigin {
    calls: AtomicUsize,
    seen_buckets: Mutex<Vec<SizeBucket>>,
    replies: Mutex<VecDeque<FakeReply>>,
}

impl FakeOrigin {
    fn new(replies: Vec<FakeReply>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            seen_buckets: Mutex::new(Vec::new()),
            replies: Mutex::new(replies.into()),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn seen_buckets(&self) -> Vec<SizeBucket> {
        self.seen_buckets.lock().expect("lock").clone()
    }
}

#[async_trait]
impl ImageOrigin for FakeOrigin {
    async fn fetch_image(
        &self,
        _item: &MediaRef,
        size: SizeBucket,
        _max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
        _cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<FetchMeta, OriginError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen_buckets.lock().expect("lock").push(size);
        let reply = self.replies.lock().expect("lock").pop_front();
        match reply {
            Some(FakeReply::Bytes {
                bytes,
                content_type,
            }) => {
                out.write_all(&bytes)
                    .await
                    .map_err(|e| OriginError::Upstream(e.to_string()))?;
                Ok(FetchMeta {
                    content_type,
                    bytes: u64::try_from(bytes.len()).expect("len"),
                })
            }
            Some(FakeReply::Gated {
                started,
                release,
                bytes,
                content_type,
            }) => {
                started.notify_one();
                release.notified().await;
                out.write_all(&bytes)
                    .await
                    .map_err(|e| OriginError::Upstream(e.to_string()))?;
                Ok(FetchMeta {
                    content_type,
                    bytes: u64::try_from(bytes.len()).expect("len"),
                })
            }
            Some(FakeReply::Error(err)) => Err(err),
            None => Err(OriginError::Upstream("fake origin out of replies".into())),
        }
    }
}

async fn seed_db_with_photo(is_locked: bool) -> (Db, i64, i64, String) {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let account_id = sqlx::query(
        "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'tv@example.com', 0)",
    )
    .execute(db.pool())
    .await
    .expect("acct")
    .last_insert_rowid();
    let media_id = sqlx::query(
        "INSERT INTO media_items \
         (account_id, provider, provider_key, dedup_key, kind, width, height, content_version, is_locked) \
         VALUES (?, 'google', 'MEDIA_KEY_1', 'DEDUP_1', 'photo', 4000, 3000, 7, ?)",
    )
    .bind(account_id)
    .bind(i64::from(is_locked))
    .execute(db.pool())
    .await
    .expect("media")
    .last_insert_rowid();
    let (_device, token) = db
        .create_device_direct("Test TV", &[account_id], 0)
        .await
        .expect("device");
    (
        db,
        account_id,
        media_id,
        format!("Bearer {}", token.expose()),
    )
}

fn test_cache_config() -> CacheConfig {
    CacheConfig {
        ttl_secs: 60,
        grace_secs: 300,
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

#[tokio::test]
async fn healthz_and_readyz_reflect_draining_state() {
    let (db, _acct, _media_id, _auth) = seed_db_with_photo(false).await;
    let dir = TestDir::new("health");
    let origin = Arc::new(FakeOrigin::new(vec![]));
    let cache = PassThroughCache::new(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        test_cache_config(),
    );
    let state = AppState::new(db, cache);

    let res = router(state.clone())
        .oneshot(Request::get("/healthz").body(Body::empty()).expect("req"))
        .await
        .expect("healthz");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_json(res).await["status"], "ok");

    let res = router(state.clone())
        .oneshot(Request::get("/readyz").body(Body::empty()).expect("req"))
        .await
        .expect("readyz");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(body_json(res).await["status"], "ready");

    // Flip draining: liveness stays 200, readiness flips to 503.
    state.set_draining(true);
    let res = router(state.clone())
        .oneshot(Request::get("/healthz").body(Body::empty()).expect("req"))
        .await
        .expect("healthz draining");
    assert_eq!(res.status(), StatusCode::OK);

    let res = router(state)
        .oneshot(Request::get("/readyz").body(Body::empty()).expect("req"))
        .await
        .expect("readyz draining");
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(res).await["status"], "draining");
}

#[tokio::test]
async fn image_miss_then_hit_sets_headers_and_supports_if_none_match_304() {
    let (db, _acct, media_id, auth) = seed_db_with_photo(false).await;
    let dir = TestDir::new("miss-hit-304");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let jpeg = b"\xff\xd8\xff\xe0hello-jpeg-world".to_vec();
    let origin = Arc::new(FakeOrigin::new(vec![FakeReply::Bytes {
        bytes: jpeg.clone(),
        content_type: "image/jpeg".to_string(),
    }]));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_cache_config(),
        clock.clone(),
    );
    let state = AppState::new(db, cache);

    // 1. First request -> MISS
    let uri = format!("/v1/media/{media_id}/image?size=1080p");
    let res1 = router(state.clone())
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res1.status(), StatusCode::OK);
    assert_eq!(res1.headers()["x-cache"], "MISS");
    assert_eq!(res1.headers()[CONTENT_TYPE], "image/jpeg");
    assert_eq!(
        res1.headers()[CONTENT_LENGTH],
        jpeg.len().to_string().as_str()
    );
    assert_eq!(res1.headers()[CACHE_CONTROL], "private, max-age=60");
    assert_eq!(res1.headers()[AGE], "0");
    assert_eq!(res1.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
    let etag = res1.headers()[ETAG].to_str().expect("etag").to_string();
    assert!(etag.starts_with('"') && etag.ends_with('"'));
    assert_eq!(body_bytes(res1).await, jpeg);
    assert_eq!(origin.calls(), 1);

    // 2. Second request after 12s -> HIT
    clock.advance_secs(12);
    let res2 = router(state.clone())
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res2.status(), StatusCode::OK);
    assert_eq!(res2.headers()["x-cache"], "HIT");
    assert_eq!(res2.headers()[AGE], "12");
    assert_eq!(res2.headers()[ETAG], etag.as_str());
    assert_eq!(body_bytes(res2).await, jpeg);
    assert_eq!(origin.calls(), 1);

    // 3. Conditional GET with matching ETag -> 304 Not Modified, empty body.
    let res3 = router(state.clone())
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .header(IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res3.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(res3.headers()["x-cache"], "HIT");
    assert_eq!(res3.headers()[ETAG], etag.as_str());
    assert!(body_bytes(res3).await.is_empty());

    // 4. Weak ETag also matches on GET -> 304.
    let weak = format!("W/{etag}");
    let res4 = router(state.clone())
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .header(IF_NONE_MATCH, weak)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res4.status(), StatusCode::NOT_MODIFIED);

    // 5. Non-matching ETag -> 200 with full body.
    let res5 = router(state)
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .header(IF_NONE_MATCH, "\"different\"")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res5.status(), StatusCode::OK);
    assert_eq!(body_bytes(res5).await, jpeg);
    assert_eq!(origin.calls(), 1);
}

#[tokio::test]
async fn ttl_expiry_and_grace_stale_if_error_over_http() {
    let (db, _acct, media_id, auth) = seed_db_with_photo(false).await;
    let dir = TestDir::new("http-grace");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(FakeOrigin::new(vec![
        FakeReply::Bytes {
            bytes: b"v1-photo".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        FakeReply::Error(OriginError::Upstream("google 503".into())),
        FakeReply::Bytes {
            bytes: b"v2-refreshed".to_vec(),
            content_type: "image/webp".to_string(),
        },
    ]));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_cache_config(),
        clock.clone(),
    );
    let state = AppState::new(db, cache);
    let uri = format!("/v1/media/{media_id}/image?size=720p");

    // Seed cache.
    let res = router(state.clone())
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["x-cache"], "MISS");
    assert_eq!(body_bytes(res).await, b"v1-photo");

    // Advance past TTL (60s) into grace; origin fails -> served STALE.
    clock.advance_secs(90);
    let res = router(state.clone())
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["x-cache"], "STALE");
    assert_eq!(res.headers()[AGE], "90");
    assert_eq!(body_bytes(res).await, b"v1-photo");

    // Origin recovers -> refetch succeeds with MISS and fresh bytes.
    let res = router(state)
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["x-cache"], "MISS");
    assert_eq!(res.headers()[CONTENT_TYPE], "image/webp");
    assert_eq!(body_bytes(res).await, b"v2-refreshed");
    assert_eq!(origin.calls(), 3);
}

#[tokio::test]
async fn ttl_refresh_changes_etag_and_invalidates_if_none_match() {
    let (db, _acct, media_id, auth) = seed_db_with_photo(false).await;
    let dir = TestDir::new("etag-refresh");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(FakeOrigin::new(vec![
        FakeReply::Bytes {
            bytes: b"v1-photo-bytes".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        FakeReply::Bytes {
            bytes: b"v2-updated-photo-bytes-longer".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        FakeReply::Bytes {
            bytes: b"v2-updated-photo-bytes-longer".to_vec(),
            content_type: "image/webp".to_string(),
        },
        FakeReply::Bytes {
            bytes: b"v2-updated-photo-bytes-longer".to_vec(),
            content_type: "image/webp".to_string(),
        },
    ]));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_cache_config(),
        clock.clone(),
    );
    let state = AppState::new(db, cache);
    let uri = format!("/v1/media/{media_id}/image?size=1080p");

    // 1. Seed cache with v1 and capture ETag.
    let res1 = router(state.clone())
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("v1");
    assert_eq!(res1.status(), StatusCode::OK);
    assert_eq!(res1.headers()["x-cache"], "MISS");
    let etag_v1 = res1.headers()[ETAG].to_str().expect("etag v1").to_string();
    assert_eq!(body_bytes(res1).await, b"v1-photo-bytes");

    // 2. While fresh, If-None-Match with v1 ETag returns 304.
    let res_304 = router(state.clone())
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .header(IF_NONE_MATCH, &etag_v1)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("304");
    assert_eq!(res_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(res_304.headers()[ETAG], etag_v1.as_str());

    // 3. After TTL expiry, origin returns different bytes: old If-None-Match
    // must receive 200 OK with a new ETag and the refreshed bytes (not 304).
    clock.advance_secs(61);
    let res2 = router(state.clone())
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .header(IF_NONE_MATCH, &etag_v1)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("v2");
    assert_eq!(res2.status(), StatusCode::OK);
    assert_eq!(res2.headers()["x-cache"], "MISS");
    assert_eq!(res2.headers()[CONTENT_TYPE], "image/jpeg");
    assert_eq!(
        res2.headers()[CONTENT_LENGTH],
        b"v2-updated-photo-bytes-longer".len().to_string().as_str()
    );
    let etag_v2 = res2.headers()[ETAG].to_str().expect("etag v2").to_string();
    assert_ne!(etag_v2, etag_v1, "ETag must change when bytes change");
    assert_eq!(body_bytes(res2).await, b"v2-updated-photo-bytes-longer");

    // 4. Conditional GET with the new v2 ETag now returns 304 Not Modified.
    let res2_304 = router(state.clone())
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .header(IF_NONE_MATCH, &etag_v2)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("v2 304");
    assert_eq!(res2_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(res2_304.headers()["x-cache"], "HIT");
    assert_eq!(res2_304.headers()[ETAG], etag_v2.as_str());

    // 5. After TTL expiry, same bytes with a different Content-Type also
    // changes ETag so conditional GET receives 200 OK with the new Content-Type.
    clock.advance_secs(61);
    let res3 = router(state.clone())
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .header(IF_NONE_MATCH, &etag_v2)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("v3");
    assert_eq!(res3.status(), StatusCode::OK);
    assert_eq!(res3.headers()[CONTENT_TYPE], "image/webp");
    let etag_v3 = res3.headers()[ETAG].to_str().expect("etag v3").to_string();
    assert_ne!(
        etag_v3, etag_v2,
        "ETag must change when Content-Type changes"
    );
    assert_eq!(body_bytes(res3).await, b"v2-updated-photo-bytes-longer");

    // 6. After TTL expiry, identical bytes + Content-Type yields the same ETag
    // and honors If-None-Match with 304 Not Modified.
    clock.advance_secs(61);
    let res4 = router(state)
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .header(IF_NONE_MATCH, &etag_v3)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("v4 304");
    assert_eq!(res4.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(res4.headers()[ETAG], etag_v3.as_str());
    assert!(body_bytes(res4).await.is_empty());
    assert_eq!(origin.calls(), 4);
}

#[tokio::test]
async fn content_length_matches_opened_file_metadata_under_concurrent_replacement() {
    let (db, _acct, media_id, auth) = seed_db_with_photo(false).await;
    let dir = TestDir::new("content-length-fd");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(FakeOrigin::new(vec![FakeReply::Bytes {
        bytes: b"short".to_vec(),
        content_type: "image/jpeg".to_string(),
    }]));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        test_cache_config(),
        clock,
    );
    let state = AppState::new(db.clone(), cache);
    let uri = format!("/v1/media/{media_id}/image?size=1080p");

    // Seed cache with a 5-byte image (DB row records bytes = 5).
    let res1 = router(state.clone())
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("seed");
    assert_eq!(res1.status(), StatusCode::OK);
    assert_eq!(res1.headers()[CONTENT_LENGTH], "5");
    assert_eq!(body_bytes(res1).await, b"short");

    // Simulate a concurrent TTL refresh atomically renaming a differently-sized
    // file onto the cached path while the caller still holds stale DB metadata
    // (`bytes = 5`).
    let rec = db
        .get_media_item(media_id)
        .await
        .expect("get media")
        .expect("media exists");
    let key = cache_key(&MediaRef::from(&rec), SizeBucket::P1080);
    let entry = db
        .get_cache_entry(&key)
        .await
        .expect("get cache entry")
        .expect("entry exists");
    let file_path = dir.path().join(entry.path.expect("path"));
    let replacement = b"much-longer-concurrently-refreshed-payload";
    let tmp_path = dir.path().join("replacement.tmp");
    std::fs::write(&tmp_path, replacement).expect("write tmp");
    std::fs::rename(&tmp_path, &file_path).expect("atomic rename");

    // Response Content-Length must match the opened file's actual length (42),
    // not the stale DB byte count (5).
    let res2 = router(state)
        .oneshot(
            Request::get(&uri)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("served");
    assert_eq!(res2.status(), StatusCode::OK);
    assert_eq!(
        res2.headers()[CONTENT_LENGTH],
        replacement.len().to_string().as_str()
    );
    let body = body_bytes(res2).await;
    assert_eq!(body, replacement);
}

#[tokio::test]
async fn error_envelopes_buckets_unknown_query_and_locked_item() {
    let (db, _acct, media_id, auth) = seed_db_with_photo(false).await;
    let dir = TestDir::new("http-errors");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(FakeOrigin::new(vec![
        FakeReply::Bytes {
            bytes: b"img-720".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        FakeReply::Bytes {
            bytes: b"img-4k".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        FakeReply::Error(OriginError::NeedsRelink),
    ]));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_cache_config(),
        clock,
    );
    let state = AppState::new(db, cache);

    // Distinct buckets produce distinct origin calls and cached objects.
    let res = router(state.clone())
        .oneshot(
            Request::get(format!("/v1/media/{media_id}/image?size=720p"))
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("720p");
    assert_eq!(body_bytes(res).await, b"img-720");

    let res = router(state.clone())
        .oneshot(
            Request::get(format!("/v1/media/{media_id}/image?size=4k"))
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("4k");
    assert_eq!(body_bytes(res).await, b"img-4k");
    assert_eq!(
        origin.seen_buckets(),
        vec![SizeBucket::P720, SizeBucket::P4k]
    );

    // Default bucket (1080p) hits NeedsRelink -> 409 + TV error envelope.
    let res = router(state.clone())
        .oneshot(
            Request::get(format!("/v1/media/{media_id}/image"))
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("relink");
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(res).await["error"]["code"], "needs_relink");

    // Invalid size bucket -> 400 bad_request envelope.
    let res = router(state.clone())
        .oneshot(
            Request::get(format!("/v1/media/{media_id}/image?size=999p"))
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("bad size");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(res).await["error"]["code"], "bad_request");

    // Unknown query parameter rejected (deny_unknown_fields) -> 400 bad_request.
    let res = router(state.clone())
        .oneshot(
            Request::get(format!("/v1/media/{media_id}/image?size=1080p&evil=1"))
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("unknown query");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_json(res).await["error"]["code"], "bad_request");

    // Missing media id -> 404 not_found envelope.
    let res = router(state)
        .oneshot(
            Request::get("/v1/media/999999/image")
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("missing");
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(res).await["error"]["code"], "not_found");

    // Locked media item -> 404 not_found (origin never called).
    let (db_locked, _acct, locked_id, locked_auth) = seed_db_with_photo(true).await;
    let dir_locked = TestDir::new("http-locked");
    let origin_locked = Arc::new(FakeOrigin::new(vec![]));
    let cache_locked = PassThroughCache::new(
        db_locked.clone(),
        origin_locked.clone(),
        dir_locked.path().to_path_buf(),
        test_cache_config(),
    );
    let res = router(AppState::new(db_locked, cache_locked))
        .oneshot(
            Request::get(format!("/v1/media/{locked_id}/image"))
                .header(AUTHORIZATION, &locked_auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("locked");
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert_eq!(origin_locked.calls(), 0);
}

#[tokio::test]
async fn image_endpoint_rejects_trashed_archived_locked_and_non_photo_items() {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let account_id = sqlx::query(
        "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'privacy@example.com', 0)",
    )
    .execute(db.pool())
    .await
    .expect("acct")
    .last_insert_rowid();

    let (_device, token) = db
        .create_device_direct("Living Room TV", &[account_id], 0)
        .await
        .expect("device");
    let auth = format!("Bearer {}", token.expose());

    struct SeedItem {
        label: &'static str,
        kind: &'static str,
        is_trashed: i64,
        is_archived: i64,
        is_locked: i64,
    }

    let ineligible = [
        SeedItem {
            label: "trashed",
            kind: "photo",
            is_trashed: 1,
            is_archived: 0,
            is_locked: 0,
        },
        SeedItem {
            label: "archived",
            kind: "photo",
            is_trashed: 0,
            is_archived: 1,
            is_locked: 0,
        },
        SeedItem {
            label: "locked",
            kind: "photo",
            is_trashed: 0,
            is_archived: 0,
            is_locked: 1,
        },
        SeedItem {
            label: "video",
            kind: "video",
            is_trashed: 0,
            is_archived: 0,
            is_locked: 0,
        },
        SeedItem {
            label: "other",
            kind: "other",
            is_trashed: 0,
            is_archived: 0,
            is_locked: 0,
        },
    ];

    let mut ineligible_ids = Vec::new();
    for item in &ineligible {
        let id = sqlx::query(
            "INSERT INTO media_items \
             (account_id, provider, provider_key, dedup_key, kind, width, height, content_version, \
              is_trashed, is_archived, is_locked) \
             VALUES (?, 'google', ?, ?, ?, 1920, 1080, 1, ?, ?, ?)",
        )
        .bind(account_id)
        .bind(format!("KEY_{}", item.label))
        .bind(format!("DEDUP_{}", item.label))
        .bind(item.kind)
        .bind(item.is_trashed)
        .bind(item.is_archived)
        .bind(item.is_locked)
        .execute(db.pool())
        .await
        .expect("insert ineligible media")
        .last_insert_rowid();
        ineligible_ids.push((item.label, id));
    }

    let eligible_id = sqlx::query(
        "INSERT INTO media_items \
         (account_id, provider, provider_key, dedup_key, kind, width, height, content_version) \
         VALUES (?, 'google', 'KEY_eligible', 'DEDUP_eligible', 'photo', 1920, 1080, 1)",
    )
    .bind(account_id)
    .execute(db.pool())
    .await
    .expect("insert eligible media")
    .last_insert_rowid();

    let dir = TestDir::new("http-ineligible");
    let origin = Arc::new(FakeOrigin::new(vec![FakeReply::Bytes {
        bytes: b"eligible-jpeg-bytes".to_vec(),
        content_type: "image/jpeg".to_string(),
    }]));
    let cache = PassThroughCache::new(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_cache_config(),
    );
    let state = AppState::new(db.clone(), cache);

    // Every ineligible item returns 404 not_found without ever touching the origin.
    for (label, id) in &ineligible_ids {
        let res = router(state.clone())
            .oneshot(
                Request::get(format!("/v1/media/{id}/image?size=1080p"))
                    .header(AUTHORIZATION, &auth)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(
            res.status(),
            StatusCode::NOT_FOUND,
            "ineligible item {label:?} must return 404"
        );
        assert_eq!(body_json(res).await["error"]["code"], "not_found");
    }
    assert_eq!(origin.calls(), 0);

    // Eligible photo is served and cached normally.
    let eligible_uri = format!("/v1/media/{eligible_id}/image?size=1080p");
    let ok_res = router(state.clone())
        .oneshot(
            Request::get(&eligible_uri)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("eligible resp");
    assert_eq!(ok_res.status(), StatusCode::OK);
    let etag = ok_res.headers()[ETAG].to_str().expect("etag").to_string();
    assert_eq!(body_bytes(ok_res).await, b"eligible-jpeg-bytes");
    assert_eq!(origin.calls(), 1);

    // Once a previously cached photo is trashed, it must immediately return 404
    // (even on a conditional GET with the previously valid ETag) and never serve
    // cached bytes or return 304.
    sqlx::query("UPDATE media_items SET is_trashed = 1 WHERE id = ?")
        .bind(eligible_id)
        .execute(db.pool())
        .await
        .expect("trash photo");

    let trashed_res = router(state)
        .oneshot(
            Request::get(&eligible_uri)
                .header(AUTHORIZATION, &auth)
                .header(IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("trashed resp");
    assert_eq!(trashed_res.status(), StatusCode::NOT_FOUND);
    assert_eq!(body_json(trashed_res).await["error"]["code"], "not_found");
    assert_eq!(origin.calls(), 1);
}

#[tokio::test]
async fn google_image_origin_fetches_scaled_thumbnail_and_marks_relink_on_bad_auth() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/bearer"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("Auth=bearer-1\nExpiry=4102444800\n"),
        )
        .expect(1)
        .mount(&server)
        .await;
    // 4000x3000 scaled into 1080p bucket = 1440x1080, content_version = 7.
    Mock::given(method("GET"))
        .and(path("/gpa/MEDIA_KEY_1=k-sg-w1440-h1080-rj-iv7-no"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "image/jpeg")
                .set_body_bytes(b"real-google-jpeg".to_vec()),
        )
        .expect(1)
        .mount(&server)
        .await;

    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let key = Arc::new(MasterKey::generate().expect("key"));
    let acct = db
        .upsert_google_account(
            &key,
            "user@example.com",
            &SecretText::new("master-token"),
            "0123456789abcdef",
        )
        .await
        .expect("upsert");
    let media_id = sqlx::query(
        "INSERT INTO media_items \
         (account_id, provider, provider_key, dedup_key, kind, width, height, content_version) \
         VALUES (?, 'google', 'MEDIA_KEY_1', 'D1', 'photo', 4000, 3000, 7)",
    )
    .bind(acct.id)
    .execute(db.pool())
    .await
    .expect("media")
    .last_insert_rowid();

    let client = http_client().expect("client");
    let auth = GoogleAuth::with_parts(client.clone(), AuthEndpoints::under_base(&server.uri()));
    let api = GoogleApi::with_parts(
        client,
        ApiEndpoints {
            library: format!("{}/library", server.uri()),
            thumbnail_base: format!("{}/gpa", server.uri()),
        },
    )
    .with_retry_policy(RetryPolicy {
        max_attempts: 2,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(5),
        per_attempt_timeout: Duration::from_secs(2),
        overall_deadline: Duration::from_secs(5),
        use_jitter: false,
    });
    let origin = Arc::new(GoogleImageOrigin::new(db.clone(), key.clone(), auth, api));
    let dir = TestDir::new("google-origin");
    let cache = PassThroughCache::new(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        test_cache_config(),
    );
    let state = AppState::new(db.clone(), cache);

    let (_dev1, tok1) = db
        .create_device_direct("TV 1", &[acct.id], 0)
        .await
        .expect("dev1");
    let auth1 = format!("Bearer {}", tok1.expose());

    // First fetch goes through GoogleImageOrigin -> wiremock -> disk cache.
    let res = router(state.clone())
        .oneshot(
            Request::get(format!("/v1/media/{media_id}/image?size=1080p"))
                .header(AUTHORIZATION, &auth1)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()["x-cache"], "MISS");
    assert_eq!(body_bytes(res).await, b"real-google-jpeg");
    server.verify().await;

    // Now test NeedsRelink propagation on a second account with BadAuthentication.
    let bad_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/bearer"))
        .respond_with(ResponseTemplate::new(403).set_body_string("Error=BadAuthentication\n"))
        .expect(1)
        .mount(&bad_server)
        .await;
    let bad_acct = db
        .upsert_google_account(
            &key,
            "revoked@example.com",
            &SecretText::new("dead-master"),
            "fedcba9876543210",
        )
        .await
        .expect("bad acct");
    let bad_media_id = sqlx::query(
        "INSERT INTO media_items \
         (account_id, provider, provider_key, dedup_key, kind, width, height, content_version) \
         VALUES (?, 'google', 'REVOKED_KEY', 'D2', 'photo', 1000, 1000, 1)",
    )
    .bind(bad_acct.id)
    .execute(db.pool())
    .await
    .expect("bad media")
    .last_insert_rowid();

    let bad_client = http_client().expect("client");
    let bad_auth = GoogleAuth::with_parts(
        bad_client.clone(),
        AuthEndpoints::under_base(&bad_server.uri()),
    );
    let bad_api = GoogleApi::with_parts(
        bad_client,
        ApiEndpoints {
            library: format!("{}/library", bad_server.uri()),
            thumbnail_base: format!("{}/gpa", bad_server.uri()),
        },
    );
    let bad_origin = Arc::new(GoogleImageOrigin::new(db.clone(), key, bad_auth, bad_api));
    let bad_dir = TestDir::new("google-relink");
    let bad_cache = PassThroughCache::new(
        db.clone(),
        bad_origin,
        bad_dir.path().to_path_buf(),
        test_cache_config(),
    );

    let (_dev2, tok2) = db
        .create_device_direct("TV 2", &[bad_acct.id], 0)
        .await
        .expect("dev2");
    let auth2 = format!("Bearer {}", tok2.expose());

    let res = router(AppState::new(db.clone(), bad_cache))
        .oneshot(
            Request::get(format!("/v1/media/{bad_media_id}/image?size=720p"))
                .header(AUTHORIZATION, &auth2)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("relink resp");
    assert_eq!(res.status(), StatusCode::CONFLICT);
    assert_eq!(body_json(res).await["error"]["code"], "needs_relink");

    // Verify account status was persisted as NeedsRelink.
    let updated = db
        .get_account(bad_acct.id)
        .await
        .expect("get")
        .expect("some");
    assert_eq!(updated.status, AccountStatus::NeedsRelink);
    bad_server.verify().await;
}

#[tokio::test]
async fn serve_graceful_shutdown_flips_readyz_drains_in_flight_fetch_and_blocks_prefetch() {
    let (db, acct, media_id, auth) = seed_db_with_photo(false).await;
    let dir = TestDir::new("serve-drain-clean");
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let expected_bytes = b"\xff\xd8\xff\xe0drained-over-http".to_vec();
    let origin = Arc::new(FakeOrigin::new(vec![
        FakeReply::Gated {
            started: started.clone(),
            release: release.clone(),
            bytes: expected_bytes.clone(),
            content_type: "image/jpeg".to_string(),
        },
        FakeReply::Bytes {
            bytes: b"should-not-be-prefetched".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
    ]));
    let cache = PassThroughCache::new(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_cache_config(),
    );
    let state = AppState::new(db.clone(), cache);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_handle = tokio::spawn({
        let state = state.clone();
        async move {
            serve(
                listener,
                state,
                async move {
                    drop(shutdown_rx.await);
                },
                Duration::from_secs(5),
            )
            .await
        }
    });

    // Before shutdown: both /healthz and /readyz return 200.
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");
    let ready_before = client
        .get(format!("http://{addr}/readyz"))
        .send()
        .await
        .expect("readyz before");
    assert_eq!(ready_before.status(), reqwest::StatusCode::OK);

    // Start a slow/gated image request over real TCP.
    let img_req = tokio::spawn({
        let client = client.clone();
        let auth = auth.clone();
        async move {
            client
                .get(format!(
                    "http://{addr}/v1/media/{media_id}/image?size=1080p"
                ))
                .header(AUTHORIZATION, auth)
                .send()
                .await
        }
    });

    // Wait until the handler has entered the gated cache download.
    started.notified().await;

    // Trigger graceful shutdown while the fetch is in flight.
    shutdown_tx.send(()).expect("send shutdown");
    while !state.is_draining() {
        tokio::task::yield_now().await;
    }

    // Readiness flips immediately to 503 while liveness stays 200.
    let ready_during = router(state.clone())
        .oneshot(Request::get("/readyz").body(Body::empty()).expect("req"))
        .await
        .expect("readyz during drain");
    assert_eq!(ready_during.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body_json(ready_during).await["status"], "draining");

    let health_during = router(state.clone())
        .oneshot(Request::get("/healthz").body(Body::empty()).expect("req"))
        .await
        .expect("healthz during drain");
    assert_eq!(health_during.status(), StatusCode::OK);
    assert_eq!(body_json(health_during).await["status"], "ok");

    // New prefetches attempted while draining must be ignored.
    state.cache.prefetch(vec![(
        MediaRef {
            media_id: 999,
            account_id: acct,
            provider: lumen_tv::providers::ProviderKind::Google,
            provider_key: "IGNORED_PREFETCH".to_string(),
            content_version: 1,
            width: Some(1920),
            height: Some(1080),
        },
        SizeBucket::P720,
    )]);
    tokio::task::yield_now().await;
    assert_eq!(origin.calls(), 1, "prefetch must not spawn while draining");

    // Release the gated origin; the in-flight HTTP response must complete cleanly.
    release.notify_one();
    let img_resp = img_req
        .await
        .expect("client task")
        .expect("in-flight HTTP request must succeed during drain");
    assert_eq!(img_resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        img_resp
            .headers()
            .get("x-cache")
            .and_then(|v| v.to_str().ok()),
        Some("MISS")
    );
    let bytes = img_resp.bytes().await.expect("image body");
    assert_eq!(bytes.as_ref(), expected_bytes.as_slice());

    let report = server_handle
        .await
        .expect("server join")
        .expect("server clean shutdown");
    assert!(!report.is_truncated(), "expected clean drain: {report:?}");
    assert!(!report.http_timed_out);
    assert!(!report.cache.timed_out);
    assert_eq!(report.cache.aborted, 0);
    assert!(report.cache.completed >= 1);
    assert_eq!(origin.calls(), 1);
}

#[tokio::test]
async fn serve_shutdown_deadline_truncates_stuck_fetch_without_hanging() {
    let (db, _acct, media_id, auth) = seed_db_with_photo(false).await;
    let dir = TestDir::new("serve-drain-timeout");
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let origin = Arc::new(FakeOrigin::new(vec![FakeReply::Gated {
        started: started.clone(),
        release,
        bytes: b"never-released".to_vec(),
        content_type: "image/jpeg".to_string(),
    }]));
    let cache = PassThroughCache::new(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        test_cache_config(),
    );
    let state = AppState::new(db, cache);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local_addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let server_handle = tokio::spawn({
        let state = state.clone();
        async move {
            serve(
                listener,
                state,
                async move {
                    drop(shutdown_rx.await);
                },
                Duration::from_secs(30),
            )
            .await
        }
    });

    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("http client");
    let img_req = tokio::spawn(async move {
        client
            .get(format!(
                "http://{addr}/v1/media/{media_id}/image?size=1080p"
            ))
            .header(AUTHORIZATION, auth)
            .send()
            .await
    });

    // Wait until the real TCP request is parked inside the gated origin.
    started.notified().await;

    // Pause Tokio time now that TCP delivery is done so the 30s drain deadline
    // fires deterministically in 0ms of wall-clock time.
    tokio::time::pause();
    shutdown_tx.send(()).expect("send shutdown");
    while !state.is_draining() {
        tokio::task::yield_now().await;
    }

    // Confirm /readyz -> 503 while /healthz -> 200 before advancing the clock.
    let ready_during = router(state.clone())
        .oneshot(Request::get("/readyz").body(Body::empty()).expect("req"))
        .await
        .expect("readyz");
    assert_eq!(ready_during.status(), StatusCode::SERVICE_UNAVAILABLE);
    let health_during = router(state)
        .oneshot(Request::get("/healthz").body(Body::empty()).expect("req"))
        .await
        .expect("healthz");
    assert_eq!(health_during.status(), StatusCode::OK);

    // Advance past the 30s drain deadline; server must truncate and exit promptly.
    tokio::time::advance(Duration::from_secs(31)).await;
    let report = server_handle
        .await
        .expect("server join")
        .expect("server returns report on deadline expiry");
    assert!(
        report.is_truncated(),
        "expected truncated drain: {report:?}"
    );
    assert!(report.http_timed_out);
    assert!(report.cache.timed_out);
    assert!(report.cache.aborted >= 1);

    // Abort the test client task (the server already dropped the connection).
    img_req.abort();
}

#[tokio::test]
async fn oversized_and_invalid_content_type_responses_are_negatively_cached_as_502() {
    let (db, _acct, media_id, auth) = seed_db_with_photo(false).await;
    let dir = TestDir::new("http-neg-permanent");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(FakeOrigin::new(vec![
        FakeReply::Error(OriginError::TooLarge { max_bytes: 65536 }),
        FakeReply::Error(OriginError::InvalidContentType("text/html".into())),
        FakeReply::Bytes {
            bytes: b"ok-after-neg-ttl".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
    ]));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_cache_config(),
        clock.clone(),
    );
    let state = AppState::new(db, cache);

    // 1. Oversized item at 1080p -> 502 upstream_error, negatively cached.
    let uri_1080 = format!("/v1/media/{media_id}/image?size=1080p");
    let res1 = router(state.clone())
        .oneshot(
            Request::get(&uri_1080)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res1.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(body_json(res1).await["error"]["code"], "upstream_error");
    assert_eq!(origin.calls(), 1);

    // Repeat within neg_ttl (30s): still 502 without hitting origin again.
    clock.advance_secs(10);
    let res2 = router(state.clone())
        .oneshot(
            Request::get(&uri_1080)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res2.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(body_json(res2).await["error"]["code"], "upstream_error");
    assert_eq!(origin.calls(), 1);

    // 2. Invalid content-type at 720p -> 502 upstream_error, negatively cached.
    let uri_720 = format!("/v1/media/{media_id}/image?size=720p");
    let res3 = router(state.clone())
        .oneshot(
            Request::get(&uri_720)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res3.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(body_json(res3).await["error"]["code"], "upstream_error");
    assert_eq!(origin.calls(), 2);

    let res4 = router(state.clone())
        .oneshot(
            Request::get(&uri_720)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res4.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(origin.calls(), 2);

    // 3. Past neg_ttl -> retries origin and serves 200 OK.
    clock.advance_secs(31);
    let res5 = router(state)
        .oneshot(
            Request::get(&uri_1080)
                .header(AUTHORIZATION, &auth)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(res5.status(), StatusCode::OK);
    assert_eq!(body_bytes(res5).await, b"ok-after-neg-ttl");
    assert_eq!(origin.calls(), 3);
}
