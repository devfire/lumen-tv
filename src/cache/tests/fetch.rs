//! Fetch, freshness, grace, and negative-cache behaviour.

use super::*;
use crate::providers::OriginError;

#[tokio::test]
async fn miss_then_hit_serves_from_disk_with_one_origin_call() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("miss-hit");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Image {
        bytes: b"jpeg-payload-1".to_vec(),
        content_type: "image/jpeg".to_string(),
    }]));
    let cache = PassThroughCache::with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    );
    let item = media(acct, "MK1");

    let hit1 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("miss");
    assert_eq!(hit1.status, CacheStatus::Miss);
    assert_eq!(hit1.age_secs, 0);
    assert_eq!(hit1.content_type, "image/jpeg");
    assert_eq!(std::fs::read(&hit1.path).expect("file"), b"jpeg-payload-1");

    clock.advance_secs(10);
    let hit2 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("hit");
    assert_eq!(hit2.status, CacheStatus::Hit);
    assert_eq!(hit2.age_secs, 10);
    assert_eq!(hit2.path, hit1.path);
    assert_eq!(origin.calls(), 1);
}

#[tokio::test]
async fn ttl_expiry_refetches_fresh_object() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("ttl-refetch");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Image {
            bytes: b"old-bytes".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Image {
            bytes: b"new-bytes-v2".to_vec(),
            content_type: "image/webp".to_string(),
        },
    ]));
    let cache = PassThroughCache::with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    );
    let item = media(acct, "MK_TTL");

    let h1 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("first");
    assert_eq!(std::fs::read(&h1.path).expect("read"), b"old-bytes");

    clock.advance_secs(61); // past 60s ttl
    let h2 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("refetch");
    assert_eq!(h2.status, CacheStatus::Miss);
    assert_eq!(h2.content_type, "image/webp");
    assert_ne!(h2.etag, h1.etag);
    assert_eq!(std::fs::read(&h2.path).expect("read"), b"new-bytes-v2");
    assert_eq!(origin.calls(), 2);
}

#[tokio::test]
async fn etag_tracks_representation_bytes_and_content_type_across_hit_refresh_and_stale() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("etag-content");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Image {
            bytes: b"v1-bytes".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        // Same bytes and same content-type after TTL -> identical ETag.
        ScriptedResponse::Image {
            bytes: b"v1-bytes".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        // Different bytes, same content-type -> new ETag.
        ScriptedResponse::Image {
            bytes: b"v2-bytes-updated".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        // Same bytes as v2, different content-type -> new ETag.
        ScriptedResponse::Image {
            bytes: b"v2-bytes-updated".to_vec(),
            content_type: "image/webp".to_string(),
        },
        // Transient origin error inside grace -> STALE preserves v2/webp ETag.
        ScriptedResponse::Error(OriginError::Upstream("503".into())),
    ]));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    );
    let item = media(acct, "MK_ETAG");

    let h1 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("v1 miss");
    assert_ne!(h1.etag, h1.key, "ETag must not be hardcoded to cache key");
    let row1 = db
        .get_cache_entry(&h1.key)
        .await
        .expect("db get")
        .expect("row");
    assert_eq!(row1.etag.as_deref(), Some(h1.etag.as_str()));

    // Fresh HIT returns the exact same persisted ETag.
    clock.advance_secs(10);
    let h1_hit = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("v1 hit");
    assert_eq!(h1_hit.status, CacheStatus::Hit);
    assert_eq!(h1_hit.etag, h1.etag);

    // TTL expiry with identical bytes + content-type preserves ETag.
    clock.advance_secs(60);
    let h1_same = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("same refresh");
    assert_eq!(h1_same.status, CacheStatus::Miss);
    assert_eq!(h1_same.etag, h1.etag);

    // TTL expiry with updated bytes produces a new ETag.
    clock.advance_secs(61);
    let h2 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("v2 bytes");
    assert_ne!(h2.etag, h1.etag);
    clock.advance_secs(5);
    let h2_hit = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("v2 hit");
    assert_eq!(h2_hit.status, CacheStatus::Hit);
    assert_eq!(h2_hit.etag, h2.etag);

    // TTL expiry with same bytes but changed Content-Type produces a new ETag.
    clock.advance_secs(60);
    let h3 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("v2 webp");
    assert_ne!(h3.etag, h2.etag);
    assert_ne!(h3.etag, h1.etag);

    // Grace fallback preserves the cached representation's ETag.
    clock.advance_secs(90);
    let stale = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("stale");
    assert_eq!(stale.status, CacheStatus::Stale);
    assert_eq!(stale.etag, h3.etag);
    assert_eq!(origin.calls(), 5);
}

#[tokio::test]
async fn grace_serves_stale_on_origin_error_and_stops_after_grace_expires() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("grace");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Image {
            bytes: b"good-photo".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Error(OriginError::Upstream("503 down".into())),
        ScriptedResponse::Error(OriginError::Upstream("still down".into())),
    ]));
    let cache = PassThroughCache::with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    );
    let item = media(acct, "MK_GRACE");

    cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("seed");

    // Past TTL (60s) but inside grace (60 + 300 = 360s).
    clock.advance_secs(120);
    let stale = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("stale served");
    assert_eq!(stale.status, CacheStatus::Stale);
    assert_eq!(stale.age_secs, 120);
    assert_eq!(std::fs::read(&stale.path).expect("read"), b"good-photo");

    // Past TTL + grace: origin error must propagate instead of serving stale.
    clock.advance_secs(300);
    let err = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect_err("beyond grace must fail");
    assert!(matches!(err, CacheError::Upstream(_)), "{err:?}");
    assert_eq!(origin.calls(), 3);
}

#[tokio::test]
async fn failed_partial_oversize_and_bad_content_type_are_never_cached() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("bad-origin");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::PartialThenError {
            partial: b"half-written".to_vec(),
        },
        ScriptedResponse::Image {
            bytes: vec![0xFF; 513], // 1 byte over 512 max_object_bytes
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Image {
            bytes: b"<svg onload=alert(1)/>".to_vec(),
            content_type: "image/svg+xml".to_string(),
        },
        ScriptedResponse::Image {
            bytes: b"<html>hi</html>".to_vec(),
            content_type: "text/html".to_string(),
        },
        ScriptedResponse::Image {
            bytes: Vec::new(),
            content_type: "image/jpeg".to_string(),
        },
    ]));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        test_config(),
        clock,
    );

    for (i, key) in ["PARTIAL", "OVERSIZE", "SVG", "HTML", "EMPTY"]
        .iter()
        .enumerate()
    {
        let res = cache
            .get_or_fetch(&media(acct, key), SizeBucket::P720)
            .await;
        assert!(res.is_err(), "case {i} ({key}) must fail");
    }

    // Neither DB rows nor leftover committed/temp files may exist.
    assert!(db.list_cache_entries_lru().await.expect("list").is_empty());
    assert!(scan_cache_files(dir.path()).is_empty());
}

#[tokio::test]
async fn negative_cache_suppresses_repeated_404_until_neg_ttl() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("neg");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Error(OriginError::NotFound),
        ScriptedResponse::Image {
            bytes: b"appeared-later".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
    ]));
    let cache = PassThroughCache::with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    );
    let item = media(acct, "MK_404");

    assert!(matches!(
        cache.get_or_fetch(&item, SizeBucket::P1080).await,
        Err(CacheError::NotFound)
    ));
    assert_eq!(origin.calls(), 1);

    // Within 30s neg_ttl: still NotFound without hitting origin again.
    clock.advance_secs(15);
    assert!(matches!(
        cache.get_or_fetch(&item, SizeBucket::P1080).await,
        Err(CacheError::NotFound)
    ));
    assert_eq!(origin.calls(), 1);

    // Past 30s neg_ttl: retries origin and caches positive hit.
    clock.advance_secs(20);
    let hit = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("now present");
    assert_eq!(hit.status, CacheStatus::Miss);
    assert_eq!(origin.calls(), 2);
}
