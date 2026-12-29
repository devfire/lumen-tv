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
    let cache = PassThroughCache::try_with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    )
    .expect("cache lock");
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
    let cache = PassThroughCache::try_with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    )
    .expect("cache lock");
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
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    )
    .expect("cache lock");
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
    let cache = PassThroughCache::try_with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    )
    .expect("cache lock");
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
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        test_config(),
        clock,
    )
    .expect("cache lock");

    for (i, key) in ["PARTIAL", "OVERSIZE", "SVG", "HTML", "EMPTY"]
        .iter()
        .enumerate()
    {
        let res = cache
            .get_or_fetch(&media(acct, key), SizeBucket::P720)
            .await;
        assert!(res.is_err(), "case {i} ({key}) must fail");
    }

    // Neither positive DB rows nor leftover committed/temp files may exist.
    // Transient errors (PARTIAL, EMPTY) leave no DB row at all, while permanent
    // rejections (OVERSIZE, SVG, HTML) record negative entries (path IS NULL).
    let rows = db.list_cache_entries_lru().await.expect("list");
    assert_eq!(rows.len(), 3, "only permanent rejections get negative rows");
    for row in &rows {
        assert!(row.path.is_none(), "no positive entry may exist: {row:?}");
        assert!(row.negative_kind.is_some());
    }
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
    let cache = PassThroughCache::try_with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    )
    .expect("cache lock");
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

#[tokio::test]
async fn permanent_origin_rejections_are_negatively_cached_until_neg_ttl() {
    use crate::db::cache::NegativeKind;

    let (db, acct) = test_db().await;
    seed_eligible_media(
        &db,
        acct,
        &[
            "TOO_LARGE_ERR",
            "TOO_LARGE_STREAM",
            "BAD_CT_ERR",
            "BAD_CT_SVG",
        ],
    )
    .await;
    let dir = TestDir::new("neg-permanent");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![
        // 1. Explicit OriginError::TooLarge -> negatively cached as TooLarge.
        ScriptedResponse::Error(OriginError::TooLarge { max_bytes: 512 }),
        // 2. CappedWriter oversize -> negatively cached as TooLarge.
        ScriptedResponse::Image {
            bytes: vec![0xAA; 513],
            content_type: "image/jpeg".to_string(),
        },
        // 3. Explicit OriginError::InvalidContentType -> negatively cached.
        ScriptedResponse::Error(OriginError::InvalidContentType("text/html".into())),
        // 4. Cache-side SVG rejection -> negatively cached as InvalidContentType.
        ScriptedResponse::Image {
            bytes: b"<svg/>".to_vec(),
            content_type: "image/svg+xml".to_string(),
        },
        // 5. After neg_ttl expires, retry succeeds for TOO_LARGE_ERR.
        ScriptedResponse::Image {
            bytes: b"resized-ok".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
    ]));
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    )
    .expect("cache lock");

    let cases = [
        ("TOO_LARGE_ERR", NegativeKind::TooLarge),
        ("TOO_LARGE_STREAM", NegativeKind::TooLarge),
        ("BAD_CT_ERR", NegativeKind::InvalidContentType),
        ("BAD_CT_SVG", NegativeKind::InvalidContentType),
    ];

    for (idx, (label, expected_kind)) in cases.iter().enumerate() {
        let item = media(acct, label);
        let err1 = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect_err("first request must fail");
        assert!(matches!(err1, CacheError::Upstream(_)), "{label}: {err1:?}");
        assert_eq!(origin.calls(), idx + 1);

        let key = cache_key(&item, SizeBucket::P1080);
        let row = db
            .get_cache_entry(&key)
            .await
            .expect("db get")
            .expect("negative row recorded");
        assert!(row.path.is_none());
        assert_eq!(row.negative_kind, Some(*expected_kind));

        // Repeat within neg_ttl (30s): fails with Upstream (502) without hitting origin.
        clock.advance_secs(5);
        let err2 = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect_err("cached rejection must fail");
        assert!(matches!(err2, CacheError::Upstream(_)), "{label}: {err2:?}");
        assert_eq!(
            origin.calls(),
            idx + 1,
            "negative entry must suppress repeat origin download for {label}"
        );
    }
    assert!(scan_cache_files(dir.path()).is_empty());

    // Advance past neg_ttl (30s): origin is retried and positive object clears negative_kind.
    clock.advance_secs(35);
    let recovered = cache
        .get_or_fetch(&media(acct, "TOO_LARGE_ERR"), SizeBucket::P1080)
        .await
        .expect("recovered after neg_ttl");
    assert_eq!(recovered.status, CacheStatus::Miss);
    assert_eq!(origin.calls(), 5);
    let recovered_row = db
        .get_cache_entry(&recovered.key)
        .await
        .expect("db get")
        .expect("row");
    assert!(recovered_row.path.is_some());
    assert_eq!(recovered_row.negative_kind, None);

    // GC reaps the remaining 3 expired negative rejection rows.
    let report = cache.gc().await.expect("gc");
    assert_eq!(report.expired_removed, 3);
}

#[tokio::test]
async fn content_addressed_refresh_uses_distinct_path_and_cleans_up_superseded_file() {
    let (db, acct) = test_db().await;
    seed_eligible_media(&db, acct, &["MK_CA"]).await;
    let dir = TestDir::new("content-addressed");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Image {
            bytes: b"v1-jpeg-bytes".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Image {
            bytes: b"v2-webp-bytes".to_vec(),
            content_type: "image/webp".to_string(),
        },
    ]));
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    )
    .expect("cache lock");
    let item = media(acct, "MK_CA");

    let h1 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("v1");
    let h1_name = h1
        .path
        .file_name()
        .and_then(|s| s.to_str())
        .expect("filename");
    assert_eq!(h1_name, format!("{}-{}.jpg", h1.key, h1.etag));

    // Hold an open file descriptor to v1 before refresh (simulating an in-flight
    // reader streaming v1 while TTL refresh commits v2).
    let mut v1_file = std::fs::File::open(&h1.path).expect("open v1");

    clock.advance_secs(61);
    let h2 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("v2");
    assert_ne!(
        h2.path, h1.path,
        "different representation must use a new path"
    );
    assert!(
        !h1.path.exists(),
        "superseded v1 path is cleaned up on commit"
    );
    assert_eq!(std::fs::read(&h2.path).expect("read v2"), b"v2-webp-bytes");

    // Already-opened v1 file handle still reads exact v1 bytes untouched.
    use std::io::Read as _;
    let mut v1_bytes = Vec::new();
    v1_file.read_to_end(&mut v1_bytes).expect("read open v1 fd");
    assert_eq!(v1_bytes, b"v1-jpeg-bytes");

    // If a crash left a superseded `<key>-<old_etag>.jpg` file behind on disk,
    // GC must reap it while preserving the current live `<key>-<etag2>.jpg`.
    std::fs::write(&h1.path, b"stale-crash-leftover").expect("recreate old file");
    let report = cache.gc().await.expect("gc");
    assert_eq!(report.orphans_removed, 1);
    assert!(!h1.path.exists());
    assert!(h2.path.exists());
}
