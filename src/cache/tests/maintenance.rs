//! LRU touch, GC, and path-safety behaviour.

use super::*;
use crate::db::cache::CacheEntry;

#[tokio::test]
async fn last_access_bump_is_throttled_to_once_per_hour() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("touch");
    let start = 1_700_000_000_000;
    let clock = Arc::new(ManualClock::new(start));
    let mut cfg = test_config();
    cfg.ttl_secs = 24 * 3600;
    let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Image {
        bytes: b"photo".to_vec(),
        content_type: "image/jpeg".to_string(),
    }]));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        cfg,
        clock.clone(),
    );
    let item = media(acct, "MK_TOUCH");
    let key = cache_key(&item, SizeBucket::P1080);

    cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("seed");
    assert_eq!(
        db.get_cache_entry(&key)
            .await
            .expect("get")
            .expect("some")
            .last_access,
        start
    );

    // +30 min: throttled, DB last_access unchanged.
    clock.advance_secs(1800);
    cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("hit 1");
    assert_eq!(
        db.get_cache_entry(&key)
            .await
            .expect("get")
            .expect("some")
            .last_access,
        start
    );

    // +31 min (total 61 min): bumped.
    clock.advance_secs(1860);
    cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("hit 2");
    assert_eq!(
        db.get_cache_entry(&key)
            .await
            .expect("get")
            .expect("some")
            .last_access,
        start + 3660 * 1000
    );
}

#[tokio::test]
async fn missing_file_on_disk_is_treated_as_miss() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("missing-file");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Image {
            bytes: b"first".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Image {
            bytes: b"rebuilt".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
    ]));
    let cache = PassThroughCache::with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock,
    );
    let item = media(acct, "MK_VANISH");
    let h1 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("first");
    std::fs::remove_file(&h1.path).expect("unlink");

    let h2 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("refetch");
    assert_eq!(h2.status, CacheStatus::Miss);
    assert_eq!(std::fs::read(&h2.path).expect("read"), b"rebuilt");
    assert_eq!(origin.calls(), 2);
}

#[tokio::test]
async fn gc_evicts_expired_lru_and_orphans() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("gc");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let cfg = CacheConfig {
        ttl_secs: 60,
        grace_secs: 60,
        neg_ttl_secs: 30,
        max_bytes: 250, // fits 2 items of 100 bytes, not 3
        max_object_bytes: 200,
    };
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Image {
            bytes: vec![1u8; 100],
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Image {
            bytes: vec![2u8; 100],
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Image {
            bytes: vec![3u8; 100],
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Image {
            bytes: vec![4u8; 100],
            content_type: "image/jpeg".to_string(),
        },
    ]));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        cfg,
        clock.clone(),
    );

    // Item 0: will be expired (> ttl + grace = 120s).
    let h0 = cache
        .get_or_fetch(&media(acct, "EXPIRED"), SizeBucket::P1080)
        .await
        .expect("0");
    clock.advance_secs(130);

    // Items 1, 2, 3: 300 bytes total > 250 cap; item 1 is LRU and gets evicted.
    let h1 = cache
        .get_or_fetch(&media(acct, "LRU_OLDEST"), SizeBucket::P1080)
        .await
        .expect("1");
    clock.advance_secs(1);
    let h2 = cache
        .get_or_fetch(&media(acct, "KEEP_A"), SizeBucket::P1080)
        .await
        .expect("2");
    clock.advance_secs(1);
    let h3 = cache
        .get_or_fetch(&media(acct, "KEEP_B"), SizeBucket::P1080)
        .await
        .expect("3");

    // Drop an orphan file with no DB row and a leftover .tmp file.
    let orphan_dir = dir.path().join("aa").join("bb");
    std::fs::create_dir_all(&orphan_dir).expect("mkdir");
    let orphan = orphan_dir.join(format!("{}.jpg", "a".repeat(64)));
    std::fs::write(&orphan, b"orphan-data").expect("orphan");
    let stale_tmp = dir.path().join(TMP_DIR_NAME).join("tmp-orphan.part");
    std::fs::write(&stale_tmp, b"partial").expect("tmp");

    let report = cache.gc().await.expect("gc");
    assert_eq!(report.expired_removed, 1);
    assert_eq!(report.lru_evicted, 1);
    assert_eq!(report.orphans_removed, 2);
    assert_eq!(report.bytes_remaining, 200);
    assert!(!h0.path.exists());
    assert!(!h1.path.exists());
    assert!(h2.path.exists());
    assert!(h3.path.exists());
    assert!(!orphan.exists());
    assert!(!stale_tmp.exists());
}

#[tokio::test]
async fn path_traversal_in_db_entry_is_rejected_and_refetched() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("traversal");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Image {
        bytes: b"safe-image".to_vec(),
        content_type: "image/jpeg".to_string(),
    }]));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock,
    );
    let item = media(acct, "MK_EVIL");
    let key = cache_key(&item, SizeBucket::P1080);

    // Simulate a tampered DB row pointing outside cache_dir.
    db.upsert_cache_entry(&CacheEntry {
        key: key.clone(),
        account_id: Some(acct),
        path: Some("../../etc/passwd".to_string()),
        bytes: 100,
        content_type: Some("image/jpeg".to_string()),
        etag: None,
        fetched_at: 1_700_000_000_000,
        last_access: 1_700_000_000_000,
    })
    .await
    .expect("poison row");

    let hit = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("recovered safely");
    assert!(hit.path.starts_with(dir.path()));
    assert_eq!(std::fs::read(&hit.path).expect("read"), b"safe-image");
    assert_eq!(origin.calls(), 1);
}

#[test]
fn resolve_entry_path_rejects_escapes() {
    let base = Path::new("/var/lib/lumen/cache");
    assert!(resolve_entry_path(base, "ab/cd/file.jpg").is_ok());
    assert!(resolve_entry_path(base, "").is_err());
    assert!(resolve_entry_path(base, "/etc/passwd").is_err());
    assert!(resolve_entry_path(base, "../secret.key").is_err());
    assert!(resolve_entry_path(base, "ab/../../secret.key").is_err());
    assert!(resolve_entry_path(base, "./ab/cd/file.jpg").is_err());
}
