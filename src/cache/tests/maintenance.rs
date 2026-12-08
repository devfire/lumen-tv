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
        negative_kind: None,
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

#[tokio::test]
async fn gc_offline_refuses_to_run_while_live_cache_holds_shared_lock() {
    use crate::error::AppError;

    let (db, _acct) = test_db().await;
    let dir = TestDir::new("gc-offline-lock");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![]));
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    );

    // Plant an active temp download and an uncommitted orphan file.
    let tmp_dir = dir.path().join(TMP_DIR_NAME);
    std::fs::create_dir_all(&tmp_dir).expect("mkdir tmp");
    let active_tmp = tmp_dir.join(format!("tmp-{}-deadbeef.part", "b".repeat(64)));
    std::fs::write(&active_tmp, b"downloading").expect("write tmp");

    // While `cache` (a running server) is alive, `gc_offline` must fail with
    // `AppError::CacheLocked` and touch zero files.
    let err = gc_offline(&db, dir.path(), &test_config(), clock.as_ref())
        .await
        .expect_err("gc_offline must refuse to race a running server");
    assert!(matches!(err, AppError::CacheLocked), "got {err:?}");
    assert!(active_tmp.exists(), "temp file must remain untouched");

    // Dropping `cache` releases the shared lock; `gc_offline` can now acquire
    // the exclusive lock (and exclusive lock blocks a concurrent server start).
    drop(cache);
    {
        let exclusive = CacheLock::try_exclusive(dir.path()).expect("exclusive lock");
        let shared_err = CacheLock::try_shared(dir.path())
            .expect_err("shared lock must fail while exclusive lock is held");
        assert!(
            matches!(shared_err, AppError::CacheLocked),
            "got {shared_err:?}"
        );
        drop(exclusive);
    }

    let report = gc_offline(&db, dir.path(), &test_config(), clock.as_ref())
        .await
        .expect("gc_offline succeeds after server drops lock");
    assert_eq!(report.orphans_removed, 0);
}

#[tokio::test]
async fn gc_offline_spares_recent_temp_and_orphan_files_until_grace_window_elapses() {
    let (db, _acct) = test_db().await;
    let dir = TestDir::new("gc-offline-grace");

    let tmp_dir = dir.path().join(TMP_DIR_NAME);
    std::fs::create_dir_all(&tmp_dir).expect("mkdir tmp");
    let tmp_file = tmp_dir.join(format!("tmp-{}-01234567.part", "c".repeat(64)));
    std::fs::write(&tmp_file, b"in-progress").expect("write tmp");

    let orphan_dir = dir.path().join("dd").join("ee");
    std::fs::create_dir_all(&orphan_dir).expect("mkdir orphan");
    let orphan_file = orphan_dir.join(format!("{}-{}.jpg", "d".repeat(64), "e".repeat(64)));
    std::fs::write(&orphan_file, b"recently-renamed").expect("write orphan");

    // At current wall clock (age ~0s < OFFLINE_ORPHAN_GRACE), both files are spared.
    let now = crate::db::now_ms();
    let clock = ManualClock::new(now);
    let report_early = gc_offline(&db, dir.path(), &test_config(), &clock)
        .await
        .expect("early gc_offline");
    assert_eq!(report_early.orphans_removed, 0);
    assert!(tmp_file.exists(), "fresh temp file must be spared");
    assert!(orphan_file.exists(), "fresh orphan file must be spared");

    // `.lumen-cache.lock` must never be reported as a cache file candidate.
    assert!(
        scan_cache_files(dir.path())
            .iter()
            .all(|c| c.path.file_name().and_then(|n| n.to_str()) != Some(".lumen-cache.lock"))
    );

    // Once mtime is older than OFFLINE_ORPHAN_GRACE, both files are reaped.
    let grace_secs = i64::try_from(OFFLINE_ORPHAN_GRACE.as_secs()).expect("grace secs");
    clock.advance_secs(grace_secs + 10);
    let report_after = gc_offline(&db, dir.path(), &test_config(), &clock)
        .await
        .expect("late gc_offline");
    assert_eq!(report_after.orphans_removed, 2);
    assert!(!tmp_file.exists());
    assert!(!orphan_file.exists());
}

#[tokio::test]
async fn in_process_gc_spares_entry_entering_in_flight_after_active_keys_snapshot() {
    use std::collections::HashSet;

    let (db, acct) = test_db().await;
    let dir = TestDir::new("gc-inflight-recheck");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let finished = Arc::new(Notify::new());
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Image {
            bytes: b"v1-old".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Gated {
            started: started.clone(),
            release: release.clone(),
            finished: finished.clone(),
            bytes: b"v2-fresh".to_vec(),
        },
    ]));
    let cfg = test_config();
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        cfg.clone(),
        clock.clone(),
    );
    let item = media(acct, "MK_RACE_GC");

    let h1 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("seed v1");

    // Advance past ttl + grace so the entry is eligible for GC expiry.
    clock.advance_secs(400);

    // Start a gated refresh so `item` is actively in_flight with a live temp file.
    let refresh_handle = {
        let c = cache.clone();
        let it = item.clone();
        tokio::spawn(async move { c.get_or_fetch(&it, SizeBucket::P1080).await })
    };
    started.notified().await;

    // Simulate GC having snapshotted `active_keys` BEFORE `refresh_handle`
    // started (passing an empty `active_keys` set while `in_flight` contains
    // the key). Re-checking `in_flight` must spare both the DB row and temp file.
    let report = gc_impl(
        &db,
        dir.path(),
        &cfg,
        clock.as_ref(),
        &HashSet::new(),
        Some(&cache.inner.in_flight),
        None,
    )
    .await
    .expect("gc_impl");
    assert_eq!(report.expired_removed, 0);
    assert_eq!(report.orphans_removed, 0);
    assert!(db.get_cache_entry(&h1.key).await.expect("get").is_some());

    release.notify_one();
    finished.notified().await;
    let h2 = refresh_handle.await.expect("join").expect("v2");
    assert_eq!(std::fs::read(&h2.path).expect("read v2"), b"v2-fresh");
}

#[tokio::test]
async fn in_process_gc_does_not_delete_entry_refreshed_after_snapshot() {
    use std::collections::HashSet;

    let (db, acct) = test_db().await;
    let dir = TestDir::new("gc-refresh-race");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![
        // Case A: refreshed with different bytes (new path + new fetched_at).
        ScriptedResponse::Image {
            bytes: b"v1-stale".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        // Case B: refreshed with identical bytes (same path, new fetched_at).
        ScriptedResponse::Image {
            bytes: b"same-bytes".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Image {
            bytes: b"v2-updated-bytes".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Image {
            bytes: b"same-bytes".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
    ]));
    let cfg = test_config();
    let cache = PassThroughCache::with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        cfg.clone(),
        clock.clone(),
    );
    let item_a = media(acct, "MK_CHANGED");
    let item_b = media(acct, "MK_IDENTICAL");

    let _a1 = cache
        .get_or_fetch(&item_a, SizeBucket::P1080)
        .await
        .expect("a1");
    let _b1 = cache
        .get_or_fetch(&item_b, SizeBucket::P1080)
        .await
        .expect("b1");

    // Advance past ttl + grace, then snapshot DB entries as GC would at start.
    clock.advance_secs(400);
    let stale_snapshot = db.list_cache_entries_lru().await.expect("snapshot");
    assert_eq!(stale_snapshot.len(), 2);

    // Concurrently refresh BOTH items after the snapshot was taken.
    let a2 = cache
        .get_or_fetch(&item_a, SizeBucket::P1080)
        .await
        .expect("a2");
    let b2 = cache
        .get_or_fetch(&item_b, SizeBucket::P1080)
        .await
        .expect("b2");

    // Now run GC using the stale pre-refresh snapshot. Conditional deletes
    // must observe 0 rows affected and spare both refreshed DB rows and files.
    let report = gc_with_snapshot(
        &db,
        dir.path(),
        &cfg,
        clock.as_ref(),
        stale_snapshot,
        &HashSet::new(),
        Some(&cache.inner.in_flight),
        None,
    )
    .await
    .expect("gc_with_snapshot");
    assert_eq!(report.expired_removed, 0);
    assert_eq!(report.orphans_removed, 0);
    assert_eq!(report.bytes_remaining, a2.bytes + b2.bytes);
    assert!(db.get_cache_entry(&a2.key).await.expect("get a2").is_some());
    assert!(db.get_cache_entry(&b2.key).await.expect("get b2").is_some());
    assert_eq!(
        std::fs::read(&a2.path).expect("read a2"),
        b"v2-updated-bytes"
    );
    assert_eq!(std::fs::read(&b2.path).expect("read b2"), b"same-bytes");
}
