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
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        cfg,
        clock.clone(),
    )
    .expect("cache lock");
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
    let cache = PassThroughCache::try_with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock,
    )
    .expect("cache lock");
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
    use std::collections::HashSet;

    let (db, acct) = test_db().await;
    seed_eligible_media(&db, acct, &["EXPIRED", "LRU_OLDEST", "KEEP_A", "KEEP_B"]).await;
    let dir = TestDir::new("gc");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let seed_cfg = CacheConfig {
        ttl_secs: 60,
        grace_secs: 60,
        neg_ttl_secs: 30,
        max_bytes: 1024, // high enough to seed all 4 items before invoking GC explicitly
        max_object_bytes: 200,
    };
    let gc_cfg = CacheConfig {
        max_bytes: 250, // fits 2 items of 100 bytes, not 3
        ..seed_cfg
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
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        seed_cfg,
        clock.clone(),
    )
    .expect("cache lock");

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

    let report = gc_impl(GcScope {
        db: &db,
        cache_dir: dir.path(),
        config: &gc_cfg,
        clock: clock.as_ref(),
        active_keys: &HashSet::new(),
        in_flight: Some(&cache.inner.in_flight),
        orphan_min_age: None,
    })
    .await
    .expect("gc");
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
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock,
    )
    .expect("cache lock");
    let item = media(acct, "MK_EVIL");
    let key = cache_key(&item, SizeBucket::P1080);

    // Simulate a tampered DB row pointing outside cache_dir.
    db.upsert_cache_entry(&CacheEntry {
        key: key.clone(),
        account_id: Some(acct),
        provider_key: Some("MK_EVIL".to_string()),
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
    use crate::cache::MaintenanceError;

    let (db, _acct) = test_db().await;
    let dir = TestDir::new("gc-offline-lock");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![]));
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        test_config(),
        clock.clone(),
    )
    .expect("cache lock");

    // Plant an active temp download and an uncommitted orphan file.
    let tmp_dir = dir.path().join(TMP_DIR_NAME);
    std::fs::create_dir_all(&tmp_dir).expect("mkdir tmp");
    let active_tmp = tmp_dir.join(format!("tmp-{}-deadbeef.part", "b".repeat(64)));
    std::fs::write(&active_tmp, b"downloading").expect("write tmp");

    // While `cache` (a running server) is alive, `gc_offline` must fail with
    // `MaintenanceError::Locked` and touch zero files.
    let err = gc_offline(&db, dir.path(), &test_config(), clock.as_ref())
        .await
        .expect_err("gc_offline must refuse to race a running server");
    assert!(matches!(err, MaintenanceError::Locked), "got {err:?}");
    assert!(active_tmp.exists(), "temp file must remain untouched");

    // Dropping `cache` releases its lock; `gc_offline` can now acquire it (and
    // while held it blocks a concurrent server start).
    drop(cache);
    {
        let exclusive = CacheLock::try_exclusive(dir.path()).expect("exclusive lock");
        let second_err = CacheLock::try_exclusive(dir.path())
            .expect_err("a second lock must fail while the first is held");
        assert!(
            matches!(second_err, MaintenanceError::Locked),
            "got {second_err:?}"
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
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        cfg.clone(),
        clock.clone(),
    )
    .expect("cache lock");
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
    let report = gc_impl(GcScope {
        db: &db,
        cache_dir: dir.path(),
        config: &cfg,
        clock: clock.as_ref(),
        active_keys: &HashSet::new(),
        in_flight: Some(&cache.inner.in_flight),
        orphan_min_age: None,
    })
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
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        cfg.clone(),
        clock.clone(),
    )
    .expect("cache lock");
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
        GcScope {
            db: &db,
            cache_dir: dir.path(),
            config: &cfg,
            clock: clock.as_ref(),
            active_keys: &HashSet::new(),
            in_flight: Some(&cache.inner.in_flight),
            orphan_min_age: None,
        },
        stale_snapshot,
        &HashSet::new(),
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

#[tokio::test]
async fn commits_over_max_bytes_trigger_background_gc_and_seed_from_db() {
    use std::time::Duration;

    let (db, acct) = test_db().await;
    seed_eligible_media(
        &db,
        acct,
        &["BUDGET_OLDEST", "BUDGET_SECOND", "BUDGET_NEWEST"],
    )
    .await;
    let dir = TestDir::new("budget-gc");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let cfg = CacheConfig {
        ttl_secs: 600,
        grace_secs: 600,
        neg_ttl_secs: 30,
        max_bytes: 250, // fits 2 items of 100 bytes, not 3
        max_object_bytes: 200,
    };

    // First cache instance commits 2 items (200 bytes <= 250 cap), then drops
    // to simulate a server restart where `approx_bytes` must seed from SQLite.
    let origin1 = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Image {
            bytes: vec![1u8; 100],
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Image {
            bytes: vec![2u8; 100],
            content_type: "image/jpeg".to_string(),
        },
    ]));
    let cache1 = PassThroughCache::try_with_clock(
        db.clone(),
        origin1,
        dir.path().to_path_buf(),
        cfg.clone(),
        clock.clone(),
    )
    .expect("cache1");
    let h1 = cache1
        .get_or_fetch(&media(acct, "BUDGET_OLDEST"), SizeBucket::P1080)
        .await
        .expect("h1");
    clock.advance_secs(1);
    let h2 = cache1
        .get_or_fetch(&media(acct, "BUDGET_SECOND"), SizeBucket::P1080)
        .await
        .expect("h2");
    cache1.drain(Duration::from_secs(2)).await;
    drop(cache1);

    // Second cache instance starts with 0 in-memory approx_bytes, seeds 200
    // bytes from SQLite before committing item 3, and automatically triggers
    // background GC when item 3 pushes total to 300 > 250.
    clock.advance_secs(1);
    let origin2 = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Image {
        bytes: vec![3u8; 100],
        content_type: "image/jpeg".to_string(),
    }]));
    let cache2 =
        PassThroughCache::try_with_clock(db.clone(), origin2, dir.path().to_path_buf(), cfg, clock)
            .expect("cache2");
    let h3 = cache2
        .get_or_fetch(&media(acct, "BUDGET_NEWEST"), SizeBucket::P1080)
        .await
        .expect("h3");

    // Drain background tasks (including the budget-triggered GC task) without
    // ever calling `cache2.gc()` manually.
    let drain = cache2.drain(Duration::from_secs(2)).await;
    assert!(!drain.timed_out, "background GC drain must not time out");
    assert_eq!(drain.panicked, 0);

    let summary = db.cache_summary().await.expect("summary");
    assert!(
        summary.total_bytes <= 250,
        "expected budget-triggered GC to enforce max_bytes <= 250, got {}",
        summary.total_bytes
    );
    assert!(!h1.path.exists(), "LRU oldest file should be evicted");
    assert!(h2.path.exists(), "newer file h2 should remain");
    assert!(h3.path.exists(), "newest file h3 should remain");
}

#[tokio::test]
async fn exclusive_cache_lock_creates_missing_dir_and_blocks_second_server() {
    use crate::cache::MaintenanceError;

    let (db, _acct) = test_db().await;
    let dir = TestDir::new("exclusive-lock");
    let nested_cache_dir = dir.path().join("not-yet-created").join("cache");
    assert!(!nested_cache_dir.exists());

    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![]));
    let server1 = PassThroughCache::try_with_clock(
        db.clone(),
        origin.clone(),
        nested_cache_dir.clone(),
        test_config(),
        clock.clone(),
    )
    .expect("server1 acquires exclusive lock and creates cache_dir");
    assert!(nested_cache_dir.is_dir(), "cache_dir must be created");

    // A second server pointed at the same cache_dir must fail with CacheLocked.
    let err = PassThroughCache::try_with_clock(
        db.clone(),
        origin,
        nested_cache_dir.clone(),
        test_config(),
        clock.clone(),
    )
    .err()
    .expect("second server must fail while first holds exclusive lock");
    assert!(matches!(err, MaintenanceError::Locked), "got {err:?}");

    // Offline GC must also fail with CacheLocked while server1 is alive.
    let gc_err = gc_offline(&db, &nested_cache_dir, &test_config(), clock.as_ref())
        .await
        .expect_err("gc_offline must fail while server1 holds exclusive lock");
    assert!(matches!(gc_err, MaintenanceError::Locked), "got {gc_err:?}");

    drop(server1);

    // Offline GC on a fresh non-existent cache dir creates it and succeeds.
    let offline_only_dir = dir.path().join("offline-only-cache");
    assert!(!offline_only_dir.exists());
    let report = gc_offline(&db, &offline_only_dir, &test_config(), clock.as_ref())
        .await
        .expect("gc_offline creates missing dir and runs cleanly");
    assert!(offline_only_dir.is_dir());
    assert_eq!(report.orphans_removed, 0);
}

#[tokio::test]
async fn gc_evicts_ineligible_media_entries_before_ttl_expiry() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("gc-ineligible");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Image {
            bytes: b"locked-photo".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Image {
            bytes: b"eligible-photo".to_vec(),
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
    .expect("cache");

    // Seed two eligible photos in media_items and cache both.
    for key in ["MK_LOCKED_RACE", "MK_KEEP_OK"] {
        sqlx::query(
            "INSERT INTO media_items \
             (account_id, provider, provider_key, dedup_key, kind, file_name, taken_at, updated_at) \
             VALUES (?, 'google', ?, ?, 'photo', 'p.jpg', 1000, 1000)",
        )
        .bind(acct)
        .bind(key)
        .bind(format!("dedup-{key}"))
        .execute(db.pool())
        .await
        .expect("insert media");
    }

    let h_locked = cache
        .get_or_fetch(&media(acct, "MK_LOCKED_RACE"), SizeBucket::P1080)
        .await
        .expect("cache locked");
    let h_keep = cache
        .get_or_fetch(&media(acct, "MK_KEEP_OK"), SizeBucket::P1080)
        .await
        .expect("cache keep");
    assert!(h_locked.path.exists());
    assert!(h_keep.path.exists());

    // Mark the first item as moved to Locked Folder directly in DB (simulating
    // a race where an in-flight download committed after sync updated the row).
    sqlx::query("UPDATE media_items SET is_locked = 1 WHERE account_id = ? AND provider_key = ?")
        .bind(acct)
        .bind("MK_LOCKED_RACE")
        .execute(db.pool())
        .await
        .expect("lock media");

    // Run GC immediately (0s elapsed, well before ttl + grace).
    let report = cache.gc().await.expect("gc");
    assert_eq!(report.ineligible_removed, 1);
    assert_eq!(report.expired_removed, 0);
    assert!(
        !h_locked.path.exists(),
        "locked photo disk file must be unlinked"
    );
    assert!(
        db.get_cache_entry(&h_locked.key)
            .await
            .expect("get locked")
            .is_none()
    );
    assert!(h_keep.path.exists(), "eligible photo must remain cached");
}

#[tokio::test]
async fn sync_purges_cached_files_for_deleted_swept_trashed_archived_and_locked_photos() {
    use std::collections::VecDeque;

    use crate::db::sync::{SyncGenerationOp, SyncState};
    use crate::model::MediaKind;
    use crate::model::{LibraryPage, MediaItem};
    use crate::providers::google::sync::{LibrarySource, sync_account_with_cache_purge};
    use crate::providers::model::CachePurgeTarget;
    use tokio_util::sync::CancellationToken;

    struct FakeLibrary {
        pages: Mutex<VecDeque<LibraryPage>>,
    }

    #[async_trait]
    impl LibrarySource for FakeLibrary {
        async fn state(
            &self,
            _sync_token: &str,
            _cancel: &CancellationToken,
        ) -> crate::providers::error::SyncResult<LibraryPage> {
            Ok(self
                .pages
                .lock()
                .expect("lock")
                .pop_front()
                .expect("scripted page"))
        }
        async fn page_init(
            &self,
            _resume_token: &str,
            _cancel: &CancellationToken,
        ) -> crate::providers::error::SyncResult<LibraryPage> {
            Ok(self
                .pages
                .lock()
                .expect("lock")
                .pop_front()
                .expect("scripted page"))
        }
        async fn page(
            &self,
            _resume_token: &str,
            _sync_token: &str,
            _cancel: &CancellationToken,
        ) -> crate::providers::error::SyncResult<LibraryPage> {
            Ok(self
                .pages
                .lock()
                .expect("lock")
                .pop_front()
                .expect("scripted page"))
        }
    }

    fn make_item(key: &str) -> MediaItem {
        MediaItem {
            media_key: key.to_string(),
            dedup_key: format!("dedup-{key}"),
            kind: MediaKind::Photo,
            file_name: format!("{key}.jpg"),
            width: Some(1920),
            height: Some(1080),
            utc_timestamp: 1_700_000_000_000,
            tz_offset: 0,
            size_bytes: 100,
            content_version: 1,
            is_trashed: false,
            is_archived: false,
            is_favorite: false,
            is_locked: false,
            location_name: None,
            collection_key: None,
        }
    }

    let (db, acct) = test_db().await;
    let dir = TestDir::new("sync-purge");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let keys = [
        "MK_LOCK",
        "MK_TRASH",
        "MK_ARCHIVE",
        "MK_DELETE",
        "MK_SWEEP",
        "MK_KEEP",
    ];
    let origin = Arc::new(ScriptedOrigin::new(
        keys.iter()
            .map(|k| ScriptedResponse::Image {
                bytes: format!("bytes-{k}").into_bytes(),
                content_type: "image/jpeg".to_string(),
            })
            .collect(),
    ));
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        origin,
        dir.path().to_path_buf(),
        test_config(),
        clock,
    )
    .expect("cache");

    // Initial sync seeds all 6 photos as eligible in Ready state.
    let initial_cursor = db.load_sync_cursor(acct).await.expect("cursor");
    let initial_items: Vec<MediaItem> = keys.iter().map(|k| make_item(k)).collect();
    db.apply_sync_page(
        acct,
        &initial_cursor,
        &LibraryPage {
            items: initial_items.to_vec(),
            ..Default::default()
        },
        &SyncState::Ready {
            sync_token: "S1".to_string(),
            cycle: None,
        },
        SyncGenerationOp::StampAndSweep { generation: 1 },
    )
    .await
    .expect("seed sync");

    // Populate disk cache for all 6 photos.
    let mut hits = std::collections::HashMap::new();
    for k in keys {
        let hit = cache
            .get_or_fetch(&media(acct, k), SizeBucket::P1080)
            .await
            .expect("cache photo");
        assert!(hit.path.exists());
        hits.insert(k, hit);
    }

    // Delta sync transitions LOCK/TRASH/ARCHIVE to ineligible and deletes DELETE.
    let mut locked = make_item("MK_LOCK");
    locked.is_locked = true;
    let mut trashed = make_item("MK_TRASH");
    trashed.is_trashed = true;
    let mut archived = make_item("MK_ARCHIVE");
    archived.is_archived = true;

    let delta_source = FakeLibrary {
        pages: Mutex::new(VecDeque::from([LibraryPage {
            sync_token: "S2".to_string(),
            resume_token: String::new(),
            trigger_next: false,
            items: vec![locked, trashed, archived],
            items_skipped: 0,
            deletions: vec!["MK_DELETE".to_string()],
            collection_deletions: vec![],
            collections: vec![],
            collections_skipped: 0,
        }])),
    };
    let cancel = CancellationToken::new();
    sync_account_with_cache_purge(
        &db,
        &delta_source,
        acct,
        &cancel,
        Some(CachePurgeTarget::Live(cache.clone())),
    )
    .await
    .expect("delta sync");

    for removed in ["MK_LOCK", "MK_TRASH", "MK_ARCHIVE", "MK_DELETE"] {
        let hit = &hits[removed];
        assert!(
            !hit.path.exists(),
            "{removed} cached file must be unlinked immediately on sync"
        );
        assert!(
            db.get_cache_entry(&hit.key).await.expect("get").is_none(),
            "{removed} cache_entries row must be deleted immediately on sync"
        );
    }
    for kept in ["MK_SWEEP", "MK_KEEP"] {
        assert!(hits[kept].path.exists(), "{kept} must remain cached");
    }

    // Full resync (NeedsResync -> StampAndSweep) only returns MK_KEEP, sweeping MK_SWEEP.
    sqlx::query(
        "UPDATE sync_state SET status = 'needs_resync', sync_token = NULL, resume_token = NULL \
         WHERE account_id = ?",
    )
    .bind(acct)
    .execute(db.pool())
    .await
    .expect("mark needs_resync");

    let resync_source = FakeLibrary {
        pages: Mutex::new(VecDeque::from([LibraryPage {
            sync_token: "S3".to_string(),
            resume_token: String::new(),
            trigger_next: false,
            items: vec![make_item("MK_KEEP")],
            items_skipped: 0,
            deletions: vec![],
            collection_deletions: vec![],
            collections: vec![],
            collections_skipped: 0,
        }])),
    };
    sync_account_with_cache_purge(
        &db,
        &resync_source,
        acct,
        &cancel,
        Some(CachePurgeTarget::Live(cache.clone())),
    )
    .await
    .expect("full resync");

    let swept_hit = &hits["MK_SWEEP"];
    assert!(
        !swept_hit.path.exists(),
        "swept photo cached file must be unlinked immediately on full resync"
    );
    assert!(
        db.get_cache_entry(&swept_hit.key)
            .await
            .expect("get swept")
            .is_none(),
        "swept photo cache_entries row must be deleted"
    );
    assert!(
        hits["MK_KEEP"].path.exists(),
        "surviving eligible photo must stay cached"
    );
}

#[tokio::test]
async fn gc_evicts_cache_entry_orphaned_by_sync_deletion_during_in_flight_fetch() {
    let (db, acct) = test_db().await;
    seed_eligible_media(&db, acct, &["MK_RACE_DEL", "MK_SURVIVOR"]).await;
    let dir = TestDir::new("gc-orphaned-deleted");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let finished = Arc::new(Notify::new());
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Image {
            bytes: b"survivor-bytes".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
        ScriptedResponse::Gated {
            started: started.clone(),
            release: release.clone(),
            finished: finished.clone(),
            bytes: b"deleted-while-in-flight".to_vec(),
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

    let survivor_hit = cache
        .get_or_fetch(&media(acct, "MK_SURVIVOR"), SizeBucket::P1080)
        .await
        .expect("survivor");

    // Start an in-flight fetch for MK_RACE_DEL and pause before commit.
    let race_item = media(acct, "MK_RACE_DEL");
    let fetch_handle = {
        let c = cache.clone();
        let it = race_item.clone();
        tokio::spawn(async move { c.get_or_fetch(&it, SizeBucket::P1080).await })
    };
    started.notified().await;

    // Simulate a sync deletion/sweep removing the media_items row while the
    // download is still in flight (before upsert_cache_entry runs).
    sqlx::query("DELETE FROM media_items WHERE account_id = ? AND provider_key = ?")
        .bind(acct)
        .bind("MK_RACE_DEL")
        .execute(db.pool())
        .await
        .expect("delete media item");

    // Let the in-flight fetch finish and upsert its now-orphaned cache_entries row.
    release.notify_one();
    let race_hit = fetch_handle.await.expect("join").expect("race hit");
    assert!(race_hit.path.exists());
    assert!(
        db.get_cache_entry(&race_hit.key)
            .await
            .expect("get before gc")
            .is_some()
    );

    // Next GC must immediately reap the orphaned row and file before TTL expiry.
    let report = cache.gc().await.expect("gc");
    assert_eq!(report.ineligible_removed, 1);
    assert!(!race_hit.path.exists(), "orphaned file must be unlinked");
    assert!(
        db.get_cache_entry(&race_hit.key)
            .await
            .expect("get after gc")
            .is_none(),
        "orphaned cache_entries row must be deleted"
    );
    assert!(
        survivor_hit.path.exists(),
        "eligible photo must remain cached"
    );
}
