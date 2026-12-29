//! Single-flight, prefetch, shutdown, and panic-recovery behaviour.

use std::time::Duration;

use super::*;

#[tokio::test]
async fn concurrent_misses_coalesce_to_one_origin_call() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("coalesce");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let finished = Arc::new(Notify::new());
    let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Gated {
        started: started.clone(),
        release: release.clone(),
        finished: finished.clone(),
        bytes: b"shared-jpeg".to_vec(),
    }]));
    let cache = PassThroughCache::try_with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock,
    )
    .expect("cache lock");
    let item = media(acct, "MK_RACE");

    let mut handles = Vec::new();
    for _ in 0..8 {
        let c = cache.clone();
        let it = item.clone();
        handles.push(tokio::spawn(async move {
            c.get_or_fetch(&it, SizeBucket::P1080).await
        }));
    }

    // Wait until the single-flight task has entered origin, then let all
    // remaining tasks park on the watch before releasing.
    started.notified().await;
    tokio::task::yield_now().await;
    release.notify_one();

    for h in handles {
        let hit = h.await.expect("join").expect("hit");
        assert_eq!(std::fs::read(&hit.path).expect("read"), b"shared-jpeg");
    }
    assert_eq!(origin.calls(), 1);
}

#[tokio::test]
async fn leader_disconnect_does_not_cancel_background_fetch() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("disconnect");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let finished = Arc::new(Notify::new());
    let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Gated {
        started: started.clone(),
        release: release.clone(),
        finished: finished.clone(),
        bytes: b"survived-disconnect".to_vec(),
    }]));
    let cache = PassThroughCache::try_with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock,
    )
    .expect("cache lock");
    let item = media(acct, "MK_DROP");

    // Leader starts fetch and then disconnects (task aborted) while origin
    // is still streaming.
    let leader = {
        let c = cache.clone();
        let it = item.clone();
        tokio::spawn(async move { c.get_or_fetch(&it, SizeBucket::P1080).await })
    };
    started.notified().await;
    leader.abort();
    assert!(leader.await.expect_err("aborted leader").is_cancelled());

    // Release origin; cache-owned task must still commit to disk + DB.
    release.notify_one();
    finished.notified().await;

    // Next caller observes the committed entry (either coalescing on commit
    // or immediate HIT) with still exactly 1 origin call total.
    let mut hit = None;
    for _ in 0..20 {
        let h = cache
            .get_or_fetch(&item, SizeBucket::P1080)
            .await
            .expect("after disconnect");
        if h.status == CacheStatus::Hit || h.status == CacheStatus::Miss {
            hit = Some(h);
            break;
        }
    }
    let hit = hit.expect("committed");
    assert_eq!(
        std::fs::read(&hit.path).expect("read"),
        b"survived-disconnect"
    );
    assert_eq!(origin.calls(), 1);

    // Follow-up request is a guaranteed HIT.
    let hit2 = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("hit2");
    assert_eq!(hit2.status, CacheStatus::Hit);
    assert_eq!(origin.calls(), 1);
}

#[tokio::test]
async fn prefetch_bounds_concurrency_to_semaphore_limit() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("prefetch");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let s1 = Arc::new(Notify::new());
    let r1 = Arc::new(Notify::new());
    let f1 = Arc::new(Notify::new());
    let s2 = Arc::new(Notify::new());
    let r2 = Arc::new(Notify::new());
    let f2 = Arc::new(Notify::new());
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Gated {
            started: s1.clone(),
            release: r1.clone(),
            finished: f1.clone(),
            bytes: b"p1".to_vec(),
        },
        ScriptedResponse::Gated {
            started: s2.clone(),
            release: r2.clone(),
            finished: f2.clone(),
            bytes: b"p2".to_vec(),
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

    // Submit 4 items; only 2 permits exist so the extra 2 are shed immediately.
    cache.prefetch(vec![
        (media(acct, "P1"), SizeBucket::P720),
        (media(acct, "P2"), SizeBucket::P720),
        (media(acct, "P3"), SizeBucket::P720),
        (media(acct, "P4"), SizeBucket::P720),
    ]);
    s1.notified().await;
    s2.notified().await;
    assert_eq!(origin.max_concurrent.load(Ordering::SeqCst), 2);
    assert_eq!(origin.calls(), 2);
    r1.notify_one();
    r2.notify_one();
    f1.notified().await;
    f2.notified().await;
}

#[tokio::test]
async fn shutdown_drains_in_flight_prefetch_and_blocks_new_prefetches() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("shutdown-drain");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let finished = Arc::new(Notify::new());
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Gated {
            started: started.clone(),
            release: release.clone(),
            finished: finished.clone(),
            bytes: b"drained-prefetch".to_vec(),
        },
        ScriptedResponse::Image {
            bytes: b"should-not-be-fetched".to_vec(),
            content_type: "image/jpeg".to_string(),
        },
    ]));
    let cache = PassThroughCache::try_with_clock(
        db.clone(),
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock,
    )
    .expect("cache lock");

    let p1 = media(acct, "DRAIN_P1");
    let p2 = media(acct, "DRAIN_P2");
    cache.prefetch(vec![(p1.clone(), SizeBucket::P720)]);
    started.notified().await;

    // Once shutdown begins, new prefetches are shed immediately.
    cache.begin_shutdown();
    assert!(cache.is_shutting_down());
    cache.prefetch(vec![(p2, SizeBucket::P720)]);
    tokio::task::yield_now().await;
    assert_eq!(origin.calls(), 1);

    let drain_handle = {
        let c = cache.clone();
        tokio::spawn(async move { c.drain(Duration::from_secs(5)).await })
    };
    tokio::task::yield_now().await;

    release.notify_one();
    let report = drain_handle.await.expect("drain join");
    assert!(!report.timed_out);
    assert_eq!(report.aborted, 0);
    assert_eq!(report.panicked, 0);
    assert!(
        report.completed >= 2,
        "expected prefetch + fetch completion"
    );
    assert_eq!(origin.calls(), 1);

    let key = cache_key(&p1, SizeBucket::P720);
    assert!(
        db.get_cache_entry(&key).await.expect("db get").is_some(),
        "drained prefetch must commit DB entry"
    );
}

#[tokio::test]
async fn shutdown_aborts_stuck_fetch_on_deadline_expiry_and_clears_in_flight() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("shutdown-timeout");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let finished = Arc::new(Notify::new());
    let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Gated {
        started: started.clone(),
        release,
        finished,
        bytes: b"never-finishes".to_vec(),
    }]));
    let cache = PassThroughCache::try_with_clock(
        db,
        origin,
        dir.path().to_path_buf(),
        test_config(),
        clock,
    )
    .expect("cache lock");

    let item = media(acct, "STUCK");
    cache.prefetch(vec![(item, SizeBucket::P1080)]);
    started.notified().await;
    assert_eq!(cache.snapshot_active_keys().len(), 1);

    // Pause Tokio time after SQLite setup and fetch start so the 10s drain
    // deadline completes instantaneously and deterministically.
    tokio::time::pause();
    let report = cache.drain(Duration::from_secs(10)).await;
    assert!(report.timed_out, "drain must time out on stuck fetch");
    assert!(report.aborted >= 1, "stuck tasks must be aborted");
    assert_eq!(report.panicked, 0);
    assert!(
        cache.snapshot_active_keys().is_empty(),
        "InFlightGuard must clear active keys on abort"
    );
}

#[tokio::test]
async fn panicking_background_fetch_is_observed_as_join_error_and_recovers() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("panic-join-err");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![
        ScriptedResponse::Panic("simulated origin panic"),
        ScriptedResponse::Image {
            bytes: b"recovered-after-panic".to_vec(),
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
    let item = media(acct, "PANIC_KEY");

    let err = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect_err("panicking fetch must return internal error");
    assert!(matches!(err, CacheError::Internal(_)), "{err:?}");
    assert!(
        cache.snapshot_active_keys().is_empty(),
        "InFlightGuard must release key after panic"
    );

    // Subsequent fetch for the same key must succeed cleanly.
    let hit = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect("recovery fetch");
    assert_eq!(hit.status, CacheStatus::Miss);
    assert_eq!(
        std::fs::read(&hit.path).expect("read"),
        b"recovered-after-panic"
    );

    let report = cache.drain(Duration::from_secs(5)).await;
    assert!(!report.timed_out);
    assert_eq!(
        cache.panicked_task_count(),
        1,
        "panicked fetch task must be observed via JoinError"
    );
    assert_eq!(origin.calls(), 2);
}

#[tokio::test]
async fn rename_error_cleans_up_temp_file_asynchronously() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("rename-err");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let origin = Arc::new(ScriptedOrigin::new(vec![ScriptedResponse::Image {
        bytes: b"valid-image-bytes".to_vec(),
        content_type: "image/jpeg".to_string(),
    }]));
    let cache = PassThroughCache::try_with_clock(
        db,
        origin,
        dir.path().to_path_buf(),
        test_config(),
        clock,
    )
    .expect("cache lock");
    let item = media(acct, "RENAME_FAIL");
    let key = cache_key(&item, SizeBucket::P1080);
    let content_sha = crate::crypto::sha256_hex(b"valid-image-bytes");
    let etag = representation_etag("image/jpeg", &content_sha);
    let rel = rel_path_for_object(&key, &etag).expect("rel");
    let final_path = dir.path().join(rel);
    // Place a non-empty directory at `final_path` so `tokio::fs::rename` fails.
    std::fs::create_dir_all(final_path.join("blocker")).expect("mkdir blocker");

    let err = cache
        .get_or_fetch(&item, SizeBucket::P1080)
        .await
        .expect_err("rename over directory must fail");
    assert!(matches!(err, CacheError::Internal(_)), "{err:?}");

    // Temp file must have been removed asynchronously before returning.
    let tmp_dir = dir.path().join(TMP_DIR_NAME);
    let leftover_tmps: Vec<_> = std::fs::read_dir(&tmp_dir)
        .expect("read tmp dir")
        .flatten()
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "no temp files may remain after rename failure: {leftover_tmps:?}"
    );
}

#[tokio::test]
async fn on_demand_fetches_bound_concurrency_to_fetch_semaphore_and_complete_queued_misses() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("fetch-cap");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));

    let total_items = FETCH_CONCURRENCY + 4;
    let mut started_gates = Vec::with_capacity(FETCH_CONCURRENCY);
    let mut release_gates = Vec::with_capacity(FETCH_CONCURRENCY);
    let mut responses = Vec::with_capacity(total_items);

    for i in 0..FETCH_CONCURRENCY {
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let finished = Arc::new(Notify::new());
        started_gates.push(started.clone());
        release_gates.push(release.clone());
        responses.push(ScriptedResponse::Gated {
            started,
            release,
            finished,
            bytes: format!("img-{i}").into_bytes(),
        });
    }
    for i in FETCH_CONCURRENCY..total_items {
        responses.push(ScriptedResponse::Image {
            bytes: format!("img-{i}").into_bytes(),
            content_type: "image/jpeg".to_string(),
        });
    }

    let origin = Arc::new(ScriptedOrigin::new(responses));
    let cache = PassThroughCache::try_with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock,
    )
    .expect("cache lock");

    let mut handles = Vec::with_capacity(total_items);
    for i in 0..total_items {
        let c = cache.clone();
        let item = media(acct, &format!("ON_DEMAND_{i}"));
        handles.push(tokio::spawn(async move {
            c.get_or_fetch(&item, SizeBucket::P1080).await
        }));
    }

    // Wait until all FETCH_CONCURRENCY slots are actively inside origin.
    for started in &started_gates {
        started.notified().await;
    }
    // Give queued tasks a chance to run; none may enter origin or open `.tmp` files.
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
    assert_eq!(origin.calls(), FETCH_CONCURRENCY);
    assert_eq!(
        origin.max_concurrent.load(Ordering::SeqCst),
        FETCH_CONCURRENCY
    );
    let active_tmps = std::fs::read_dir(dir.path().join(TMP_DIR_NAME))
        .expect("read tmp dir")
        .flatten()
        .count();
    assert!(
        active_tmps <= FETCH_CONCURRENCY,
        "open temp files ({active_tmps}) must not exceed FETCH_CONCURRENCY ({FETCH_CONCURRENCY})"
    );

    // Release active downloads; queued misses must drain and succeed.
    for release in &release_gates {
        release.notify_one();
    }
    for h in handles {
        let hit = h.await.expect("join").expect("hit");
        assert!(hit.path.exists());
    }
    assert_eq!(origin.calls(), total_items);
    assert_eq!(
        origin.max_concurrent.load(Ordering::SeqCst),
        FETCH_CONCURRENCY
    );
}

#[tokio::test]
async fn queued_on_demand_fetches_cancel_cleanly_on_shutdown_without_calling_origin() {
    let (db, acct) = test_db().await;
    let dir = TestDir::new("fetch-cap-shutdown");
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));

    let mut started_gates = Vec::with_capacity(FETCH_CONCURRENCY);
    let mut release_gates = Vec::with_capacity(FETCH_CONCURRENCY);
    let mut responses = Vec::with_capacity(FETCH_CONCURRENCY);

    for i in 0..FETCH_CONCURRENCY {
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let finished = Arc::new(Notify::new());
        started_gates.push(started.clone());
        release_gates.push(release.clone());
        responses.push(ScriptedResponse::Gated {
            started,
            release,
            finished,
            bytes: format!("active-{i}").into_bytes(),
        });
    }

    let origin = Arc::new(ScriptedOrigin::new(responses));
    let cache = PassThroughCache::try_with_clock(
        db,
        origin.clone(),
        dir.path().to_path_buf(),
        test_config(),
        clock,
    )
    .expect("cache lock");

    let mut active_handles = Vec::with_capacity(FETCH_CONCURRENCY);
    for i in 0..FETCH_CONCURRENCY {
        let c = cache.clone();
        let item = media(acct, &format!("ACTIVE_{i}"));
        active_handles.push(tokio::spawn(async move {
            c.get_or_fetch(&item, SizeBucket::P1080).await
        }));
    }
    for started in &started_gates {
        started.notified().await;
    }

    // Spawn an extra distinct miss that must queue behind `fetch_sem`.
    let queued_handle = {
        let c = cache.clone();
        let item = media(acct, "QUEUED_SHUTDOWN");
        tokio::spawn(async move { c.get_or_fetch(&item, SizeBucket::P1080).await })
    };
    tokio::task::yield_now().await;
    assert_eq!(origin.calls(), FETCH_CONCURRENCY);

    // Begin shutdown while the extra fetch is queued; it must fail immediately
    // without waiting for active downloads or invoking origin.
    cache.begin_shutdown();
    let queued_err = queued_handle
        .await
        .expect("queued join")
        .expect_err("queued fetch must cancel on shutdown");
    assert!(
        matches!(queued_err, CacheError::Upstream(_)),
        "expected transient upstream error on shutdown, got {queued_err:?}"
    );
    assert_eq!(origin.calls(), FETCH_CONCURRENCY);

    // Release active downloads and drain cleanly.
    for release in &release_gates {
        release.notify_one();
    }
    for h in active_handles {
        h.await.expect("active join").expect("active hit");
    }
    let report = cache.drain(Duration::from_secs(5)).await;
    assert!(!report.timed_out);
    assert_eq!(report.aborted, 0);
    assert_eq!(report.panicked, 0);
    assert!(cache.snapshot_active_keys().is_empty());
}
