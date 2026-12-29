//! Batch dispatch beyond the concurrency cap, lock pruning, and drop behaviour.

use super::*;
use crate::sync_worker::TriggerError;

#[tokio::test]
async fn periodic_tick_syncs_all_accounts_beyond_concurrency_cap_without_starvation() {
    let (db, ids) = seed_db(6).await;
    assert!(ids.len() > MAX_CONCURRENT_SYNCS);
    // Backdate so every account is already due when the scheduler loads
    // them on startup (no periodic sleep needs to elapse first).
    let created_at = crate::db::now_ms() - 120_000;
    for id in &ids {
        sqlx::query("UPDATE accounts SET created_at = ? WHERE id = ?")
            .bind(created_at)
            .bind(id)
            .execute(db.pool())
            .await
            .expect("backdate account");
    }

    let syncer = Arc::new(BatchGatedSyncer::new());
    let worker = SyncWorker::with_jitter(
        db,
        syncer.clone(),
        Duration::from_secs(60),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    worker.start_periodic();
    while syncer.active.load(Ordering::SeqCst) < MAX_CONCURRENT_SYNCS {
        syncer.started.notified().await;
    }
    tokio::task::yield_now().await;

    assert_eq!(syncer.active.load(Ordering::SeqCst), MAX_CONCURRENT_SYNCS);
    assert_eq!(
        syncer.max_concurrent.load(Ordering::SeqCst),
        MAX_CONCURRENT_SYNCS
    );
    // Every eligible account is locked (running or queued), so duplicate
    // triggers are rejected as AlreadyRunning.
    for &id in &ids {
        assert!(worker.is_account_syncing(id));
        assert_eq!(
            worker.trigger_account(id).await.expect("dup trigger"),
            TriggerOutcome::AlreadyRunning
        );
    }

    // Release the gate: accounts 5..=6 must acquire permits and complete
    // within the same single tick without exceeding MAX_CONCURRENT_SYNCS.
    syncer.open_gate();
    while syncer.synced_ids().len() < ids.len() {
        syncer.completed.notified().await;
    }

    let report = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    assert!(!report.timed_out);
    assert_eq!(report.panicked, 0);
    assert_eq!(
        syncer.max_concurrent.load(Ordering::SeqCst),
        MAX_CONCURRENT_SYNCS
    );

    let mut synced = syncer.synced_ids();
    synced.sort_unstable();
    assert_eq!(synced, ids);
}

#[tokio::test]
async fn queued_syncs_cancel_cleanly_on_shutdown_without_invoking_syncer() {
    let (db, ids) = seed_db(6).await;
    let syncer = Arc::new(BatchGatedSyncer::new());
    let worker = SyncWorker::with_jitter(
        db,
        syncer.clone(),
        Duration::from_secs(60),
        Arc::new(FixedJitter(Duration::ZERO)),
    );

    let summary = worker.trigger_all_eligible().await.expect("trigger all");
    assert_eq!(summary.started, 6);
    assert_eq!(summary.busy, 0);

    while syncer.active.load(Ordering::SeqCst) < MAX_CONCURRENT_SYNCS {
        syncer.started.notified().await;
    }
    tokio::task::yield_now().await;

    // Shutdown while the first 4 are running and the last 2 are waiting
    // for semaphore permits: the queued 2 must exit without ever starting.
    let report = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    assert!(!report.timed_out);
    assert_eq!(report.panicked, 0);
    assert_eq!(syncer.synced_ids().len(), MAX_CONCURRENT_SYNCS);
    for &id in &ids {
        assert!(!worker.is_account_syncing(id));
    }
}

#[tokio::test]
async fn dropping_worker_without_shutdown_breaks_scheduler_and_janitor_cycles() {
    let (db, _ids) = seed_db(1).await;
    let cache_dir_guard = tempfile::tempdir().expect("temp cache dir");
    let cache_dir = cache_dir_guard.path().to_path_buf();
    let cache = PassThroughCache::try_new(
        db.clone(),
        Arc::new(NoopOrigin),
        cache_dir,
        crate::config::CacheConfig::default(),
    )
    .expect("cache lock");

    tokio::time::pause();

    let syncer = Arc::new(CountingSyncer::new());
    let worker = SyncWorker::with_jitter(
        db,
        syncer.clone(),
        Duration::from_secs(60),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    worker.start_periodic();
    worker.start_cache_janitor(cache, Duration::from_secs(60));

    // Neither the scheduler nor the cache janitor may retain a strong
    // Arc<Inner>; only `worker` itself owns one.
    let weak = Arc::downgrade(&worker.inner);
    assert_eq!(Arc::strong_count(&worker.inner), 1);

    drop(worker);
    assert!(
        weak.upgrade().is_none(),
        "Inner must drop immediately when SyncWorker is dropped without shutdown_until"
    );

    // Advancing well past the periodic interval must never fire a tick.
    tokio::time::advance(Duration::from_secs(600)).await;
    tokio::task::yield_now().await;
    assert!(syncer.calls().is_empty());
}

#[tokio::test]
async fn shutdown_abort_resets_stale_syncing_status_without_touching_needs_relink() {
    let (db, ids) = seed_db(2).await;
    db.set_account_status(ids[1], AccountStatus::NeedsRelink)
        .await
        .expect("mark relink");

    let syncer = Arc::new(StatusHangingSyncer {
        db: db.clone(),
        started: Notify::new(),
    });
    let worker = SyncWorker::with_jitter(
        db.clone(),
        syncer.clone(),
        Duration::from_secs(60),
        Arc::new(FixedJitter(Duration::ZERO)),
    );

    let started = syncer.started.notified();
    assert_eq!(
        worker.trigger_account(ids[0]).await.expect("trigger"),
        TriggerOutcome::Started
    );
    started.await;
    assert_eq!(
        db.get_account(ids[0])
            .await
            .expect("get")
            .expect("some")
            .status,
        AccountStatus::Syncing
    );

    // No paused Tokio time: the hanging syncer never finishes, so the
    // deadline expiry below is guaranteed in real time too. Pausing would
    // let auto-advance fire sqlx's acquire timer under parallel-suite
    // load (Db(PoolTimedOut) on the queries after shutdown).
    let report = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_millis(200))
        .await;
    assert!(report.timed_out);
    assert_eq!(report.aborted, 1);

    // Aborted account must not remain stuck in `syncing`, while an
    // unrelated `needs_relink` account stays `needs_relink`.
    assert_eq!(
        db.get_account(ids[0])
            .await
            .expect("get")
            .expect("some")
            .status,
        AccountStatus::Ok
    );
    assert_eq!(
        db.get_account(ids[1])
            .await
            .expect("get")
            .expect("some")
            .status,
        AccountStatus::NeedsRelink
    );
}

#[tokio::test]
async fn deleted_account_locks_are_pruned_on_dispatch_and_not_found() {
    let (db, ids) = seed_db(2).await;
    let syncer = Arc::new(CountingSyncer::new());
    let worker = SyncWorker::with_jitter(
        db.clone(),
        syncer.clone(),
        Duration::from_secs(60),
        Arc::new(FixedJitter(Duration::ZERO)),
    );

    let summary = worker.trigger_all_eligible().await.expect("trigger all");
    assert_eq!(summary.started, 2);
    while syncer.calls().len() < 2 {
        syncer.notify.notified().await;
    }
    for &id in &ids {
        while worker.is_account_syncing(id) {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(worker.inner.account_locks.lock().expect("lock").len(), 2);

    // Delete account 1 from DB; next trigger_all_eligible prunes its lock.
    sqlx::query("DELETE FROM accounts WHERE id = ?")
        .bind(ids[1])
        .execute(db.pool())
        .await
        .expect("delete account 1");

    let summary2 = worker.trigger_all_eligible().await.expect("trigger again");
    assert_eq!(summary2.started, 1);
    while syncer.calls().len() < 3 {
        syncer.notify.notified().await;
    }
    while worker.is_account_syncing(ids[0]) {
        tokio::task::yield_now().await;
    }
    {
        let locks = worker.inner.account_locks.lock().expect("lock");
        assert!(locks.contains_key(&ids[0]));
        assert!(!locks.contains_key(&ids[1]));
    }

    // Delete account 0; trigger_account returns NotFound and prunes its lock.
    sqlx::query("DELETE FROM accounts WHERE id = ?")
        .bind(ids[0])
        .execute(db.pool())
        .await
        .expect("delete account 0");
    let err = worker
        .trigger_account(ids[0])
        .await
        .expect_err("deleted account must return NotFound");
    assert!(matches!(err, TriggerError::NotFound));
    assert!(worker.inner.account_locks.lock().expect("lock").is_empty());

    // Single-account on-demand trigger still fails fast with Busy when all
    // MAX_CONCURRENT_SYNCS permits are occupied.
    let (busy_db, busy_ids) = seed_db(MAX_CONCURRENT_SYNCS + 1).await;
    let busy_syncer = Arc::new(BatchGatedSyncer::new());
    let busy_worker = SyncWorker::with_jitter(
        busy_db,
        busy_syncer.clone(),
        Duration::from_secs(60),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    for &id in &busy_ids[..MAX_CONCURRENT_SYNCS] {
        assert_eq!(
            busy_worker.trigger_account(id).await.expect("trigger"),
            TriggerOutcome::Started
        );
    }
    assert_eq!(
        busy_worker
            .trigger_account(busy_ids[MAX_CONCURRENT_SYNCS])
            .await
            .expect("busy trigger"),
        TriggerOutcome::Busy
    );
    let busy_report = busy_worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    assert!(!busy_report.timed_out);

    let report = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    assert!(!report.timed_out);
}
