//! Single-account locking, periodic scheduling, shutdown, and panic handling.

use super::*;
use crate::db::resync::ResyncPolicy;

#[tokio::test]
async fn per_account_lock_prevents_overlapping_syncs_and_allows_rerun_after_completion() {
    let (db, ids) = seed_db(1).await;
    let acct = ids[0];
    let syncer = Arc::new(GatedSyncer::new());
    let worker = SyncWorker::with_jitter(
        db,
        syncer.clone(),
        Duration::from_secs(60),
        Arc::new(FixedJitter(Duration::ZERO)),
    );

    let started_fut = syncer.started.notified();
    assert_eq!(
        worker.trigger_account(acct).await.expect("first trigger"),
        TriggerOutcome::Started
    );
    started_fut.await;
    assert!(worker.is_account_syncing(acct));

    // Second trigger while first is in flight is rejected as AlreadyRunning.
    assert_eq!(
        worker.trigger_account(acct).await.expect("second trigger"),
        TriggerOutcome::AlreadyRunning
    );
    assert_eq!(syncer.max_concurrent.load(Ordering::SeqCst), 1);

    // Release first sync and drain via a brief yield until lock is free.
    syncer.release.notify_waiters();
    for _ in 0..50 {
        if !worker.is_account_syncing(acct) {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(!worker.is_account_syncing(acct));

    // Now a follow-up trigger starts cleanly and drains on shutdown.
    let started2 = syncer.started.notified();
    assert_eq!(
        worker.trigger_account(acct).await.expect("third trigger"),
        TriggerOutcome::Started
    );
    started2.await;

    let report = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    assert!(!report.timed_out);
    assert_eq!(report.panicked, 0);
    assert_eq!(syncer.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn periodic_scheduler_dispatches_overdue_on_startup_and_skips_needs_relink() {
    let (db, ids) = seed_db(2).await;
    db.set_account_status(ids[1], AccountStatus::NeedsRelink)
        .await
        .expect("mark relink");
    // Both accounts are overdue (created 2 minutes ago, 60s interval), so
    // the scheduler must dispatch on its first load, not after a sleep.
    let created_at = crate::db::now_ms() - 120_000;
    for id in &ids {
        sqlx::query("UPDATE accounts SET created_at = ? WHERE id = ?")
            .bind(created_at)
            .bind(id)
            .execute(db.pool())
            .await
            .expect("backdate account");
    }

    let syncer = Arc::new(CountingSyncer::new());
    let worker = SyncWorker::with_jitter(
        db,
        syncer.clone(),
        Duration::from_secs(60),
        Arc::new(FixedJitter(Duration::from_secs(10))),
    );
    worker.start_periodic();
    // Calling start_periodic twice must be idempotent.
    worker.start_periodic();

    syncer.notify.notified().await;
    tokio::task::yield_now().await;

    let report = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    assert!(!report.timed_out);
    assert_eq!(syncer.calls(), vec![ids[0]]);
}

#[tokio::test]
async fn next_sleep_is_time_until_due_not_a_full_interval() {
    let (db, _ids) = seed_db(1).await;
    let worker = SyncWorker::with_jitter(
        db.clone(),
        Arc::new(CountingSyncer::new()),
        Duration::from_secs(1800),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    let accounts = db.list_accounts().await.expect("accounts");
    let created_at = accounts[0].created_at;
    // 4 minutes after the base time, the next tick is due in the remaining
    // 26 minutes, not a fresh 30-minute interval (the skipped-tick bug).
    assert_eq!(
        worker
            .inner
            .next_sleep_duration(&accounts, created_at + 240_000),
        Duration::from_secs(1560)
    );
    // Already overdue accounts wake immediately.
    assert_eq!(
        worker
            .inner
            .next_sleep_duration(&accounts, created_at + 1_800_000),
        Duration::ZERO
    );
}

#[tokio::test]
async fn periodic_scheduler_respects_per_account_interval_and_manual_only() {
    let (db, ids) = seed_db(3).await;
    // ids[0]: inherits the 60s worker default, backdated so it is due.
    // ids[1]: explicit 1h interval, backdated 2m so it is not due yet.
    // ids[2]: manual-only, never due periodically.
    db.set_account_resync_policy(ids[1], ResyncPolicy::Every(Duration::from_secs(3600)))
        .await
        .expect("set hourly");
    db.set_account_resync_policy(ids[2], ResyncPolicy::ManualOnly)
        .await
        .expect("set manual only");
    let created_at = crate::db::now_ms() - 120_000;
    for id in &ids {
        sqlx::query("UPDATE accounts SET created_at = ? WHERE id = ?")
            .bind(created_at)
            .bind(id)
            .execute(db.pool())
            .await
            .expect("backdate account");
    }

    tokio::time::pause();
    let syncer = Arc::new(CountingSyncer::new());
    let worker = SyncWorker::with_jitter(
        db,
        syncer.clone(),
        Duration::from_secs(60),
        Arc::new(FixedJitter(Duration::ZERO)),
    );
    worker.start_periodic();

    let notified = syncer.notify.notified();
    tokio::time::advance(Duration::from_secs(61)).await;
    notified.await;
    // Let any erroneously dispatched syncs land before asserting.
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;

    let report = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    assert!(!report.timed_out);
    assert_eq!(syncer.calls(), vec![ids[0]]);
}

#[tokio::test]
async fn shutdown_aborts_stuck_sync_after_deadline_and_rejects_new_triggers() {
    let (db, ids) = seed_db(1).await;
    let syncer = Arc::new(HangingSyncer::new());
    let worker = SyncWorker::with_jitter(
        db,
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

    tokio::time::pause();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
    let report = worker.shutdown_until(deadline).await;
    assert!(report.timed_out);
    assert_eq!(report.aborted, 1);

    // Post-shutdown triggers fail closed with ShuttingDown.
    assert_eq!(
        worker
            .trigger_account(ids[0])
            .await
            .expect("trigger after shutdown"),
        TriggerOutcome::ShuttingDown
    );
}

#[tokio::test]
async fn panicking_sync_task_is_observed_via_join_error_and_counted() {
    let (db, ids) = seed_db(1).await;
    let worker = SyncWorker::with_jitter(
        db,
        Arc::new(PanickingSyncer),
        Duration::from_secs(60),
        Arc::new(FixedJitter(Duration::ZERO)),
    );

    assert_eq!(
        worker.trigger_account(ids[0]).await.expect("trigger"),
        TriggerOutcome::Started
    );

    let report = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    assert!(!report.timed_out);
    assert_eq!(report.panicked, 1);
    assert_eq!(worker.panicked_task_count(), 1);
}

#[tokio::test]
async fn trigger_account_after_relink_queues_followup_run_behind_inflight_sync() {
    let (db, ids) = seed_db(1).await;
    let acct = ids[0];
    let syncer = Arc::new(GatedSyncer::new());
    let worker = SyncWorker::with_jitter(
        db,
        syncer.clone(),
        Duration::from_secs(60),
        Arc::new(FixedJitter(Duration::ZERO)),
    );

    // Start an initial sync and wait until it is actively running.
    let started1 = syncer.started.notified();
    assert_eq!(
        worker.trigger_account(acct).await.expect("first trigger"),
        TriggerOutcome::Started
    );
    started1.await;
    assert!(worker.is_account_syncing(acct));

    // While the old sync is running, a relink triggers `trigger_account_after_relink`.
    // Instead of dropping the trigger as AlreadyRunning, it queues a follow-up run.
    assert_eq!(
        worker
            .trigger_account_after_relink(acct)
            .await
            .expect("relink trigger"),
        TriggerOutcome::Queued
    );

    // Release the first sync: the queued follow-up run must start immediately.
    let started2 = syncer.started.notified();
    syncer.release.notify_one();
    started2.await;
    assert_eq!(syncer.calls.load(Ordering::SeqCst), 2);
    assert_eq!(syncer.max_concurrent.load(Ordering::SeqCst), 1);

    // Release the follow-up sync and drain cleanly.
    syncer.release.notify_one();
    let report = worker
        .shutdown_until(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    assert!(!report.timed_out);
    assert_eq!(report.panicked, 0);
    assert_eq!(syncer.calls.load(Ordering::SeqCst), 2);
}
