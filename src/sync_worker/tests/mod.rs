//! Shared fixtures and test-module declarations for sync worker tests.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::syncer::{AccountSyncer, FixedJitter};
use super::types::TriggerOutcome;
use super::{MAX_CONCURRENT_SYNCS, SyncWorker};
use crate::cache::PassThroughCache;
use crate::crypto::{MasterKey, SecretText};
use crate::db::Db;
use crate::db::accounts::AccountStatus;
use crate::error::{AppError, AppResult};
use crate::providers::google::sync::SyncReport;

mod dispatch;
mod lifecycle;

async fn seed_db(account_count: usize) -> (Db, Vec<i64>) {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let key = MasterKey::generate().expect("key");
    let mut ids = Vec::new();
    for i in 0..account_count {
        let acct = db
            .upsert_google_account(
                &key,
                &format!("user{i}@example.com"),
                &SecretText::new(format!("master-{i}")),
                &format!("android-{i}"),
            )
            .await
            .expect("account");
        ids.push(acct.id);
    }
    (db, ids)
}

struct GatedSyncer {
    started: Notify,
    release: Notify,
    calls: AtomicUsize,
    max_concurrent: AtomicUsize,
    active: AtomicUsize,
}

impl GatedSyncer {
    fn new() -> Self {
        Self {
            started: Notify::new(),
            release: Notify::new(),
            calls: AtomicUsize::new(0),
            max_concurrent: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
        }
    }
}

#[async_trait]
impl AccountSyncer for GatedSyncer {
    async fn sync_account(
        &self,
        _account_id: i64,
        cancel: CancellationToken,
    ) -> AppResult<SyncReport> {
        let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_concurrent.fetch_max(cur, Ordering::SeqCst);
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.started.notify_waiters();
        tokio::select! {
            () = self.release.notified() => {}
            () = cancel.cancelled() => {}
        }
        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(SyncReport {
            pages: 1,
            items: 2,
            items_skipped: 0,
            collections: 0,
            collections_skipped: 0,
            deletions: 0,
            collection_deletions: 0,
            swept_albums: 0,
            state: "ready".to_string(),
        })
    }
}

struct CountingSyncer {
    calls: Mutex<Vec<i64>>,
    notify: Notify,
}

impl CountingSyncer {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            notify: Notify::new(),
        }
    }

    fn calls(&self) -> Vec<i64> {
        self.calls.lock().expect("lock").clone()
    }
}

#[async_trait]
impl AccountSyncer for CountingSyncer {
    async fn sync_account(
        &self,
        account_id: i64,
        _cancel: CancellationToken,
    ) -> AppResult<SyncReport> {
        self.calls.lock().expect("lock").push(account_id);
        // notify_one (not notify_waiters): stores a permit when no waiter is
        // polled yet, so a dispatch landing during tokio::time::advance()
        // is not lost -- a lost notify_waiters hangs the test forever under
        // paused time auto-advancing.
        self.notify.notify_one();
        Ok(SyncReport::default())
    }
}

struct HangingSyncer {
    started: Notify,
}

impl HangingSyncer {
    fn new() -> Self {
        Self {
            started: Notify::new(),
        }
    }
}

#[async_trait]
impl AccountSyncer for HangingSyncer {
    async fn sync_account(
        &self,
        _account_id: i64,
        _cancel: CancellationToken,
    ) -> AppResult<SyncReport> {
        self.started.notify_waiters();
        std::future::pending::<()>().await;
        Ok(SyncReport::default())
    }
}

struct PanickingSyncer;

#[async_trait]
impl AccountSyncer for PanickingSyncer {
    #[allow(clippy::panic)]
    async fn sync_account(
        &self,
        _account_id: i64,
        _cancel: CancellationToken,
    ) -> AppResult<SyncReport> {
        panic!("intentional syncer panic for JoinError test");
    }
}

struct BatchGatedSyncer {
    started: Notify,
    release_open: AtomicBool,
    release: Notify,
    active: AtomicUsize,
    max_concurrent: AtomicUsize,
    synced: Mutex<Vec<i64>>,
    completed: Notify,
}

impl BatchGatedSyncer {
    fn new() -> Self {
        Self {
            started: Notify::new(),
            release_open: AtomicBool::new(false),
            release: Notify::new(),
            active: AtomicUsize::new(0),
            max_concurrent: AtomicUsize::new(0),
            synced: Mutex::new(Vec::new()),
            completed: Notify::new(),
        }
    }

    fn open_gate(&self) {
        self.release_open.store(true, Ordering::SeqCst);
        self.release.notify_waiters();
    }

    fn synced_ids(&self) -> Vec<i64> {
        self.synced.lock().expect("lock").clone()
    }
}

#[async_trait]
impl AccountSyncer for BatchGatedSyncer {
    async fn sync_account(
        &self,
        account_id: i64,
        cancel: CancellationToken,
    ) -> AppResult<SyncReport> {
        let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_concurrent.fetch_max(cur, Ordering::SeqCst);
        self.started.notify_waiters();
        while !self.release_open.load(Ordering::SeqCst) && !cancel.is_cancelled() {
            tokio::select! {
                () = self.release.notified() => {}
                () = cancel.cancelled() => break,
            }
        }
        self.active.fetch_sub(1, Ordering::SeqCst);
        self.synced.lock().expect("lock").push(account_id);
        self.completed.notify_waiters();
        Ok(SyncReport::default())
    }
}

struct StatusHangingSyncer {
    db: Db,
    started: Notify,
}

#[async_trait]
impl AccountSyncer for StatusHangingSyncer {
    async fn sync_account(
        &self,
        account_id: i64,
        _cancel: CancellationToken,
    ) -> AppResult<SyncReport> {
        self.db
            .set_account_status(account_id, AccountStatus::Syncing)
            .await?;
        self.started.notify_waiters();
        std::future::pending::<()>().await;
        Ok(SyncReport::default())
    }
}

struct NoopOrigin;

#[async_trait]
impl crate::providers::ImageOrigin for NoopOrigin {
    async fn fetch_image(
        &self,
        _item: &crate::providers::MediaRef,
        _size: crate::providers::SizeBucket,
        _max_bytes: u64,
        _out: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        _cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<crate::providers::FetchMeta, crate::providers::OriginError> {
        Err(crate::providers::OriginError::Upstream(
            "unused in test".to_string(),
        ))
    }
}
