use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::crypto::{MasterKey, SecretText};
use crate::db::Db;
use crate::db::accounts::AccountStatus;
use crate::db::sync::{SyncCursor, SyncGenerationOp, SyncState};
use crate::model::MediaKind;
use crate::model::{LibraryPage, MediaItem};
use crate::providers::error::{SyncError, SyncResult};
use crate::providers::model::SyncReport;

use super::{LibrarySource, sync_account_with_cache_purge};

mod delta;
mod init;
mod lifecycle;
mod recovery;

async fn sync_account(
    db: &Db,
    source: &dyn LibrarySource,
    account_id: i64,
) -> SyncResult<SyncReport> {
    sync_account_with_cancel(db, source, account_id, &CancellationToken::new()).await
}

async fn sync_account_with_cancel(
    db: &Db,
    source: &dyn LibrarySource,
    account_id: i64,
    cancel: &CancellationToken,
) -> SyncResult<SyncReport> {
    sync_account_with_cache_purge(db, source, account_id, cancel, None).await
}

#[derive(Default)]
pub(super) struct FakeSource {
    pub(super) states: Mutex<VecDeque<SyncResult<LibraryPage>>>,
    pub(super) inits: Mutex<VecDeque<SyncResult<LibraryPage>>>,
    pub(super) pages: Mutex<VecDeque<SyncResult<LibraryPage>>>,
    pub(super) state_calls: Mutex<Vec<String>>,
    pub(super) page_calls: Mutex<Vec<(String, String)>>,
}

impl FakeSource {
    fn take(queue: &Mutex<VecDeque<SyncResult<LibraryPage>>>) -> SyncResult<LibraryPage> {
        queue
            .lock()
            .expect("lock")
            .pop_front()
            .unwrap_or_else(|| Err(SyncError::Upstream("fake: unexpected call".to_string())))
    }
}

#[async_trait]
impl LibrarySource for FakeSource {
    async fn state(&self, sync: &str, _cancel: &CancellationToken) -> SyncResult<LibraryPage> {
        self.state_calls.lock().expect("l").push(sync.to_string());
        Self::take(&self.states)
    }

    async fn page_init(
        &self,
        _resume: &str,
        _cancel: &CancellationToken,
    ) -> SyncResult<LibraryPage> {
        Self::take(&self.inits)
    }

    async fn page(
        &self,
        resume: &str,
        sync: &str,
        _cancel: &CancellationToken,
    ) -> SyncResult<LibraryPage> {
        self.page_calls
            .lock()
            .expect("l")
            .push((resume.to_string(), sync.to_string()));
        Self::take(&self.pages)
    }
}

pub(super) fn item(key: &str) -> MediaItem {
    MediaItem {
        media_key: key.to_string(),
        dedup_key: format!("dedup-{key}"),
        kind: MediaKind::Photo,
        file_name: format!("{key}.jpg"),
        width: Some(10),
        height: Some(10),
        utc_timestamp: 1,
        tz_offset: 0,
        size_bytes: 1,
        content_version: 1,
        is_trashed: false,
        is_archived: false,
        is_favorite: false,
        is_locked: false,
        location_name: None,
        collection_key: None,
    }
}

pub(super) fn page(items: Vec<MediaItem>, resume: &str, sync: &str) -> LibraryPage {
    LibraryPage {
        resume_token: resume.to_string(),
        sync_token: sync.to_string(),
        trigger_next: false,
        items,
        items_skipped: 0,
        collections: vec![],
        collections_skipped: 0,
        deletions: vec![],
        collection_deletions: vec![],
    }
}

pub(super) async fn test_db() -> (Db, i64) {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let id = sqlx::query(
        "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'a@b.c', 0)",
    )
    .execute(db.pool())
    .await
    .expect("account")
    .last_insert_rowid();
    (db, id)
}

pub(super) async fn seed_ready(
    db: &Db,
    id: i64,
    items: &[MediaItem],
    sync_token: &str,
) -> SyncCursor {
    let initial = db.load_sync_cursor(id).await.expect("cursor");
    db.apply_sync_page(
        id,
        &initial,
        &LibraryPage {
            items: items.to_vec(),
            ..Default::default()
        },
        &SyncState::Ready {
            sync_token: sync_token.to_string(),
            cycle: None,
        },
        SyncGenerationOp::Stamp { generation: 1 },
    )
    .await
    .expect("seed ready")
    .cursor
}

pub(super) async fn item_count(db: &Db, id: i64) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM media_items WHERE account_id = ?")
        .bind(id)
        .fetch_one(db.pool())
        .await
        .expect("count")
}

pub(super) async fn item_keys(db: &Db, id: i64) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT provider_key FROM media_items WHERE account_id = ? ORDER BY provider_key",
    )
    .bind(id)
    .fetch_all(db.pool())
    .await
    .expect("keys")
}

pub(super) async fn test_encrypted_account() -> (Db, MasterKey, i64) {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let key = MasterKey::generate().expect("key");
    let account = db
        .upsert_google_account(
            &key,
            "a@b.c",
            &SecretText::new("master-token"),
            "android-1234",
        )
        .await
        .expect("upsert account");
    (db, key, account.id)
}

pub(super) async fn account_status(db: &Db, id: i64) -> AccountStatus {
    db.get_account(id)
        .await
        .expect("get account")
        .expect("account exists")
        .status
}
