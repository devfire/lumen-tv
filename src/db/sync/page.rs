//! Transactional per-page sync application: CAS state advance, media/album
//! upserts and deletions, cache purges, and atomic mark-and-sweep.

use sqlx::Row;

use crate::db::media::is_slideshow_eligible;
use crate::db::{Db, now_ms, rollback_tx};
use crate::error::{AppError, AppResult};
use crate::providers::ProviderKind;
use crate::providers::google::parse::{CollectionItem, MediaItem};

use super::{PurgedCacheFile, SyncCursor, SyncGenerationOp, SyncPageCommit, SyncState};

/// Saturating u64 -> i64 for SQLite storage (wire values are realistic
/// photo metadata; saturation only guards corrupt upstream data).
fn clamp_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

async fn purge_cache_entries_for_key(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    account_id: i64,
    provider_key: &str,
    purged: &mut Vec<PurgedCacheFile>,
) -> AppResult<()> {
    let rows = sqlx::query(
        "DELETE FROM cache_entries \
         WHERE account_id = ? AND provider_key = ? \
         RETURNING path, bytes",
    )
    .bind(account_id)
    .bind(provider_key)
    .fetch_all(&mut **tx)
    .await?;
    collect_purged_cache_files(rows, purged)
}

fn collect_purged_cache_files(
    rows: Vec<sqlx::sqlite::SqliteRow>,
    purged: &mut Vec<PurgedCacheFile>,
) -> AppResult<()> {
    for row in rows {
        let path: Option<String> = row.try_get("path")?;
        if let Some(path) = path {
            let bytes_raw: i64 = row.try_get("bytes")?;
            purged.push(PurgedCacheFile {
                path,
                bytes: u64::try_from(bytes_raw).unwrap_or(0),
            });
        }
    }
    Ok(())
}

async fn claim_sync_state_transition(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    account_id: i64,
    expected: &SyncCursor,
    next: &SyncState,
    next_generation: i64,
    last_sync_at: Option<i64>,
) -> AppResult<Option<i64>> {
    let next_tokens = next.persisted_tokens();
    match expected.version {
        None => {
            if expected.state != SyncState::Uninitialized {
                return Ok(None);
            }
            let res = sqlx::query(
                "INSERT INTO sync_state \
                     (account_id, status, sync_token, resume_token, pending_sync_token, \
                      pending_trigger_next, sync_generation, last_sync_at, last_error, version) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, 1) \
                 ON CONFLICT (account_id) DO NOTHING",
            )
            .bind(account_id)
            .bind(next.status_str())
            .bind(next_tokens.sync_token)
            .bind(next_tokens.resume_token)
            .bind(next_tokens.pending_sync_token)
            .bind(next_tokens.pending_trigger_next)
            .bind(next_generation)
            .bind(last_sync_at)
            .execute(&mut **tx)
            .await?;
            Ok((res.rows_affected() == 1).then_some(1))
        }
        Some(expected_version) => {
            let next_version = expected_version
                .checked_add(1)
                .ok_or_else(|| AppError::Internal("sync_state version overflow".to_string()))?;
            let exp_tokens = expected.state.persisted_tokens();
            let res = sqlx::query(
                "UPDATE sync_state \
                 SET status = ?, sync_token = ?, resume_token = ?, \
                     pending_sync_token = ?, pending_trigger_next = ?, \
                     sync_generation = ?, \
                     last_sync_at = COALESCE(?, last_sync_at), \
                     last_error = NULL, version = ? \
                 WHERE account_id = ? \
                   AND status = ? \
                   AND NULLIF(sync_token, '') IS ? \
                   AND NULLIF(resume_token, '') IS ? \
                   AND NULLIF(pending_sync_token, '') IS ? \
                   AND pending_trigger_next = ? \
                   AND sync_generation = ? \
                   AND version = ?",
            )
            .bind(next.status_str())
            .bind(next_tokens.sync_token)
            .bind(next_tokens.resume_token)
            .bind(next_tokens.pending_sync_token)
            .bind(next_tokens.pending_trigger_next)
            .bind(next_generation)
            .bind(last_sync_at)
            .bind(next_version)
            .bind(account_id)
            .bind(expected.state.status_str())
            .bind(exp_tokens.sync_token)
            .bind(exp_tokens.resume_token)
            .bind(exp_tokens.pending_sync_token)
            .bind(exp_tokens.pending_trigger_next)
            .bind(expected.sync_generation)
            .bind(expected_version)
            .execute(&mut **tx)
            .await?;
            Ok((res.rows_affected() == 1).then_some(next_version))
        }
    }
}

async fn upsert_media_items(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    account_id: i64,
    account_provider: &str,
    items: &[MediaItem],
    next_generation: i64,
    purged_cache_files: &mut Vec<PurgedCacheFile>,
) -> AppResult<()> {
    // `file_name`, `size_bytes`, and `is_favorite` are intentionally
    // mirrored from providers for future filtering/admin inspection even
    // though current slideshow read queries do not select them.
    // `accounts.provider` is CHECK-constrained to google/amazon, so an
    // unparseable value is a broken invariant, not user input.
    let provider = ProviderKind::parse(account_provider).ok_or_else(|| {
        AppError::Internal(format!(
            "unknown provider {account_provider:?} on account {account_id}"
        ))
    })?;
    for item in items {
        sqlx::query(
            "INSERT INTO media_items ( \
                 account_id, provider, provider_key, dedup_key, kind, file_name, \
                 width, height, size_bytes, taken_at, tz_offset, content_version, \
                 location_name, is_trashed, is_archived, is_favorite, is_locked, \
                 collection_key, sync_generation, updated_at \
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (account_id, provider_key) DO UPDATE SET \
                 provider = excluded.provider, \
                 dedup_key = excluded.dedup_key, kind = excluded.kind, \
                 file_name = excluded.file_name, width = excluded.width, \
                 height = excluded.height, size_bytes = excluded.size_bytes, \
                 taken_at = excluded.taken_at, tz_offset = excluded.tz_offset, \
                 content_version = excluded.content_version, \
                 location_name = excluded.location_name, \
                 is_trashed = excluded.is_trashed, is_archived = excluded.is_archived, \
                 is_favorite = excluded.is_favorite, is_locked = excluded.is_locked, \
                 collection_key = excluded.collection_key, \
                 sync_generation = excluded.sync_generation, \
                 updated_at = excluded.updated_at",
        )
        .bind(account_id)
        .bind(account_provider)
        .bind(&item.media_key)
        .bind(&item.dedup_key)
        .bind(item.kind.as_str())
        .bind(&item.file_name)
        .bind(item.width.map(clamp_i64))
        .bind(item.height.map(clamp_i64))
        .bind(clamp_i64(item.size_bytes))
        .bind(clamp_i64(item.utc_timestamp))
        .bind(item.tz_offset)
        .bind(clamp_i64(item.content_version))
        .bind(&item.location_name)
        .bind(i64::from(item.is_trashed))
        .bind(i64::from(item.is_archived))
        .bind(i64::from(item.is_favorite))
        .bind(i64::from(item.is_locked))
        .bind(&item.collection_key)
        .bind(next_generation)
        .bind(now_ms())
        .execute(&mut **tx)
        .await?;

        if !is_slideshow_eligible(
            item.kind,
            provider,
            item.is_trashed,
            item.is_archived,
            item.is_locked,
        ) {
            purge_cache_entries_for_key(tx, account_id, &item.media_key, purged_cache_files)
                .await?;
        }
    }
    Ok(())
}

async fn delete_media_items(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    account_id: i64,
    deletions: &[String],
    purged_cache_files: &mut Vec<PurgedCacheFile>,
) -> AppResult<()> {
    for key in deletions {
        purge_cache_entries_for_key(tx, account_id, key, purged_cache_files).await?;
        sqlx::query("DELETE FROM media_items WHERE account_id = ? AND provider_key = ?")
            .bind(account_id)
            .bind(key)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

async fn upsert_albums(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    account_id: i64,
    collections: &[CollectionItem],
    next_generation: i64,
) -> AppResult<()> {
    for coll in collections {
        let now = now_ms();
        sqlx::query(
            "INSERT INTO albums ( \
                 account_id, provider_key, title, item_count, collection_type, \
                 sync_generation, created_at, updated_at \
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (account_id, provider_key) DO UPDATE SET \
                 title = excluded.title, item_count = excluded.item_count, \
                 collection_type = excluded.collection_type, \
                 sync_generation = excluded.sync_generation, \
                 updated_at = excluded.updated_at",
        )
        .bind(account_id)
        .bind(&coll.collection_key)
        .bind(&coll.title)
        .bind(clamp_i64(coll.item_count))
        .bind(clamp_i64(coll.collection_type))
        .bind(next_generation)
        .bind(now)
        .bind(now)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn delete_albums(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    account_id: i64,
    collection_deletions: &[String],
) -> AppResult<()> {
    for key in collection_deletions {
        sqlx::query("DELETE FROM albums WHERE account_id = ? AND provider_key = ?")
            .bind(account_id)
            .bind(key)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

async fn sweep_stale_generation(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    account_id: i64,
    next_generation: i64,
    purged_cache_files: &mut Vec<PurgedCacheFile>,
) -> AppResult<(u64, u64)> {
    let swept_cache_rows = sqlx::query(
        "DELETE FROM cache_entries \
         WHERE account_id = ? \
           AND provider_key IN ( \
               SELECT provider_key FROM media_items \
               WHERE account_id = ? AND sync_generation < ? \
           ) \
         RETURNING path, bytes",
    )
    .bind(account_id)
    .bind(account_id)
    .bind(next_generation)
    .fetch_all(&mut **tx)
    .await?;
    collect_purged_cache_files(swept_cache_rows, purged_cache_files)?;

    let items = sqlx::query("DELETE FROM media_items WHERE account_id = ? AND sync_generation < ?")
        .bind(account_id)
        .bind(next_generation)
        .execute(&mut **tx)
        .await?
        .rows_affected();
    let albums = sqlx::query("DELETE FROM albums WHERE account_id = ? AND sync_generation < ?")
        .bind(account_id)
        .bind(next_generation)
        .execute(&mut **tx)
        .await?
        .rows_affected();
    Ok((items, albums))
}

impl Db {
    /// Apply one fetched page and advance the state atomically using
    /// compare-and-swap against `expected`. Returns the updated [`SyncPageCommit`]
    /// on success, or [`AppError::SyncConflict`] (with the entire transaction
    /// rolled back) if another sync process concurrently modified `sync_state`.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_sync_page(
        &self,
        account_id: i64,
        expected: &SyncCursor,
        items: &[MediaItem],
        deletions: &[String],
        next: &SyncState,
        gen_op: SyncGenerationOp,
        collections: &[CollectionItem],
        collection_deletions: &[String],
    ) -> AppResult<SyncPageCommit> {
        next.validate_for_persist()?;
        let (next_generation, sweep) = gen_op.resolve(expected.sync_generation, next)?;
        let last_sync_at: Option<i64> =
            matches!(next, SyncState::Ready { cycle: None, .. }).then(now_ms);

        let mut tx = self.begin_immediate().await?;

        // Claim the sync_state transition FIRST inside the transaction so
        // SQLite acquires the write lock immediately and aborts before writing
        // any media rows if another process already advanced this account.
        let Some(new_version) = claim_sync_state_transition(
            &mut tx,
            account_id,
            expected,
            next,
            next_generation,
            last_sync_at,
        )
        .await?
        else {
            rollback_tx(tx).await;
            return Err(AppError::SyncConflict);
        };

        let account_provider: String =
            match sqlx::query_scalar("SELECT provider FROM accounts WHERE id = ?")
                .bind(account_id)
                .fetch_optional(&mut *tx)
                .await?
            {
                Some(p) => p,
                None => {
                    rollback_tx(tx).await;
                    return Err(AppError::NotFound);
                }
            };

        let mut purged_cache_files: Vec<PurgedCacheFile> = Vec::new();
        upsert_media_items(
            &mut tx,
            account_id,
            &account_provider,
            items,
            next_generation,
            &mut purged_cache_files,
        )
        .await?;
        delete_media_items(&mut tx, account_id, deletions, &mut purged_cache_files).await?;
        upsert_albums(&mut tx, account_id, collections, next_generation).await?;
        delete_albums(&mut tx, account_id, collection_deletions).await?;

        let (swept_items, swept_albums) = if sweep {
            sweep_stale_generation(
                &mut tx,
                account_id,
                next_generation,
                &mut purged_cache_files,
            )
            .await?
        } else {
            (0, 0)
        };

        tx.commit().await?;
        Ok(SyncPageCommit {
            cursor: SyncCursor {
                state: next.clone(),
                version: Some(new_version),
                sync_generation: next_generation,
            },
            swept_items,
            swept_albums,
            purged_cache_files,
        })
    }
}
