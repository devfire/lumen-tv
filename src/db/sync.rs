//! Sync state persistence: the explicit state machine plus per-page
//! transactional application.
//!
//! Each page's item upserts, deletions and the state advance commit in
//! **one** transaction, so a crash mid-sync resumes exactly at the last
//! committed page — never half a page, never a token advanced past its
//! items.

use sqlx::Row;

use crate::error::{AppError, AppResult};
use crate::providers::MediaKind;
use crate::providers::google::parse::{CollectionItem, MediaItem};

use super::{Db, now_ms, rollback_tx};

/// In-progress delta cycle state persisted while paging within a single delta
/// cycle so crashes, transient errors, cancellations, or page-budget stops can
/// resume from `resume_token` instead of restarting from `state(sync_token)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaCycle {
    pub resume_token: String,
    pub pending_sync_token: String,
    pub trigger_next: bool,
}

/// Persisted sync state (mirrors PLAN.md's state machine). During init
/// paging, `pending_sync_token` is the sync token delivered by the first
/// `get_library_state` page, held until init completes. During delta paging,
/// `cycle` holds the active resume token, the target sync token to commit when
/// paging finishes, and whether the server requested another delta cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncState {
    Uninitialized,
    Initializing {
        resume_token: String,
        pending_sync_token: Option<String>,
    },
    Ready {
        sync_token: String,
        cycle: Option<DeltaCycle>,
    },
    NeedsResync,
}

struct PersistedTokens<'a> {
    sync_token: Option<&'a str>,
    resume_token: Option<&'a str>,
    pending_sync_token: Option<&'a str>,
    pending_trigger_next: i64,
}

impl SyncState {
    fn status_str(&self) -> &'static str {
        match self {
            Self::Uninitialized => "uninitialized",
            Self::Initializing { .. } => "initializing",
            Self::Ready { .. } => "ready",
            Self::NeedsResync => "needs_resync",
        }
    }

    fn persisted_tokens(&self) -> PersistedTokens<'_> {
        match self {
            Self::Uninitialized | Self::NeedsResync => PersistedTokens {
                sync_token: None,
                resume_token: None,
                pending_sync_token: None,
                pending_trigger_next: 0,
            },
            Self::Initializing {
                resume_token,
                pending_sync_token,
            } => PersistedTokens {
                sync_token: pending_sync_token.as_deref().filter(|s| !s.is_empty()),
                resume_token: Some(resume_token.as_str()),
                pending_sync_token: None,
                pending_trigger_next: 0,
            },
            Self::Ready {
                sync_token,
                cycle: None,
            } => PersistedTokens {
                sync_token: Some(sync_token.as_str()),
                resume_token: None,
                pending_sync_token: None,
                pending_trigger_next: 0,
            },
            Self::Ready {
                sync_token,
                cycle: Some(cycle),
            } => PersistedTokens {
                sync_token: Some(sync_token.as_str()),
                resume_token: Some(cycle.resume_token.as_str()),
                pending_sync_token: Some(cycle.pending_sync_token.as_str()),
                pending_trigger_next: i64::from(cycle.trigger_next),
            },
        }
    }
}

/// Loaded sync state paired with its optimistic-concurrency version and
/// monotonic mark-and-sweep generation. `version == None` means no `sync_state`
/// row existed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncCursor {
    pub state: SyncState,
    pub version: Option<i64>,
    pub sync_generation: i64,
}

/// How [`Db::apply_sync_page`] interacts with `sync_generation` and stale-row
/// sweeping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncGenerationOp {
    /// Keep the cursor's existing `sync_generation` and do not sweep (delta sync).
    Preserve,
    /// Stamp `sync_state` and upserted items with `generation` without sweeping
    /// (in-progress init page, or init ending in [`SyncState::NeedsResync`]).
    Stamp { generation: i64 },
    /// Stamp `sync_state` and upserted items with `generation`, then delete any
    /// `media_items` for this account with `sync_generation < generation`
    /// (atomic mark-and-sweep on full sync completion).
    StampAndSweep { generation: i64 },
}

/// A cached file whose `cache_entries` row was purged during sync because its
/// backing media item was deleted, swept, or transitioned to trashed/archived/
/// locked/non-photo. Callers should unlink `path` on disk best-effort after
/// the transaction commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgedCacheFile {
    pub path: String,
    pub bytes: u64,
}

/// Result of committing one sync page atomically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPageCommit {
    pub cursor: SyncCursor,
    pub swept_items: u64,
    pub swept_albums: u64,
    pub purged_cache_files: Vec<PurgedCacheFile>,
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

/// Saturating u64 -> i64 for SQLite storage (wire values are realistic
/// photo metadata; saturation only guards corrupt upstream data).
fn clamp_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl Db {
    /// Load the account's sync state, optimistic-concurrency version, and
    /// monotonic `sync_generation`; a missing row is `Uninitialized` with
    /// `version: None` and `sync_generation: 0`.
    pub async fn load_sync_cursor(&self, account_id: i64) -> AppResult<SyncCursor> {
        let row = sqlx::query(
            "SELECT status, sync_token, resume_token, pending_sync_token, \
                    pending_trigger_next, sync_generation, version \
             FROM sync_state WHERE account_id = ?",
        )
        .bind(account_id)
        .fetch_optional(&self.read_pool)
        .await?;
        let Some(row) = row else {
            return Ok(SyncCursor {
                state: SyncState::Uninitialized,
                version: None,
                sync_generation: 0,
            });
        };
        let status: String = row.try_get("status")?;
        let sync_token: Option<String> = row.try_get("sync_token")?;
        let resume_token: Option<String> = row.try_get("resume_token")?;
        let pending_sync_token: Option<String> = row.try_get("pending_sync_token")?;
        let pending_trigger_next_raw: i64 = row.try_get("pending_trigger_next")?;
        let sync_generation: i64 = row.try_get("sync_generation")?;
        let version: i64 = row.try_get("version")?;

        if sync_generation < 0 {
            return Err(AppError::Internal(format!(
                "corrupt sync_state for account {account_id}: negative sync_generation {sync_generation}"
            )));
        }
        let trigger_next = match pending_trigger_next_raw {
            0 => false,
            1 => true,
            other => {
                return Err(AppError::Internal(format!(
                    "corrupt sync_state for account {account_id}: invalid pending_trigger_next {other}"
                )));
            }
        };

        let state = match status.as_str() {
            "uninitialized" => SyncState::Uninitialized,
            "initializing" => {
                let resume_token = resume_token.filter(|s| !s.is_empty()).ok_or_else(|| {
                    AppError::Internal(format!(
                        "corrupt sync_state for account {account_id}: status 'initializing' missing resume_token"
                    ))
                })?;
                SyncState::Initializing {
                    resume_token,
                    pending_sync_token: sync_token.filter(|s| !s.is_empty()),
                }
            }
            "ready" => {
                let sync_token = sync_token.filter(|s| !s.is_empty()).ok_or_else(|| {
                    AppError::Internal(format!(
                        "corrupt sync_state for account {account_id}: status 'ready' missing sync_token"
                    ))
                })?;
                let resume = resume_token.filter(|s| !s.is_empty());
                let pending = pending_sync_token.filter(|s| !s.is_empty());
                let cycle = match (resume, pending) {
                    (None, None) => {
                        if trigger_next {
                            return Err(AppError::Internal(format!(
                                "corrupt sync_state for account {account_id}: status 'ready' has pending_trigger_next without active delta cycle"
                            )));
                        }
                        None
                    }
                    (Some(resume_token), Some(pending_sync_token)) => Some(DeltaCycle {
                        resume_token,
                        pending_sync_token,
                        trigger_next,
                    }),
                    (Some(_), None) => {
                        return Err(AppError::Internal(format!(
                            "corrupt sync_state for account {account_id}: status 'ready' has resume_token without pending_sync_token"
                        )));
                    }
                    (None, Some(_)) => {
                        return Err(AppError::Internal(format!(
                            "corrupt sync_state for account {account_id}: status 'ready' has pending_sync_token without resume_token"
                        )));
                    }
                };
                SyncState::Ready { sync_token, cycle }
            }
            "needs_resync" => SyncState::NeedsResync,
            other => {
                return Err(AppError::Internal(format!(
                    "corrupt sync_state for account {account_id}: unknown status '{other}'"
                )));
            }
        };
        Ok(SyncCursor {
            state,
            version: Some(version),
            sync_generation,
        })
    }

    /// Load the account's sync state; a missing row is `Uninitialized`.
    pub async fn load_sync_state(&self, account_id: i64) -> AppResult<SyncState> {
        Ok(self.load_sync_cursor(account_id).await?.state)
    }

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
        match next {
            SyncState::Ready { sync_token, .. } if sync_token.is_empty() => {
                return Err(AppError::Internal(
                    "cannot persist sync_state 'ready' with empty sync_token".to_string(),
                ));
            }
            SyncState::Ready {
                cycle: Some(cycle), ..
            } if cycle.resume_token.is_empty() => {
                return Err(AppError::Internal(
                    "cannot persist sync_state 'ready' delta cycle with empty resume_token"
                        .to_string(),
                ));
            }
            SyncState::Ready {
                cycle: Some(cycle), ..
            } if cycle.pending_sync_token.is_empty() => {
                return Err(AppError::Internal(
                    "cannot persist sync_state 'ready' delta cycle with empty pending_sync_token"
                        .to_string(),
                ));
            }
            SyncState::Initializing { resume_token, .. } if resume_token.is_empty() => {
                return Err(AppError::Internal(
                    "cannot persist sync_state 'initializing' with empty resume_token".to_string(),
                ));
            }
            SyncState::Uninitialized
            | SyncState::Initializing { .. }
            | SyncState::Ready { .. }
            | SyncState::NeedsResync => {}
        }

        let (next_generation, sweep) = match gen_op {
            SyncGenerationOp::Preserve => (expected.sync_generation, false),
            SyncGenerationOp::Stamp { generation } => (generation, false),
            SyncGenerationOp::StampAndSweep { generation } => {
                if !matches!(next, SyncState::Ready { cycle: None, .. }) {
                    return Err(AppError::Internal(
                        "cannot sweep stale media items unless transitioning to ready without an active delta cycle"
                            .to_string(),
                    ));
                }
                (generation, true)
            }
        };
        if next_generation < 0 {
            return Err(AppError::Internal(format!(
                "cannot persist negative sync_generation {next_generation}"
            )));
        }
        if next_generation < expected.sync_generation {
            return Err(AppError::Internal(format!(
                "sync_generation cannot decrease from {} to {next_generation}",
                expected.sync_generation
            )));
        }

        let next_tokens = next.persisted_tokens();
        let last_sync_at: Option<i64> =
            matches!(next, SyncState::Ready { cycle: None, .. }).then(now_ms);

        let mut tx = self.begin_immediate().await?;

        // Claim the sync_state transition FIRST inside the transaction so
        // SQLite acquires the write lock immediately and aborts before writing
        // any media rows if another process already advanced this account.
        let new_version = match expected.version {
            None => {
                if expected.state != SyncState::Uninitialized {
                    rollback_tx(tx).await;
                    return Err(AppError::SyncConflict);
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
                .execute(&mut *tx)
                .await?;
                if res.rows_affected() != 1 {
                    rollback_tx(tx).await;
                    return Err(AppError::SyncConflict);
                }
                1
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
                .execute(&mut *tx)
                .await?;
                if res.rows_affected() != 1 {
                    rollback_tx(tx).await;
                    return Err(AppError::SyncConflict);
                }
                next_version
            }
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

        // `file_name`, `size_bytes`, and `is_favorite` are intentionally
        // mirrored from providers for future filtering/admin inspection even
        // though current slideshow read queries do not select them.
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
            .bind(&account_provider)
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
            .execute(&mut *tx)
            .await?;

            if item.kind != MediaKind::Photo
                || item.is_trashed
                || item.is_archived
                || item.is_locked
            {
                purge_cache_entries_for_key(
                    &mut tx,
                    account_id,
                    &item.media_key,
                    &mut purged_cache_files,
                )
                .await?;
            }
        }

        for key in deletions {
            purge_cache_entries_for_key(&mut tx, account_id, key, &mut purged_cache_files).await?;
            sqlx::query("DELETE FROM media_items WHERE account_id = ? AND provider_key = ?")
                .bind(account_id)
                .bind(key)
                .execute(&mut *tx)
                .await?;
        }

        for coll in collections {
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
            .bind(now_ms())
            .bind(now_ms())
            .execute(&mut *tx)
            .await?;
        }

        for key in collection_deletions {
            sqlx::query("DELETE FROM albums WHERE account_id = ? AND provider_key = ?")
                .bind(account_id)
                .bind(key)
                .execute(&mut *tx)
                .await?;
        }

        let (swept_items, swept_albums) = if sweep {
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
            .fetch_all(&mut *tx)
            .await?;
            for row in swept_cache_rows {
                let path: Option<String> = row.try_get("path")?;
                if let Some(path) = path {
                    let bytes_raw: i64 = row.try_get("bytes")?;
                    purged_cache_files.push(PurgedCacheFile {
                        path,
                        bytes: u64::try_from(bytes_raw).unwrap_or(0),
                    });
                }
            }
            let items =
                sqlx::query("DELETE FROM media_items WHERE account_id = ? AND sync_generation < ?")
                    .bind(account_id)
                    .bind(next_generation)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
            let albums =
                sqlx::query("DELETE FROM albums WHERE account_id = ? AND sync_generation < ?")
                    .bind(account_id)
                    .bind(next_generation)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
            (items, albums)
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

    /// Record a sync failure without touching tokens, so the next run
    /// resumes exactly where this one stopped.
    pub async fn set_sync_error(&self, account_id: i64, message: &str) -> AppResult<()> {
        sqlx::query(
            "INSERT INTO sync_state (account_id, status, last_error) VALUES (?, 'uninitialized', ?) \
             ON CONFLICT (account_id) DO UPDATE SET last_error = excluded.last_error",
        )
        .bind(account_id)
        .bind(message)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Record a sync failure only if `sync_state` is still at `expected_version`,
    /// preventing a stale sync process from overwriting `last_error` after a
    /// concurrent sync advanced the account. Returns `true` if persisted.
    pub async fn set_sync_error_if_version(
        &self,
        account_id: i64,
        expected_version: Option<i64>,
        message: &str,
    ) -> AppResult<bool> {
        let res = match expected_version {
            None => {
                sqlx::query(
                    "INSERT INTO sync_state (account_id, status, last_error, version) \
                     VALUES (?, 'uninitialized', ?, 0) \
                     ON CONFLICT (account_id) DO NOTHING",
                )
                .bind(account_id)
                .bind(message)
                .execute(&self.pool)
                .await?
            }
            Some(version) => {
                sqlx::query(
                    "UPDATE sync_state SET last_error = ? WHERE account_id = ? AND version = ?",
                )
                .bind(message)
                .bind(account_id)
                .bind(version)
                .execute(&self.pool)
                .await?
            }
        };
        Ok(res.rows_affected() > 0)
    }

    /// Atomically transition an account's `sync_state` from `expected`
    /// (`Ready` or `Initializing`) to [`SyncState::NeedsResync`] via
    /// compare-and-swap, preserving `sync_generation`, clearing tokens,
    /// bumping `version`, and optionally recording `last_error`.
    ///
    /// Returns [`AppError::SyncConflict`] if another writer concurrently
    /// modified `sync_state`.
    pub async fn mark_needs_resync_if_cursor(
        &self,
        account_id: i64,
        expected: &SyncCursor,
        last_error: Option<&str>,
    ) -> AppResult<SyncCursor> {
        let Some(expected_version) = expected.version else {
            return Err(AppError::SyncConflict);
        };
        let next_version = expected_version
            .checked_add(1)
            .ok_or_else(|| AppError::Internal("sync_state version overflow".to_string()))?;
        let exp_tokens = expected.state.persisted_tokens();
        let mut tx = self.begin_immediate().await?;
        let res = sqlx::query(
            "UPDATE sync_state \
             SET status = 'needs_resync', \
                 sync_token = NULL, \
                 resume_token = NULL, \
                 pending_sync_token = NULL, \
                 pending_trigger_next = 0, \
                 last_error = ?, \
                 version = ? \
             WHERE account_id = ? \
               AND status = ? \
               AND NULLIF(sync_token, '') IS ? \
               AND NULLIF(resume_token, '') IS ? \
               AND NULLIF(pending_sync_token, '') IS ? \
               AND pending_trigger_next = ? \
               AND sync_generation = ? \
               AND version = ?",
        )
        .bind(last_error)
        .bind(next_version)
        .bind(account_id)
        .bind(expected.state.status_str())
        .bind(exp_tokens.sync_token)
        .bind(exp_tokens.resume_token)
        .bind(exp_tokens.pending_sync_token)
        .bind(exp_tokens.pending_trigger_next)
        .bind(expected.sync_generation)
        .bind(expected_version)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != 1 {
            rollback_tx(tx).await;
            return Err(AppError::SyncConflict);
        }
        tx.commit().await?;
        Ok(SyncCursor {
            state: SyncState::NeedsResync,
            version: Some(next_version),
            sync_generation: expected.sync_generation,
        })
    }

    /// Request a full resync for `account_id`, atomically transitioning
    /// `Ready` or `Initializing` to [`SyncState::NeedsResync`] via CAS.
    ///
    /// Returns `Ok(true)` if the state was transitioned to `NeedsResync`,
    /// or `Ok(false)` if the account is already `Uninitialized` or
    /// `NeedsResync` (so its next sync will already be a full init).
    pub async fn request_resync(&self, account_id: i64) -> AppResult<bool> {
        let cursor = self.load_sync_cursor(account_id).await?;
        match cursor.state {
            SyncState::Uninitialized | SyncState::NeedsResync => Ok(false),
            SyncState::Ready { .. } | SyncState::Initializing { .. } => {
                self.mark_needs_resync_if_cursor(account_id, &cursor, None)
                    .await?;
                Ok(true)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::google::parse::{MediaItem, MediaKind};

    fn item(key: &str) -> MediaItem {
        MediaItem {
            media_key: key.to_string(),
            dedup_key: format!("dedup-{key}"),
            kind: MediaKind::Photo,
            file_name: format!("{key}.jpg"),
            width: Some(100),
            height: Some(80),
            utc_timestamp: 1_700_000_000_000,
            tz_offset: 0,
            size_bytes: 42,
            content_version: 1,
            is_trashed: false,
            is_archived: false,
            is_favorite: false,
            is_locked: false,
            location_name: None,
            collection_key: None,
        }
    }

    async fn test_db() -> (Db, i64) {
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

    #[tokio::test]
    async fn page_and_state_commit_together() {
        let (db, id) = test_db().await;
        let initial = db.load_sync_cursor(id).await.expect("cursor");
        assert_eq!(initial.sync_generation, 0);
        let next = SyncState::Initializing {
            resume_token: "R1".to_string(),
            pending_sync_token: Some("S1".to_string()),
        };
        let commit = db
            .apply_sync_page(
                id,
                &initial,
                &[item("K1"), item("K2")],
                &[],
                &next,
                SyncGenerationOp::Stamp { generation: 1 },
                &[],
                &[],
            )
            .await
            .expect("apply");
        let cursor = commit.cursor;
        assert_eq!(cursor.version, Some(1));
        assert_eq!(cursor.sync_generation, 1);
        assert_eq!(commit.swept_items, 0);
        assert_eq!(db.load_sync_state(id).await.expect("state"), next);
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM media_items WHERE account_id = ?")
                .bind(id)
                .fetch_one(db.pool())
                .await
                .expect("count");
        assert_eq!(count, 2);

        // Re-applying with the updated cursor succeeds atomically.
        let commit2 = db
            .apply_sync_page(
                id,
                &cursor,
                &[item("K1")],
                &["K2".to_string()],
                &SyncState::Ready {
                    sync_token: "S1".to_string(),
                    cycle: None,
                },
                SyncGenerationOp::StampAndSweep { generation: 1 },
                &[],
                &[],
            )
            .await
            .expect("reapply");
        assert_eq!(commit2.cursor.version, Some(2));
        assert_eq!(commit2.swept_items, 0);
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM media_items WHERE account_id = ?")
                .bind(id)
                .fetch_one(db.pool())
                .await
                .expect("count");
        assert_eq!(count, 1);
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: None,
            }
        );
    }

    #[tokio::test]
    async fn load_sync_state_rejects_missing_tokens_and_unknown_status() {
        let (db, id) = test_db().await;

        // Missing row -> Uninitialized.
        assert_eq!(
            db.load_sync_state(id).await.expect("missing"),
            SyncState::Uninitialized
        );

        // Explicit uninitialized and needs_resync rows succeed.
        for (status, expected) in [
            ("uninitialized", SyncState::Uninitialized),
            ("needs_resync", SyncState::NeedsResync),
        ] {
            sqlx::query(
                "INSERT INTO sync_state (account_id, status, sync_token, resume_token) \
                 VALUES (?, ?, NULL, NULL) \
                 ON CONFLICT (account_id) DO UPDATE SET \
                     status = excluded.status, sync_token = NULL, resume_token = NULL, \
                     pending_sync_token = NULL, pending_trigger_next = 0",
            )
            .bind(id)
            .bind(status)
            .execute(db.pool())
            .await
            .expect("seed status");
            assert_eq!(db.load_sync_state(id).await.expect(status), expected);
        }

        // 'ready' with NULL or empty sync_token is rejected.
        for bad_token in [None, Some("")] {
            sqlx::query(
                "UPDATE sync_state SET status = 'ready', sync_token = ?, resume_token = NULL, \
                 pending_sync_token = NULL, pending_trigger_next = 0 \
                 WHERE account_id = ?",
            )
            .bind(bad_token)
            .bind(id)
            .execute(db.pool())
            .await
            .expect("seed bad ready");
            let err = db
                .load_sync_state(id)
                .await
                .expect_err("ready without sync_token must fail");
            assert!(err.to_string().contains("missing sync_token"), "{err}");
        }

        // 'ready' with half-populated delta cycle columns is rejected.
        sqlx::query(
            "UPDATE sync_state SET status = 'ready', sync_token = 'S1', resume_token = 'R1', \
             pending_sync_token = NULL, pending_trigger_next = 0 WHERE account_id = ?",
        )
        .bind(id)
        .execute(db.pool())
        .await
        .expect("seed resume without pending");
        let err = db
            .load_sync_state(id)
            .await
            .expect_err("resume_token without pending_sync_token must fail");
        assert!(
            err.to_string()
                .contains("resume_token without pending_sync_token"),
            "{err}"
        );

        sqlx::query(
            "UPDATE sync_state SET status = 'ready', sync_token = 'S1', resume_token = NULL, \
             pending_sync_token = 'S2', pending_trigger_next = 0 WHERE account_id = ?",
        )
        .bind(id)
        .execute(db.pool())
        .await
        .expect("seed pending without resume");
        let err = db
            .load_sync_state(id)
            .await
            .expect_err("pending_sync_token without resume_token must fail");
        assert!(
            err.to_string()
                .contains("pending_sync_token without resume_token"),
            "{err}"
        );

        sqlx::query(
            "UPDATE sync_state SET status = 'ready', sync_token = 'S1', resume_token = NULL, \
             pending_sync_token = NULL, pending_trigger_next = 1 WHERE account_id = ?",
        )
        .bind(id)
        .execute(db.pool())
        .await
        .expect("seed trigger without cycle");
        let err = db
            .load_sync_state(id)
            .await
            .expect_err("pending_trigger_next without active delta cycle must fail");
        assert!(
            err.to_string()
                .contains("pending_trigger_next without active delta cycle"),
            "{err}"
        );

        // Valid 'ready' with active delta cycle round-trips cleanly.
        sqlx::query(
            "UPDATE sync_state SET status = 'ready', sync_token = 'S1', resume_token = 'R1', \
             pending_sync_token = 'S2', pending_trigger_next = 1 WHERE account_id = ?",
        )
        .bind(id)
        .execute(db.pool())
        .await
        .expect("seed active delta cycle");
        assert_eq!(
            db.load_sync_state(id).await.expect("active delta cycle"),
            SyncState::Ready {
                sync_token: "S1".to_string(),
                cycle: Some(DeltaCycle {
                    resume_token: "R1".to_string(),
                    pending_sync_token: "S2".to_string(),
                    trigger_next: true,
                }),
            }
        );

        // 'initializing' with NULL or empty resume_token is rejected.
        for bad_token in [None, Some("")] {
            sqlx::query(
                "UPDATE sync_state SET status = 'initializing', sync_token = 'S1', \
                 resume_token = ?, pending_sync_token = NULL, pending_trigger_next = 0 \
                 WHERE account_id = ?",
            )
            .bind(bad_token)
            .bind(id)
            .execute(db.pool())
            .await
            .expect("seed bad initializing");
            let err = db
                .load_sync_state(id)
                .await
                .expect_err("initializing without resume_token must fail");
            assert!(err.to_string().contains("missing resume_token"), "{err}");
        }

        // Unknown status and negative sync_generation (bypassing CHECK) fail closed.
        sqlx::query("PRAGMA ignore_check_constraints = ON")
            .execute(db.pool())
            .await
            .expect("disable check");
        sqlx::query("UPDATE sync_state SET sync_generation = -1 WHERE account_id = ?")
            .bind(id)
            .execute(db.pool())
            .await
            .expect("seed negative gen");
        let err = db
            .load_sync_state(id)
            .await
            .expect_err("negative sync_generation must fail");
        assert!(
            err.to_string().contains("negative sync_generation"),
            "{err}"
        );

        sqlx::query(
            "UPDATE sync_state SET sync_generation = 0, status = 'bogus' WHERE account_id = ?",
        )
        .bind(id)
        .execute(db.pool())
        .await
        .expect("seed bogus status");
        sqlx::query("PRAGMA ignore_check_constraints = OFF")
            .execute(db.pool())
            .await
            .expect("enable check");
        let err = db
            .load_sync_state(id)
            .await
            .expect_err("unknown status must fail");
        assert!(err.to_string().contains("unknown status"), "{err}");
    }

    #[tokio::test]
    async fn apply_sync_page_rejects_invalid_tokens_and_generation_ops() {
        let (db, id) = test_db().await;
        let cursor = db.load_sync_cursor(id).await.expect("cursor");
        let err = db
            .apply_sync_page(
                id,
                &cursor,
                &[],
                &[],
                &SyncState::Ready {
                    sync_token: String::new(),
                    cycle: None,
                },
                SyncGenerationOp::Preserve,
                &[],
                &[],
            )
            .await
            .expect_err("empty ready sync_token must fail");
        assert!(err.to_string().contains("empty sync_token"), "{err}");

        let err = db
            .apply_sync_page(
                id,
                &cursor,
                &[],
                &[],
                &SyncState::Ready {
                    sync_token: "S1".to_string(),
                    cycle: Some(DeltaCycle {
                        resume_token: String::new(),
                        pending_sync_token: "S2".to_string(),
                        trigger_next: false,
                    }),
                },
                SyncGenerationOp::Preserve,
                &[],
                &[],
            )
            .await
            .expect_err("empty delta resume_token must fail");
        assert!(err.to_string().contains("empty resume_token"), "{err}");

        let err = db
            .apply_sync_page(
                id,
                &cursor,
                &[],
                &[],
                &SyncState::Ready {
                    sync_token: "S1".to_string(),
                    cycle: Some(DeltaCycle {
                        resume_token: "R1".to_string(),
                        pending_sync_token: String::new(),
                        trigger_next: false,
                    }),
                },
                SyncGenerationOp::Preserve,
                &[],
                &[],
            )
            .await
            .expect_err("empty delta pending_sync_token must fail");
        assert!(
            err.to_string().contains("empty pending_sync_token"),
            "{err}"
        );

        let err = db
            .apply_sync_page(
                id,
                &cursor,
                &[],
                &[],
                &SyncState::Initializing {
                    resume_token: String::new(),
                    pending_sync_token: Some("S1".to_string()),
                },
                SyncGenerationOp::Stamp { generation: 1 },
                &[],
                &[],
            )
            .await
            .expect_err("empty initializing resume_token must fail");
        assert!(err.to_string().contains("empty resume_token"), "{err}");

        let err = db
            .apply_sync_page(
                id,
                &cursor,
                &[],
                &[],
                &SyncState::Initializing {
                    resume_token: "R1".to_string(),
                    pending_sync_token: Some("S1".to_string()),
                },
                SyncGenerationOp::StampAndSweep { generation: 1 },
                &[],
                &[],
            )
            .await
            .expect_err("sweep during initializing must fail");
        assert!(err.to_string().contains("cannot sweep"), "{err}");

        let err = db
            .apply_sync_page(
                id,
                &cursor,
                &[],
                &[],
                &SyncState::Ready {
                    sync_token: "S1".to_string(),
                    cycle: Some(DeltaCycle {
                        resume_token: "R1".to_string(),
                        pending_sync_token: "S2".to_string(),
                        trigger_next: false,
                    }),
                },
                SyncGenerationOp::StampAndSweep { generation: 1 },
                &[],
                &[],
            )
            .await
            .expect_err("sweep with active delta cycle must fail");
        assert!(err.to_string().contains("cannot sweep"), "{err}");

        // Advance generation to 2, then verify decreasing generation is rejected.
        let cur2 = db
            .apply_sync_page(
                id,
                &cursor,
                &[],
                &[],
                &SyncState::Ready {
                    sync_token: "S1".to_string(),
                    cycle: None,
                },
                SyncGenerationOp::StampAndSweep { generation: 2 },
                &[],
                &[],
            )
            .await
            .expect("gen 2")
            .cursor;
        let err = db
            .apply_sync_page(
                id,
                &cur2,
                &[],
                &[],
                &SyncState::Ready {
                    sync_token: "S2".to_string(),
                    cycle: None,
                },
                SyncGenerationOp::Stamp { generation: 1 },
                &[],
                &[],
            )
            .await
            .expect_err("decreasing sync_generation must fail");
        assert!(err.to_string().contains("cannot decrease"), "{err}");
    }

    #[tokio::test]
    async fn apply_sync_page_cas_rejects_concurrent_writers_and_rolls_back() {
        let (db, id) = test_db().await;

        // 1. Two processes both start with no sync_state row yet (version == None).
        let init_a = db.load_sync_cursor(id).await.expect("init_a");
        let init_b = db.load_sync_cursor(id).await.expect("init_b");
        assert_eq!(init_a.version, None);

        let cur_b = db
            .apply_sync_page(
                id,
                &init_b,
                &[item("REAL")],
                &[],
                &SyncState::Ready {
                    sync_token: "S1".to_string(),
                    cycle: None,
                },
                SyncGenerationOp::StampAndSweep { generation: 1 },
                &[],
                &[],
            )
            .await
            .expect("process B wins initial insert")
            .cursor;

        let err = db
            .apply_sync_page(
                id,
                &init_a,
                &[item("GHOST_INIT")],
                &[],
                &SyncState::Ready {
                    sync_token: "S_A".to_string(),
                    cycle: None,
                },
                SyncGenerationOp::StampAndSweep { generation: 1 },
                &[],
                &[],
            )
            .await
            .expect_err("process A must fail CAS on initial insert");
        assert!(matches!(err, AppError::SyncConflict), "unexpected: {err:?}");

        // 2. Both processes start from Ready{S1} (same version).
        let snap_a = cur_b.clone();
        let snap_b = cur_b;

        // Process A commits a mid-cycle page persisting DeltaCycle (bumps version).
        let mid_state = SyncState::Ready {
            sync_token: "S1".to_string(),
            cycle: Some(DeltaCycle {
                resume_token: "R1".to_string(),
                pending_sync_token: "S2".to_string(),
                trigger_next: false,
            }),
        };
        let cur_a1 = db
            .apply_sync_page(
                id,
                &snap_a,
                &[item("MID")],
                &[],
                &mid_state,
                SyncGenerationOp::Preserve,
                &[],
                &[],
            )
            .await
            .expect("mid-cycle commit succeeds")
            .cursor;
        assert_eq!(cur_a1.version, Some(2));

        // Process B tries to commit Ready{S_B} from its stale version-1 snapshot
        // -> must fail CAS even though token was still S1, preventing ghost items.
        let err = db
            .apply_sync_page(
                id,
                &snap_b,
                &[item("GHOST_MID")],
                &["REAL".to_string()],
                &SyncState::Ready {
                    sync_token: "S_B".to_string(),
                    cycle: None,
                },
                SyncGenerationOp::Preserve,
                &[],
                &[],
            )
            .await
            .expect_err("stale mid-cycle snapshot must fail CAS");
        assert!(matches!(err, AppError::SyncConflict), "unexpected: {err:?}");

        // Verify none of the aborted ghost items were written and REAL survived.
        let keys: Vec<String> = sqlx::query_scalar(
            "SELECT provider_key FROM media_items WHERE account_id = ? ORDER BY provider_key",
        )
        .bind(id)
        .fetch_all(db.pool())
        .await
        .expect("keys");
        assert_eq!(keys, vec!["MID".to_string(), "REAL".to_string()]);
        assert_eq!(db.load_sync_state(id).await.expect("state"), mid_state);
    }

    #[tokio::test]
    async fn apply_sync_page_stamp_and_sweep_isolates_accounts_and_preserves_mid_cycle_last_sync_at()
     {
        let (db, a1) = test_db().await;
        let a2 = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'other@b.c', 0)",
        )
        .execute(db.pool())
        .await
        .expect("account 2")
        .last_insert_rowid();

        // Seed account 1 with generation 1 items and account 2 with generation 0 item.
        let c1 = db.load_sync_cursor(a1).await.expect("c1");
        let c1 = db
            .apply_sync_page(
                a1,
                &c1,
                &[item("KEEP"), item("STALE")],
                &[],
                &SyncState::Ready {
                    sync_token: "S1".to_string(),
                    cycle: None,
                },
                SyncGenerationOp::StampAndSweep { generation: 1 },
                &[],
                &[],
            )
            .await
            .expect("seed a1")
            .cursor;
        let c2 = db.load_sync_cursor(a2).await.expect("c2");
        db.apply_sync_page(
            a2,
            &c2,
            &[item("OTHER_ACCT")],
            &[],
            &SyncState::Ready {
                sync_token: "S_OTHER".to_string(),
                cycle: None,
            },
            SyncGenerationOp::Preserve,
            &[],
            &[],
        )
        .await
        .expect("seed a2");

        // Pin last_sync_at on account 1 to a known past value and verify mid-cycle
        // delta commit does NOT overwrite it.
        sqlx::query("UPDATE sync_state SET last_sync_at = 12345 WHERE account_id = ?")
            .bind(a1)
            .execute(db.pool())
            .await
            .expect("pin last_sync_at");
        let c1 = db
            .apply_sync_page(
                a1,
                &c1,
                &[],
                &[],
                &SyncState::Ready {
                    sync_token: "S1".to_string(),
                    cycle: Some(DeltaCycle {
                        resume_token: "R1".to_string(),
                        pending_sync_token: "S2".to_string(),
                        trigger_next: false,
                    }),
                },
                SyncGenerationOp::Preserve,
                &[],
                &[],
            )
            .await
            .expect("mid-cycle")
            .cursor;
        let last_sync_mid: Option<i64> =
            sqlx::query_scalar("SELECT last_sync_at FROM sync_state WHERE account_id = ?")
                .bind(a1)
                .fetch_one(db.pool())
                .await
                .expect("last_sync_at");
        assert_eq!(last_sync_mid, Some(12345));

        // Transition a1 to generation 2: stamp KEEP without sweeping first, verify STALE remains.
        let c1 = db
            .apply_sync_page(
                a1,
                &c1,
                &[item("KEEP")],
                &[],
                &SyncState::Initializing {
                    resume_token: "IR1".to_string(),
                    pending_sync_token: Some("S3".to_string()),
                },
                SyncGenerationOp::Stamp { generation: 2 },
                &[],
                &[],
            )
            .await
            .expect("stamp gen 2")
            .cursor;
        let a1_keys: Vec<String> = sqlx::query_scalar(
            "SELECT provider_key FROM media_items WHERE account_id = ? ORDER BY provider_key",
        )
        .bind(a1)
        .fetch_all(db.pool())
        .await
        .expect("keys");
        assert_eq!(a1_keys, vec!["KEEP".to_string(), "STALE".to_string()]);

        // Complete init with StampAndSweep { generation: 2 } -> sweeps STALE only.
        let commit = db
            .apply_sync_page(
                a1,
                &c1,
                &[item("NEW")],
                &[],
                &SyncState::Ready {
                    sync_token: "S3".to_string(),
                    cycle: None,
                },
                SyncGenerationOp::StampAndSweep { generation: 2 },
                &[],
                &[],
            )
            .await
            .expect("sweep gen 2");
        assert_eq!(commit.swept_items, 1);

        let a1_keys: Vec<String> = sqlx::query_scalar(
            "SELECT provider_key FROM media_items WHERE account_id = ? ORDER BY provider_key",
        )
        .bind(a1)
        .fetch_all(db.pool())
        .await
        .expect("a1 keys");
        assert_eq!(a1_keys, vec!["KEEP".to_string(), "NEW".to_string()]);

        // Account 2 must be completely untouched.
        let a2_keys: Vec<String> = sqlx::query_scalar(
            "SELECT provider_key FROM media_items WHERE account_id = ? ORDER BY provider_key",
        )
        .bind(a2)
        .fetch_all(db.pool())
        .await
        .expect("a2 keys");
        assert_eq!(a2_keys, vec!["OTHER_ACCT".to_string()]);
    }

    #[tokio::test]
    async fn request_resync_transitions_ready_and_initializing_via_cas() {
        let (db, id) = test_db().await;

        // Uninitialized -> no-op.
        assert!(!db.request_resync(id).await.expect("uninit"));
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Uninitialized
        );

        // Ready -> NeedsResync, preserving sync_generation and bumping version.
        let initial = db.load_sync_cursor(id).await.expect("cursor");
        let cur = db
            .apply_sync_page(
                id,
                &initial,
                &[item("K1")],
                &[],
                &SyncState::Ready {
                    sync_token: "S1".to_string(),
                    cycle: None,
                },
                SyncGenerationOp::StampAndSweep { generation: 3 },
                &[],
                &[],
            )
            .await
            .expect("ready")
            .cursor;
        assert!(db.request_resync(id).await.expect("ready -> needs_resync"));
        let after = db.load_sync_cursor(id).await.expect("after");
        assert_eq!(after.state, SyncState::NeedsResync);
        assert_eq!(after.sync_generation, 3);
        assert_eq!(after.version, cur.version.map(|v| v + 1));

        // Already NeedsResync -> no-op.
        assert!(!db.request_resync(id).await.expect("already needs_resync"));

        // Initializing -> NeedsResync.
        let init_cur = db
            .apply_sync_page(
                id,
                &after,
                &[],
                &[],
                &SyncState::Initializing {
                    resume_token: "R1".to_string(),
                    pending_sync_token: Some("S2".to_string()),
                },
                SyncGenerationOp::Stamp { generation: 4 },
                &[],
                &[],
            )
            .await
            .expect("init")
            .cursor;
        assert!(db.request_resync(id).await.expect("init -> needs_resync"));
        let after_init = db.load_sync_cursor(id).await.expect("after init");
        assert_eq!(after_init.state, SyncState::NeedsResync);
        assert_eq!(after_init.sync_generation, 4);
        assert_eq!(after_init.version, init_cur.version.map(|v| v + 1));
    }

    #[tokio::test]
    async fn migration_0009_transitions_pre_0006_ready_accounts_without_albums_to_needs_resync() {
        let (db, legacy_id) = test_db().await;
        let modern_id = sqlx::query(
            "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'modern@b.c', 0)",
        )
        .execute(db.pool())
        .await
        .expect("modern account")
        .last_insert_rowid();

        // Legacy account: Ready, has media_items with collection_key IS NULL, 0 albums.
        let c1 = db.load_sync_cursor(legacy_id).await.expect("c1");
        db.apply_sync_page(
            legacy_id,
            &c1,
            &[item("OLD1")],
            &[],
            &SyncState::Ready {
                sync_token: "S_OLD".to_string(),
                cycle: None,
            },
            SyncGenerationOp::StampAndSweep { generation: 1 },
            &[],
            &[],
        )
        .await
        .expect("seed legacy");

        // Modern account: Ready, already has an album.
        let c2 = db.load_sync_cursor(modern_id).await.expect("c2");
        db.apply_sync_page(
            modern_id,
            &c2,
            &[item("NEW1")],
            &[],
            &SyncState::Ready {
                sync_token: "S_NEW".to_string(),
                cycle: None,
            },
            SyncGenerationOp::StampAndSweep { generation: 1 },
            &[CollectionItem {
                collection_key: "ALB1".to_string(),
                title: Some("Trip".to_string()),
                item_count: 1,
                collection_type: 1,
            }],
            &[],
        )
        .await
        .expect("seed modern");

        sqlx::raw_sql(include_str!(
            "../../migrations/20261208000009_resync_ready_without_albums.sql"
        ))
        .execute(db.pool())
        .await
        .expect("run 0009 migration SQL");

        assert_eq!(
            db.load_sync_state(legacy_id).await.expect("legacy state"),
            SyncState::NeedsResync
        );
        assert_eq!(
            db.load_sync_state(modern_id).await.expect("modern state"),
            SyncState::Ready {
                sync_token: "S_NEW".to_string(),
                cycle: None,
            }
        );
    }
}
