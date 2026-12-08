//! Sync state persistence: the explicit state machine plus per-page
//! transactional application.
//!
//! Each page's item upserts, deletions and the state advance commit in
//! **one** transaction, so a crash mid-sync resumes exactly at the last
//! committed page — never half a page, never a token advanced past its
//! items.

use sqlx::Row;

use crate::error::{AppError, AppResult};
use crate::providers::google::parse::MediaItem;

use super::{Db, now_ms};

/// Persisted sync state (mirrors PLAN.md's state machine). During init
/// paging, `pending_sync_token` is the sync token delivered by the first
/// `get_library_state` page, held until init completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncState {
    Uninitialized,
    Initializing {
        resume_token: String,
        pending_sync_token: Option<String>,
    },
    Ready {
        sync_token: String,
    },
    NeedsResync,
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

    fn tokens(&self) -> (Option<&str>, Option<&str>) {
        match self {
            Self::Uninitialized | Self::NeedsResync => (None, None),
            Self::Initializing {
                resume_token,
                pending_sync_token,
            } => (
                pending_sync_token.as_deref().filter(|s| !s.is_empty()),
                Some(resume_token.as_str()),
            ),
            Self::Ready { sync_token } => (Some(sync_token.as_str()), None),
        }
    }
}

/// Loaded sync state paired with its optimistic-concurrency version.
/// `version == None` means no `sync_state` row existed yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncCursor {
    pub state: SyncState,
    pub version: Option<i64>,
}

/// Saturating u64 -> i64 for SQLite storage (wire values are realistic
/// photo metadata; saturation only guards corrupt upstream data).
fn clamp_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

impl Db {
    /// Load the account's sync state and optimistic-concurrency version; a
    /// missing row is `Uninitialized` with `version: None`.
    pub async fn load_sync_cursor(&self, account_id: i64) -> AppResult<SyncCursor> {
        let row = sqlx::query(
            "SELECT status, sync_token, resume_token, version \
             FROM sync_state WHERE account_id = ?",
        )
        .bind(account_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(SyncCursor {
                state: SyncState::Uninitialized,
                version: None,
            });
        };
        let status: String = row.try_get("status")?;
        let sync_token: Option<String> = row.try_get("sync_token")?;
        let resume_token: Option<String> = row.try_get("resume_token")?;
        let version: i64 = row.try_get("version")?;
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
                SyncState::Ready { sync_token }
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
        })
    }

    /// Load the account's sync state; a missing row is `Uninitialized`.
    pub async fn load_sync_state(&self, account_id: i64) -> AppResult<SyncState> {
        Ok(self.load_sync_cursor(account_id).await?.state)
    }

    /// Apply one fetched page and advance the state atomically using
    /// compare-and-swap against `expected`. Returns the updated [`SyncCursor`]
    /// on success, or [`AppError::SyncConflict`] (with the entire transaction
    /// rolled back) if another sync process concurrently modified `sync_state`.
    pub async fn apply_sync_page(
        &self,
        account_id: i64,
        expected: &SyncCursor,
        items: &[MediaItem],
        deletions: &[String],
        next: &SyncState,
    ) -> AppResult<SyncCursor> {
        match next {
            SyncState::Ready { sync_token } if sync_token.is_empty() => {
                return Err(AppError::Internal(
                    "cannot persist sync_state 'ready' with empty sync_token".to_string(),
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

        let (sync_token, resume_token) = next.tokens();
        let last_sync_at: Option<i64> = matches!(next, SyncState::Ready { .. }).then(now_ms);

        let mut tx = self.pool.begin().await?;

        // Claim the sync_state transition FIRST inside the transaction so
        // SQLite acquires the write lock immediately and aborts before writing
        // any media rows if another process already advanced this account.
        let new_version = match expected.version {
            None => {
                if expected.state != SyncState::Uninitialized {
                    return Err(AppError::SyncConflict);
                }
                let res = sqlx::query(
                    "INSERT INTO sync_state \
                         (account_id, status, sync_token, resume_token, last_sync_at, last_error, version) \
                     VALUES (?, ?, ?, ?, ?, NULL, 1) \
                     ON CONFLICT (account_id) DO NOTHING",
                )
                .bind(account_id)
                .bind(next.status_str())
                .bind(sync_token)
                .bind(resume_token)
                .bind(last_sync_at)
                .execute(&mut *tx)
                .await?;
                if res.rows_affected() != 1 {
                    return Err(AppError::SyncConflict);
                }
                1
            }
            Some(expected_version) => {
                let next_version = expected_version
                    .checked_add(1)
                    .ok_or_else(|| AppError::Internal("sync_state version overflow".to_string()))?;
                let (exp_sync, exp_resume) = expected.state.tokens();
                let res = sqlx::query(
                    "UPDATE sync_state \
                     SET status = ?, sync_token = ?, resume_token = ?, \
                         last_sync_at = COALESCE(?, last_sync_at), \
                         last_error = NULL, version = ? \
                     WHERE account_id = ? \
                       AND status = ? \
                       AND NULLIF(sync_token, '') IS ? \
                       AND NULLIF(resume_token, '') IS ? \
                       AND version = ?",
                )
                .bind(next.status_str())
                .bind(sync_token)
                .bind(resume_token)
                .bind(last_sync_at)
                .bind(next_version)
                .bind(account_id)
                .bind(expected.state.status_str())
                .bind(exp_sync)
                .bind(exp_resume)
                .bind(expected_version)
                .execute(&mut *tx)
                .await?;
                if res.rows_affected() != 1 {
                    return Err(AppError::SyncConflict);
                }
                next_version
            }
        };

        for item in items {
            sqlx::query(
                "INSERT INTO media_items ( \
                     account_id, provider, provider_key, dedup_key, kind, file_name, \
                     width, height, size_bytes, taken_at, tz_offset, content_version, \
                     location_name, is_trashed, is_archived, is_favorite, is_locked, updated_at \
                 ) VALUES (?, 'google', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (account_id, provider_key) DO UPDATE SET \
                     dedup_key = excluded.dedup_key, kind = excluded.kind, \
                     file_name = excluded.file_name, width = excluded.width, \
                     height = excluded.height, size_bytes = excluded.size_bytes, \
                     taken_at = excluded.taken_at, tz_offset = excluded.tz_offset, \
                     content_version = excluded.content_version, \
                     location_name = excluded.location_name, \
                     is_trashed = excluded.is_trashed, is_archived = excluded.is_archived, \
                     is_favorite = excluded.is_favorite, is_locked = excluded.is_locked, \
                     updated_at = excluded.updated_at",
            )
            .bind(account_id)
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
            .bind(now_ms())
            .execute(&mut *tx)
            .await?;
        }

        for key in deletions {
            sqlx::query("DELETE FROM media_items WHERE account_id = ? AND provider_key = ?")
                .bind(account_id)
                .bind(key)
                .execute(&mut *tx)
                .await?;
        }

        tx.commit().await?;
        Ok(SyncCursor {
            state: next.clone(),
            version: Some(new_version),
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
        let next = SyncState::Initializing {
            resume_token: "R1".to_string(),
            pending_sync_token: Some("S1".to_string()),
        };
        let cursor = db
            .apply_sync_page(id, &initial, &[item("K1"), item("K2")], &[], &next)
            .await
            .expect("apply");
        assert_eq!(cursor.version, Some(1));
        assert_eq!(db.load_sync_state(id).await.expect("state"), next);
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM media_items WHERE account_id = ?")
                .bind(id)
                .fetch_one(db.pool())
                .await
                .expect("count");
        assert_eq!(count, 2);

        // Re-applying with the updated cursor succeeds atomically.
        let cursor2 = db
            .apply_sync_page(
                id,
                &cursor,
                &[item("K1")],
                &["K2".to_string()],
                &SyncState::Ready {
                    sync_token: "S1".to_string(),
                },
            )
            .await
            .expect("reapply");
        assert_eq!(cursor2.version, Some(2));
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
                sync_token: "S1".to_string()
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
                     status = excluded.status, sync_token = NULL, resume_token = NULL",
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
                "UPDATE sync_state SET status = 'ready', sync_token = ?, resume_token = NULL \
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

        // 'initializing' with NULL or empty resume_token is rejected.
        for bad_token in [None, Some("")] {
            sqlx::query(
                "UPDATE sync_state SET status = 'initializing', sync_token = 'S1', resume_token = ? \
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

        // Unknown status (bypassing SQLite CHECK) surfaces an error instead of falling back.
        sqlx::query("PRAGMA ignore_check_constraints = ON")
            .execute(db.pool())
            .await
            .expect("disable check");
        sqlx::query("UPDATE sync_state SET status = 'bogus' WHERE account_id = ?")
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
    async fn apply_sync_page_rejects_empty_required_tokens() {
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
                },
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
                &SyncState::Initializing {
                    resume_token: String::new(),
                    pending_sync_token: Some("S1".to_string()),
                },
            )
            .await
            .expect_err("empty initializing resume_token must fail");
        assert!(err.to_string().contains("empty resume_token"), "{err}");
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
                },
            )
            .await
            .expect("process B wins initial insert");

        let err = db
            .apply_sync_page(
                id,
                &init_a,
                &[item("GHOST_INIT")],
                &[],
                &SyncState::Ready {
                    sync_token: "S_A".to_string(),
                },
            )
            .await
            .expect_err("process A must fail CAS on initial insert");
        assert!(matches!(err, AppError::SyncConflict), "unexpected: {err:?}");

        // 2. Both processes start from Ready{S1} (same version).
        let snap_a = cur_b.clone();
        let snap_b = cur_b;

        // Process A commits a mid-cycle page keeping Ready{S1} (bumps version).
        let cur_a1 = db
            .apply_sync_page(
                id,
                &snap_a,
                &[item("MID")],
                &[],
                &SyncState::Ready {
                    sync_token: "S1".to_string(),
                },
            )
            .await
            .expect("mid-cycle commit succeeds");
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
                },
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
        assert_eq!(
            db.load_sync_state(id).await.expect("state"),
            SyncState::Ready {
                sync_token: "S1".to_string()
            }
        );
    }
}
