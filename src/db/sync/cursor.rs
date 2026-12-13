//! Sync cursor loading, error recording, and CAS resync transitions.

use sqlx::Row;

use crate::db::{Db, rollback_tx};
use crate::error::{AppError, AppResult};

use super::{DeltaCycle, SyncCursor, SyncState};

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

        let state = decode_sync_state(
            account_id,
            &status,
            sync_token,
            resume_token,
            pending_sync_token,
            trigger_next,
        )?;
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

fn decode_sync_state(
    account_id: i64,
    status: &str,
    sync_token: Option<String>,
    resume_token: Option<String>,
    pending_sync_token: Option<String>,
    trigger_next: bool,
) -> AppResult<SyncState> {
    match status {
        "uninitialized" => Ok(SyncState::Uninitialized),
        "initializing" => {
            let resume_token = resume_token.filter(|s| !s.is_empty()).ok_or_else(|| {
                AppError::Internal(format!(
                    "corrupt sync_state for account {account_id}: status 'initializing' missing resume_token"
                ))
            })?;
            Ok(SyncState::Initializing {
                resume_token,
                pending_sync_token: sync_token.filter(|s| !s.is_empty()),
            })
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
            Ok(SyncState::Ready { sync_token, cycle })
        }
        "needs_resync" => Ok(SyncState::NeedsResync),
        other => Err(AppError::Internal(format!(
            "corrupt sync_state for account {account_id}: unknown status '{other}'"
        ))),
    }
}
