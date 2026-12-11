//! Account sync lifecycle: credential decryption/validation and
//! generation-guarded `accounts.status` transitions around a sync run.

use crate::crypto::{MasterKey, SecretText, sha256_hex};
use crate::db::Db;
use crate::db::accounts::AccountStatus;
use crate::error::{AppError, AppResult};

use super::SyncReport;

/// Decrypted, validated credentials needed to authenticate a Google account's
/// library sync calls.
#[derive(Debug)]
pub struct AccountCredentials {
    pub email: String,
    pub master_token: SecretText,
    pub android_id: String,
    pub secret_generation: i64,
    pub secret_fingerprint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SyncPhase {
    BeforeSyncing,
    Syncing,
}

/// Compute the [`AccountStatus`] to persist after a sync attempt fails, or
/// `None` if `accounts.status` should be left untouched.
///
/// - [`AppError::NeedsRelink`] always transitions the account to
///   [`AccountStatus::NeedsRelink`].
/// - [`AppError::SyncConflict`] leaves the status untouched so a losing
///   concurrent sync does not clobber the active/relinked account status.
/// - Any other error leaves the status untouched when [`AccountStatus::Syncing`]
///   was never entered (e.g. local secret decryption failed, or the account was
///   already in [`AccountStatus::NeedsRelink`]).
/// - When [`AccountStatus::Syncing`] was entered from [`AccountStatus::Ok`] or
///   a stale [`AccountStatus::Syncing`], a non-relink failure restores
///   [`AccountStatus::Ok`].
pub(super) fn status_after_sync_error(
    prior_status: AccountStatus,
    phase: SyncPhase,
    err: &AppError,
) -> Option<AccountStatus> {
    match err {
        AppError::NeedsRelink => Some(AccountStatus::NeedsRelink),
        AppError::SyncConflict => None,
        AppError::Config(_)
        | AppError::Db(_)
        | AppError::Migrate(_)
        | AppError::Io(_)
        | AppError::Crypto(_)
        | AppError::BadRequest(_)
        | AppError::Forbidden(_)
        | AppError::Unauthorized(_)
        | AppError::NotFound
        | AppError::MethodNotAllowed
        | AppError::PayloadTooLarge(_)
        | AppError::UnsupportedMediaType(_)
        | AppError::CacheLocked
        | AppError::PairingExpired
        | AppError::PairingLocked
        | AppError::PairingAlreadyApproved
        | AppError::RateLimited { .. }
        | AppError::Cancelled
        | AppError::SyncTokenRejected(_)
        | AppError::Upstream(_)
        | AppError::Internal(_) => match phase {
            SyncPhase::BeforeSyncing => None,
            SyncPhase::Syncing => match prior_status {
                AccountStatus::NeedsRelink => Some(AccountStatus::NeedsRelink),
                AccountStatus::Ok | AccountStatus::Syncing => Some(AccountStatus::Ok),
            },
        },
    }
}

/// Run one account's sync lifecycle: load and validate credentials, manage
/// `accounts.status` transitions (guarded by `secret_generation` so a stale
/// in-flight sync cannot clobber a freshly relinked account), and invoke
/// `run_sync` to execute paging.
///
/// - Local credential checks (master token decryption, `email`, `android_id`)
///   run before entering [`AccountStatus::Syncing`], so local failures leave
///   `accounts.status` untouched.
/// - Accounts already in [`AccountStatus::NeedsRelink`] are not overwritten
///   with [`AccountStatus::Syncing`] during the sync attempt; they transition
///   to [`AccountStatus::Ok`] only on success and remain
///   [`AccountStatus::NeedsRelink`] on any error.
/// - Accounts in [`AccountStatus::Ok`] (or a stale [`AccountStatus::Syncing`])
///   enter [`AccountStatus::Syncing`], transition to [`AccountStatus::Ok`] on
///   success or non-relink failure, and transition to
///   [`AccountStatus::NeedsRelink`] on [`AppError::NeedsRelink`].
pub async fn sync_account_lifecycle<F, Fut>(
    db: &Db,
    account_id: i64,
    key: &MasterKey,
    run_sync: F,
) -> AppResult<SyncReport>
where
    F: FnOnce(AccountCredentials) -> Fut,
    Fut: Future<Output = AppResult<SyncReport>>,
{
    let account = db
        .get_account(account_id)
        .await?
        .ok_or(AppError::NotFound)?;
    let prior_status = account.status;
    let secret_generation = account.secret_generation;
    let mut phase = SyncPhase::BeforeSyncing;

    let result: AppResult<SyncReport> = async {
        let secret_fingerprint = account
            .secret_enc
            .as_deref()
            .map(sha256_hex)
            .unwrap_or_default();
        let master_token = account.master_token(key)?;
        let email = account
            .email
            .clone()
            .filter(|e| !e.is_empty())
            .ok_or_else(|| AppError::Internal("stored account has no email".to_string()))?;
        let android_id = account
            .android_id
            .clone()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| AppError::Internal("stored account has no android_id".to_string()))?;

        if prior_status != AccountStatus::NeedsRelink {
            let updated = db
                .set_account_status_if_generation(
                    account.id,
                    secret_generation,
                    AccountStatus::Syncing,
                )
                .await?;
            if !updated {
                return Err(AppError::SyncConflict);
            }
            phase = SyncPhase::Syncing;
        }

        run_sync(AccountCredentials {
            email,
            master_token,
            android_id,
            secret_generation,
            secret_fingerprint,
        })
        .await
    }
    .await;

    match result {
        Ok(report) => {
            let updated = db
                .set_account_status_if_generation(account.id, secret_generation, AccountStatus::Ok)
                .await?;
            if !updated {
                tracing::debug!(
                    account_id = account.id,
                    secret_generation,
                    "skipping post-sync ok status update after concurrent relink"
                );
            }
            Ok(report)
        }
        Err(err) => {
            if let Some(next_status) = status_after_sync_error(prior_status, phase, &err) {
                match db
                    .set_account_status_if_generation(account.id, secret_generation, next_status)
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        tracing::info!(
                            account_id = account.id,
                            secret_generation,
                            next_status = next_status.as_str(),
                            sync_error = %err,
                            "ignoring stale account status transition after concurrent relink"
                        );
                    }
                    Err(db_err) => {
                        tracing::error!(
                            account_id = account.id,
                            sync_error = %err,
                            db_error = %db_err,
                            "failed to update account status after sync error"
                        );
                        return Err(db_err);
                    }
                }
            }
            Err(err)
        }
    }
}
