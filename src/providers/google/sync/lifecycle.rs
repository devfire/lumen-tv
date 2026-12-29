//! Google credential decoding for the shared sync lifecycle.

use crate::crypto::{MasterKey, SecretText, sha256_hex};
use crate::db::Db;
use crate::db::accounts::SealedAccount;
use crate::model::ProviderKind;
use crate::providers::error::{SyncError, SyncResult};
use crate::providers::model::SyncReport;
use crate::providers::sync::lifecycle::sync_lifecycle;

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

pub(in crate::providers::google) fn decode_credentials(
    sealed: &SealedAccount,
    key: &MasterKey,
) -> SyncResult<AccountCredentials> {
    let secret_fingerprint = sealed
        .secret_enc
        .as_deref()
        .map(sha256_hex)
        .unwrap_or_default();
    let master_token = sealed.master_token(key)?;
    let account = &sealed.account;
    let email = account
        .email
        .clone()
        .filter(|e| !e.is_empty())
        .ok_or_else(|| SyncError::Internal("stored account has no email".to_string()))?;
    let android_id = account
        .android_id
        .clone()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| SyncError::Internal("stored account has no android_id".to_string()))?;
    Ok(AccountCredentials {
        email,
        master_token,
        android_id,
        secret_generation: account.secret_generation,
        secret_fingerprint,
    })
}

/// Run a Google account's sync lifecycle around `run_sync`; see
/// [`sync_lifecycle`] for the `accounts.status` transitions.
pub async fn sync_account_lifecycle<F, Fut>(
    db: &Db,
    account_id: i64,
    key: &MasterKey,
    run_sync: F,
) -> SyncResult<SyncReport>
where
    F: FnOnce(AccountCredentials) -> Fut,
    Fut: Future<Output = SyncResult<SyncReport>>,
{
    sync_lifecycle(
        db,
        account_id,
        ProviderKind::Google,
        |account| decode_credentials(account, key),
        run_sync,
    )
    .await
}
