//! Google Photos (unofficial mobile API) provider.
//!
//! Step 2 adds `auth` (EmbeddedSetup -> master -> bearer); Step 3 adds `wire`,
//! `api`, `parse` and `sync`, ported from the verified Step 0 spike; Step 4 adds
//! [`GoogleImageOrigin`] implementing
//! [`ImageOrigin`] over per-account bearer caches and streaming thumbnail
//! fetches. All Google-specific wire knowledge stays in this subtree so the
//! core never learns RPC ids or field numbers.

pub mod api;
pub mod auth;
pub mod parse;
pub mod sync;
pub mod wire;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::io::AsyncWrite;

use crate::crypto::{MasterKey, SecretText, sha256_hex};
use crate::db::Db;
use crate::db::accounts::{Account, AccountStatus};
use crate::error::{AppError, AppResult};
use crate::providers::{FetchMeta, ImageOrigin, MediaRef, OriginError, SizeBucket};

use self::api::GoogleApi;
use self::auth::{AccountAuth, GoogleAuth, generate_android_id};

/// Exchange a single-use EmbeddedSetup `oauth_token` cookie, persist the
/// encrypted master token (preserving any existing `android_id` on relink),
/// and validate the stored credential by minting a bearer token.
///
/// Shared by the CLI (`lumen google link`) and the Web admin (`POST /link`).
pub async fn link_google_account(
    db: &Db,
    key: &MasterKey,
    auth: &GoogleAuth,
    oauth_token: &SecretText,
) -> AppResult<Account> {
    let trimmed = oauth_token.expose().trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest(
            "oauth_token must not be empty".to_string(),
        ));
    }
    let clean_token = SecretText::new(trimmed);
    let candidate_android_id = generate_android_id()?;
    let cred = auth
        .exchange_oauth_token(&clean_token, &candidate_android_id)
        .await
        .map_err(|e| AppError::Upstream(e.to_string()))?;
    let account = db
        .upsert_google_account(key, &cred.email, &cred.master_token, &candidate_android_id)
        .await?;
    let android_id = account
        .android_id
        .clone()
        .ok_or_else(|| AppError::Internal("stored account has no android_id".to_string()))?;

    if let Err(e) = auth
        .mint_bearer(&cred.email, &cred.master_token, &android_id)
        .await
    {
        if e.is_relink() {
            db.set_account_status(account.id, AccountStatus::NeedsRelink)
                .await?;
        }
        return Err(AppError::from(e));
    }
    Ok(account)
}

struct CachedAccountAuth {
    /// Fingerprint of the encrypted master token blob so a relink
    /// automatically invalidates the cached bearer provider.
    secret_fingerprint: String,
    auth: Arc<AccountAuth>,
}

/// Production [`ImageOrigin`] backed by Google Photos' mobile thumbnail
/// endpoint and per-account single-flight bearer caches.
pub struct GoogleImageOrigin {
    db: Db,
    master_key: Arc<MasterKey>,
    auth: GoogleAuth,
    api: GoogleApi,
    accounts: Mutex<HashMap<i64, CachedAccountAuth>>,
}

impl GoogleImageOrigin {
    pub fn new(db: Db, master_key: Arc<MasterKey>, auth: GoogleAuth, api: GoogleApi) -> Self {
        Self {
            db,
            master_key,
            auth,
            api,
            accounts: Mutex::new(HashMap::new()),
        }
    }

    /// Drop any cached bearer provider for `account_id` (e.g. after relink).
    pub fn invalidate_account(&self, account_id: i64) {
        if let Ok(mut map) = self.accounts.lock() {
            map.remove(&account_id);
        }
    }

    async fn account_auth(&self, account_id: i64) -> Result<Arc<AccountAuth>, OriginError> {
        let account = self
            .db
            .get_account(account_id)
            .await
            .map_err(|e| OriginError::Upstream(format!("failed loading account {account_id}: {e}")))?
            .ok_or(OriginError::NotFound)?;

        if account.status == AccountStatus::NeedsRelink {
            return Err(OriginError::NeedsRelink);
        }

        let secret_blob = account.secret_enc.as_deref().ok_or(OriginError::NeedsRelink)?;
        let fingerprint = sha256_hex(secret_blob);

        // Short critical section: never hold std::sync::Mutex across .await.
        {
            let map = self
                .accounts
                .lock()
                .map_err(|_| OriginError::Upstream("account auth cache lock poisoned".to_string()))?;
            if let Some(cached) = map.get(&account_id)
                && cached.secret_fingerprint == fingerprint
            {
                return Ok(Arc::clone(&cached.auth));
            }
        }

        let email = account
            .email
            .clone()
            .filter(|e| !e.is_empty())
            .ok_or_else(|| OriginError::Upstream("stored account has no email".to_string()))?;
        let android_id = account
            .android_id
            .clone()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| OriginError::Upstream("stored account has no android_id".to_string()))?;
        let master = account
            .master_token(&self.master_key)
            .map_err(|e| OriginError::Upstream(format!("failed decrypting account secret: {e}")))?;

        let fresh = Arc::new(AccountAuth::new(
            self.auth.clone(),
            email,
            master,
            android_id,
        ));

        let mut map = self
            .accounts
            .lock()
            .map_err(|_| OriginError::Upstream("account auth cache lock poisoned".to_string()))?;
        // Double-check so concurrent first fetches for the same account share
        // the exact same AccountAuth (and thus its single-flight bearer mutex).
        if let Some(cached) = map.get(&account_id)
            && cached.secret_fingerprint == fingerprint
        {
            return Ok(Arc::clone(&cached.auth));
        }
        map.insert(
            account_id,
            CachedAccountAuth {
                secret_fingerprint: fingerprint,
                auth: Arc::clone(&fresh),
            },
        );
        Ok(fresh)
    }
}

#[async_trait]
impl ImageOrigin for GoogleImageOrigin {
    async fn fetch_image(
        &self,
        item: &MediaRef,
        size: SizeBucket,
        max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<FetchMeta, OriginError> {
        let account_auth = self.account_auth(item.account_id).await?;
        let (width, height) = size.dimensions_for(item.width, item.height);
        let result = self
            .api
            .fetch_thumbnail_to(
                &account_auth,
                &item.provider_key,
                width,
                height,
                item.content_version,
                max_bytes,
                out,
            )
            .await;
        if matches!(result, Err(OriginError::NeedsRelink)) {
            self.invalidate_account(item.account_id);
            if let Err(db_err) = self
                .db
                .set_account_status(item.account_id, AccountStatus::NeedsRelink)
                .await
            {
                tracing::warn!(
                    account_id = item.account_id,
                    error = %db_err,
                    "failed to persist needs_relink status after image fetch"
                );
            }
        }
        result
    }
}
