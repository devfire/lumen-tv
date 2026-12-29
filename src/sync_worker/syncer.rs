//! Account-sync port, production Google implementation, and jitter sources.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::cache::PassThroughCache;
use crate::crypto::MasterKey;
use crate::db::Db;
use crate::model::ProviderKind;
use crate::providers::amazon::api::AmazonApi;
use crate::providers::amazon::sync::{AmazonLibrary, sync_amazon_account, sync_amazon_lifecycle};
use crate::providers::error::{SyncError, SyncResult};
use crate::providers::google::GoogleAuthCache;
use crate::providers::google::api::GoogleApi;
use crate::providers::google::auth::GoogleAuth;
use crate::providers::google::sync::{
    GoogleLibrary, sync_account_lifecycle, sync_account_with_cache_purge,
};
use crate::providers::model::{CachePurgeTarget, SyncReport};

/// Consumer-owned port for executing one account's sync, so tests can inject
/// a fake.
#[async_trait]
pub trait AccountSyncer: Send + Sync {
    async fn sync_account(
        &self,
        account_id: i64,
        cancel: CancellationToken,
    ) -> SyncResult<SyncReport>;
}

/// Production [`AccountSyncer`] wired to Google Photos library sync.
pub struct GoogleAccountSyncer {
    db: Db,
    master_key: Arc<MasterKey>,
    auth_cache: Arc<GoogleAuthCache>,
    api: GoogleApi,
    cache: Option<PassThroughCache>,
}

impl GoogleAccountSyncer {
    pub fn new(db: Db, master_key: Arc<MasterKey>, auth: GoogleAuth, api: GoogleApi) -> Self {
        let auth_cache = Arc::new(GoogleAuthCache::new(
            db.clone(),
            Arc::clone(&master_key),
            auth,
        ));
        Self::with_auth_cache(db, master_key, auth_cache, api)
    }

    pub fn with_auth_cache(
        db: Db,
        master_key: Arc<MasterKey>,
        auth_cache: Arc<GoogleAuthCache>,
        api: GoogleApi,
    ) -> Self {
        Self {
            db,
            master_key,
            auth_cache,
            api,
            cache: None,
        }
    }

    /// Attach the live disk cache so deleted, swept, trashed, archived, or
    /// locked photos are unlinked from disk immediately on sync page commit.
    pub fn with_cache(mut self, cache: PassThroughCache) -> Self {
        self.cache = Some(cache);
        self
    }
}

#[async_trait]
impl AccountSyncer for GoogleAccountSyncer {
    async fn sync_account(
        &self,
        account_id: i64,
        cancel: CancellationToken,
    ) -> SyncResult<SyncReport> {
        let auth_cache = Arc::clone(&self.auth_cache);
        let api = self.api.clone();
        let db = self.db.clone();
        let cache_purge = self.cache.clone().map(CachePurgeTarget::Live);
        sync_account_lifecycle(&self.db, account_id, &self.master_key, |creds| async move {
            let secret_generation = creds.secret_generation;
            let account_auth = auth_cache.get_or_insert_with_credentials(account_id, creds)?;
            let source = GoogleLibrary::new(&api, &account_auth);
            let res =
                sync_account_with_cache_purge(&db, &source, account_id, &cancel, cache_purge).await;
            if matches!(res, Err(SyncError::NeedsRelink)) {
                auth_cache.invalidate_account_if_generation(account_id, secret_generation);
            }
            res
        })
        .await
    }
}

/// Production [`AccountSyncer`] wired to Amazon Photos library sync.
pub struct AmazonAccountSyncer {
    db: Db,
    master_key: Arc<MasterKey>,
    api: AmazonApi,
    cache: Option<PassThroughCache>,
}

impl AmazonAccountSyncer {
    pub fn new(db: Db, master_key: Arc<MasterKey>, api: AmazonApi) -> Self {
        Self {
            db,
            master_key,
            api,
            cache: None,
        }
    }

    /// Attach the live disk cache so swept or trashed Amazon photos are
    /// unlinked from disk immediately on sync page commit.
    pub fn with_cache(mut self, cache: PassThroughCache) -> Self {
        self.cache = Some(cache);
        self
    }
}

#[async_trait]
impl AccountSyncer for AmazonAccountSyncer {
    async fn sync_account(
        &self,
        account_id: i64,
        cancel: CancellationToken,
    ) -> SyncResult<SyncReport> {
        let api = self.api.clone();
        let db = self.db.clone();
        let cache_purge = self.cache.clone().map(CachePurgeTarget::Live);
        sync_amazon_lifecycle(
            &self.db,
            account_id,
            &self.master_key,
            |cookies| async move {
                let source = AmazonLibrary::new(&api, &cookies);
                sync_amazon_account(&db, &source, account_id, &cancel, cache_purge).await
            },
        )
        .await
    }
}

/// Dispatches [`AccountSyncer::sync_account`] by the account's stored
/// [`ProviderKind`].
pub struct MultiProviderAccountSyncer {
    db: Db,
    google: Arc<dyn AccountSyncer>,
    amazon: Arc<dyn AccountSyncer>,
}

impl MultiProviderAccountSyncer {
    pub fn new(db: Db, google: Arc<dyn AccountSyncer>, amazon: Arc<dyn AccountSyncer>) -> Self {
        Self { db, google, amazon }
    }
}

#[async_trait]
impl AccountSyncer for MultiProviderAccountSyncer {
    async fn sync_account(
        &self,
        account_id: i64,
        cancel: CancellationToken,
    ) -> SyncResult<SyncReport> {
        let account = self
            .db
            .get_account(account_id)
            .await?
            .ok_or(SyncError::NotFound)?;
        match account.provider {
            ProviderKind::Google => self.google.sync_account(account_id, cancel).await,
            ProviderKind::Amazon => self.amazon.sync_account(account_id, cancel).await,
        }
    }
}

/// Strategy for adding jitter to periodic sync intervals. Injected so tests
/// using paused Tokio time remain 100% deterministic.
pub trait JitterSource: Send + Sync {
    fn jitter(&self, max: Duration) -> Duration;
}

/// Production CSPRNG-backed uniform jitter in `[0, max]`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RandomJitter;

impl JitterSource for RandomJitter {
    fn jitter(&self, max: Duration) -> Duration {
        let max_ms = u64::try_from(max.as_millis()).unwrap_or(u64::MAX);
        if max_ms == 0 {
            return Duration::ZERO;
        }
        let mut raw = [0u8; 8];
        if getrandom::fill(&mut raw).is_err() {
            return Duration::ZERO;
        }
        let sample = u64::from_le_bytes(raw) % max_ms.saturating_add(1);
        Duration::from_millis(sample)
    }
}

/// Deterministic jitter for tests.
#[derive(Debug, Clone, Copy)]
pub struct FixedJitter(pub Duration);

impl JitterSource for FixedJitter {
    fn jitter(&self, max: Duration) -> Duration {
        self.0.min(max)
    }
}
