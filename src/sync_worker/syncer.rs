//! Account-sync port, production Google implementation, and jitter sources.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::crypto::MasterKey;
use crate::db::Db;
use crate::error::AppResult;
use crate::providers::google::api::GoogleApi;
use crate::providers::google::auth::{AccountAuth, GoogleAuth};
use crate::providers::google::sync::{
    GoogleLibrary, SyncReport, sync_account_lifecycle, sync_account_with_cancel,
};

/// Consumer-owned port for executing one account's sync (`rust-advanced-patterns` #15).
#[async_trait]
pub trait AccountSyncer: Send + Sync {
    async fn sync_account(
        &self,
        account_id: i64,
        cancel: CancellationToken,
    ) -> AppResult<SyncReport>;
}

/// Production [`AccountSyncer`] wired to Google Photos library sync.
pub struct GoogleAccountSyncer {
    db: Db,
    master_key: Arc<MasterKey>,
    auth: GoogleAuth,
    api: GoogleApi,
}

impl GoogleAccountSyncer {
    pub fn new(db: Db, master_key: Arc<MasterKey>, auth: GoogleAuth, api: GoogleApi) -> Self {
        Self {
            db,
            master_key,
            auth,
            api,
        }
    }
}

#[async_trait]
impl AccountSyncer for GoogleAccountSyncer {
    async fn sync_account(
        &self,
        account_id: i64,
        cancel: CancellationToken,
    ) -> AppResult<SyncReport> {
        sync_account_lifecycle(&self.db, account_id, &self.master_key, |creds| {
            let auth = self.auth.clone();
            let api = self.api.clone();
            let db = self.db.clone();
            async move {
                let account_auth =
                    AccountAuth::new(auth, creds.email, creds.master_token, creds.android_id);
                let source = GoogleLibrary::new(&api, &account_auth);
                sync_account_with_cancel(&db, &source, account_id, &cancel).await
            }
        })
        .await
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
