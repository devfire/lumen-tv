//! Library RPC source abstraction for the Google sync engine.

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::providers::error::SyncResult;

use super::super::api::GoogleApi;
use super::super::auth::AccountAuth;
use crate::model::LibraryPage;

/// The three library calls the engine needs. Implemented by
/// [`GoogleLibrary`] in production and by scripted fakes in tests.
#[async_trait]
pub trait LibrarySource: Send + Sync {
    async fn state(&self, sync_token: &str, cancel: &CancellationToken) -> SyncResult<LibraryPage>;
    async fn page_init(
        &self,
        resume_token: &str,
        cancel: &CancellationToken,
    ) -> SyncResult<LibraryPage>;
    async fn page(
        &self,
        resume_token: &str,
        sync_token: &str,
        cancel: &CancellationToken,
    ) -> SyncResult<LibraryPage>;
}

/// Production `LibrarySource`: `GoogleApi` calls bound to one account's
/// bearer provider.
pub struct GoogleLibrary<'a> {
    api: &'a GoogleApi,
    auth: &'a AccountAuth,
}

impl<'a> GoogleLibrary<'a> {
    pub fn new(api: &'a GoogleApi, auth: &'a AccountAuth) -> Self {
        Self { api, auth }
    }
}

#[async_trait]
impl LibrarySource for GoogleLibrary<'_> {
    async fn state(&self, sync_token: &str, cancel: &CancellationToken) -> SyncResult<LibraryPage> {
        self.api.library_state(self.auth, sync_token, cancel).await
    }

    async fn page_init(
        &self,
        resume_token: &str,
        cancel: &CancellationToken,
    ) -> SyncResult<LibraryPage> {
        self.api
            .library_page_init(self.auth, resume_token, cancel)
            .await
    }

    async fn page(
        &self,
        resume_token: &str,
        sync_token: &str,
        cancel: &CancellationToken,
    ) -> SyncResult<LibraryPage> {
        self.api
            .library_page(self.auth, resume_token, sync_token, cancel)
            .await
    }
}
