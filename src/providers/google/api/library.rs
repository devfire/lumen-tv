//! Google Photos library RPCs (`library_state`, `library_page_init`,
//! `library_page`) over the generic wire codec with committed request templates.

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::model::LibraryPage;
use crate::providers::error::{SyncError, SyncResult};
use crate::providers::http::{Call, Sent};

use super::super::auth::AccountAuth;
use super::super::parse::parse_library_page;
use super::super::wire::patch_token;
use super::bearer::BearerExchange;
use super::body::error_body_detail;
use super::{GoogleApi, PHOTOS_USER_AGENT};

const MAX_LIBRARY_BODY: usize = 32 * 1024 * 1024;

const STATE_TEMPLATE: &[u8] = include_bytes!("../templates/get_library_state.bin");
const PAGE_INIT_TEMPLATE: &[u8] = include_bytes!("../templates/get_library_page_init.bin");
const PAGE_TEMPLATE: &[u8] = include_bytes!("../templates/get_library_page.bin");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenPresence {
    Absent,
    Present,
}

impl TokenPresence {
    fn from_non_empty(present: bool) -> Self {
        if present { Self::Present } else { Self::Absent }
    }
}

impl GoogleApi {
    /// First call of a sync run (init or delta): carries the sync token
    /// (empty when uninitialized).
    pub async fn library_state(
        &self,
        auth: &AccountAuth,
        sync_token: &str,
        cancel: &CancellationToken,
    ) -> SyncResult<LibraryPage> {
        let body = patch_token(STATE_TEMPLATE, 6, sync_token)?;
        self.post_library(
            auth,
            body,
            TokenPresence::from_non_empty(!sync_token.is_empty()),
            cancel,
        )
        .await
    }

    /// Init paging: resume token only.
    pub async fn library_page_init(
        &self,
        auth: &AccountAuth,
        resume_token: &str,
        cancel: &CancellationToken,
    ) -> SyncResult<LibraryPage> {
        let body = patch_token(PAGE_INIT_TEMPLATE, 4, resume_token)?;
        self.post_library(
            auth,
            body,
            TokenPresence::from_non_empty(!resume_token.is_empty()),
            cancel,
        )
        .await
    }

    /// Delta paging within one cycle: resume + the cycle's sync token.
    pub async fn library_page(
        &self,
        auth: &AccountAuth,
        resume_token: &str,
        sync_token: &str,
        cancel: &CancellationToken,
    ) -> SyncResult<LibraryPage> {
        let body = patch_token(PAGE_TEMPLATE, 4, resume_token)?;
        let body = patch_token(&body, 6, sync_token)?;
        let token_presence =
            TokenPresence::from_non_empty(!resume_token.is_empty() || !sync_token.is_empty());
        self.post_library(auth, body, token_presence, cancel).await
    }

    async fn post_library(
        &self,
        auth: &AccountAuth,
        body: Vec<u8>,
        token_presence: TokenPresence,
        cancel: &CancellationToken,
    ) -> SyncResult<LibraryPage> {
        let policy = self.library_retry_policy;
        let mut call = Call::new(
            "library request",
            policy,
            Instant::now() + policy.overall_deadline,
            cancel,
        );
        let mut exchange = BearerExchange::new(auth, cancel, || {
            self.client
                .post(&self.endpoints.library)
                .header("Accept-Language", "en_US")
                .header("content-type", "application/x-protobuf")
                .header("User-Agent", PHOTOS_USER_AGENT)
                .header("x-goog-ext-173412678-bin", "CgcIAhClARgC")
                .header("x-goog-ext-174067345-bin", "CgIIAg==")
                .body(body.clone())
        });

        loop {
            let Sent {
                resp,
                deadline_exceeded,
            } = call.send(&mut exchange).await?;
            let status = resp.status();
            if deadline_exceeded {
                return Err(SyncError::Upstream(format!(
                    "library RPC returned HTTP {status} (Retry-After exceeds deadline)"
                )));
            }
            if !status.is_success() {
                if status.as_u16() == 401 && exchange.has_refreshed() {
                    return Err(SyncError::Upstream(
                        "library RPC still unauthorized after bearer refresh".to_string(),
                    ));
                }
                let detail = error_body_detail(&call, resp).await?;
                let msg = format!(
                    "library RPC returned HTTP {status} ({detail}); token may be stale/revoked or RPC shape changed"
                );
                if token_presence == TokenPresence::Present
                    && matches!(status.as_u16(), 400 | 410 | 412)
                {
                    return Err(SyncError::TokenRejected(msg));
                }
                return Err(SyncError::Upstream(msg));
            }

            match call.read_capped(resp, MAX_LIBRARY_BODY).await {
                Ok(bytes) => return parse_library_page(&bytes).map_err(SyncError::from),
                Err(err) => {
                    if err.is_transient() && call.retry().await? {
                        continue;
                    }
                    return Err(call.read_error(err, MAX_LIBRARY_BODY).into());
                }
            }
        }
    }
}
