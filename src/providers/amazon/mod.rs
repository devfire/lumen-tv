//! Amazon Photos provider: cookie authentication, library search sync, and
//! [`AmazonImageOrigin`] implementing [`ImageOrigin`].

pub mod api;
pub(crate) mod auth;
mod http;
pub(crate) mod parse;
pub mod sync;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::AsyncWrite;
use tokio_util::sync::CancellationToken;

use crate::crypto::{MasterKey, SecretText};
use crate::db::Db;
use crate::db::accounts::{Account, AccountStatus};
use crate::model::ProviderKind;
use crate::providers::error::LinkError;
use crate::providers::{FetchMeta, ImageOrigin, MediaRef, OriginError, SizeBucket};

use self::api::AmazonApi;
use self::auth::AmazonCookies;

const MAX_EMAIL_LEN: usize = 320;

fn validate_email(raw: &str) -> Result<String, LinkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EMAIL_LEN {
        return Err(LinkError::InvalidInput(
            "Amazon account email/label must be 1..=320 characters".to_string(),
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(LinkError::InvalidInput(
            "Amazon account email/label contains control characters".to_string(),
        ));
    }
    Ok(trimmed.to_lowercase())
}

/// Validate Amazon Photos cookies against Amazon's `/drive/v1/account/info`
/// endpoint and persist the encrypted credential in `accounts`.
///
/// Shared by `lumen amazon link` and [`crate::http::web::AccountLinker`].
pub async fn link_amazon_account(
    db: &Db,
    key: &MasterKey,
    api: &AmazonApi,
    email: &str,
    raw_cookies: &SecretText,
    explicit_tld: Option<&str>,
) -> Result<Account, LinkError> {
    let normalized_email = validate_email(email)?;
    let cookies = AmazonCookies::parse(raw_cookies, explicit_tld)?;
    let cancel = CancellationToken::new();
    api.verify_account(&cookies, &cancel).await?;
    let storage_secret = cookies.to_storage_secret()?;
    Ok(db
        .upsert_amazon_account(key, &normalized_email, &storage_secret)
        .await?)
}

/// Production [`ImageOrigin`] backed by Amazon Photos `/drive/v1/nodes/{id}/content`.
pub struct AmazonImageOrigin {
    db: Db,
    master_key: Arc<MasterKey>,
    api: AmazonApi,
}

impl AmazonImageOrigin {
    pub fn new(db: Db, master_key: Arc<MasterKey>, api: AmazonApi) -> Self {
        Self {
            db,
            master_key,
            api,
        }
    }
}

#[async_trait]
impl ImageOrigin for AmazonImageOrigin {
    async fn fetch_image(
        &self,
        item: &MediaRef,
        size: SizeBucket,
        max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
        cancel: &CancellationToken,
    ) -> Result<FetchMeta, OriginError> {
        let Some(sealed) = self
            .db
            .get_sealed_account(item.account_id)
            .await
            .map_err(|e| {
                OriginError::Upstream(format!("failed loading account {}: {e}", item.account_id))
            })?
        else {
            return Err(OriginError::NotFound);
        };
        let account = &sealed.account;
        if account.provider != ProviderKind::Amazon {
            return Err(OriginError::Upstream(format!(
                "account {} is provider {}, expected amazon",
                item.account_id,
                account.provider.as_str()
            )));
        }
        if account.status == AccountStatus::NeedsRelink {
            return Err(OriginError::NeedsRelink);
        }

        let secret_generation = account.secret_generation;
        let secret = sealed
            .master_token(&self.master_key)
            .map_err(|_| OriginError::NeedsRelink)?;
        let cookies = AmazonCookies::from_storage_secret(&secret)
            .map_err(|e| OriginError::Upstream(e.to_string()))?;

        let (width, height) = size.dimensions_for(item.width, item.height);
        let result = self
            .api
            .fetch_image_to(
                &cookies,
                &item.provider_key,
                width,
                height,
                max_bytes,
                out,
                cancel,
            )
            .await;

        if matches!(result, Err(OriginError::NeedsRelink)) {
            match self
                .db
                .set_account_status_if_generation(
                    item.account_id,
                    secret_generation,
                    AccountStatus::NeedsRelink,
                )
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    tracing::info!(
                        account_id = item.account_id,
                        secret_generation,
                        "ignoring stale Amazon needs_relink after concurrent relink"
                    );
                }
                Err(db_err) => {
                    tracing::warn!(
                        account_id = item.account_id,
                        error = %db_err,
                        "failed persisting Amazon needs_relink status after image fetch"
                    );
                }
            }
        }
        result
    }
}
