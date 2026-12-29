//! `lumen amazon` subcommands (`link`, `unlink`, `sync`).

use std::path::Path;

use lumen_tv::crypto::{MasterKey, SecretText};
use lumen_tv::db::accounts::Account;
use lumen_tv::error::AppError;
use lumen_tv::providers::ProviderKind;
use lumen_tv::providers::amazon::api::AmazonApi;
use lumen_tv::providers::amazon::link_amazon_account;
use lumen_tv::providers::amazon::sync::{
    AmazonLibrary, sync_amazon_account, sync_amazon_lifecycle,
};
use lumen_tv::providers::google::sync::CachePurgeTarget;

use super::args::AmazonCommand;
use super::shared::{sync_accounts, unlink, with_db};

pub(super) async fn run(action: AmazonCommand, config_path: &Path) -> Result<(), AppError> {
    match action {
        AmazonCommand::Link {
            email,
            cookies,
            tld,
            link_devices,
        } => link(config_path, &email, cookies, tld.as_deref(), link_devices).await,
        AmazonCommand::Unlink { account_id } => {
            unlink(config_path, ProviderKind::Amazon, account_id).await
        }
        AmazonCommand::Sync { account_id, resync } => sync(config_path, account_id, resync).await,
    }
}

async fn link(
    config_path: &Path,
    email: &str,
    cookies: Option<SecretText>,
    tld: Option<&str>,
    link_devices: bool,
) -> Result<(), AppError> {
    let cookies = cookies.ok_or_else(|| {
        AppError::BadRequest(
            "pass --cookies <cookie-header> or set LUMEN_AMAZON_COOKIES".to_string(),
        )
    })?;
    let email = email.to_string();
    with_db(
        config_path,
        async |cfg, db| {
            let key = MasterKey::load(cfg.secret_key(), &cfg.secret_key_path())?;
            let api = AmazonApi::new()?;
            let account = link_amazon_account(db, &key, &api, &email, &cookies, tld).await?;
            let stored_email = account.email.as_deref().unwrap_or("?");
            if link_devices {
                let linked_devices = db.link_account_to_all_devices(account.id).await?;
                println!(
                    "linked Amazon Photos account: {stored_email} (account id {}, linked_devices={linked_devices})",
                    account.id
                );
            } else {
                println!(
                    "linked Amazon Photos account: {stored_email} (account id {})",
                    account.id
                );
            }
            Ok(())
        },
    )
    .await
}

async fn sync(config_path: &Path, account_id: Option<i64>, resync: bool) -> Result<(), AppError> {
    with_db(config_path, async |cfg, db| {
        let key = MasterKey::load(cfg.secret_key(), &cfg.secret_key_path())?;
        let api = AmazonApi::new()?;
        let cache_dir = cfg.cache_dir();
        let never_cancel = tokio_util::sync::CancellationToken::new();
        sync_accounts(
            db,
            ProviderKind::Amazon,
            account_id,
            resync,
            "no linked Amazon Photos account to sync (run `lumen amazon link` first)",
            async |account: &Account| -> Result<String, AppError> {
                let report = sync_amazon_lifecycle(db, account.id, &key, |cookies| {
                    let api = &api;
                    let account_id = account.id;
                    let cache_dir = cache_dir.clone();
                    let never_cancel = &never_cancel;
                    async move {
                        let source = AmazonLibrary::new(api, &cookies);
                        sync_amazon_account(
                            db,
                            &source,
                            account_id,
                            never_cancel,
                            Some(CachePurgeTarget::Dir(cache_dir)),
                        )
                        .await
                    }
                })
                .await?;
                Ok(format!(
                    "pages={} items={} items_skipped={} state={}",
                    report.pages, report.items, report.items_skipped, report.state
                ))
            },
        )
        .await
    })
    .await
}
