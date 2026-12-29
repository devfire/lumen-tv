//! `lumen google` subcommands (`link`, `unlink`, `sync`).

use std::path::Path;

use lumen_tv::crypto::{MasterKey, SecretText};
use lumen_tv::db::accounts::Account;
use lumen_tv::error::AppError;
use lumen_tv::providers::ProviderKind;
use lumen_tv::providers::google::api::GoogleApi;
use lumen_tv::providers::google::auth::{AccountAuth, GoogleAuth};
use lumen_tv::providers::google::link_google_account;
use lumen_tv::providers::google::sync::{
    GoogleLibrary, sync_account_lifecycle, sync_account_with_cache_purge,
};
use lumen_tv::providers::model::CachePurgeTarget;

use super::args::GoogleCommand;
use super::shared::{sync_accounts, unlink, with_db};

pub(super) async fn run(action: GoogleCommand, config_path: &Path) -> Result<(), AppError> {
    match action {
        GoogleCommand::Link {
            oauth_token,
            link_devices,
        } => link(config_path, oauth_token, link_devices).await,
        GoogleCommand::Unlink { account_id } => {
            unlink(config_path, ProviderKind::Google, account_id).await
        }
        GoogleCommand::Sync { account_id, resync } => sync(config_path, account_id, resync).await,
    }
}

async fn link(
    config_path: &Path,
    oauth_token: Option<SecretText>,
    link_devices: bool,
) -> Result<(), AppError> {
    let oauth_token = oauth_token.ok_or_else(|| {
        AppError::BadRequest("pass --oauth-token <cookie> or set LUMEN_OAUTH_TOKEN".to_string())
    })?;
    with_db(config_path, async |cfg, db| {
        let key = MasterKey::load(cfg.secret_key(), &cfg.secret_key_path())?;
        let auth = GoogleAuth::new()?;
        let account = link_google_account(db, &key, &auth, &oauth_token).await?;
        let email = account.email.as_deref().unwrap_or("?");
        if link_devices {
            let linked_devices = db.link_account_to_all_devices(account.id).await?;
            println!(
                "linked Google account: {email} (account id {}, linked_devices={linked_devices})",
                account.id
            );
        } else {
            println!("linked Google account: {email} (account id {})", account.id);
        }
        Ok(())
    })
    .await
}

async fn sync(config_path: &Path, account_id: Option<i64>, resync: bool) -> Result<(), AppError> {
    with_db(
        config_path,
        async |cfg, db| {
            let key = MasterKey::load(cfg.secret_key(), &cfg.secret_key_path())?;
            let auth = GoogleAuth::new()?;
            let api = GoogleApi::new()?;
            let cache_dir = cfg.cache_dir();
            let never_cancel = tokio_util::sync::CancellationToken::new();
            sync_accounts(
                db,
                ProviderKind::Google,
                account_id,
                resync,
                "no linked Google account to sync (run `lumen google link` first)",
                async |account: &Account| -> Result<String, AppError> {
                    let report = sync_account_lifecycle(db, account.id, &key, |creds| {
                        let auth = auth.clone();
                        let api = &api;
                        let account_id = account.id;
                        let cache_dir = cache_dir.clone();
                        let never_cancel = &never_cancel;
                        async move {
                            let account_auth = AccountAuth::new(
                                auth,
                                creds.email,
                                creds.master_token,
                                creds.android_id,
                            );
                            let source = GoogleLibrary::new(api, &account_auth);
                            sync_account_with_cache_purge(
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
                        "pages={} items={} items_skipped={} collections={} collections_skipped={} deletions={} collection_deletions={} swept_albums={} state={}",
                        report.pages,
                        report.items,
                        report.items_skipped,
                        report.collections,
                        report.collections_skipped,
                        report.deletions,
                        report.collection_deletions,
                        report.swept_albums,
                        report.state
                    ))
                },
            )
            .await
        },
    )
    .await
}
