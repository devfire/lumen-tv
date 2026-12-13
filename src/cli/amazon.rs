//! `lumen amazon` subcommands (`link`, `unlink`, `sync`).

use std::path::Path;

use lumen_tv::cache::{SystemClock, gc_offline, purge_cache_files};
use lumen_tv::config::Config;
use lumen_tv::crypto::{MasterKey, SecretText};
use lumen_tv::db::Db;
use lumen_tv::error::AppError;
use lumen_tv::providers::ProviderKind;
use lumen_tv::providers::amazon::api::AmazonApi;
use lumen_tv::providers::amazon::link_amazon_account;
use lumen_tv::providers::amazon::sync::{
    AmazonLibrary, sync_amazon_account, sync_amazon_lifecycle,
};
use lumen_tv::providers::google::sync::CachePurgeTarget;

use super::args::AmazonCommand;

pub(super) async fn run(action: AmazonCommand, config_path: &Path) -> Result<(), AppError> {
    match action {
        AmazonCommand::Link {
            email,
            cookies,
            tld,
            link_devices,
        } => link(config_path, &email, cookies, tld.as_deref(), link_devices).await,
        AmazonCommand::Unlink { account_id } => unlink(config_path, account_id).await,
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
    let cfg = Config::load(config_path)?;
    let key = MasterKey::load(cfg.secret_key(), &cfg.secret_key_path())?;
    let db = Db::open_existing(&cfg.db_path()).await?;
    let res: Result<(), AppError> = async {
        db.migrate().await?;

        let api = AmazonApi::new()?;
        let account = link_amazon_account(&db, &key, &api, email, &cookies, tld).await?;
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
    }
    .await;
    db.close().await;
    res
}

async fn unlink(config_path: &Path, account_id: i64) -> Result<(), AppError> {
    let cfg = Config::load(config_path)?;
    let db = Db::open_existing(&cfg.db_path()).await?;
    let res: Result<(), AppError> = async {
        db.migrate().await?;
        let Some(existing) = db.get_account(account_id).await? else {
            return Err(AppError::NotFound);
        };
        if existing.provider != ProviderKind::Amazon {
            return Err(AppError::BadRequest(format!(
                "account {account_id} is provider {}, not amazon",
                existing.provider.as_str()
            )));
        }
        let Some(deleted) = db.delete_account(account_id).await? else {
            return Err(AppError::NotFound);
        };
        let purged = purge_cache_files(&cfg.cache_dir(), &deleted.purged_cache_files).await;
        let gc_note = match gc_offline(&db, &cfg.cache_dir(), cfg.cache(), &SystemClock).await {
            Ok(report) => format!(
                "cache_gc_orphans={} cache_gc_freed_bytes={}",
                report.orphans_removed, report.bytes_freed
            ),
            Err(err) => {
                eprintln!("warning: cache gc after unlink failed: {err}");
                "cache_gc=skipped".to_string()
            }
        };
        let email = deleted.email.as_deref().unwrap_or("?");
        println!(
            "unlinked Amazon Photos account: {email} (account id {account_id}, purged_cache_files={purged}, {gc_note})"
        );
        Ok(())
    }
    .await;
    db.close().await;
    res
}

async fn sync(config_path: &Path, account_id: Option<i64>, resync: bool) -> Result<(), AppError> {
    let cfg = Config::load(config_path)?;
    let key = MasterKey::load(cfg.secret_key(), &cfg.secret_key_path())?;
    let db = Db::open_existing(&cfg.db_path()).await?;
    let res: Result<(), AppError> = async {
        db.migrate().await?;

        let accounts: Vec<_> = db
            .list_accounts()
            .await?
            .into_iter()
            .filter(|a| a.provider == ProviderKind::Amazon)
            .filter(|a| account_id.is_none_or(|want| a.id == want))
            .collect();
        if accounts.is_empty() {
            return Err(AppError::BadRequest(
                "no linked Amazon Photos account to sync (run `lumen amazon link` first)"
                    .to_string(),
            ));
        }

        let api = AmazonApi::new()?;
        let cache_dir = cfg.cache_dir();
        let never_cancel = tokio_util::sync::CancellationToken::new();
        let mut failures = 0usize;
        for account in &accounts {
            let email = account.email.as_deref().unwrap_or("?");
            if resync && let Err(e) = db.request_resync(account.id).await {
                failures += 1;
                eprintln!("failed to request full resync for {email}: {e}");
                continue;
            }
            let result = sync_amazon_lifecycle(&db, account.id, &key, |cookies| {
                let api = &api;
                let db = &db;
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
            .await;
            match result {
                Ok(report) => {
                    println!(
                        "synced {email}: pages={} items={} items_skipped={} state={}",
                        report.pages, report.items, report.items_skipped, report.state
                    );
                }
                Err(e) => {
                    failures += 1;
                    eprintln!("sync failed for {email}: {e}");
                }
            }
        }
        if failures > 0 {
            return Err(AppError::Upstream(format!(
                "{failures} account(s) failed to sync"
            )));
        }
        Ok(())
    }
    .await;
    db.close().await;
    res
}
