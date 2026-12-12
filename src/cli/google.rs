//! `lumen google` subcommands (`link`, `unlink`, `sync`).

use std::path::Path;

use lumen_tv::cache::{SystemClock, gc_offline, purge_cache_files};
use lumen_tv::config::Config;
use lumen_tv::crypto::{MasterKey, SecretText};
use lumen_tv::db::Db;
use lumen_tv::error::AppError;
use lumen_tv::providers::ProviderKind;
use lumen_tv::providers::google::api::GoogleApi;
use lumen_tv::providers::google::auth::{AccountAuth, GoogleAuth};
use lumen_tv::providers::google::link_google_account;
use lumen_tv::providers::google::sync::{
    CachePurgeTarget, GoogleLibrary, sync_account_lifecycle, sync_account_with_cache_purge,
};

use super::args::GoogleCommand;

pub(super) async fn run(action: GoogleCommand, config_path: &Path) -> Result<(), AppError> {
    match action {
        GoogleCommand::Link {
            oauth_token,
            link_devices,
        } => link(config_path, oauth_token, link_devices).await,
        GoogleCommand::Unlink { account_id } => unlink(config_path, account_id).await,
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
    let cfg = Config::load(config_path)?;
    let key = MasterKey::load(cfg.secret_key(), &cfg.secret_key_path())?;
    let db = Db::open_existing(&cfg.db_path()).await?;
    let res: Result<(), AppError> = async {
        db.migrate().await?;

        let auth = GoogleAuth::new()?;
        let account = link_google_account(&db, &key, &auth, &oauth_token).await?;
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
        let Some(deleted) = db.delete_account(account_id).await? else {
            return Err(AppError::NotFound);
        };
        let purged = purge_cache_files(&cfg.cache_dir(), &deleted.purged_cache_files).await;
        // Mirror the web unlink path: run cache GC so orphaned
        // files are reaped promptly. Best-effort only — the
        // account deletion is already committed, and gc_offline
        // refuses to race a running `lumen serve` (whose own GC
        // will reap orphans); a GC failure must not fail unlink.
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
            "unlinked Google account: {email} (account id {account_id}, purged_cache_files={purged}, {gc_note})"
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

        let accounts = db.list_accounts().await?;
        let accounts: Vec<_> = accounts
            .into_iter()
            .filter(|a| a.provider == ProviderKind::Google)
            .filter(|a| account_id.is_none_or(|want| a.id == want))
            .collect();
        if accounts.is_empty() {
            return Err(AppError::BadRequest(
                "no linked Google account to sync (run `lumen google link` first)".to_string(),
            ));
        }

        let auth = GoogleAuth::new()?;
        let api = GoogleApi::new()?;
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
            let result = sync_account_lifecycle(&db, account.id, &key, |creds| {
                let auth = auth.clone();
                let api = &api;
                let db = &db;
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
            .await;
            match result {
                Ok(report) => {
                    println!(
                        "synced {email}: pages={} items={} items_skipped={} collections={} collections_skipped={} deletions={} collection_deletions={} swept_albums={} state={}",
                        report.pages,
                        report.items,
                        report.items_skipped,
                        report.collections,
                        report.collections_skipped,
                        report.deletions,
                        report.collection_deletions,
                        report.swept_albums,
                        report.state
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
