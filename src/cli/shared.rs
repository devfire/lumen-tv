//! Helpers shared by the provider / pair / cache CLI subcommands:
//! one DB open-migrate-close wrapper, one provider-checked `unlink`,
//! and one sync-and-report loop so the per-provider copies cannot drift.

use std::path::Path;

use lumen_tv::cache::{SystemClock, gc_offline, purge_cache_files};
use lumen_tv::config::Config;
use lumen_tv::db::Db;
use lumen_tv::db::accounts::Account;
use lumen_tv::error::AppError;
use lumen_tv::providers::ProviderKind;

/// Open the existing DB, migrate it, run `f`, and always close the DB.
/// The result of `f` (or of migration) is returned unchanged.
pub(super) async fn with_db<F>(config_path: &Path, f: F) -> Result<(), AppError>
where
    F: AsyncFnOnce(&Config, &Db) -> Result<(), AppError>,
{
    let cfg = Config::load(config_path)?;
    let db = Db::open_existing(&cfg.db_path()).await?;
    let res: Result<(), AppError> = async {
        db.migrate().await?;
        f(&cfg, &db).await
    }
    .await;
    db.close().await;
    res
}

fn provider_label(provider: ProviderKind) -> &'static str {
    match provider {
        ProviderKind::Google => "Google",
        ProviderKind::Amazon => "Amazon Photos",
    }
}

/// Delete `account_id` only if it belongs to `provider`. The provider
/// check happens before any deletion, so `google unlink <amazon-id>`
/// (and vice versa) is a no-op error instead of destroying the account.
pub(super) async fn unlink(
    config_path: &Path,
    provider: ProviderKind,
    account_id: i64,
) -> Result<(), AppError> {
    with_db(
        config_path,
        async |cfg: &Config, db: &Db| -> Result<(), AppError> {
            let Some(existing) = db.get_account(account_id).await? else {
                return Err(AppError::NotFound);
            };
            if existing.provider != provider {
                return Err(AppError::BadRequest(format!(
                    "account {account_id} is provider {}, not {}",
                    existing.provider.as_str(),
                    provider.as_str()
                )));
            }
            let Some(deleted) = db.delete_account(account_id).await? else {
                return Err(AppError::NotFound);
            };
            let purged = purge_cache_files(&cfg.cache_dir(), &deleted.purged_cache_files).await;
            // Mirror the web unlink path: run cache GC so orphaned
            // files are reaped promptly. Best-effort only — the
            // account deletion is already committed, and gc_offline
            // refuses to race a running `lumen serve` (whose own GC
            // will reap orphans); a GC failure must not fail unlink.
            let gc_note = match gc_offline(db, &cfg.cache_dir(), cfg.cache(), &SystemClock).await {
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
                "unlinked {} account: {email} (account id {account_id}, purged_cache_files={purged}, {gc_note})",
                provider_label(provider)
            );
            Ok(())
        },
    )
    .await
}

/// Sync every account of `provider` (or only `account_id`), optionally
/// requesting a full resync first. `run_one` performs the provider-specific
/// sync for one account and returns its one-line summary; failures are
/// counted and reported as a single trailing error.
pub(super) async fn sync_accounts<F>(
    db: &Db,
    provider: ProviderKind,
    account_id: Option<i64>,
    resync: bool,
    empty_message: &str,
    mut run_one: F,
) -> Result<(), AppError>
where
    F: AsyncFnMut(&Account) -> Result<String, AppError>,
{
    let accounts: Vec<Account> = db
        .list_accounts()
        .await?
        .into_iter()
        .filter(|a| a.provider == provider)
        .filter(|a| account_id.is_none_or(|want| a.id == want))
        .collect();
    if accounts.is_empty() {
        return Err(AppError::BadRequest(empty_message.to_string()));
    }
    let mut failures = 0usize;
    for account in &accounts {
        let email = account.email.as_deref().unwrap_or("?");
        if resync && let Err(e) = db.request_resync(account.id).await {
            failures += 1;
            eprintln!("failed to request full resync for {email}: {e}");
            continue;
        }
        match run_one(account).await {
            Ok(summary) => println!("synced {email}: {summary}"),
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
