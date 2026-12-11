//! `lumen doctor` command.

use std::path::Path;

use lumen_tv::config::Config;
use lumen_tv::crypto::MasterKey;
use lumen_tv::db::Db;
use lumen_tv::db::accounts::AccountStatus;
use lumen_tv::error::AppError;

pub(super) async fn run(config_path: &Path) -> Result<(), AppError> {
    let cfg = Config::load(config_path)?;
    // Doctor is strictly read-only and fails closed if the key or DB is absent.
    let key = MasterKey::load(cfg.secret_key(), &cfg.secret_key_path())?;
    let db = Db::open_read_only(&cfg.db_path()).await?;
    let inspect_res = async {
        db.ping().await?;
        let migrations = db.verify_migrations().await?;
        let counts = db.counts().await?;
        let verified_credentials = db.verify_account_credentials(&key).await?;
        let account_rows = db.list_account_dashboard().await?;
        Ok::<_, AppError>((migrations, counts, verified_credentials, account_rows))
    }
    .await;
    db.close().await;
    let (migrations, counts, verified_credentials, account_rows) = inspect_res?;

    println!("config OK: {}", config_path.display());
    println!("bind: {}", cfg.server().bind);
    println!(
        "cache: ttl={}s grace={}s max_bytes={} max_object_bytes={}",
        cfg.cache().ttl_secs,
        cfg.cache().grace_secs,
        cfg.cache().max_bytes,
        cfg.cache().max_object_bytes
    );
    println!(
        "db OK: migrations={} accounts={} media_items={} albums={} devices={} cache_entries={} verified_credentials={}",
        migrations,
        counts.accounts,
        counts.media_items,
        counts.albums,
        counts.devices,
        counts.cache_entries,
        verified_credentials
    );
    for acct in &account_rows {
        if acct.status == AccountStatus::NeedsRelink || acct.last_error.is_some() {
            let email = acct.email.as_deref().unwrap_or("?");
            match &acct.last_error {
                Some(err) => println!(
                    "account warning: id={} email={} status={} sync_status={} last_error={:?}",
                    acct.id,
                    email,
                    acct.status.as_str(),
                    acct.sync_status,
                    err
                ),
                None => println!(
                    "account warning: id={} email={} status={} sync_status={}",
                    acct.id,
                    email,
                    acct.status.as_str(),
                    acct.sync_status
                ),
            }
        }
    }
    Ok(())
}
