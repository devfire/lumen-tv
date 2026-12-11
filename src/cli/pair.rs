//! `lumen pair` subcommands (`approve`, `list`, `revoke`, `set-accounts`).

use std::collections::HashSet;
use std::path::Path;

use lumen_tv::cache::{Clock, SystemClock};
use lumen_tv::config::Config;
use lumen_tv::db::Db;
use lumen_tv::error::AppError;

use super::args::PairCommand;

pub(super) async fn run(action: PairCommand, config_path: &Path) -> Result<(), AppError> {
    match action {
        PairCommand::Approve {
            user_code,
            name,
            account_ids,
        } => approve(config_path, &user_code, &name, account_ids).await,
        PairCommand::List => list(config_path).await,
        PairCommand::Revoke { device_id } => revoke(config_path, device_id).await,
        PairCommand::SetAccounts {
            device_id,
            account_ids,
            clear,
        } => set_accounts(config_path, device_id, account_ids, clear).await,
    }
}

fn validate_account_ids(valid_ids: &HashSet<i64>, requested: &[i64]) -> Result<(), AppError> {
    let unknown: Vec<String> = requested
        .iter()
        .filter(|id| !valid_ids.contains(id))
        .map(ToString::to_string)
        .collect();
    if !unknown.is_empty() {
        return Err(AppError::BadRequest(format!(
            "unknown --account-id value(s): {}",
            unknown.join(", ")
        )));
    }
    Ok(())
}

async fn approve(
    config_path: &Path,
    user_code: &str,
    name: &str,
    account_ids: Vec<i64>,
) -> Result<(), AppError> {
    let cfg = Config::load(config_path)?;
    let db = Db::open_existing(&cfg.db_path()).await?;
    let res: Result<(), AppError> = async {
        db.migrate().await?;
        let accounts = db.list_accounts().await?;
        let target_accounts = if account_ids.is_empty() {
            accounts.into_iter().map(|a| a.id).collect()
        } else {
            let valid_ids: HashSet<i64> = accounts.iter().map(|a| a.id).collect();
            validate_account_ids(&valid_ids, &account_ids)?;
            account_ids
        };
        let device = db
            .approve_pairing(user_code, name, &target_accounts, SystemClock.now_ms())
            .await?;
        let linked_accounts = db.device_accounts(device.id).await?.len();
        println!(
            "approved device {:?} (id {}, linked_accounts={})",
            device.name, device.id, linked_accounts
        );
        Ok(())
    }
    .await;
    db.close().await;
    res
}

async fn list(config_path: &Path) -> Result<(), AppError> {
    let cfg = Config::load(config_path)?;
    let db = Db::open_read_only(&cfg.db_path()).await?;
    let res: Result<(), AppError> = async {
        let devices = db.list_devices().await?;
        if devices.is_empty() {
            println!("no paired devices");
            return Ok(());
        }
        for dev in devices {
            let accts = db.device_accounts(dev.id).await?;
            let acct_ids: Vec<String> = accts.iter().map(|a| a.id.to_string()).collect();
            let last_seen = dev
                .last_seen
                .map_or_else(|| "never".to_string(), |ts| ts.to_string());
            println!(
                "id={} name={:?} accounts=[{}] last_seen_ms={}",
                dev.id,
                dev.name,
                acct_ids.join(","),
                last_seen
            );
        }
        Ok(())
    }
    .await;
    db.close().await;
    res
}

async fn revoke(config_path: &Path, device_id: i64) -> Result<(), AppError> {
    let cfg = Config::load(config_path)?;
    let db = Db::open_existing(&cfg.db_path()).await?;
    let res: Result<(), AppError> = async {
        db.migrate().await?;
        if !db.revoke_device(device_id).await? {
            return Err(AppError::NotFound);
        }
        println!("revoked device id {device_id}");
        Ok(())
    }
    .await;
    db.close().await;
    res
}

async fn set_accounts(
    config_path: &Path,
    device_id: i64,
    account_ids: Vec<i64>,
    clear: bool,
) -> Result<(), AppError> {
    if account_ids.is_empty() && !clear {
        return Err(AppError::BadRequest(
            "pass at least one --account-id <ID>, or --clear to unlink all accounts".to_string(),
        ));
    }
    let cfg = Config::load(config_path)?;
    let db = Db::open_existing(&cfg.db_path()).await?;
    let res: Result<(), AppError> = async {
        db.migrate().await?;
        let accounts = db.list_accounts().await?;
        let valid_ids: HashSet<i64> = accounts.iter().map(|a| a.id).collect();
        validate_account_ids(&valid_ids, &account_ids)?;
        let target = if clear { Vec::new() } else { account_ids };
        db.set_device_accounts(device_id, &target).await?;
        let linked_accounts = db.device_accounts(device_id).await?.len();
        println!("updated device id {device_id} (linked_accounts={linked_accounts})");
        Ok(())
    }
    .await;
    db.close().await;
    res
}
