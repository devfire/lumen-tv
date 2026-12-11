//! `lumen cache` subcommands (`gc`).

use std::path::Path;

use lumen_tv::cache::{SystemClock, gc_offline};
use lumen_tv::config::Config;
use lumen_tv::db::Db;
use lumen_tv::error::AppError;

use super::args::CacheCommand;

pub(super) async fn run(action: CacheCommand, config_path: &Path) -> Result<(), AppError> {
    match action {
        CacheCommand::Gc => gc(config_path).await,
    }
}

async fn gc(config_path: &Path) -> Result<(), AppError> {
    let cfg = Config::load(config_path)?;
    let db = Db::open_existing(&cfg.db_path()).await?;
    let res: Result<(), AppError> = async {
        db.migrate().await?;
        let report = gc_offline(&db, &cfg.cache_dir(), cfg.cache(), &SystemClock).await?;
        println!(
            "cache gc OK: expired={} ineligible={} missing_file={} lru_evicted={} orphans={} freed_bytes={} remaining_bytes={}",
            report.expired_removed,
            report.ineligible_removed,
            report.missing_file_removed,
            report.lru_evicted,
            report.orphans_removed,
            report.bytes_freed,
            report.bytes_remaining
        );
        Ok(())
    }
    .await;
    db.close().await;
    res
}
