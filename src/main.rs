//! Lumen TV backend CLI.
//!
//! Step 1 surface: `init` (create data dir, config, secret key, database) and
//! `doctor` (load config, open DB, report counts). `google link/sync`,
//! `serve` and `cache gc` arrive in Steps 2-4 of PLAN.md.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use lumen_tv::config::Config;
use lumen_tv::crypto::MasterKey;
use lumen_tv::db::Db;

#[derive(Parser)]
#[command(name = "lumen", about = "Lumen TV photo slideshow backend")]
struct Cli {
    /// Path to the TOML config file.
    #[arg(long, global = true, env = "LUMEN_CONFIG")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the data directory, default config, secret key and database.
    Init,
    /// Verify configuration and database, then print row counts.
    Doctor,
}

fn default_config_path() -> PathBuf {
    PathBuf::from("data").join("config.toml")
}

async fn run() -> Result<(), lumen_tv::error::AppError> {
    let cli = Cli::parse();
    let config_path = cli.config.unwrap_or_else(default_config_path);

    match cli.command {
        Command::Init => {
            // Load-or-default so init preserves an existing config file.
            let cfg = Config::load(&config_path)?;
            std::fs::create_dir_all(&cfg.data_dir)?;
            std::fs::create_dir_all(cfg.cache_dir())?;

            if !config_path.exists() {
                if let Some(parent) = config_path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&config_path, cfg.to_toml()?)?;
                println!("wrote default config: {}", config_path.display());
            } else {
                println!("config exists, kept: {}", config_path.display());
            }

            let key_path = cfg.secret_key_path();
            let had_env_key = cfg.secret_key.is_some();
            let _key = MasterKey::load_or_create(cfg.secret_key.as_ref(), &key_path)?;
            if had_env_key {
                println!("secret key: from LUMEN_SECRET_KEY");
            } else {
                println!("secret key ready: {}", key_path.display());
            }

            let db = Db::open(&cfg.db_path()).await?;
            db.migrate().await?;
            println!("database ready: {}", cfg.db_path().display());
            println!(
                "init OK (bind {}, data dir {})",
                cfg.server.bind,
                cfg.data_dir.display()
            );
            Ok(())
        }
        Command::Doctor => {
            let cfg = Config::load(&config_path)?;
            cfg.validate()?;
            let db = Db::open(&cfg.db_path()).await?;
            db.migrate().await?;
            db.ping().await?;
            let counts = db.counts().await?;
            // Loading the key proves the configured secret is usable.
            let _key = MasterKey::load_or_create(cfg.secret_key.as_ref(), &cfg.secret_key_path())?;
            println!("config OK: {}", config_path.display());
            println!("bind: {}", cfg.server.bind);
            println!(
                "cache: ttl={}s grace={}s max_bytes={} max_object_bytes={}",
                cfg.cache.ttl_secs,
                cfg.cache.grace_secs,
                cfg.cache.max_bytes,
                cfg.cache.max_object_bytes
            );
            println!(
                "db OK: accounts={} media_items={} devices={} cache_entries={}",
                counts.accounts, counts.media_items, counts.devices, counts.cache_entries
            );
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("lumen failed: {e}");
            ExitCode::FAILURE
        }
    }
}
