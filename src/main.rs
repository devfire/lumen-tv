//! Lumen TV backend CLI.
//!
//! Commands: `init`, `doctor`, `google link`, `google sync`, `cache gc`,
//! `pair approve`, and `serve`. Step 6 attaches the admin web UI and
//! periodic background sync worker onto `serve`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use lumen_tv::cache::{Clock, PassThroughCache, SystemClock, gc_offline};
use lumen_tv::config::Config;
use lumen_tv::crypto::{MasterKey, SecretText};
use lumen_tv::db::Db;
use lumen_tv::db::accounts::AccountStatus;
use lumen_tv::error::AppError;
use lumen_tv::http::{AppState, router};
use lumen_tv::providers::google::GoogleImageOrigin;
use lumen_tv::providers::google::api::GoogleApi;
use lumen_tv::providers::google::auth::{AccountAuth, GoogleAuth, generate_android_id};
use lumen_tv::providers::google::sync::{GoogleLibrary, sync_account, sync_account_lifecycle};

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
    /// Run the HTTP server (TV API, pairing, image proxy, health probes).
    Serve,
    /// TV device pairing commands.
    Pair {
        #[command(subcommand)]
        action: PairCommand,
    },
    /// Google Photos account commands.
    Google {
        #[command(subcommand)]
        action: GoogleCommand,
    },
    /// Local image cache maintenance commands.
    Cache {
        #[command(subcommand)]
        action: CacheCommand,
    },
}

#[derive(Subcommand)]
enum PairCommand {
    /// Approve a pending TV pairing code and link it to household accounts.
    Approve {
        /// The 8-character user code displayed on the TV (e.g. ABCD-EFGH).
        user_code: String,
        /// Friendly name for the TV device.
        #[arg(long, default_value = "Lumen TV")]
        name: String,
        /// Account id(s) to link (default: all linked accounts).
        #[arg(long = "account-id")]
        account_ids: Vec<i64>,
    },
}

#[derive(Subcommand)]
enum CacheCommand {
    /// Remove expired entries, LRU-evict over cache.max_bytes, and reap orphans.
    Gc,
}

#[derive(Subcommand)]
enum GoogleCommand {
    /// Link a Google account from a single-use EmbeddedSetup oauth_token
    /// cookie (see README/PLAN.md for how to obtain it). The token is
    /// exchanged exactly once; prefer LUMEN_OAUTH_TOKEN over the flag so
    /// the secret does not land in shell history.
    Link {
        #[arg(long, env = "LUMEN_OAUTH_TOKEN", hide_env_values = true)]
        oauth_token: Option<SecretText>,
    },
    /// Sync linked Google accounts (init or delta) and print counts.
    /// Resumes from the last committed page after a crash.
    Sync {
        /// Only sync this account id (default: all linked accounts).
        #[arg(long)]
        account_id: Option<i64>,
    },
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
            db.close().await;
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
            // Doctor is strictly read-only and fails closed if the key or DB is absent.
            let key = MasterKey::load(cfg.secret_key.as_ref(), &cfg.secret_key_path())?;
            let db = Db::open_read_only(&cfg.db_path()).await?;
            db.ping().await?;
            let counts = db.counts().await?;
            let verified_credentials = db.verify_account_credentials(&key).await?;
            db.close().await;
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
                "db OK: accounts={} media_items={} devices={} cache_entries={} verified_credentials={}",
                counts.accounts,
                counts.media_items,
                counts.devices,
                counts.cache_entries,
                verified_credentials
            );
            Ok(())
        }
        Command::Serve => {
            let cfg = Config::load(&config_path)?;
            cfg.validate()?;
            let key = Arc::new(MasterKey::load(
                cfg.secret_key.as_ref(),
                &cfg.secret_key_path(),
            )?);
            let db = Db::open(&cfg.db_path()).await?;
            db.migrate().await?;
            let auth = GoogleAuth::new()?;
            let api = GoogleApi::new()?;
            let origin = Arc::new(GoogleImageOrigin::new(db.clone(), key, auth, api));
            let cache = PassThroughCache::new(db.clone(), origin, cfg.cache_dir(), cfg.cache);
            let state = AppState::new(db, cache);

            let listener = tokio::net::TcpListener::bind(cfg.server.bind).await?;
            let local_addr = listener.local_addr()?;
            tracing::info!(bind = %local_addr, "lumen HTTP server listening");

            let shutdown_state = state.clone();
            axum::serve(listener, router(state))
                .with_graceful_shutdown(async move {
                    shutdown_signal().await;
                    tracing::info!("shutdown signal received; flipping readiness and draining");
                    shutdown_state.set_draining(true);
                })
                .await?;
            tracing::info!("lumen HTTP server stopped cleanly");
            Ok(())
        }
        Command::Pair { action } => match action {
            PairCommand::Approve {
                user_code,
                name,
                account_ids,
            } => {
                let cfg = Config::load(&config_path)?;
                cfg.validate()?;
                let db = Db::open(&cfg.db_path()).await?;
                db.migrate().await?;
                let target_accounts = if account_ids.is_empty() {
                    db.list_accounts()
                        .await?
                        .into_iter()
                        .map(|a| a.id)
                        .collect()
                } else {
                    account_ids
                };
                let device = db
                    .approve_pairing(&user_code, &name, &target_accounts, SystemClock.now_ms())
                    .await?;
                let linked_accounts = db.device_accounts(device.id).await?.len();
                println!(
                    "approved device {:?} (id {}, linked_accounts={})",
                    device.name, device.id, linked_accounts
                );
                Ok(())
            }
        },
        Command::Google { action } => match action {
            GoogleCommand::Link { oauth_token } => {
                let oauth_token = oauth_token.ok_or_else(|| {
                    AppError::BadRequest(
                        "pass --oauth-token <cookie> or set LUMEN_OAUTH_TOKEN".to_string(),
                    )
                })?;
                let cfg = Config::load(&config_path)?;
                cfg.validate()?;
                let key = MasterKey::load(cfg.secret_key.as_ref(), &cfg.secret_key_path())?;
                let db = Db::open(&cfg.db_path()).await?;
                db.migrate().await?;

                let auth = GoogleAuth::new()?;
                // The cookie is single-use: exchange exactly once, then
                // persist the master token before doing anything else.
                let candidate_android_id = generate_android_id()?;
                let cred = auth
                    .exchange_oauth_token(&oauth_token, &candidate_android_id)
                    .await
                    .map_err(|e| AppError::Upstream(e.to_string()))?;
                let account = db
                    .upsert_google_account(
                        &key,
                        &cred.email,
                        &cred.master_token,
                        &candidate_android_id,
                    )
                    .await?;
                let android_id = account.android_id.clone().ok_or_else(|| {
                    AppError::Internal("stored account has no android_id".to_string())
                })?;

                // Validate the stored credential by minting a bearer token
                // with the *persisted* android_id.
                if let Err(e) = auth
                    .mint_bearer(&cred.email, &cred.master_token, &android_id)
                    .await
                {
                    if e.is_relink() {
                        db.set_account_status(account.id, AccountStatus::NeedsRelink)
                            .await?;
                    }
                    return Err(AppError::from(e));
                }
                println!(
                    "linked Google account: {} (account id {})",
                    cred.email, account.id
                );
                Ok(())
            }
            GoogleCommand::Sync { account_id } => {
                let cfg = Config::load(&config_path)?;
                cfg.validate()?;
                let key = MasterKey::load(cfg.secret_key.as_ref(), &cfg.secret_key_path())?;
                let db = Db::open(&cfg.db_path()).await?;
                db.migrate().await?;

                let accounts = db.list_accounts().await?;
                let accounts: Vec<_> = accounts
                    .into_iter()
                    .filter(|a| account_id.is_none_or(|want| a.id == want))
                    .collect();
                if accounts.is_empty() {
                    return Err(AppError::BadRequest(
                        "no linked Google account to sync (run `lumen google link` first)"
                            .to_string(),
                    ));
                }

                let auth = GoogleAuth::new()?;
                let api = GoogleApi::new()?;
                let mut failures = 0usize;
                for account in &accounts {
                    let email = account.email.as_deref().unwrap_or("?");
                    let result = sync_account_lifecycle(&db, account.id, &key, |creds| {
                        let auth = auth.clone();
                        let api = &api;
                        let db = &db;
                        let account_id = account.id;
                        async move {
                            let account_auth = AccountAuth::new(
                                auth,
                                creds.email,
                                creds.master_token,
                                creds.android_id,
                            );
                            let source = GoogleLibrary::new(api, &account_auth);
                            sync_account(db, &source, account_id).await
                        }
                    })
                    .await;
                    match result {
                        Ok(report) => {
                            println!(
                                "synced {email}: pages={} items={} deletions={} state={}",
                                report.pages, report.items, report.deletions, report.state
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
        },
        Command::Cache { action } => match action {
            CacheCommand::Gc => {
                let cfg = Config::load(&config_path)?;
                cfg.validate()?;
                let db = Db::open(&cfg.db_path()).await?;
                db.migrate().await?;
                let report = gc_offline(&db, &cfg.cache_dir(), &cfg.cache, &SystemClock).await?;
                println!(
                    "cache gc OK: expired={} missing_file={} lru_evicted={} orphans={} freed_bytes={} remaining_bytes={}",
                    report.expired_removed,
                    report.missing_file_removed,
                    report.lru_evicted,
                    report.orphans_removed,
                    report.bytes_freed,
                    report.bytes_remaining
                );
                Ok(())
            }
        },
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "failed to install Ctrl-C signal handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                let _ = sig.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to install SIGTERM signal handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn google_link_cli_wraps_oauth_token_in_redacted_secret_text() {
        let secret = "oauth2-single-use-cookie-value-98765";
        let cli = Cli::try_parse_from(["lumen", "google", "link", "--oauth-token", secret])
            .expect("parse google link");
        let token = match cli.command {
            Command::Google {
                action: GoogleCommand::Link { oauth_token },
            } => oauth_token,
            _ => None,
        }
        .expect("expected GoogleCommand::Link with oauth_token");
        assert_eq!(token.expose(), secret);
        let dbg = format!("{token:?}");
        assert_eq!(dbg, "SecretText([redacted])");
        assert!(!dbg.contains(secret));
        assert!(!dbg.contains(&secret.len().to_string()));
    }
}
