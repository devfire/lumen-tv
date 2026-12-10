//! Lumen TV backend CLI.
//!
//! Commands: `init`, `doctor`, `google link`, `google sync`, `cache gc`,
//! `pair approve`, and `serve` (TV API, pairing, image proxy, admin web UI,
//! periodic background sync worker, and cache janitor).

use std::collections::HashSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use lumen_tv::cache::{Clock, PassThroughCache, SystemClock, gc_offline, purge_cache_files};
use lumen_tv::config::Config;
use lumen_tv::crypto::{MasterKey, SecretText};
use lumen_tv::db::Db;
use lumen_tv::db::accounts::AccountStatus;
use lumen_tv::error::AppError;
use lumen_tv::http::web::{AdminAuth, GoogleAccountLinker};
use lumen_tv::http::{AppState, serve};
use lumen_tv::providers::google::api::GoogleApi;
use lumen_tv::providers::google::auth::{AccountAuth, GoogleAuth};
use lumen_tv::providers::google::sync::{
    CachePurgeTarget, GoogleLibrary, sync_account_lifecycle, sync_account_with_cache_purge,
};
use lumen_tv::providers::google::{GoogleAuthCache, GoogleImageOrigin, link_google_account};
use lumen_tv::sync_worker::{DEFAULT_CACHE_GC_INTERVAL, GoogleAccountSyncer, SyncWorker};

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
    /// Probe the running server's `/readyz` endpoint (Docker HEALTHCHECK;
    /// replaces curl in the runtime image). Exit 0 only on HTTP 200.
    Healthcheck,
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
    /// List all paired TV devices and their linked accounts.
    List,
    /// Permanently revoke a paired TV device and invalidate its bearer token.
    Revoke {
        /// Device id to revoke (see `lumen pair list`).
        device_id: i64,
    },
    /// Replace the set of linked accounts for an existing paired TV device.
    SetAccounts {
        /// Device id to update (see `lumen pair list`).
        device_id: i64,
        /// Account id(s) to grant this TV access to (repeat for multiple).
        #[arg(long = "account-id")]
        account_ids: Vec<i64>,
        /// Unlink all accounts from this TV device.
        #[arg(long, conflicts_with = "account_ids")]
        clear: bool,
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
        /// Grant all existing paired TV devices access to this account.
        #[arg(long)]
        link_devices: bool,
    },
    /// Permanently unlink a Google account and remove its synced metadata and
    /// cached images.
    Unlink {
        /// Account id to unlink.
        account_id: i64,
    },
    /// Sync linked Google accounts (init or delta) and print counts.
    /// Resumes from the last committed page after a crash.
    Sync {
        /// Only sync this account id (default: all linked accounts).
        #[arg(long)]
        account_id: Option<i64>,
        /// Force a full mark-and-sweep resync (transitions Ready/Initializing
        /// accounts to needs_resync before syncing).
        #[arg(long, alias = "full")]
        resync: bool,
    },
}

fn default_config_path() -> PathBuf {
    PathBuf::from("data").join("config.toml")
}

/// Synchronous `/readyz` probe for `lumen healthcheck`: no config, secrets,
/// or async runtime needed. Uses `LUMEN_BIND` if set, else the default bind;
/// a wildcard bind is probed via loopback.
fn healthcheck() -> Result<(), lumen_tv::error::AppError> {
    use std::io::{Read, Write};
    let bind = std::env::var("LUMEN_BIND")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| lumen_tv::config::DEFAULT_BIND.to_string());
    let addr: std::net::SocketAddr = bind
        .parse()
        .map_err(|e| AppError::config(format!("LUMEN_BIND: {e}")))?;
    let probe_addr = if addr.ip().is_unspecified() {
        std::net::SocketAddr::new(
            if addr.is_ipv4() {
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
            } else {
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
            },
            addr.port(),
        )
    } else {
        addr
    };
    let mut stream = std::net::TcpStream::connect_timeout(&probe_addr, Duration::from_secs(3))
        .map_err(AppError::Io)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(AppError::Io)?;
    stream
        .write_all(b"GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .map_err(AppError::Io)?;
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).map_err(AppError::Io)?;
    let head = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
    if head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200") {
        Ok(())
    } else {
        Err(AppError::config(format!(
            "healthcheck: /readyz not ready ({})",
            head.lines().next().unwrap_or("no response")
        )))
    }
}

async fn run() -> Result<(), lumen_tv::error::AppError> {
    let cli = Cli::parse();
    if matches!(cli.command, Command::Healthcheck) {
        return healthcheck();
    }
    let config_path = cli.config.unwrap_or_else(default_config_path);

    match cli.command {
        Command::Healthcheck => healthcheck(),
        Command::Init => {
            // Load TOML alone first so unreadable/corrupt configs fail loudly and
            // transient env overrides (LUMEN_DATA_DIR / LUMEN_BIND) are not
            // persisted into a newly generated config.toml.
            let existing = Config::load_file(&config_path)?;
            let cfg = existing
                .clone()
                .unwrap_or_default()
                .apply_env_and_validate()?;
            std::fs::create_dir_all(cfg.data_dir())?;
            std::fs::create_dir_all(cfg.cache_dir())?;

            if existing.is_none() {
                if let Some(parent) = config_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                let default_toml = Config::default().to_toml()?;
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&config_path)
                {
                    Ok(mut f) => {
                        use std::io::Write;
                        f.write_all(default_toml.as_bytes())?;
                        println!("wrote default config: {}", config_path.display());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                        println!("config exists, kept: {}", config_path.display());
                    }
                    Err(err) => return Err(AppError::Io(err)),
                }
            } else {
                println!("config exists, kept: {}", config_path.display());
            }

            let key_path = cfg.secret_key_path();
            let had_env_key = cfg.secret_key().is_some();
            let _key = MasterKey::load_or_create(cfg.secret_key(), &key_path)?;
            if had_env_key {
                println!("secret key: from LUMEN_SECRET_KEY");
            } else {
                println!("secret key ready: {}", key_path.display());
            }

            let db = Db::open(&cfg.db_path()).await?;
            let migrate_res = db.migrate().await;
            db.close().await;
            migrate_res?;
            println!("database ready: {}", cfg.db_path().display());
            println!(
                "init OK (bind {}, data dir {})",
                cfg.server().bind,
                cfg.data_dir().display()
            );
            Ok(())
        }
        Command::Doctor => {
            let cfg = Config::load(&config_path)?;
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
        Command::Serve => {
            let cfg = Config::load(&config_path)?;
            let key = Arc::new(MasterKey::load(cfg.secret_key(), &cfg.secret_key_path())?);
            let db = Db::open_existing(&cfg.db_path()).await?;
            let serve_res: Result<(), AppError> = async {
                db.migrate().await?;
                let reset_syncing = db.reset_stale_syncing_accounts().await?;
                if reset_syncing > 0 {
                    tracing::warn!(
                        reset_accounts = reset_syncing,
                        "reset stale syncing account status(es) to ok on startup"
                    );
                }
                let auth = GoogleAuth::new()?;
                let api = GoogleApi::new()?;
                let auth_cache = Arc::new(GoogleAuthCache::new(
                    db.clone(),
                    Arc::clone(&key),
                    auth.clone(),
                ));
                let origin = Arc::new(GoogleImageOrigin::with_auth_cache(
                    db.clone(),
                    Arc::clone(&auth_cache),
                    api.clone(),
                ));
                let cache_dir = cfg.cache_dir();
                let cache =
                    PassThroughCache::try_new(db.clone(), origin, cache_dir, cfg.cache().clone())?;
                let syncer = Arc::new(
                    GoogleAccountSyncer::with_auth_cache(
                        db.clone(),
                        Arc::clone(&key),
                        Arc::clone(&auth_cache),
                        api,
                    )
                    .with_cache(cache.clone()),
                );
                let sync_worker = SyncWorker::new(
                    db.clone(),
                    syncer,
                    Duration::from_secs(cfg.sync().interval_secs),
                );
                sync_worker.start_periodic();
                sync_worker.start_cache_janitor(cache.clone(), DEFAULT_CACHE_GC_INTERVAL);

                let linker = Arc::new(GoogleAccountLinker::new(
                    db.clone(),
                    Arc::clone(&key),
                    auth,
                    Some(Arc::clone(&auth_cache)),
                ));
                let mut state = AppState::new(db.clone(), cache)
                    .with_sync_worker(sync_worker)
                    .with_account_linker(linker)
                    .with_auth_cache(auth_cache);
                if let Some(admin_pw) = cfg.admin_password().cloned() {
                    state = state.with_admin_auth(AdminAuth::from_master_key(&key, admin_pw));
                } else {
                    tracing::warn!(
                        "LUMEN_ADMIN_PASSWORD is not set; admin web UI is disabled (fail-closed)"
                    );
                }

                let listener = tokio::net::TcpListener::bind(cfg.server().bind).await?;
                let local_addr = listener.local_addr()?;
                tracing::info!(
                    bind = %local_addr,
                    sync_interval_secs = cfg.sync().interval_secs,
                    admin_enabled = cfg.admin_password().is_some(),
                    "lumen HTTP server listening"
                );

                let _report = serve(
                    listener,
                    state,
                    shutdown_signal(),
                    cfg.server().shutdown_drain_timeout(),
                )
                .await?;
                Ok(())
            }
            .await;
            db.close().await;
            serve_res
        }
        Command::Pair { action } => match action {
            PairCommand::Approve {
                user_code,
                name,
                account_ids,
            } => {
                let cfg = Config::load(&config_path)?;
                let db = Db::open_existing(&cfg.db_path()).await?;
                let res: Result<(), AppError> = async {
                    db.migrate().await?;
                    let accounts = db.list_accounts().await?;
                    let target_accounts = if account_ids.is_empty() {
                        accounts.into_iter().map(|a| a.id).collect()
                    } else {
                        let valid_ids: HashSet<i64> = accounts.iter().map(|a| a.id).collect();
                        let unknown: Vec<String> = account_ids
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
                .await;
                db.close().await;
                res
            }
            PairCommand::List => {
                let cfg = Config::load(&config_path)?;
                let db = Db::open_read_only(&cfg.db_path()).await?;
                let res: Result<(), AppError> = async {
                    let devices = db.list_devices().await?;
                    if devices.is_empty() {
                        println!("no paired devices");
                        return Ok(());
                    }
                    for dev in devices {
                        let accts = db.device_accounts(dev.id).await?;
                        let acct_ids: Vec<String> =
                            accts.iter().map(|a| a.id.to_string()).collect();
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
            PairCommand::Revoke { device_id } => {
                let cfg = Config::load(&config_path)?;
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
            PairCommand::SetAccounts {
                device_id,
                account_ids,
                clear,
            } => {
                if account_ids.is_empty() && !clear {
                    return Err(AppError::BadRequest(
                        "pass at least one --account-id <ID>, or --clear to unlink all accounts"
                            .to_string(),
                    ));
                }
                let cfg = Config::load(&config_path)?;
                let db = Db::open_existing(&cfg.db_path()).await?;
                let res: Result<(), AppError> = async {
                    db.migrate().await?;
                    let accounts = db.list_accounts().await?;
                    let valid_ids: HashSet<i64> = accounts.iter().map(|a| a.id).collect();
                    let unknown: Vec<String> = account_ids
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
        },
        Command::Google { action } => match action {
            GoogleCommand::Link {
                oauth_token,
                link_devices,
            } => {
                let oauth_token = oauth_token.ok_or_else(|| {
                    AppError::BadRequest(
                        "pass --oauth-token <cookie> or set LUMEN_OAUTH_TOKEN".to_string(),
                    )
                })?;
                let cfg = Config::load(&config_path)?;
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
            GoogleCommand::Unlink { account_id } => {
                let cfg = Config::load(&config_path)?;
                let db = Db::open_existing(&cfg.db_path()).await?;
                let res: Result<(), AppError> = async {
                    db.migrate().await?;
                    let Some(deleted) = db.delete_account(account_id).await? else {
                        return Err(AppError::NotFound);
                    };
                    let purged =
                        purge_cache_files(&cfg.cache_dir(), &deleted.purged_cache_files).await;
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
            GoogleCommand::Sync { account_id, resync } => {
                let cfg = Config::load(&config_path)?;
                let key = MasterKey::load(cfg.secret_key(), &cfg.secret_key_path())?;
                let db = Db::open_existing(&cfg.db_path()).await?;
                let res: Result<(), AppError> = async {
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
        },
        Command::Cache { action } => match action {
            CacheCommand::Gc => {
                let cfg = Config::load(&config_path)?;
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
        let token = if let Command::Google {
            action: GoogleCommand::Link { oauth_token, .. },
        } = cli.command
        {
            oauth_token
        } else {
            None
        }
        .expect("expected GoogleCommand::Link with oauth_token");
        assert_eq!(token.expose(), secret);
        let dbg = format!("{token:?}");
        assert_eq!(dbg, "SecretText([redacted])");
        assert!(!dbg.contains(secret));
        assert!(!dbg.contains(&secret.len().to_string()));
    }

    #[test]
    fn google_sync_cli_accepts_resync_and_full_alias() {
        let parse = |args: &[&str]| {
            let cli = Cli::try_parse_from(args).expect("parse google sync");
            if let Command::Google {
                action: GoogleCommand::Sync { resync, .. },
            } = cli.command
            {
                Some(resync)
            } else {
                None
            }
            .expect("expected GoogleCommand::Sync")
        };
        assert!(!parse(&["lumen", "google", "sync"]));
        assert!(parse(&["lumen", "google", "sync", "--resync"]));
        assert!(parse(&["lumen", "google", "sync", "--full"]));
    }

    #[test]
    fn pair_and_google_lifecycle_cli_subcommands_parse() {
        let list = Cli::try_parse_from(["lumen", "pair", "list"]).expect("pair list");
        assert!(matches!(
            list.command,
            Command::Pair {
                action: PairCommand::List
            }
        ));

        let revoke = Cli::try_parse_from(["lumen", "pair", "revoke", "42"]).expect("pair revoke");
        assert!(matches!(
            revoke.command,
            Command::Pair {
                action: PairCommand::Revoke { device_id: 42 }
            }
        ));

        let set_accts = Cli::try_parse_from([
            "lumen",
            "pair",
            "set-accounts",
            "7",
            "--account-id",
            "1",
            "--account-id",
            "2",
        ])
        .expect("pair set-accounts");
        assert!(matches!(
            set_accts.command,
            Command::Pair {
                action: PairCommand::SetAccounts {
                    device_id: 7,
                    ref account_ids,
                    clear: false,
                }
            } if account_ids == &[1, 2]
        ));

        let clear_accts =
            Cli::try_parse_from(["lumen", "pair", "set-accounts", "7", "--clear"]).expect("clear");
        assert!(matches!(
            clear_accts.command,
            Command::Pair {
                action: PairCommand::SetAccounts {
                    device_id: 7,
                    ref account_ids,
                    clear: true,
                }
            } if account_ids.is_empty()
        ));

        assert!(
            Cli::try_parse_from([
                "lumen",
                "pair",
                "set-accounts",
                "7",
                "--account-id",
                "1",
                "--clear",
            ])
            .is_err(),
            "--clear must conflict with --account-id"
        );

        let link_devs = Cli::try_parse_from([
            "lumen",
            "google",
            "link",
            "--oauth-token",
            "tok",
            "--link-devices",
        ])
        .expect("google link --link-devices");
        assert!(matches!(
            link_devs.command,
            Command::Google {
                action: GoogleCommand::Link {
                    link_devices: true,
                    ..
                }
            }
        ));

        let unlink =
            Cli::try_parse_from(["lumen", "google", "unlink", "9"]).expect("google unlink");
        assert!(matches!(
            unlink.command,
            Command::Google {
                action: GoogleCommand::Unlink { account_id: 9 }
            }
        ));
    }
}
