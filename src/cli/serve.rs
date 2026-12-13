//! `lumen serve` command and OS shutdown signal handling.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use lumen_tv::cache::PassThroughCache;
use lumen_tv::config::Config;
use lumen_tv::crypto::MasterKey;
use lumen_tv::db::Db;
use lumen_tv::error::AppError;
use lumen_tv::http::web::{AdminAuth, GoogleAccountLinker};
use lumen_tv::http::{AppState, serve};
use lumen_tv::providers::MultiProviderImageOrigin;
use lumen_tv::providers::amazon::AmazonImageOrigin;
use lumen_tv::providers::amazon::api::AmazonApi;
use lumen_tv::providers::google::api::GoogleApi;
use lumen_tv::providers::google::auth::GoogleAuth;
use lumen_tv::providers::google::{GoogleAuthCache, GoogleImageOrigin, GoogleVideoOrigin};
use lumen_tv::sync_worker::{
    AmazonAccountSyncer, DEFAULT_CACHE_GC_INTERVAL, GoogleAccountSyncer,
    MultiProviderAccountSyncer, SyncWorker,
};

pub(super) async fn run(config_path: &Path) -> Result<(), AppError> {
    let cfg = Config::load(config_path)?;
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
        let amazon_api = AmazonApi::new()?;
        let auth_cache = Arc::new(GoogleAuthCache::new(
            db.clone(),
            Arc::clone(&key),
            auth.clone(),
        ));
        let google_origin = Arc::new(GoogleImageOrigin::with_auth_cache(
            db.clone(),
            Arc::clone(&auth_cache),
            api.clone(),
        ));
        let google_video_origin = Arc::new(GoogleVideoOrigin::with_auth_cache(
            db.clone(),
            Arc::clone(&auth_cache),
            api.clone(),
        ));
        let amazon_origin = Arc::new(AmazonImageOrigin::new(
            db.clone(),
            Arc::clone(&key),
            amazon_api.clone(),
        ));
        let origin = Arc::new(MultiProviderImageOrigin::new(google_origin, amazon_origin));
        let cache_dir = cfg.cache_dir();
        let cache = PassThroughCache::try_new(db.clone(), origin, cache_dir, cfg.cache().clone())?;
        let google_syncer = Arc::new(
            GoogleAccountSyncer::with_auth_cache(
                db.clone(),
                Arc::clone(&key),
                Arc::clone(&auth_cache),
                api,
            )
            .with_cache(cache.clone()),
        );
        let amazon_syncer = Arc::new(
            AmazonAccountSyncer::new(db.clone(), Arc::clone(&key), amazon_api.clone())
                .with_cache(cache.clone()),
        );
        let syncer = Arc::new(MultiProviderAccountSyncer::new(
            db.clone(),
            google_syncer,
            amazon_syncer,
        ));
        let sync_worker = SyncWorker::new(
            db.clone(),
            syncer,
            Duration::from_secs(cfg.sync().interval_secs),
        );
        sync_worker.start_periodic();
        sync_worker.start_cache_janitor(cache.clone(), DEFAULT_CACHE_GC_INTERVAL);

        let linker = Arc::new(
            GoogleAccountLinker::new(
                db.clone(),
                Arc::clone(&key),
                auth,
                Some(Arc::clone(&auth_cache)),
            )
            .with_amazon_api(amazon_api),
        );
        let mut state = AppState::new(db.clone(), cache)
            .with_sync_worker(sync_worker)
            .with_account_linker(linker)
            .with_auth_cache(auth_cache)
            .with_video_origin(google_video_origin);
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
