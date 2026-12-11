//! `lumen init` command.

use std::io::Write;
use std::path::Path;

use lumen_tv::config::Config;
use lumen_tv::crypto::MasterKey;
use lumen_tv::db::Db;
use lumen_tv::error::AppError;

pub(super) async fn run(config_path: &Path) -> Result<(), AppError> {
    // Load TOML alone first so unreadable/corrupt configs fail loudly and
    // transient env overrides (LUMEN_DATA_DIR / LUMEN_BIND) are not
    // persisted into a newly generated config.toml.
    let existing = Config::load_file(config_path)?;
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
            .open(config_path)
        {
            Ok(mut f) => {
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
