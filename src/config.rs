//! Configuration: TOML file + environment overlay.
//!
//! Secrets never come from the TOML file. `LUMEN_SECRET_KEY` and
//! `LUMEN_ADMIN_PASSWORD` are read from the environment only and are held in
//! redacted wrappers; they are never serialised back to disk.

use std::env;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::crypto::SecretText;
use crate::error::AppError;

pub const DEFAULT_BIND: &str = "127.0.0.1:8080";
pub const DEFAULT_SHUTDOWN_DRAIN_SECS: u64 = 15;
pub const GIB: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub bind: SocketAddr,
    /// Overall deadline in seconds to drain in-flight HTTP requests and
    /// background cache tasks after receiving a shutdown signal.
    pub shutdown_drain_secs: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            // Literal is a compile-time-known valid socket address.
            bind: SocketAddr::from(([127, 0, 0, 1], 8080)),
            shutdown_drain_secs: DEFAULT_SHUTDOWN_DRAIN_SECS,
        }
    }
}

impl ServerConfig {
    pub fn shutdown_drain_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.shutdown_drain_secs)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    /// Fresh lifetime of a cached image.
    pub ttl_secs: u64,
    /// Extra window where a stale entry may be served if the origin fails.
    pub grace_secs: u64,
    /// How long an origin 404 is negatively cached.
    pub neg_ttl_secs: u64,
    /// Total cache budget across all entries.
    pub max_bytes: u64,
    /// Hard per-object download cap.
    pub max_object_bytes: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            ttl_secs: 7 * 24 * 3600,
            grace_secs: 30 * 24 * 3600,
            neg_ttl_secs: 600,
            max_bytes: 2 * GIB,
            max_object_bytes: 64 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SyncConfig {
    pub interval_secs: u64,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            interval_secs: 1800,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub data_dir: PathBuf,
    pub server: ServerConfig,
    pub cache: CacheConfig,
    pub sync: SyncConfig,

    /// Runtime-only secrets (env). Skipped by serde so they can't be written
    /// to the config file by accident.
    #[serde(skip)]
    pub secret_key: Option<SecretText>,
    #[serde(skip)]
    pub admin_password: Option<SecretText>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            data_dir: PathBuf::from("data"),
            server: ServerConfig::default(),
            cache: CacheConfig::default(),
            sync: SyncConfig::default(),
            secret_key: None,
            admin_password: None,
        }
    }
}

impl Config {
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("lumen.db")
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.data_dir.join("cache")
    }

    pub fn secret_key_path(&self) -> PathBuf {
        self.data_dir.join("secret.key")
    }

    /// Load configuration: defaults <- TOML file (if present) <- env overlay.
    pub fn load(config_path: &Path) -> Result<Self, AppError> {
        let mut cfg = Self::default();
        if config_path.exists() {
            let raw = std::fs::read_to_string(config_path)?;
            cfg = toml::from_str(&raw)
                .map_err(|e| AppError::config(format!("{}: {e}", config_path.display())))?;
        }
        cfg.apply_env()?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn apply_env(&mut self) -> Result<(), AppError> {
        if let Ok(v) = env::var("LUMEN_DATA_DIR")
            && !v.trim().is_empty()
        {
            self.data_dir = PathBuf::from(v);
        }
        if let Ok(v) = env::var("LUMEN_BIND")
            && !v.trim().is_empty()
        {
            self.server.bind = v
                .parse()
                .map_err(|e| AppError::config(format!("LUMEN_BIND: {e}")))?;
        }
        if let Ok(v) = env::var("LUMEN_SECRET_KEY")
            && !v.trim().is_empty()
        {
            self.secret_key = Some(SecretText::new(v));
        }
        if let Ok(v) = env::var("LUMEN_ADMIN_PASSWORD")
            && !v.trim().is_empty()
        {
            self.admin_password = Some(SecretText::new(v));
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), AppError> {
        if self.server.bind.port() == 0 {
            return Err(AppError::config("server.bind port must not be 0"));
        }
        if self.server.shutdown_drain_secs == 0 {
            return Err(AppError::config("server.shutdown_drain_secs must be > 0"));
        }
        if self.cache.ttl_secs == 0 {
            return Err(AppError::config("cache.ttl_secs must be > 0"));
        }
        if self.cache.max_bytes == 0 {
            return Err(AppError::config("cache.max_bytes must be > 0"));
        }
        if self.cache.max_object_bytes == 0 || self.cache.max_object_bytes > self.cache.max_bytes {
            return Err(AppError::config(
                "cache.max_object_bytes must be > 0 and <= cache.max_bytes",
            ));
        }
        if self.sync.interval_secs < 60 {
            return Err(AppError::config("sync.interval_secs must be >= 60"));
        }
        Ok(())
    }

    /// Serialise the non-secret configuration for `lumen init`.
    pub fn to_toml(&self) -> Result<String, AppError> {
        toml::to_string_pretty(self).map_err(|e| AppError::config(format!("serialise config: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().expect("defaults valid");
    }

    #[test]
    fn unknown_toml_keys_are_rejected() {
        let err = toml::from_str::<Config>("nope = 1").expect_err("unknown key rejected");
        assert!(err.to_string().contains("nope"), "error names key: {err}");
    }

    #[test]
    fn zero_ttl_is_rejected() {
        let mut cfg = Config::default();
        cfg.cache.ttl_secs = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn zero_shutdown_drain_is_rejected() {
        let mut cfg = Config::default();
        cfg.server.shutdown_drain_secs = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn object_cap_above_total_cap_is_rejected() {
        let mut cfg = Config::default();
        cfg.cache.max_object_bytes = cfg.cache.max_bytes + 1;
        assert!(cfg.validate().is_err());
    }
}
