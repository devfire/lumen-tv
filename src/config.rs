//! Configuration: TOML file + environment overlay.
//!
//! Secrets never come from the TOML file. `LUMEN_SECRET_KEY` and
//! `LUMEN_ADMIN_PASSWORD` are read from the environment only and are held in
//! redacted wrappers; they are never serialised back to disk.

use std::env;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::crypto::SecretText;

/// The configuration file or environment cannot be used.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("configuration error: {0}")]
    Invalid(String),

    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

pub const DEFAULT_BIND: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
/// Default `sync.interval_secs`: the periodic resync interval.
pub const DEFAULT_SYNC_INTERVAL_SECS: u64 = 1800;
/// Floor for `sync.interval_secs` and per-account resync intervals.
pub const MIN_SYNC_INTERVAL_SECS: u64 = 60;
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
            bind: DEFAULT_BIND,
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
            interval_secs: DEFAULT_SYNC_INTERVAL_SECS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    data_dir: PathBuf,
    server: ServerConfig,
    cache: CacheConfig,
    sync: SyncConfig,

    /// Runtime-only secrets (env). Skipped by serde so they can't be written
    /// to the config file by accident.
    #[serde(skip)]
    secret_key: Option<SecretText>,
    #[serde(skip)]
    admin_password: Option<SecretText>,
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
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn server(&self) -> &ServerConfig {
        &self.server
    }

    pub fn cache(&self) -> &CacheConfig {
        &self.cache
    }

    pub fn sync(&self) -> &SyncConfig {
        &self.sync
    }

    pub fn secret_key(&self) -> Option<&SecretText> {
        self.secret_key.as_ref()
    }

    pub fn admin_password(&self) -> Option<&SecretText> {
        self.admin_password.as_ref()
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("lumen.db")
    }

    pub fn cache_dir(&self) -> PathBuf {
        self.data_dir.join("cache")
    }

    pub fn secret_key_path(&self) -> PathBuf {
        self.data_dir.join("secret.key")
    }

    /// Load configuration from the TOML file alone without applying environment
    /// overrides. Returns `Ok(None)` only when the file does not exist
    /// (`ErrorKind::NotFound`); permission and other I/O errors are returned.
    pub fn load_file(config_path: &Path) -> Result<Option<Self>, ConfigError> {
        match std::fs::read_to_string(config_path) {
            Ok(raw) => {
                let cfg: Self = toml::from_str(&raw)
                    .map_err(|e| ConfigError::Invalid(format!("{}: {e}", config_path.display())))?;
                cfg.validate()?;
                Ok(Some(cfg))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(ConfigError::Io(err)),
        }
    }

    /// Apply environment variable overrides and validate the configuration.
    pub fn apply_env_and_validate(mut self) -> Result<Self, ConfigError> {
        self.apply_env()?;
        self.validate()?;
        Ok(self)
    }

    /// Load configuration: defaults <- TOML file (if present) <- env overlay.
    pub fn load(config_path: &Path) -> Result<Self, ConfigError> {
        Self::load_file(config_path)?
            .unwrap_or_default()
            .apply_env_and_validate()
    }

    fn apply_env(&mut self) -> Result<(), ConfigError> {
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
                .map_err(|e| ConfigError::Invalid(format!("LUMEN_BIND: {e}")))?;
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

    fn validate(&self) -> Result<(), ConfigError> {
        if self.server.bind.port() == 0 {
            return Err(ConfigError::Invalid(
                "server.bind port must not be 0".to_string(),
            ));
        }
        if self.server.shutdown_drain_secs == 0 {
            return Err(ConfigError::Invalid(
                "server.shutdown_drain_secs must be > 0".to_string(),
            ));
        }
        if self.cache.ttl_secs == 0 {
            return Err(ConfigError::Invalid(
                "cache.ttl_secs must be > 0".to_string(),
            ));
        }
        if self.cache.max_bytes == 0 {
            return Err(ConfigError::Invalid(
                "cache.max_bytes must be > 0".to_string(),
            ));
        }
        if self.cache.max_object_bytes == 0 || self.cache.max_object_bytes > self.cache.max_bytes {
            return Err(ConfigError::Invalid(
                "cache.max_object_bytes must be > 0 and <= cache.max_bytes".to_string(),
            ));
        }
        if self.sync.interval_secs < MIN_SYNC_INTERVAL_SECS {
            return Err(ConfigError::Invalid(format!(
                "sync.interval_secs must be >= {MIN_SYNC_INTERVAL_SECS}"
            )));
        }
        Ok(())
    }

    /// Serialise the non-secret configuration for `lumen init`.
    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self)
            .map_err(|e| ConfigError::Invalid(format!("serialise config: {e}")))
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

    use crate::test_support::TestDir;

    #[test]
    fn load_file_returns_none_for_missing_file_and_errors_on_non_notfound_io() {
        let dir = TestDir::new("io-errors");
        let missing = dir.path().join("does-not-exist.toml");
        assert!(
            Config::load_file(&missing)
                .expect("missing is Ok(None)")
                .is_none()
        );

        // A directory path triggers a non-NotFound I/O error instead of silently
        // falling back to defaults.
        let err = Config::load_file(dir.path()).expect_err("directory must fail");
        assert!(
            matches!(err, ConfigError::Io(_)),
            "expected ConfigError::Io, got {err:?}"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unreadable = dir.path().join("unreadable.toml");
            std::fs::write(&unreadable, "data_dir = \"custom\"\n").expect("write");
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000))
                .expect("chmod 000");

            // Skip only if running as root (where chmod 000 is still readable).
            let probe = std::fs::File::open(&unreadable);
            if probe.is_err() {
                let err = Config::load_file(&unreadable)
                    .expect_err("unreadable config must not silently fall back to defaults");
                assert!(
                    matches!(
                        err,
                        ConfigError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied
                    ),
                    "expected PermissionDenied Io error, got {err:?}"
                );
            }

            // Restore permissions so TestDir::drop can clean up cleanly.
            std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o600))
                .expect("restore permissions");
        }
    }
}
