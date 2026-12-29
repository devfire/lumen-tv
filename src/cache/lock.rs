//! Advisory file-lock guard coordinating `lumen serve` and offline
//! `lumen cache gc` against the same cache directory.
//!
//! Both `lumen serve` (via live [`crate::cache::PassThroughCache`] instances)
//! and offline `gc_offline` acquire an exclusive lock (`LOCK_EX`), preventing
//! two servers or an offline GC from racing on in-progress `.tmp` downloads or
//! recently renamed objects.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;

use super::types::MaintenanceError;

pub(super) const CACHE_LOCK_FILE_NAME: &str = ".lumen-cache.lock";

/// Advisory lock held on `<cache_dir>/.lumen-cache.lock`. Dropping releases it.
#[must_use = "dropping the cache lock immediately releases mutual exclusion"]
#[derive(Debug)]
pub struct CacheLock {
    _file: Option<File>,
}

impl CacheLock {
    /// Acquire a non-blocking exclusive lock on `cache_dir` (used by `lumen serve`,
    /// live `PassThroughCache` instances, and offline `lumen cache gc`). Fails with
    /// [`MaintenanceError::Locked`] if another server or offline GC holds the lock.
    pub fn try_exclusive(cache_dir: &Path) -> Result<Self, MaintenanceError> {
        std::fs::create_dir_all(cache_dir)?;
        let lock_path = cache_dir.join(CACHE_LOCK_FILE_NAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;

        match file.try_lock() {
            Ok(()) => Ok(Self { _file: Some(file) }),
            Err(TryLockError::WouldBlock) => Err(MaintenanceError::Locked),
            Err(TryLockError::Error(err)) if err.kind() == io::ErrorKind::Unsupported => {
                tracing::warn!(
                    path = %lock_path.display(),
                    error = %err,
                    "filesystem does not support advisory file locks; relying on mtime grace window"
                );
                Ok(Self { _file: None })
            }
            Err(TryLockError::Error(err)) => Err(MaintenanceError::Io(err)),
        }
    }
}
