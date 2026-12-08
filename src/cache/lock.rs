//! Advisory file-lock guard coordinating `lumen serve` and offline
//! `lumen cache gc` against the same cache directory.
//!
//! `lumen serve` (and live [`crate::cache::PassThroughCache`] instances) hold a
//! shared lock (`LOCK_SH`), while offline `gc_offline` acquires an exclusive
//! lock (`LOCK_EX`). Holding a shared lock prevents `lumen cache gc` from
//! reaping active `.tmp` downloads or recently renamed objects while the server
//! is running.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;

use crate::error::{AppError, AppResult};

pub(super) const CACHE_LOCK_FILE_NAME: &str = ".lumen-cache.lock";

/// Advisory lock held on `<cache_dir>/.lumen-cache.lock`. Dropping releases it.
#[must_use = "dropping the cache lock immediately releases mutual exclusion"]
#[derive(Debug)]
pub struct CacheLock {
    _file: Option<File>,
}

impl CacheLock {
    /// Acquire a non-blocking shared lock on `cache_dir` (used by `lumen serve`
    /// and live `PassThroughCache` instances).
    pub fn try_shared(cache_dir: &Path) -> AppResult<Self> {
        Self::acquire(cache_dir, LockMode::Shared)
    }

    /// Acquire a non-blocking exclusive lock on `cache_dir` (used by offline
    /// `lumen cache gc`). Fails with [`AppError::CacheLocked`] if a server or
    /// another offline GC holds the lock.
    pub fn try_exclusive(cache_dir: &Path) -> AppResult<Self> {
        Self::acquire(cache_dir, LockMode::Exclusive)
    }

    fn acquire(cache_dir: &Path, mode: LockMode) -> AppResult<Self> {
        std::fs::create_dir_all(cache_dir)?;
        let lock_path = cache_dir.join(CACHE_LOCK_FILE_NAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;

        let lock_res = match mode {
            LockMode::Shared => file.try_lock_shared(),
            LockMode::Exclusive => file.try_lock(),
        };
        match lock_res {
            Ok(()) => Ok(Self { _file: Some(file) }),
            Err(TryLockError::WouldBlock) => Err(AppError::CacheLocked),
            Err(TryLockError::Error(err)) if err.kind() == io::ErrorKind::Unsupported => {
                tracing::warn!(
                    path = %lock_path.display(),
                    error = %err,
                    "filesystem does not support advisory file locks; relying on mtime grace window"
                );
                Ok(Self { _file: None })
            }
            Err(TryLockError::Error(err)) => Err(AppError::Io(err)),
        }
    }
}

#[derive(Clone, Copy)]
enum LockMode {
    Shared,
    Exclusive,
}
