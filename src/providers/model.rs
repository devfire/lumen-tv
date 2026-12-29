//! Provider-layer results: sync reporting and where purged files live.

use std::path::PathBuf;

use crate::cache::{PassThroughCache, purge_cache_files};
use crate::db::sync::PurgedCacheFile;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub pages: usize,
    pub items: usize,
    pub items_skipped: usize,
    pub collections: usize,
    pub collections_skipped: usize,
    pub deletions: usize,
    pub collection_deletions: usize,
    pub swept_albums: usize,
    pub state: String,
}

/// Target for unlinking disk cache files purged during sync page commits.
#[derive(Clone)]
pub enum CachePurgeTarget {
    /// Live server cache: unlinks disk files and updates approximate byte accounting.
    Live(PassThroughCache),
    /// Offline CLI sync: unlinks disk files directly under `cache_dir`.
    Dir(PathBuf),
}

impl CachePurgeTarget {
    /// Best-effort unlink; returns the number of files removed.
    pub(super) async fn purge(&self, files: &[PurgedCacheFile]) -> usize {
        match self {
            Self::Live(cache) => cache.purge_files(files).await,
            Self::Dir(dir) => purge_cache_files(dir, files).await,
        }
    }
}
