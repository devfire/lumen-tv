//! Types every provider produces or consumes, so that storage and sync do not
//! depend on any one provider.

use std::path::PathBuf;

use crate::cache::{PassThroughCache, purge_cache_files};
use crate::db::sync::PurgedCacheFile;
use crate::providers::MediaKind;

#[derive(Debug, Clone, PartialEq)]
pub struct MediaItem {
    pub media_key: String,
    pub dedup_key: String,
    pub kind: MediaKind,
    pub file_name: String,
    pub width: Option<u64>,
    pub height: Option<u64>,
    pub utc_timestamp: u64,
    pub tz_offset: i64,
    pub size_bytes: u64,
    pub content_version: u64,
    pub is_trashed: bool,
    pub is_archived: bool,
    pub is_favorite: bool,
    pub is_locked: bool,
    pub location_name: Option<String>,
    /// Collection (album) this item copy belongs to (`details.1.1`); every
    /// item copy points at exactly one collection.
    pub collection_key: Option<String>,
}

/// One collection (album) entry from page field `3`.
#[derive(Debug, Clone, PartialEq)]
pub struct CollectionItem {
    pub collection_key: String,
    pub title: Option<String>,
    pub item_count: u64,
    pub collection_type: u64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct LibraryPage {
    pub resume_token: String,
    pub sync_token: String,
    /// Server asks for another delta cycle (`1.7 == 2`).
    pub trigger_next: bool,
    pub items: Vec<MediaItem>,
    pub items_skipped: usize,
    pub collections: Vec<CollectionItem>,
    pub collections_skipped: usize,
    pub deletions: Vec<String>,
    pub collection_deletions: Vec<String>,
}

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
