//! Library types shared by providers and storage, so that neither has to
//! depend on the other.

use std::str::FromStr;

use serde::{Deserialize, Serialize};

use thiserror::Error;

/// A provider or media kind name this build does not know.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown {what} {value:?}")]
pub struct UnknownVariant {
    what: &'static str,
    value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Google,
    Amazon,
}

impl ProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Google => "google",
            Self::Amazon => "amazon",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "google" => Some(Self::Google),
            "amazon" => Some(Self::Amazon),
            _ => None,
        }
    }
}

impl FromStr for ProviderKind {
    type Err = UnknownVariant;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| UnknownVariant {
            what: "provider",
            value: s.to_owned(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    Photo,
    Video,
    Other,
}

impl MediaKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Photo => "photo",
            Self::Video => "video",
            Self::Other => "other",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "photo" => Some(Self::Photo),
            "video" => Some(Self::Video),
            "other" => Some(Self::Other),
            _ => None,
        }
    }
}

impl FromStr for MediaKind {
    type Err = UnknownVariant;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| UnknownVariant {
            what: "media kind",
            value: s.to_owned(),
        })
    }
}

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
