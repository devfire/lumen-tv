//! Cache-key derivation, on-disk path layout, and time helpers.

use std::path::{Component, Path, PathBuf};

use crate::crypto::{is_sha256_hex, sha256_hex};
use crate::providers::{MediaRef, SizeBucket};

use super::types::CacheError;

pub(super) fn representation_etag(content_type: &str, content_sha256: &str) -> String {
    let raw = format!("{content_type}|{content_sha256}");
    sha256_hex(raw.as_bytes())
}

/// Deterministic cache key: `sha256(account_id|provider|item_key|content_version|bucket)`.
pub fn cache_key(item: &MediaRef, bucket: SizeBucket) -> String {
    let raw = format!(
        "{}|{}|{}|{}|{}",
        item.account_id,
        item.provider.as_str(),
        item.provider_key,
        item.content_version,
        bucket.as_str()
    );
    sha256_hex(raw.as_bytes())
}

/// Relative content-addressed storage path `<ab>/<cd>/<key>-<etag>.jpg` for a
/// validated 64-hex cache key and representation ETag.
///
/// Including `etag` (which hashes both `content_type` and raw image bytes)
/// makes committed files immutable: a concurrent TTL refresh with different
/// bytes or Content-Type writes to a distinct path and can never overwrite the
/// file an active reader is about to open with headers from the previous row.
pub(super) fn rel_path_for_object(key: &str, etag: &str) -> Result<String, CacheError> {
    if !is_sha256_hex(key) {
        return Err(CacheError::Internal(
            "cache key is not a 64-char lowercase hex sha256".to_string(),
        ));
    }
    if !is_sha256_hex(etag) {
        return Err(CacheError::Internal(
            "cache etag is not a 64-char lowercase hex sha256".to_string(),
        ));
    }
    let (Some(p1), Some(p2)) = (key.get(0..2), key.get(2..4)) else {
        return Err(CacheError::Internal("cache key too short".to_string()));
    };
    Ok(format!("{p1}/{p2}/{key}-{etag}.jpg"))
}

/// Join a relative path stored in SQLite onto `cache_dir`, rejecting any
/// path-traversal or absolute components (defense in depth against DB tampering).
pub(super) fn resolve_entry_path(cache_dir: &Path, rel: &str) -> Result<PathBuf, CacheError> {
    if rel.is_empty() {
        return Err(CacheError::Internal("empty cache entry path".to_string()));
    }
    let rel_path = Path::new(rel);
    let mut has_component = false;
    for comp in rel_path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(CacheError::Internal(format!(
                "invalid cache entry path component in {rel:?}"
            )));
        }
        has_component = true;
    }
    if !has_component {
        return Err(CacheError::Internal("empty cache entry path".to_string()));
    }
    Ok(cache_dir.join(rel_path))
}

pub(super) fn secs_to_ms(secs: u64) -> i64 {
    i64::try_from(secs.saturating_mul(1000)).unwrap_or(i64::MAX)
}

pub(super) fn ms_to_age_secs(age_ms: i64) -> u64 {
    u64::try_from(age_ms.max(0)).unwrap_or(0) / 1000
}
