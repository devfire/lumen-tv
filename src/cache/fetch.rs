//! Origin download, validation, and atomic commit of cache objects.

use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::db::cache::{CacheEntry, NegativeKind};
use crate::providers::{MediaRef, OriginError, SizeBucket, validate_image_content_type};

use super::TMP_DIR_NAME;
use super::gc::remove_file_if_exists;
use super::inner::InFlightResult;
use super::inner::Inner;
use super::paths::{rel_path_for_object, representation_etag, resolve_entry_path};
use super::types::{CommittedObject, SharedFetchError};

pub(super) async fn download_and_commit(
    inner: &Arc<Inner>,
    item: &MediaRef,
    bucket: SizeBucket,
    key: &str,
) -> InFlightResult {
    let tmp_dir = inner.cache_dir.join(TMP_DIR_NAME);
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| SharedFetchError::Internal(format!("create cache tmp dir: {e}")))?;

    let tmp_path = tmp_dir.join(unique_tmp_name(key)?);
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

    let committed = match stream_and_commit_tmp(inner, item, bucket, key, &tmp_path).await {
        Ok(committed) => {
            // File is now at `committed.final_path`; disarm the temp cleanup guard.
            tmp_guard.disarm();
            committed
        }
        Err(err) => {
            // Clean up the uncommitted temp file asynchronously on all error
            // paths so `TempFileGuard::drop` only fires on panics/aborts.
            remove_file_if_exists(&tmp_path).await;
            tmp_guard.disarm();
            return Err(err);
        }
    };

    // Ensure approximate total byte tracking is seeded from SQLite BEFORE we
    // commit this entry so concurrent commits never double-count or miss bytes.
    inner.ensure_approx_bytes_seeded().await;

    // Remember any previous committed path and byte size for this key before
    // replacing the DB row so we can clean up the superseded content-addressed
    // file after commit and adjust approximate byte accounting accurately.
    let previous_entry = inner.db.get_cache_entry(key).await.ok().flatten();
    let previous_bytes = previous_entry
        .as_ref()
        .filter(|e| e.path.is_some())
        .and_then(|e| u64::try_from(e.bytes).ok())
        .unwrap_or(0);
    let previous_rel_path = previous_entry.and_then(|e| e.path);

    let now = inner.clock.now_ms();
    let entry = CacheEntry {
        key: key.to_string(),
        account_id: Some(item.account_id),
        provider: Some(item.provider.as_str().to_string()),
        provider_key: Some(item.provider_key.clone()),
        path: Some(committed.rel_path.clone()),
        bytes: i64::try_from(committed.bytes_written).unwrap_or(i64::MAX),
        content_type: Some(committed.content_type.clone()),
        etag: Some(committed.etag.clone()),
        negative_kind: None,
        fetched_at: now,
        last_access: now,
    };
    if let Err(db_err) = inner.db.upsert_cache_entry(&entry).await {
        // Only remove the new file if no existing DB row points to the same
        // content-addressed path (identical bytes + content-type).
        if previous_rel_path.as_deref() != Some(committed.rel_path.as_str()) {
            remove_file_if_exists(&committed.final_path).await;
        }
        return Err(SharedFetchError::Internal(format!(
            "record cache entry in db: {db_err}"
        )));
    }

    // Update approximate total cached bytes and schedule a single-flight
    // background GC if this commit pushed the cache over `config.max_bytes`.
    let approx_total = inner.adjust_approx_bytes(committed.bytes_written, previous_bytes);
    if approx_total > inner.config.max_bytes {
        inner.maybe_trigger_budget_gc();
    }

    // Best-effort cleanup of a superseded content-addressed file. Any reader
    // that already opened the old fd continues reading it undisturbed; any
    // reader that opens after unlink gets ENOENT and retries cleanly on the
    // new entry.
    if let Some(old_rel) = previous_rel_path
        && old_rel != committed.rel_path
        && let Ok(old_path) = resolve_entry_path(&inner.cache_dir, &old_rel)
    {
        remove_file_if_exists(&old_path).await;
    }

    Ok(CommittedObject {
        path: committed.final_path,
        content_type: committed.content_type,
        bytes: committed.bytes_written,
        etag: committed.etag,
    })
}

struct StagedCommit {
    rel_path: String,
    final_path: PathBuf,
    bytes_written: u64,
    content_type: String,
    etag: String,
}

/// Streams origin bytes into `tmp_path`, validates size and content-type,
/// flushes and fsyncs the temp file, atomically renames it onto its
/// content-addressed path, and fsyncs the shard directory.
///
/// The caller owns async removal of `tmp_path` whenever this returns `Err`.
async fn stream_and_commit_tmp(
    inner: &Inner,
    item: &MediaRef,
    bucket: SizeBucket,
    key: &str,
    tmp_path: &Path,
) -> Result<StagedCommit, SharedFetchError> {
    let file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)
        .await
        .map_err(|e| SharedFetchError::Internal(format!("create temp cache file: {e}")))?;

    let max_bytes = inner.config.max_object_bytes;
    let mut writer = CappedWriter::new(file, max_bytes);

    let fetch_res = inner
        .origin
        .fetch_image(item, bucket, max_bytes, &mut writer, &inner.shutdown_token)
        .await;

    let meta = match fetch_res {
        Ok(meta) => meta,
        Err(OriginError::NotFound) => {
            drop(writer);
            record_negative_and_remove_stale(inner, key, item, NegativeKind::NotFound).await;
            return Err(SharedFetchError::NotFound);
        }
        Err(OriginError::NeedsRelink) => {
            return Err(SharedFetchError::NeedsRelink);
        }
        Err(OriginError::TooLarge { max_bytes }) => {
            drop(writer);
            record_negative_and_remove_stale(inner, key, item, NegativeKind::TooLarge).await;
            return Err(SharedFetchError::OriginRejected(format!(
                "origin image exceeded max size ({max_bytes} bytes)"
            )));
        }
        Err(OriginError::InvalidContentType(ct)) => {
            drop(writer);
            record_negative_and_remove_stale(inner, key, item, NegativeKind::InvalidContentType)
                .await;
            return Err(SharedFetchError::OriginRejected(format!(
                "origin returned disallowed content-type: {ct}"
            )));
        }
        Err(OriginError::Cancelled) => {
            return Err(SharedFetchError::OriginTransient(
                "origin fetch cancelled during shutdown".to_string(),
            ));
        }
        Err(OriginError::Upstream(msg)) => {
            if writer.exceeded {
                drop(writer);
                record_negative_and_remove_stale(inner, key, item, NegativeKind::TooLarge).await;
                return Err(SharedFetchError::OriginRejected(format!(
                    "origin image exceeded max size ({max_bytes} bytes)"
                )));
            }
            return Err(SharedFetchError::OriginTransient(msg));
        }
    };

    // Defense-in-depth validation on the cache side regardless of origin impl.
    if writer.exceeded || writer.written > max_bytes {
        drop(writer);
        record_negative_and_remove_stale(inner, key, item, NegativeKind::TooLarge).await;
        return Err(SharedFetchError::OriginRejected(format!(
            "origin image exceeded max size ({max_bytes} bytes)"
        )));
    }
    if writer.written == 0 {
        return Err(SharedFetchError::OriginTransient(
            "origin returned empty image body".to_string(),
        ));
    }
    let content_type = match validate_image_content_type(Some(&meta.content_type)) {
        Ok(ct) => ct,
        Err(err) => {
            drop(writer);
            record_negative_and_remove_stale(inner, key, item, NegativeKind::InvalidContentType)
                .await;
            return Err(SharedFetchError::OriginRejected(err.to_string()));
        }
    };

    writer
        .flush()
        .await
        .map_err(|e| SharedFetchError::Internal(format!("flush temp file: {e}")))?;
    let (file, bytes_written, content_sha256) = writer.into_parts();
    file.sync_all()
        .await
        .map_err(|e| SharedFetchError::Internal(format!("fsync temp file: {e}")))?;
    drop(file);

    let etag = representation_etag(&content_type, &content_sha256);
    let rel_path =
        rel_path_for_object(key, &etag).map_err(|e| SharedFetchError::Internal(e.to_string()))?;
    let final_path = resolve_entry_path(&inner.cache_dir, &rel_path)
        .map_err(|e| SharedFetchError::Internal(e.to_string()))?;

    if let Some(parent) = final_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| SharedFetchError::Internal(format!("create cache shard dir: {e}")))?;
    }

    tokio::fs::rename(tmp_path, &final_path)
        .await
        .map_err(|e| SharedFetchError::Internal(format!("commit cache file rename: {e}")))?;

    if let Some(parent) = final_path.parent() {
        sync_dir_best_effort(parent).await;
    }

    Ok(StagedCommit {
        rel_path,
        final_path,
        bytes_written,
        content_type,
        etag,
    })
}

async fn record_negative_and_remove_stale(
    inner: &Inner,
    key: &str,
    item: &MediaRef,
    kind: NegativeKind,
) {
    let previous_entry = inner.db.get_cache_entry(key).await.ok().flatten();
    let previous_bytes = previous_entry
        .as_ref()
        .filter(|e| e.path.is_some())
        .and_then(|e| u64::try_from(e.bytes).ok())
        .unwrap_or(0);
    let previous_rel_path = previous_entry.and_then(|e| e.path);

    if inner.config.neg_ttl_secs > 0 {
        let now = inner.clock.now_ms();
        if let Err(db_err) = inner
            .db
            .upsert_negative_cache_entry(
                key,
                item.account_id,
                Some(item.provider.as_str()),
                Some(item.provider_key.as_str()),
                kind,
                now,
            )
            .await
        {
            tracing::warn!(
                key = %key,
                kind = kind.as_str(),
                error = %db_err,
                "failed recording negative cache entry"
            );
        }
    }

    if let Some(old_rel) = previous_rel_path
        && let Ok(old_path) = resolve_entry_path(&inner.cache_dir, &old_rel)
    {
        remove_file_if_exists(&old_path).await;
        inner.subtract_approx_bytes(previous_bytes);
    }
}

/// Persist the shard directory entry after `rename` on Unix filesystems.
/// Silently tolerates filesystems that reject directory fsync (e.g. FAT/exFAT).
async fn sync_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    {
        match tokio::fs::File::open(dir).await {
            Ok(dir_file) => {
                if let Err(err) = dir_file.sync_all().await
                    && !matches!(
                        err.kind(),
                        io::ErrorKind::InvalidInput
                            | io::ErrorKind::Unsupported
                            | io::ErrorKind::PermissionDenied
                    )
                {
                    tracing::warn!(
                        dir = %dir.display(),
                        error = %err,
                        "failed fsyncing cache shard directory after rename"
                    );
                }
            }
            Err(err) => {
                tracing::debug!(
                    dir = %dir.display(),
                    error = %err,
                    "could not open cache shard directory for fsync"
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

fn unique_tmp_name(key: &str) -> Result<String, SharedFetchError> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw)
        .map_err(|_| SharedFetchError::Internal("rng failure generating temp name".to_string()))?;
    let suffix: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("tmp-{key}-{suffix}.part"))
}

/// Hard-capped `AsyncWrite` wrapper so no origin implementation can ever write
/// more than `max_bytes` to disk, streaming a SHA-256 digest of written bytes
/// for content-based HTTP `ETag` generation.
struct CappedWriter<W> {
    inner: W,
    hasher: Sha256,
    written: u64,
    max_bytes: u64,
    exceeded: bool,
}

impl<W> CappedWriter<W> {
    fn new(inner: W, max_bytes: u64) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
            max_bytes,
            exceeded: false,
        }
    }

    /// Consume the writer and return `(inner, bytes_written, sha256_hex)` so
    /// the caller can `sync_all()` the file handle before closing and renaming.
    fn into_parts(self) -> (W, u64, String) {
        let digest = self.hasher.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        (self.inner, self.written, hex)
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for CappedWriter<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let len = u64::try_from(buf.len()).unwrap_or(u64::MAX);
        if self.written.saturating_add(len) > self.max_bytes {
            self.exceeded = true;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cache object size limit exceeded",
            )));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                let Some(written_slice) = buf.get(..n) else {
                    return Poll::Ready(Err(io::Error::other(
                        "underlying writer reported more bytes written than buffer length",
                    )));
                };
                self.hasher.update(written_slice);
                self.written = self
                    .written
                    .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Ensures an uncommitted temp file is removed even if a task panics or drops.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            // Avoid blocking a Tokio worker thread if dropped on panic/abort;
            // normal error paths disarm the guard after async removal.
            let remove_temp = |path: PathBuf| {
                if let Err(err) = std::fs::remove_file(&path)
                    && err.kind() != io::ErrorKind::NotFound
                {
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "failed removing uncommitted cache temp file"
                    );
                }
            };
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || remove_temp(path));
            } else {
                remove_temp(path);
            }
        }
    }
}
