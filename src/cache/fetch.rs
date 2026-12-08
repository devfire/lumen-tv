//! Origin download, validation, and atomic commit of cache objects.

use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use sha2::{Digest, Sha256};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::db::cache::CacheEntry;
use crate::providers::{MediaRef, OriginError, SizeBucket, validate_image_content_type};

use super::TMP_DIR_NAME;
use super::gc::remove_file_if_exists;
use super::inner::InFlightResult;
use super::inner::Inner;
use super::paths::{rel_path_for_key, representation_etag, resolve_entry_path};
use super::types::{CommittedObject, SharedFetchError};

pub(super) async fn download_and_commit(
    inner: &Inner,
    item: &MediaRef,
    bucket: SizeBucket,
    key: &str,
) -> InFlightResult {
    let rel_path = rel_path_for_key(key).map_err(|e| SharedFetchError::Internal(e.to_string()))?;
    let final_path = resolve_entry_path(&inner.cache_dir, &rel_path)
        .map_err(|e| SharedFetchError::Internal(e.to_string()))?;

    let tmp_dir = inner.cache_dir.join(TMP_DIR_NAME);
    tokio::fs::create_dir_all(&tmp_dir)
        .await
        .map_err(|e| SharedFetchError::Internal(format!("create cache tmp dir: {e}")))?;

    let tmp_path = tmp_dir.join(unique_tmp_name(key)?);
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

    let (bytes_written, content_type, etag) =
        match stream_and_commit_tmp(inner, item, bucket, key, &tmp_path, &final_path).await {
            Ok(committed) => {
                // File is now at `final_path`; disarm the temp cleanup guard.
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

    let now = inner.clock.now_ms();
    let entry = CacheEntry {
        key: key.to_string(),
        account_id: Some(item.account_id),
        path: Some(rel_path),
        bytes: i64::try_from(bytes_written).unwrap_or(i64::MAX),
        content_type: Some(content_type.clone()),
        etag: Some(etag.clone()),
        fetched_at: now,
        last_access: now,
    };
    if let Err(db_err) = inner.db.upsert_cache_entry(&entry).await {
        // If DB write fails, leave cleanup best-effort (or janitor reaps orphan).
        remove_file_if_exists(&final_path).await;
        return Err(SharedFetchError::Internal(format!(
            "record cache entry in db: {db_err}"
        )));
    }

    Ok(CommittedObject {
        path: final_path,
        content_type,
        bytes: bytes_written,
        etag,
    })
}

/// Streams origin bytes into `tmp_path`, validates size and content-type,
/// flushes, and atomically renames `tmp_path` onto `final_path`.
///
/// The caller owns async removal of `tmp_path` whenever this returns `Err`.
async fn stream_and_commit_tmp(
    inner: &Inner,
    item: &MediaRef,
    bucket: SizeBucket,
    key: &str,
    tmp_path: &Path,
    final_path: &Path,
) -> Result<(u64, String, String), SharedFetchError> {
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
        .fetch_image(item, bucket, max_bytes, &mut writer)
        .await;

    let meta = match fetch_res {
        Ok(meta) => meta,
        Err(OriginError::NotFound) => {
            drop(writer);
            // Record negative cache entry and remove any stale copy on disk.
            if inner.config.neg_ttl_secs > 0 {
                let now = inner.clock.now_ms();
                if let Err(db_err) = inner
                    .db
                    .upsert_negative_cache_entry(key, item.account_id, now)
                    .await
                {
                    tracing::warn!(key = %key, error = %db_err, "failed recording negative cache entry");
                }
            }
            remove_file_if_exists(final_path).await;
            return Err(SharedFetchError::NotFound);
        }
        Err(OriginError::NeedsRelink) => {
            return Err(SharedFetchError::NeedsRelink);
        }
        Err(OriginError::TooLarge { max_bytes }) => {
            return Err(SharedFetchError::OriginTransient(format!(
                "origin image exceeded max size ({max_bytes} bytes)"
            )));
        }
        Err(OriginError::InvalidContentType(ct)) => {
            return Err(SharedFetchError::OriginTransient(format!(
                "origin returned disallowed content-type: {ct}"
            )));
        }
        Err(OriginError::Upstream(msg)) => {
            if writer.exceeded {
                return Err(SharedFetchError::OriginTransient(format!(
                    "origin image exceeded max size ({max_bytes} bytes)"
                )));
            }
            return Err(SharedFetchError::OriginTransient(msg));
        }
    };

    // Defense-in-depth validation on the cache side regardless of origin impl.
    if writer.exceeded || writer.written > max_bytes {
        return Err(SharedFetchError::OriginTransient(format!(
            "origin image exceeded max size ({max_bytes} bytes)"
        )));
    }
    if writer.written == 0 {
        return Err(SharedFetchError::OriginTransient(
            "origin returned empty image body".to_string(),
        ));
    }
    let content_type = validate_image_content_type(Some(&meta.content_type))
        .map_err(|err| SharedFetchError::OriginTransient(err.to_string()))?;

    writer
        .flush()
        .await
        .map_err(|e| SharedFetchError::Internal(format!("flush temp file: {e}")))?;
    let (bytes_written, content_sha256) = writer.finish();
    let etag = representation_etag(&content_type, &content_sha256);

    if let Some(parent) = final_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| SharedFetchError::Internal(format!("create cache shard dir: {e}")))?;
    }

    tokio::fs::rename(tmp_path, final_path)
        .await
        .map_err(|e| SharedFetchError::Internal(format!("commit cache file rename: {e}")))?;

    Ok((bytes_written, content_type, etag))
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

    /// Consume the writer (closing `inner`) and return `(bytes_written, sha256_hex)`.
    fn finish(self) -> (u64, String) {
        let digest = self.hasher.finalize();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        (self.written, hex)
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
