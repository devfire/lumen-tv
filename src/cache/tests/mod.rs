//! Shared fixtures and test-module declarations for cache tests.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use tokio::io::AsyncWrite;
use tokio::io::AsyncWriteExt as _;
use tokio::sync::Notify;

use crate::config::CacheConfig;
use crate::db::Db;
use crate::providers::{FetchMeta, ImageOrigin, ProviderKind};

use super::gc::{gc_impl, gc_with_snapshot, scan_cache_files};
use super::paths::{rel_path_for_object, representation_etag, resolve_entry_path};
use super::{
    CacheError, CacheLock, CacheStatus, Clock, OFFLINE_ORPHAN_GRACE, PassThroughCache,
    TMP_DIR_NAME, cache_key, gc_offline,
};
use crate::providers::{MediaRef, OriginError, SizeBucket};

mod concurrency;
mod fetch;
mod maintenance;

/// Per-test unique temporary directory that cleans up on drop.
struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let mut raw = [0u8; 8];
        getrandom::fill(&mut raw).expect("rng");
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir().join(format!("lumen-cache-test-{label}-{hex}"));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

struct ManualClock(AtomicI64);

impl ManualClock {
    fn new(start_ms: i64) -> Self {
        Self(AtomicI64::new(start_ms))
    }

    fn advance_secs(&self, secs: i64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

enum ScriptedResponse {
    Image {
        bytes: Vec<u8>,
        content_type: String,
    },
    PartialThenError {
        partial: Vec<u8>,
    },
    Error(OriginError),
    /// Wait on a gate before writing bytes (for coalescing / disconnect tests).
    Gated {
        started: Arc<Notify>,
        release: Arc<Notify>,
        finished: Arc<Notify>,
        bytes: Vec<u8>,
    },
    /// Deliberately panic inside `fetch_image` to test `JoinError` handling.
    Panic(&'static str),
}

struct ScriptedOrigin {
    calls: AtomicUsize,
    in_flight_now: AtomicUsize,
    max_concurrent: AtomicUsize,
    queue: Mutex<std::collections::VecDeque<ScriptedResponse>>,
}

impl ScriptedOrigin {
    fn new(responses: Vec<ScriptedResponse>) -> Self {
        Self {
            calls: AtomicUsize::new(0),
            in_flight_now: AtomicUsize::new(0),
            max_concurrent: AtomicUsize::new(0),
            queue: Mutex::new(responses.into()),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ImageOrigin for ScriptedOrigin {
    async fn fetch_image(
        &self,
        _item: &MediaRef,
        _size: SizeBucket,
        _max_bytes: u64,
        out: &mut (dyn AsyncWrite + Send + Unpin),
        _cancel: &tokio_util::sync::CancellationToken,
    ) -> Result<FetchMeta, OriginError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let cur = self.in_flight_now.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_concurrent.fetch_max(cur, Ordering::SeqCst);

        let next = self.queue.lock().expect("lock").pop_front();
        let res = match next {
            Some(ScriptedResponse::Image {
                bytes,
                content_type,
            }) => {
                out.write_all(&bytes)
                    .await
                    .map_err(|e| OriginError::Upstream(e.to_string()))?;
                Ok(FetchMeta {
                    content_type,
                    bytes: u64::try_from(bytes.len()).expect("len"),
                })
            }
            Some(ScriptedResponse::PartialThenError { partial }) => {
                drop(out.write_all(&partial).await);
                Err(OriginError::Upstream("connection reset mid-stream".into()))
            }
            Some(ScriptedResponse::Error(err)) => Err(err),
            Some(ScriptedResponse::Gated {
                started,
                release,
                finished,
                bytes,
            }) => {
                started.notify_one();
                release.notified().await;
                out.write_all(&bytes)
                    .await
                    .map_err(|e| OriginError::Upstream(e.to_string()))?;
                finished.notify_one();
                Ok(FetchMeta {
                    content_type: "image/jpeg".to_string(),
                    bytes: u64::try_from(bytes.len()).expect("len"),
                })
            }
            #[allow(clippy::panic)]
            Some(ScriptedResponse::Panic(msg)) => {
                self.in_flight_now.fetch_sub(1, Ordering::SeqCst);
                panic!("{msg}");
            }
            None => Err(OriginError::Upstream("unexpected origin call".into())),
        };

        self.in_flight_now.fetch_sub(1, Ordering::SeqCst);
        res
    }
}

async fn test_db() -> (Db, i64) {
    let db = Db::open_in_memory().await.expect("db");
    db.migrate().await.expect("migrate");
    let acct = sqlx::query(
        "INSERT INTO accounts (provider, email, created_at) VALUES ('google', 'a@b.c', 0)",
    )
    .execute(db.pool())
    .await
    .expect("acct")
    .last_insert_rowid();
    (db, acct)
}

fn media(account_id: i64, key: &str) -> MediaRef {
    MediaRef {
        media_id: 1,
        account_id,
        provider: ProviderKind::Google,
        provider_key: key.to_string(),
        content_version: 1,
        width: Some(1920),
        height: Some(1080),
    }
}

fn test_config() -> CacheConfig {
    CacheConfig {
        ttl_secs: 60,
        grace_secs: 300,
        neg_ttl_secs: 30,
        max_bytes: 1024,
        max_object_bytes: 512,
    }
}
