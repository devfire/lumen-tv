//! Shared helpers for integration tests (rust-testing #1): pulled in with
//! `mod common;` so this file is not built as its own test target.

use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};

use lumen_tv::cache::Clock;

/// Per-test unique temporary directory that cleans up on drop
/// (backed by `tempfile`; never a fixed or PID-based path).
pub struct TestDir(tempfile::TempDir);

impl TestDir {
    pub fn new(_label: &str) -> Self {
        Self(tempfile::tempdir().expect("create temp dir"))
    }

    pub fn path(&self) -> &Path {
        self.0.path()
    }
}

/// Deterministic manually-advanced clock for tests.
#[allow(dead_code)]
pub struct ManualClock(AtomicI64);

#[allow(dead_code)]
impl ManualClock {
    pub fn new(start_ms: i64) -> Self {
        Self(AtomicI64::new(start_ms))
    }

    pub fn advance_secs(&self, secs: i64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}
