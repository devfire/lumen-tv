//! Bounded in-memory ring buffer of images served to TV clients, plus a
//! zero-copy `AsyncRead` meter that measures bytes streamed and transfer
//! duration for each HTTP image response.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, ReadBuf};

use crate::cache::CacheStatus;
use crate::providers::SizeBucket;

/// Maximum number of recent image transfers retained in memory.
pub const DEFAULT_TRANSFER_LOG_CAPACITY: usize = 200;

/// Compute transfer speed in bytes/second from bytes transferred and elapsed
/// duration in microseconds. Returns `None` if `duration_us == 0`.
#[must_use]
pub fn bytes_per_sec(bytes: u64, duration_us: u64) -> Option<u64> {
    if duration_us == 0 {
        return None;
    }
    let bps = u128::from(bytes).saturating_mul(1_000_000) / u128::from(duration_us);
    Some(u64::try_from(bps).unwrap_or(u64::MAX))
}

/// Input data for recording a completed (or aborted) image transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewImageTransfer {
    pub timestamp_ms: i64,
    pub device_id: i64,
    pub device_name: String,
    pub media_id: i64,
    pub size_bucket: SizeBucket,
    pub cache_status: CacheStatus,
    pub file_bytes: u64,
    pub bytes_sent: u64,
    pub duration_us: u64,
    pub completed: bool,
}

/// A recorded image transfer served to a TV client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageTransferEntry {
    pub seq: u64,
    pub timestamp_ms: i64,
    pub device_id: i64,
    pub device_name: String,
    pub media_id: i64,
    pub size_bucket: SizeBucket,
    pub cache_status: CacheStatus,
    pub file_bytes: u64,
    pub bytes_sent: u64,
    pub duration_us: u64,
    pub speed_bps: Option<u64>,
    pub completed: bool,
}

/// Point-in-time snapshot of the image transfer log and its aggregate stats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferLogSnapshot {
    /// Matching entries in chronological order (oldest to newest).
    pub entries: Vec<ImageTransferEntry>,
    /// Sequence number of the most recent recorded transfer (`0` when none).
    pub latest_seq: u64,
    /// Total number of transfers recorded since server startup.
    pub total_served: u64,
    /// Number of entries currently in the rolling window.
    pub window_count: usize,
    /// Sum of `bytes_sent` across all entries in the rolling window.
    pub window_bytes: u64,
    /// Byte-weighted average transfer speed across the rolling window.
    pub avg_speed_bps: Option<u64>,
}

#[derive(Debug)]
struct TransferLogInner {
    capacity: usize,
    next_seq: u64,
    total_served: u64,
    entries: VecDeque<ImageTransferEntry>,
}

/// Thread-safe, bounded ring buffer of recent image transfers.
#[derive(Debug, Clone)]
pub struct ImageTransferLog {
    inner: Arc<Mutex<TransferLogInner>>,
}

impl Default for ImageTransferLog {
    fn default() -> Self {
        Self::new(DEFAULT_TRANSFER_LOG_CAPACITY)
    }
}

impl ImageTransferLog {
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Arc::new(Mutex::new(TransferLogInner {
                capacity: cap,
                next_seq: 1,
                total_served: 0,
                entries: VecDeque::with_capacity(cap),
            })),
        }
    }

    /// Record a transfer and return the stored entry with its assigned `seq`.
    pub fn record(&self, input: NewImageTransfer) -> ImageTransferEntry {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.total_served = guard.total_served.saturating_add(1);

        let speed_bps = bytes_per_sec(input.bytes_sent, input.duration_us);
        let entry = ImageTransferEntry {
            seq,
            timestamp_ms: input.timestamp_ms,
            device_id: input.device_id,
            device_name: input.device_name,
            media_id: input.media_id,
            size_bucket: input.size_bucket,
            cache_status: input.cache_status,
            file_bytes: input.file_bytes,
            bytes_sent: input.bytes_sent,
            duration_us: input.duration_us,
            speed_bps,
            completed: input.completed,
        };

        if guard.entries.len() >= guard.capacity {
            guard.entries.pop_front();
        }
        guard.entries.push_back(entry.clone());
        entry
    }

    /// Read a snapshot of the log. When `after_seq` is `Some(n)`, only entries
    /// with `entry.seq > n` are included in `entries`, while summary metrics
    /// always reflect the full rolling window.
    #[must_use]
    pub fn snapshot(&self, after_seq: Option<u64>) -> TransferLogSnapshot {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let latest_seq = guard.entries.back().map_or(0, |e| e.seq);
        let window_count = guard.entries.len();

        let mut window_bytes: u64 = 0;
        let mut window_duration_us: u64 = 0;
        for e in &guard.entries {
            window_bytes = window_bytes.saturating_add(e.bytes_sent);
            window_duration_us = window_duration_us.saturating_add(e.duration_us);
        }
        let avg_speed_bps = bytes_per_sec(window_bytes, window_duration_us);

        let entries = match after_seq {
            Some(since) => guard
                .entries
                .iter()
                .filter(|e| e.seq > since)
                .cloned()
                .collect(),
            None => guard.entries.iter().cloned().collect(),
        };

        TransferLogSnapshot {
            entries,
            latest_seq,
            total_served: guard.total_served,
            window_count,
            window_bytes,
            avg_speed_bps,
        }
    }
}

/// Measurement emitted once a [`MeteredReader`] reaches EOF, errors, or is
/// dropped after streaming bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferMetrics {
    pub bytes_sent: u64,
    pub elapsed: Duration,
    pub completed: bool,
}

/// Wraps an `AsyncRead + Unpin` stream (such as `tokio::fs::File`) and invokes
/// a callback once when streaming finishes (EOF, I/O error, or early drop).
///
/// If the reader is dropped before any bytes are read and without reaching EOF
/// (for example on an HTTP `HEAD` request where Axum discards the body), the
/// callback is not invoked.
pub struct MeteredReader<R, F>
where
    F: FnOnce(TransferMetrics),
{
    inner: R,
    expected_bytes: Option<u64>,
    started_at: Option<Instant>,
    bytes_sent: u64,
    completed: bool,
    on_finish: Option<F>,
}

impl<R, F> MeteredReader<R, F>
where
    F: FnOnce(TransferMetrics),
{
    #[cfg(test)]
    fn new(inner: R, on_finish: F) -> Self {
        Self {
            inner,
            expected_bytes: None,
            started_at: None,
            bytes_sent: 0,
            completed: false,
            on_finish: Some(on_finish),
        }
    }

    /// Create a [`MeteredReader`] with a known `expected_bytes` length (for
    /// example a response with an explicit `Content-Length` header).
    ///
    /// Hyper's HTTP/1.1 `Content-Length` body encoder stops polling the stream
    /// and drops the reader as soon as `expected_bytes` have been yielded,
    /// without issuing a trailing `poll_read` to observe EOF (`0` bytes). When
    /// `expected_bytes > 0` and at least that many bytes were read before drop,
    /// the transfer is still recorded as `completed: true`.
    pub fn with_expected_bytes(inner: R, expected_bytes: u64, on_finish: F) -> Self {
        Self {
            inner,
            expected_bytes: Some(expected_bytes),
            started_at: None,
            bytes_sent: 0,
            completed: false,
            on_finish: Some(on_finish),
        }
    }

    fn emit_if_pending(&mut self) {
        if !self.completed
            && self
                .expected_bytes
                .is_some_and(|expected| expected > 0 && self.bytes_sent >= expected)
        {
            self.completed = true;
        }
        if !self.completed && self.bytes_sent == 0 {
            self.on_finish = None;
            return;
        }
        if let Some(cb) = self.on_finish.take() {
            let elapsed = self
                .started_at
                .map_or(Duration::ZERO, |started| started.elapsed());
            cb(TransferMetrics {
                bytes_sent: self.bytes_sent,
                elapsed,
                completed: self.completed,
            });
        }
    }
}

impl<R, F> AsyncRead for MeteredReader<R, F>
where
    R: AsyncRead + Unpin,
    F: FnOnce(TransferMetrics) + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.started_at.is_none() {
            this.started_at = Some(Instant::now());
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                let read = buf.filled().len().saturating_sub(before);
                if read == 0 {
                    this.completed = true;
                    this.emit_if_pending();
                } else {
                    this.bytes_sent = this
                        .bytes_sent
                        .saturating_add(u64::try_from(read).unwrap_or(u64::MAX));
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                this.emit_if_pending();
                Poll::Ready(Err(err))
            }
        }
    }
}

impl<R, F> Drop for MeteredReader<R, F>
where
    F: FnOnce(TransferMetrics),
{
    fn drop(&mut self) {
        self.emit_if_pending();
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::Mutex;

    use tokio::io::AsyncReadExt;

    use super::*;

    fn sample_input(media_id: i64, bytes: u64, duration_us: u64) -> NewImageTransfer {
        NewImageTransfer {
            timestamp_ms: 1_700_000_000_000 + media_id * 1000,
            device_id: 1,
            device_name: "Living Room TV".to_string(),
            media_id,
            size_bucket: SizeBucket::P1080,
            cache_status: CacheStatus::Hit,
            file_bytes: bytes,
            bytes_sent: bytes,
            duration_us,
            completed: true,
        }
    }

    #[test]
    fn bytes_per_sec_handles_zero_and_large_values() {
        assert_eq!(bytes_per_sec(1000, 0), None);
        assert_eq!(bytes_per_sec(1_000_000, 1_000_000), Some(1_000_000));
        assert_eq!(bytes_per_sec(500_000, 250_000), Some(2_000_000));
        assert_eq!(bytes_per_sec(0, 1000), Some(0));
    }

    #[test]
    fn transfer_log_ring_buffer_evicts_oldest_and_filters_after_seq() {
        let log = ImageTransferLog::new(3);
        let e1 = log.record(sample_input(1, 100_000, 100_000));
        let e2 = log.record(sample_input(2, 200_000, 100_000));
        let e3 = log.record(sample_input(3, 300_000, 100_000));
        let e4 = log.record(sample_input(4, 400_000, 100_000));

        assert_eq!((e1.seq, e2.seq, e3.seq, e4.seq), (1, 2, 3, 4));

        let snap = log.snapshot(None);
        assert_eq!(snap.total_served, 4);
        assert_eq!(snap.latest_seq, 4);
        assert_eq!(snap.window_count, 3);
        assert_eq!(snap.window_bytes, 900_000);
        // 900_000 bytes / 300_000 us = 3_000_000 B/s
        assert_eq!(snap.avg_speed_bps, Some(3_000_000));
        let ids: Vec<i64> = snap.entries.iter().map(|e| e.media_id).collect();
        assert_eq!(ids, vec![2, 3, 4]);

        let delta = log.snapshot(Some(2));
        let delta_ids: Vec<i64> = delta.entries.iter().map(|e| e.media_id).collect();
        assert_eq!(delta_ids, vec![3, 4]);
        // Summary stays over the full window even on incremental polls.
        assert_eq!(delta.window_count, 3);
        assert_eq!(delta.avg_speed_bps, Some(3_000_000));

        let empty_delta = log.snapshot(Some(4));
        assert!(empty_delta.entries.is_empty());
        assert_eq!(empty_delta.latest_seq, 4);
    }

    #[tokio::test]
    async fn metered_reader_reports_complete_partial_and_skips_unpolled_drop() {
        // 1. Complete read reports exact bytes and completed=true.
        let recorded: Arc<Mutex<Vec<TransferMetrics>>> = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&recorded);
        let mut reader = MeteredReader::new(Cursor::new(vec![42u8; 4096]), move |m| {
            rec_clone.lock().unwrap().push(m);
        });
        let mut out = Vec::new();
        reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(out.len(), 4096);
        {
            let metrics = recorded.lock().unwrap();
            assert_eq!(metrics.len(), 1);
            assert_eq!(metrics[0].bytes_sent, 4096);
            assert!(metrics[0].completed);
        }

        // 2. Partial read + drop reports partial bytes and completed=false.
        let rec_clone = Arc::clone(&recorded);
        let mut partial = MeteredReader::new(Cursor::new(vec![7u8; 4096]), move |m| {
            rec_clone.lock().unwrap().push(m);
        });
        let mut buf = [0u8; 512];
        let n = partial.read(&mut buf).await.unwrap();
        assert_eq!(n, 512);
        drop(partial);
        {
            let metrics = recorded.lock().unwrap();
            assert_eq!(metrics.len(), 2);
            assert_eq!(metrics[1].bytes_sent, 512);
            assert!(!metrics[1].completed);
        }

        // 3. Unpolled drop (e.g. HTTP HEAD) does not emit a bogus entry.
        let rec_clone = Arc::clone(&recorded);
        let unpolled = MeteredReader::new(Cursor::new(vec![9u8; 1024]), move |m| {
            rec_clone.lock().unwrap().push(m);
        });
        drop(unpolled);
        assert_eq!(recorded.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn metered_reader_with_expected_bytes_marks_complete_without_eof_poll() {
        let recorded: Arc<Mutex<Vec<TransferMetrics>>> = Arc::new(Mutex::new(Vec::new()));

        // 1. Reading exact expected_bytes then dropping without a trailing
        //    EOF poll (Hyper's Content-Length behavior) reports completed=true.
        let rec_clone = Arc::clone(&recorded);
        let mut exact =
            MeteredReader::with_expected_bytes(Cursor::new(vec![1u8; 4096]), 4096, move |m| {
                rec_clone.lock().unwrap().push(m);
            });
        let mut buf = [0u8; 4096];
        exact.read_exact(&mut buf).await.unwrap();
        drop(exact);
        {
            let metrics = recorded.lock().unwrap();
            assert_eq!(metrics.len(), 1);
            assert_eq!(metrics[0].bytes_sent, 4096);
            assert!(metrics[0].completed);
        }

        // 2. Partial read + drop before expected_bytes still reports completed=false.
        let rec_clone = Arc::clone(&recorded);
        let mut partial =
            MeteredReader::with_expected_bytes(Cursor::new(vec![2u8; 4096]), 4096, move |m| {
                rec_clone.lock().unwrap().push(m);
            });
        let mut small = [0u8; 512];
        partial.read_exact(&mut small).await.unwrap();
        drop(partial);
        {
            let metrics = recorded.lock().unwrap();
            assert_eq!(metrics.len(), 2);
            assert_eq!(metrics[1].bytes_sent, 512);
            assert!(!metrics[1].completed);
        }

        // 3. Unpolled drop (HTTP HEAD) with expected_bytes still does not emit.
        let rec_clone = Arc::clone(&recorded);
        let unpolled =
            MeteredReader::with_expected_bytes(Cursor::new(vec![3u8; 4096]), 4096, move |m| {
                rec_clone.lock().unwrap().push(m);
            });
        drop(unpolled);
        assert_eq!(recorded.lock().unwrap().len(), 2);
    }
}
