use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use serde::{Deserialize, Serialize};

const LATENCY_RING_CAP: usize = 512;

/// Zero-PII runtime telemetry registry for Mizan monitoring and social-proof benchmarks.
#[derive(Debug)]
pub struct MetricsRegistry {
    started_at: Instant,
    stamps_total: AtomicU64,
    verify_total: AtomicU64,
    nda_signed_total: AtomicU64,
    batches_total: AtomicU64,
    rate_limited_total: AtomicU64,
    latencies_us: Mutex<Vec<u64>>,
}

/// Allowlisted zero-PII metrics snapshot returned by `GET /metrics` (`AdminAuth` only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    /// Server uptime in seconds.
    pub uptime_secs: u64,
    /// Total stamps issued since startup.
    pub stamps_total: u64,
    /// Total stateless verifications performed since startup.
    pub verify_total: u64,
    /// Total NDA receipts signed since startup.
    pub nda_signed_total: u64,
    /// Total Merkle batches flushed since startup.
    pub batches_total: u64,
    /// Total requests rejected by per-tenant rate limits.
    pub rate_limited_total: u64,
    /// Median (`p50`) recorded handler latency in microseconds.
    pub p50_latency_us: u64,
    /// 95th-percentile (`p95`) recorded handler latency in microseconds.
    pub p95_latency_us: u64,
}

impl Default for MetricsRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl MetricsRegistry {
    /// Creates a fresh [`MetricsRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            stamps_total: AtomicU64::new(0),
            verify_total: AtomicU64::new(0),
            nda_signed_total: AtomicU64::new(0),
            batches_total: AtomicU64::new(0),
            rate_limited_total: AtomicU64::new(0),
            latencies_us: Mutex::new(Vec::with_capacity(LATENCY_RING_CAP)),
        }
    }

    /// Increments stamp counter and records request latency in microseconds.
    pub fn record_stamp(&self, latency_us: u64) {
        self.stamps_total.fetch_add(1, Ordering::Relaxed);
        self.push_latency(latency_us);
    }

    /// Increments verify counter and records request latency in microseconds.
    pub fn record_verify(&self, latency_us: u64) {
        self.verify_total.fetch_add(1, Ordering::Relaxed);
        self.push_latency(latency_us);
    }

    /// Increments NDA counter and records request latency in microseconds.
    pub fn record_nda(&self, latency_us: u64) {
        self.nda_signed_total.fetch_add(1, Ordering::Relaxed);
        self.push_latency(latency_us);
    }

    /// Increments Merkle batch counter.
    pub fn record_batch(&self) {
        self.batches_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments rate-limit rejection counter.
    pub fn record_rate_limited(&self) {
        self.rate_limited_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns server uptime in whole seconds.
    #[must_use]
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// Produces a zero-PII [`MetricsSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let (p50, p95) = self.percentiles();
        MetricsSnapshot {
            uptime_secs: self.uptime_secs(),
            stamps_total: self.stamps_total.load(Ordering::Relaxed),
            verify_total: self.verify_total.load(Ordering::Relaxed),
            nda_signed_total: self.nda_signed_total.load(Ordering::Relaxed),
            batches_total: self.batches_total.load(Ordering::Relaxed),
            rate_limited_total: self.rate_limited_total.load(Ordering::Relaxed),
            p50_latency_us: p50,
            p95_latency_us: p95,
        }
    }

    fn push_latency(&self, latency_us: u64) {
        if let Ok(mut guard) = self.latencies_us.lock() {
            if guard.len() >= LATENCY_RING_CAP {
                guard.remove(0);
            }
            guard.push(latency_us);
        }
    }

    fn percentiles(&self) -> (u64, u64) {
        let Ok(guard) = self.latencies_us.lock() else {
            return (0, 0);
        };
        if guard.is_empty() {
            return (0, 0);
        }
        let mut sorted = guard.clone();
        sorted.sort_unstable();
        let len = sorted.len();
        let p50 = sorted[(len - 1) / 2];
        let p95 = sorted[((len - 1) * 95) / 100];
        (p50, p95)
    }
}
