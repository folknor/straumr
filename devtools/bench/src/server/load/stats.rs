//! What both sides count and read: latencies, calls, and what the system says of
//! a process.

use crate::common::{Failure, Origin, Outcome, Report, Unit};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};

pub use straumr_bench::stats::Histogram;
/// Lines of a report, in order.
pub type Lines = Vec<(String, String)>;

/// The figures of a histogram under `name_`. The far tail is only told of enough
/// samples to have one.
pub fn put_times(lines: &mut Lines, name: &str, times: &Histogram) -> Outcome {
    let mut put = |key: &str, value: f64| lines.push((format!("{name}_{key}_us"), us(value)));
    put("p50", times.quantile_us(500)?);
    put("p90", times.quantile_us(900)?);
    put("p99", times.quantile_us(990)?);
    if times.len() >= 10_000 {
        put("p999", times.quantile_us(999)?);
    }
    put("max", times.max_us());
    Ok(())
}

pub fn us(value: f64) -> String {
    format!("{value:.3}")
}

pub fn put_all(report: &mut Report, lines: Lines) -> Outcome {
    if lines.iter().any(|(k, _)| k == "latency_p50_us") {
        report.describe(
            straumr_bench::figure::field::LATENCY_RESOLUTION,
            "histogram_64",
        );
    }
    for (key, value) in lines {
        let unit = match key.as_str() {
            "answered" | "closed" | "survivors" | "refused_503" | "late_408" | "held_complete"
            | "held_heads" | "held_answered" | "held_refused_503" => Unit::Count,
            "held_sent_kib" | "held_connection_credit_kib" | "held_stream_credit_kib" => Unit::Kib,
            "client_cpu_ms" | "drain_ms" | "first_done_ms" | "snapshot_to_release_ms" => {
                Unit::Millis
            }
            "client_busiest_thread" => Unit::Ratio,
            "mean_us" | "latency_p50_us" | "latency_p90_us" | "latency_p99_us"
            | "latency_p999_us" | "latency_max_us" | "connect_p50_us" | "handshake_p50_us"
            | "request_p50_us" => Unit::Micros,
            _ => return Err(format!("unknown load generator field {key}").into()),
        };
        if matches!(unit, Unit::Count | Unit::Kib) {
            report.number(
                &key,
                Origin::Observed,
                unit,
                value.parse::<u64>().map_err(|e| e.to_string())?,
            );
        } else {
            let origin = if matches!(unit, Unit::Millis) {
                Origin::Observed
            } else {
                Origin::Derived
            };
            report.number(
                &key,
                origin,
                unit,
                value.parse::<f64>().map_err(|e| e.to_string())?,
            );
        }
    }
    Ok(())
}

/// Spread writers over separate cache lines. Thread indices wrap after
/// SHARDS assignments, so long-lived and replacement workers can share.
pub struct Count([Shard; SHARDS]);
const SHARDS: usize = 64;
#[derive(Default)]
#[repr(align(128))]
struct Shard(AtomicU64);

thread_local! {
    static SHARD: Cell<usize> = {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        Cell::new(NEXT.fetch_add(1, Relaxed) % SHARDS)
    };
}

impl Default for Count {
    fn default() -> Self {
        Self(std::array::from_fn(|_| Shard::default()))
    }
}

impl Count {
    pub fn add(&self) {
        if let Some(Shard(count)) = self.0.get(SHARD.get()) {
            count.fetch_add(1, Relaxed);
        }
    }
    pub fn get(&self) -> u64 {
        self.0.iter().map(|Shard(count)| count.load(Relaxed)).sum()
    }
}

/// How many are at something at once, and the most there have been.
#[derive(Default)]
pub struct Gauge {
    now: AtomicU64,
    most: AtomicU64,
}
pub struct Inside<'a>(&'a Gauge);
impl Gauge {
    pub fn enter(&self) -> Inside<'_> {
        let now = self.now.fetch_add(1, Relaxed) + 1;
        self.most.fetch_max(now, Relaxed);
        Inside(self)
    }
    pub fn most(&self) -> u64 {
        self.most.load(Relaxed)
    }
}
impl Drop for Inside<'_> {
    fn drop(&mut self) {
        self.0.now.fetch_sub(1, Relaxed);
    }
}

use straumr_bench::procfs::tick_rate;
pub use straumr_bench::procfs::{peak_kib, reset_peak};

/// CPU seconds this process has had, those of threads that have ended included.
pub fn cpu_seconds() -> Result<f64, Failure> {
    Ok(straumr_bench::procfs::cpu_ticks()? as f64 / tick_rate()?)
}

pub use straumr_bench::procfs::{resident_kib, thread_seconds};
