//! What both sides count and read: latencies, calls, and what the system says of
//! a process.

use crate::common::{Failure, Origin, Outcome, Report, Unit};
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

/// Buckets for each power of two, so a value is known to 1/64 of itself.
const STEPS: usize = 64;

/// Durations in nanoseconds, in buckets that grow with the value.
#[derive(Clone)]
pub struct Histogram {
    counts: Vec<u64>,
    total: u64,
    sum: u128,
    max: u64,
}

impl Default for Histogram {
    fn default() -> Self {
        Self {
            counts: vec![0; 60 * STEPS],
            total: 0,
            sum: 0,
            max: 0,
        }
    }
}

impl Histogram {
    fn index(value: u64) -> usize {
        let power = (value | 63).ilog2() - 5;
        let steps = usize::try_from(value >> power.saturating_sub(1)).unwrap_or(0);
        match power {
            0 | 1 => steps,
            // The leading one is the power's.
            _ => (power as usize - 1) * STEPS + steps,
        }
    }
    /// The lowest value of a bucket.
    fn value(index: usize) -> u64 {
        if index < 2 * STEPS {
            return index as u64;
        }
        let shift = index / STEPS - 1;
        ((index % STEPS + STEPS) as u64) << shift
    }
    pub fn record(&mut self, time: Duration) {
        let nanos = u64::try_from(time.as_nanos()).unwrap_or(u64::MAX);
        if let Some(count) = self.counts.get_mut(Self::index(nanos)) {
            *count += 1;
        }
        self.total += 1;
        self.sum += u128::from(nanos);
        self.max = self.max.max(nanos);
    }
    pub fn merge(&mut self, other: &Self) {
        for (count, more) in self.counts.iter_mut().zip(&other.counts) {
            *count += more;
        }
        self.total += other.total;
        self.sum += other.sum;
        self.max = self.max.max(other.max);
    }
    pub fn len(&self) -> u64 {
        self.total
    }
    pub fn mean_us(&self) -> f64 {
        self.sum as f64 / self.total.max(1) as f64 / 1e3
    }
    pub fn max_us(&self) -> f64 {
        self.max as f64 / 1e3
    }
    /// A value that `of` in a thousand are at or below: the highest of its bucket, or of
    /// all there are.
    pub fn quantile_us(&self, of: u64) -> f64 {
        let Some(rank) = crate::common::rank(self.total, of) else {
            return 0.0;
        };
        let mut seen = 0;
        for (index, count) in self.counts.iter().enumerate() {
            seen += count;
            if seen >= rank {
                return (Self::value(index + 1) - 1).min(self.max) as f64 / 1e3;
            }
        }
        self.max_us()
    }
}

/// Lines of a report, in order.
pub type Lines = Vec<(String, String)>;

/// The figures of a histogram under `name_`. The far tail is only told of enough
/// samples to have one.
pub fn put_times(lines: &mut Lines, name: &str, times: &Histogram) {
    let mut put = |key: &str, value: f64| lines.push((format!("{name}_{key}_us"), us(value)));
    put("p50", times.quantile_us(500));
    put("p90", times.quantile_us(900));
    put("p99", times.quantile_us(990));
    if times.len() >= 10_000 {
        put("p999", times.quantile_us(999));
    }
    put("max", times.max_us());
}

pub fn us(value: f64) -> String {
    format!("{value:.3}")
}

pub fn put_all(report: &mut Report, lines: Lines) -> Outcome {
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
            _ => return Err(format!("unknown load generator field {key}")),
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

pub use straumr_bench::procfs::{peak_kib, reset_peak};
use straumr_bench::procfs::{stat_ticks, task_file, tick_rate};

/// CPU seconds this process has had, those of threads that have ended included.
pub fn cpu_seconds() -> Result<f64, Failure> {
    Ok(straumr_bench::procfs::cpu_ticks()? as f64 / tick_rate()?)
}

/// CPU seconds of each live thread of this process, by its number.
pub fn thread_seconds() -> Result<std::collections::HashMap<String, f64>, Failure> {
    let rate = tick_rate()?;
    let tasks = std::fs::read_dir("/proc/self/task").map_err(|e| e.to_string())?;
    let mut seconds = std::collections::HashMap::new();
    for task in tasks {
        let path = task.map_err(|e| e.to_string())?.path();
        // One that has just ended has none.
        if let Some(stat) = task_file(&path, "stat")? {
            let name = path.display().to_string();
            seconds.insert(name, stat_ticks(&stat)? as f64 / rate);
        }
    }
    Ok(seconds)
}

pub fn resident_kib() -> Result<u64, Failure> {
    straumr_bench::procfs::status_kib("VmRSS:")
}
