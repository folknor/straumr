//! What the peer counts, and the latencies of the callers.

use crate::common::{Failure, Report};
use crate::common::{Origin, Unit};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};
use straumr_bench::figure::field;

/// Sizes by power of two: bucket `i` holds those of `i` bits.
#[derive(Clone)]
pub struct Sizes([u64; 33]);

impl Default for Sizes {
    fn default() -> Self {
        Self([0; 33])
    }
}

impl Sizes {
    pub fn add(&mut self, size: u32) {
        let bits = u32::BITS - size.leading_zeros();
        if let Some(bucket) = usize::try_from(bits).ok().and_then(|i| self.0.get_mut(i)) {
            *bucket += 1;
        }
    }
}

macro_rules! counts {
    ($($(#[$doc:meta])* $name:ident,)*) => {
        /// The counters of a connection, and their sums. Those above
        /// `used` only grow. [`Self::restart`] begins the others again.
        #[derive(Clone, Default)]
        pub struct Counts {
            $($(#[$doc])* pub $name: u64,)*
            /// Connections with a request.
            pub used: u64,
            /// The most requests open at once on one connection.
            pub peak_open: u64,
            /// Late frames that wait for further resets, or for credit.
            pub late_pending: u64,
            /// The stream window that the client's SETTINGS last gave.
            pub stream_window: u64,
            pub update_sizes: Sizes,
            pub data_sizes: Sizes,
        }

        const REQUIRED: &[&str] = &[
            $(stringify!($name),)* "cpu_ticks", "epoch", "used", "peak_open", "late_pending", "stream_window"
        ];

        pub struct Delta {
            $(pub $name:u64,)*
            pub update_sizes:Sizes,pub data_sizes:Sizes,
        }
        impl Counts {
            fn decode(values:&BTreeMap<String,u64>)->Result<Self,Failure>{
                let value=|key:&str|values.get(key).copied().ok_or_else(||format!("missing {key}"));
                let sizes=|key:&str|Sizes(std::array::from_fn(|n|values.get(&format!("{key}_bits_{n}")).copied().unwrap_or_default()));
                Ok(Self{$($name:value(stringify!($name))?,)*
                    used:value("used")?, peak_open:value("peak_open")?,
                    late_pending:value("late_pending")?,stream_window:value("stream_window")?,
                    update_sizes:sizes("update"),data_sizes:sizes("data")})
            }
            fn delta(&self,earlier:&Self)->Result<Delta,Failure>{
                Ok(Delta{
                    $($name:self.$name.checked_sub(earlier.$name).ok_or(concat!("decreasing ",stringify!($name)))?,)*
                    update_sizes:self.update_sizes.delta(&earlier.update_sizes)?,
                    data_sizes:self.data_sizes.delta(&earlier.data_sizes)?,
                })
            }

            pub fn add(&mut self, other: &Self) {
                $(self.$name += other.$name;)*
                self.used += other.used;
                self.peak_open = self.peak_open.max(other.peak_open);
                self.late_pending += other.late_pending;
                self.stream_window = self.stream_window.max(other.stream_window);
                for (sum, n) in self.update_sizes.0.iter_mut().zip(other.update_sizes.0) {
                    *sum += n;
                }
                for (sum, n) in self.data_sizes.0.iter_mut().zip(other.data_sizes.0) {
                    *sum += n;
                }
            }
        }

        impl std::fmt::Display for Counts {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                $(write!(f, " {}={}", stringify!($name), self.$name)?;)*
                write!(f, " used={}", self.used)?;
                write!(f, " peak_open={}", self.peak_open)?;
                write!(f, " late_pending={}", self.late_pending)?;
                write!(f, " stream_window={}", self.stream_window)?;
                for (name, sizes) in [("update", &self.update_sizes), ("data", &self.data_sizes)] {
                    for (bits, n) in sizes.0.iter().enumerate().filter(|(_, n)| **n > 0) {
                        write!(f, " {name}_bits_{bits}={n}")?;
                    }
                }
                Ok(())
            }
        }
    };
}

counts! {
    accepted,
    closed,
    requests,
    responses,
    /// Body bytes that came in.
    received,
    /// Body bytes that were put into the output.
    sent,
    /// `DATA` frames or chunks that came in.
    data_in,
    /// `DATA` frames or chunks with content that went out.
    data_out,
    /// Those with less than 4 KiB in them.
    data_out_small,
    updates_stream,
    updates_connection,
    /// Updates of a stream by no more than one read of the application.
    updates_unit,
    settings,
    pings,
    resets,
    goaways,
    /// `GOAWAY` with a code other than `NO_ERROR`.
    goaways_error,
    /// `DATA` frames on streams that the client had reset.
    late_sent,
    /// Those on a stream behind which it had reset 256 others by then.
    late_old,
    late_lost,
    /// Field block bytes that went out.
    block_bytes,
}

impl Counts {
    pub fn restart(&mut self) {
        self.used = 0;
        self.peak_open = 0;
    }
}

impl Sizes {
    fn delta(&self, earlier: &Self) -> Result<Self, Failure> {
        let mut diff = self.clone();
        for (bin, old) in diff.0.iter_mut().zip(earlier.0) {
            *bin = bin.checked_sub(old).ok_or("decreasing size bucket")?;
        }
        Ok(diff)
    }
    pub fn median(&self) -> u64 {
        let all: u128 = self.0.iter().map(|&n| u128::from(n)).sum();
        let mut seen = 0;
        for (bits, &count) in self.0.iter().enumerate() {
            seen += u128::from(count);
            if all != 0 && seen * 2 >= all {
                return (1 << bits) - 1;
            }
        }
        0
    }
}
pub struct Snapshot {
    pub at: Instant,
    epoch: u64,
    ticks: u64,
    pub counts: Counts,
}
impl Snapshot {
    pub fn parse(line: &str) -> Result<Self, Failure> {
        let words = line.strip_prefix("snapshot ").ok_or("missing snapshot")?;
        let values = crate::process::counters(words, REQUIRED, &["update", "data"])?;
        Ok(Self {
            at: Instant::now(),
            epoch: *values.get("epoch").ok_or("missing epoch")?,
            ticks: *values.get("cpu_ticks").ok_or("missing ticks")?,
            counts: Counts::decode(&values)?,
        })
    }
}
pub struct Span {
    pub to: Snapshot,
    pub delta: Delta,
    seconds: f64,
    ticks: u64,
}
impl Span {
    pub fn new(from: &Snapshot, to: Snapshot) -> Result<Self, Failure> {
        if from.epoch.checked_add(1) != Some(to.epoch) {
            return Err("nonconsecutive peer snapshots".into());
        }
        Ok(Self {
            ticks: to
                .ticks
                .checked_sub(from.ticks)
                .ok_or("decreasing cpu ticks")?,
            seconds: (to.at - from.at).as_secs_f64(),
            delta: to.counts.delta(&from.counts)?,
            to,
        })
    }
    /// The peer shares the measuring process's kernel tick rate.
    pub fn put_cpu(&self, report: &mut Report) -> crate::common::Outcome {
        let seconds = self.seconds;
        // The peer is a child on the same host, so both processes share AT_CLKTCK.
        let busy = self.ticks as f64 / straumr_bench::procfs::tick_rate()?;
        report.measure(field::PEER_CORES, busy / seconds.max(1e-9));
        Ok(())
    }
}

macro_rules! put {
    ($span:ident,$report:ident,$($field:ident),+ $(,)?)=>{$({
        let name=stringify!($field);
        let unit=if matches!(name,"received"|"sent"|"block_bytes"){straumr_bench::figure::Unit::Bytes}else{straumr_bench::figure::Unit::Count};
        $report.number(concat!("peer_",stringify!($field)),straumr_bench::figure::Origin::Observed,unit,$span.delta.$field);
    })+}
}
pub(super) use put;

/// One slot per request, including when one caller wins all the work.
/// The existing work counter assigns distinct indices. A worker writes
/// its own sample, and joining the workers precedes reading or sorting.
pub struct Latencies {
    left: AtomicU64,
    samples: Vec<AtomicU64>,
}

impl Latencies {
    /// Call after checking the combined sample budget of the workload.
    pub fn new(count: u64) -> Arc<Self> {
        Arc::new(Self {
            left: AtomicU64::new(count),
            // Distinguish an unwritten slot from a real zero-duration sample.
            samples: (0..count).map(|_| AtomicU64::new(u64::MAX)).collect(),
        })
    }

    pub fn claim(&self) -> Option<u64> {
        self.left
            .try_update(Relaxed, Relaxed, |n| n.checked_sub(1))
            .ok()
            .map(|n| n - 1)
    }

    pub fn record(&self, index: u64, taken: Duration) {
        let index = usize::try_from(index).expect("sample index within budget");
        self.samples[index].store(u64::try_from(taken.as_nanos()).unwrap_or(u64::MAX), Relaxed);
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn total(&self) -> Duration {
        self.samples
            .iter()
            .map(|ns| Duration::from_nanos(ns.load(Relaxed)))
            .sum()
    }

    /// Puts `p50_us`, `p99_us` and `max_us`, by nearest rank.
    pub fn put(self: Arc<Self>, report: &mut Report, prefix: &str) -> crate::common::Outcome {
        let mut values = Arc::into_inner(self)
            .ok_or("latency sample writers still active")?
            .samples;
        values.sort_unstable_by_key(|ns| ns.load(Relaxed));
        if values.last().is_some_and(|ns| ns.load(Relaxed) == u64::MAX) {
            return Err(crate::common::Class::Defect.error("missing or overflowing latency sample"));
        }
        if prefix.is_empty() {
            report.describe(straumr_bench::figure::field::LATENCY_RESOLUTION, "exact");
        }
        for (name, q) in straumr_bench::stats::EXTREMES {
            let ns = straumr_bench::stats::quantile(&values, q).ok_or("no latency samples")?;
            let ns = ns.load(Relaxed);
            report.number(
                &format!("{prefix}{name}_us"),
                Origin::Derived,
                Unit::Micros,
                ns as f64 / 1000.0,
            );
        }
        Ok(())
    }
}

#[test]
fn callers_share_one_fixed_sample_per_claim() {
    let samples = Latencies::new(3);
    let other = Arc::clone(&samples);
    let first = samples.claim().unwrap();
    for ns in [5, 7] {
        other.record(other.claim().unwrap(), Duration::from_nanos(ns));
    }
    samples.record(first, Duration::from_nanos(2));
    assert_eq!(samples.claim(), None);
    assert_eq!(samples.len(), 3);
    assert_eq!(samples.total(), Duration::from_nanos(14));
    drop(other);
    samples.put(&mut Report::default(), "").unwrap();
    let incomplete = Latencies::new(2);
    incomplete.record(0, Duration::ZERO);
    assert!(incomplete.put(&mut Report::default(), "").is_err());
}

/// `part / whole` with `digits` decimals, 0 for nothing.
pub fn per(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        return 0.0;
    }
    part as f64 / whole as f64
}

#[test]
fn peer_snapshots_require_scalars_and_consecutive_epochs() {
    let line = format!("snapshot cpu_ticks=0 epoch=1{}", Counts::default());
    let next = line.replace("epoch=1", "epoch=2");
    let parse = Snapshot::parse;
    assert!(parse("snapshot ").is_err());
    assert!(parse(&line.replace(" sent=0", "")).is_err());
    assert!(parse(&format!("{line} sent=1")).is_err());
    assert!(parse(&format!("{line} update_bits_33=1")).is_err());
    let span = |a: &str, b: &str| Span::new(&parse(a).unwrap(), parse(b).unwrap());
    assert!(span(&line, &line).is_err());
    assert!(span(&line.replace("sent=0", "sent=1"), &next).is_err());
    assert!(span(&format!("{line} data_bits_2=1"), &next).is_err());
    assert_eq!(
        span(&line.replace("used=0", "used=1"), &next)
            .unwrap()
            .delta
            .data_sizes
            .median(),
        0
    );
}
