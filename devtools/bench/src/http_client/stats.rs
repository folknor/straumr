//! What the peer counts, and the latencies of the callers.

use crate::common::{Failure, Report, millis};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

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

        impl Counts {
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

/// The peer's answer to `snapshot`.
pub struct Snapshot {
    pub at: Instant,
    values: BTreeMap<String, u64>,
}

impl Snapshot {
    pub fn parse(line: &str) -> Result<Self, Failure> {
        let words = line
            .strip_prefix("snapshot ")
            .ok_or_else(|| format!("the peer said {line:?}"))?;
        let values = words
            .split_whitespace()
            .map(|word| {
                let (name, value) = word.split_once('=')?;
                Some((name.to_owned(), value.parse().ok()?))
            })
            .collect::<Option<_>>()
            .ok_or_else(|| format!("the peer said {line:?}"))?;
        Ok(Self {
            at: Instant::now(),
            values,
        })
    }

    pub fn get(&self, name: &str) -> u64 {
        self.values.get(name).copied().unwrap_or(0)
    }
}

/// What the peer counted between two snapshots.
pub struct Span {
    pub from: Snapshot,
    pub to: Snapshot,
}

impl Span {
    pub fn get(&self, name: &str) -> u64 {
        self.to.get(name).saturating_sub(self.from.get(name))
    }

    /// Puts `peer_NAME` for each of `names`.
    pub fn put(&self, report: &mut Report, names: &[&str]) {
        for name in names {
            report.put(&format!("peer_{name}"), self.get(name));
        }
    }

    /// How busy the peer was, all of its threads together. Linux has 100 ticks a
    /// second, whatever the kernel's own rate.
    pub fn put_cpu(&self, report: &mut Report) {
        let seconds = (self.to.at - self.from.at).as_secs_f64();
        let busy = self.get("cpu_ticks") as f64 / 100.0;
        report.put("peer_cores", format!("{:.2}", busy / seconds.max(1e-9)));
    }

    /// The upper end of the power of two that the median size is in, or 0
    /// without any.
    pub fn median(&self, name: &str) -> u64 {
        let count = |bits: u32| self.get(&format!("{name}_bits_{bits}"));
        let all: u64 = (0..=32).map(count).sum();
        let mut seen = 0;
        for bits in 0..=32 {
            seen += count(bits);
            if seen * 2 >= all && all > 0 {
                return (1 << bits) - 1;
            }
        }
        0
    }
}

/// Latencies in nanoseconds.
#[derive(Default)]
pub struct Latencies(Vec<u64>);

impl Latencies {
    pub fn add(&mut self, taken: Duration) {
        self.0
            .push(u64::try_from(taken.as_nanos()).unwrap_or(u64::MAX));
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn append(&mut self, mut other: Self) {
        self.0.append(&mut other.0);
    }

    pub fn total(&self) -> Duration {
        Duration::from_nanos(self.0.iter().sum())
    }

    /// Puts `p50_us`, `p99_us` and `max_us`, by nearest rank.
    pub fn put(mut self, report: &mut Report, prefix: &str) {
        self.0.sort_unstable();
        let n = self.0.len();
        for (name, rank) in [("p50", n.div_ceil(2)), ("p99", n - n / 100), ("max", n)] {
            let ns = self.0.get(rank.saturating_sub(1)).copied().unwrap_or(0);
            report.put(
                &format!("{prefix}{name}_us"),
                millis(Duration::from_nanos(ns.saturating_mul(1000))),
            );
        }
    }
}

/// `part / whole` with `digits` decimals, 0 for nothing.
pub fn per(part: u64, whole: u64) -> String {
    if whole == 0 {
        return "0".to_owned();
    }
    format!("{:.3}", part as f64 / whole as f64)
}
