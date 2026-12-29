//! What the peer counts, and the latencies of the callers.

use crate::common::{Failure, Report};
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

        const REQUIRED: &[&str] = &[
            $(stringify!($name),)* "cpu_ticks", "epoch", "used", "peak_open", "late_pending", "stream_window"
        ];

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
        let values = crate::common::counters(words, REQUIRED, &["update", "data"])?;
        Ok(Self {
            at: Instant::now(),
            values,
        })
    }

    pub fn get(&self, name: &str) -> u64 {
        self.values.get(name).copied().unwrap_or_else(|| {
            assert!(name.starts_with("update_bits_") || name.starts_with("data_bits_"));
            0
        })
    }
}

/// What the peer counted between two snapshots.
pub struct Span {
    from: Snapshot,
    pub to: Snapshot,
}

impl Span {
    const ENDPOINTS: &[&str] = &[
        "epoch",
        "used",
        "peak_open",
        "late_pending",
        "stream_window",
    ];

    pub fn new(from: Snapshot, to: Snapshot) -> Result<Self, Failure> {
        if from.get("epoch").checked_add(1) != Some(to.get("epoch")) {
            return Err("nonconsecutive peer snapshots".to_owned());
        }
        for (name, before) in &from.values {
            if !Self::ENDPOINTS.contains(&name.as_str()) && to.get(name) < *before {
                return Err(format!("peer counter {name} decreased"));
            }
        }
        Ok(Self { from, to })
    }

    pub fn get(&self, name: &str) -> u64 {
        assert!(!Self::ENDPOINTS.contains(&name));
        self.to.get(name) - self.from.get(name)
    }

    /// Puts `peer_NAME` for each of `names`.
    pub fn put(&self, report: &mut Report, names: &[&str]) {
        for name in names {
            report.put(&format!("peer_{name}"), self.get(name));
        }
    }

    /// The peer shares the measuring process's kernel tick rate.
    pub fn put_cpu(&self, report: &mut Report) -> crate::common::Outcome {
        let seconds = (self.to.at - self.from.at).as_secs_f64();
        // The peer is a child on the same host, so both processes share AT_CLKTCK.
        let busy = self.get("cpu_ticks") as f64 / straumr_bench::procfs::tick_rate()?;
        report.put("peer_cores", format!("{:.2}", busy / seconds.max(1e-9)));
        Ok(())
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
        for (name, q) in [("p50", 500), ("p99", 990), ("max", 1000)] {
            let Some(ns) = crate::common::quantile(&self.0, q) else {
                return;
            };
            report.put(
                &format!("{prefix}{name}_us"),
                format!("{}.{:03}", ns / 1000, ns % 1000),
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

#[test]
fn peer_snapshots_require_scalars_and_consecutive_epochs() {
    let line = format!("snapshot cpu_ticks=0 epoch=1{}", Counts::default());
    let next = line.replace("epoch=1", "epoch=2");
    let parse = Snapshot::parse;
    assert!(parse("snapshot ").is_err());
    assert!(parse(&line.replace(" sent=0", "")).is_err());
    assert!(parse(&format!("{line} sent=1")).is_err());
    assert!(parse(&format!("{line} update_bits_33=1")).is_err());
    let span = |a: &str, b: &str| Span::new(parse(a).unwrap(), parse(b).unwrap());
    assert!(span(&line, &line).is_err());
    assert!(span(&line.replace("sent=0", "sent=1"), &next).is_err());
    assert!(span(&format!("{line} data_bits_2=1"), &next).is_err());
    assert_eq!(
        span(&line.replace("used=0", "used=1"), &next)
            .unwrap()
            .median("data"),
        0
    );
}
