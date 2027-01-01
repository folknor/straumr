//! Nearest rank is common. Shared indexed callers need atomic slots, a
//! single writer can append exact durations, and unbounded server load
//! needs fixed storage. They cannot share a growth or synchronization policy.
pub const TAIL: [(&str, u64); 2] = [("p50", 500), ("p99", 990)];
pub const EXTREMES: [(&str, u64); 3] = [TAIL[0], TAIL[1], ("max", 1000)];
use crate::common::{Args, Outcome};
use std::time::Duration;
/// Budget for the planned payload of exact latency samples. Histograms
/// have fixed storage and do not need this check.
pub fn sample_budget<T>(args: &mut Args, rounds: u64, per_round: u64) -> Outcome {
    const BYTES: u64 = 256 << 20;
    if rounds
        .checked_mul(per_round)
        .is_none_or(|n| n > BYTES / size_of::<T>() as u64)
    {
        return Err(args.reject("exact latency samples exceed 256 MiB"));
    }
    Ok(())
}

#[test]
fn samples_reject_overflow_and_excess_storage() {
    let mut args = Args::parse(&[]).unwrap();
    assert!(sample_budget::<u64>(&mut args, 1 << 25, 1).is_ok());
    assert!(sample_budget::<u64>(&mut args, (1 << 25) + 1, 1).is_err());
    assert!(sample_budget::<Duration>(&mut args, 2, u64::MAX).is_err());
}

/// One-based nearest rank in thousandths. An empty sample has no rank.
pub fn rank(n: u64, per_mille: u64) -> Option<u64> {
    if !(1..=1000).contains(&per_mille) {
        return None;
    }
    (n != 0).then(|| n / 1000 * per_mille + ((n % 1000) * per_mille).div_ceil(1000))
}

pub fn quantile<T>(sorted: &[T], per_mille: u64) -> Option<&T> {
    let position = rank(sorted.len() as u64, per_mille)?;
    sorted.get(usize::try_from(position - 1).ok()?)
}

#[test]
fn ranks_agree_at_boundaries() {
    assert_eq!(rank(0, 500), None);
    assert_eq!(rank(u64::MAX, 1000), Some(u64::MAX));
    for n in [1, 2, 3, 99, 100, 101, 200, 1001] {
        let values: Vec<u64> = (1..=n).collect();
        for q in [500, 900, 990, 999, 1000] {
            assert_eq!(quantile(&values, q).copied(), Some((n * q).div_ceil(1000)));
        }
    }
}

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
        ((index % STEPS + STEPS) as u64).saturating_mul(1 << shift)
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
    pub fn is_empty(&self) -> bool {
        self.total == 0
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
    pub fn quantile_us(&self, of: u64) -> Result<f64, crate::common::Failure> {
        let Some(rank) = rank(self.total, of) else {
            return Err(
                crate::common::Class::Defect.error("missing histogram samples or invalid rank")
            );
        };
        let mut seen = 0;
        for (index, count) in self.counts.iter().enumerate() {
            seen += count;
            if seen >= rank {
                return Ok(Self::value(index + 1).saturating_sub(1).min(self.max) as f64 / 1e3);
            }
        }
        Err(crate::common::Class::Defect.error("histogram lost samples"))
    }
}

#[test]
fn histogram_requires_samples_and_merges() {
    let mut a = Histogram::default();
    assert!(a.quantile_us(500).is_err());
    a.record(Duration::ZERO);
    let mut b = Histogram::default();
    b.record(Duration::from_micros(25));
    a.merge(&b);
    assert_eq!(a.quantile_us(500).unwrap(), 0.);
    assert_eq!(a.quantile_us(990).unwrap(), 25.);
}
