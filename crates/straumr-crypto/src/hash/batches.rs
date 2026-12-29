//! Scheduling for independent SHAKE streams.
#[cfg(target_arch = "x86_64")]
use crate::cpu::{Avx2, Avx512f};

pub(crate) enum Batch {
    #[cfg(target_arch = "x86_64")]
    Eight(Avx512f),
    #[cfg(target_arch = "x86_64")]
    Four(Avx2),
    One,
}

impl Batch {
    fn width(&self) -> usize {
        match self {
            #[cfg(target_arch = "x86_64")]
            Self::Eight(_) => super::keccak_batch::LANES8,
            #[cfg(target_arch = "x86_64")]
            Self::Four(_) => super::keccak_batch::LANES,
            Self::One => 1,
        }
    }
}

pub(crate) fn plan(count: usize) -> impl Iterator<Item = (usize, Batch)> {
    #[cfg(target_arch = "x86_64")]
    let (eight, four) = (Avx512f::get(), Avx2::get());
    let mut at = 0;
    core::iter::from_fn(move || {
        let left = count - at;
        if left == 0 {
            return None;
        }
        #[cfg(target_arch = "x86_64")]
        let batch = match (left, eight, four) {
            (super::keccak_batch::LANES8.., Some(isa), _) => Batch::Eight(isa),
            (super::keccak_batch::LANES.., _, Some(isa)) => Batch::Four(isa),
            _ => Batch::One,
        };
        #[cfg(not(target_arch = "x86_64"))]
        let batch = Batch::One;
        let first = at;
        at += batch.width();
        Some((first, batch))
    })
}

/// This is the widest available batch. Shorter jobs can take a mix of widths.
pub(super) fn widest() -> &'static str {
    match plan(usize::MAX).next().unwrap().1 {
        #[cfg(target_arch = "x86_64")]
        Batch::Eight(_) => "avx512-8way",
        #[cfg(target_arch = "x86_64")]
        Batch::Four(_) => "avx2-4way",
        Batch::One => "scalar",
    }
}

#[cfg(test)]
#[test]
fn batches_cover_every_stream_once() {
    for n in 0..=19 {
        let mut next = 0;
        for (at, batch) in plan(n) {
            assert_eq!(at, next);
            next += batch.width();
        }
        assert_eq!(next, n);
    }
}
