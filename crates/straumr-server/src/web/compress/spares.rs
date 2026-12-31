//! Encoders that no body needs at the moment. To make a new one for each body is the
//! costliest allocation of the web layer, and one so large goes through `mmap` under glibc.
//!
//! Clones share a pool. The byte allowance applies to idle charges only.
//! An optional concurrency limit bounds the number of live encoders separately.
use super::deflate::Deflater;
use crate::web::{Concurrency, NoPlace, Place};
use crate::{
    locks::EncodersLock,
    tuning::application::{SPARE_CHARGE, SPARE_ENCODERS},
};
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, LazyLock},
};

/// Reusable storage may retain reply bytes even after the next start.
/// Gzip resets match history on checkout without erasing its buffers.
pub(super) enum Idle {
    Gzip(Box<Deflater>),
    Zstd(mzstd::Level, Box<mzstd::Compressor>),
}
impl Idle {
    /// The buffers, and something for the rest, so that none is free.
    fn charge(&self) -> usize {
        SPARE_CHARGE
            + match self {
                Self::Gzip(enc) => enc.retained_bytes(),
                Self::Zstd(_, enc) => enc.retained_bytes(),
            }
    }
}

struct Charged {
    bytes: usize,
    idle: Idle,
}
impl From<Idle> for Charged {
    fn from(idle: Idle) -> Self {
        Self {
            bytes: idle.charge(),
            idle,
        }
    }
}

struct Spares {
    /// The one that was used last is at the end.
    idle: VecDeque<Charged>,
    /// The sum of their charges.
    bytes: usize,
}
struct Pool {
    idle: EncodersLock<Spares>,
    budget: usize,
    live: Option<Concurrency>,
}

/// Clone to share encoders and their budget. The default pool is shared across
/// the process with a fixed 2 MiB idle allowance and no live limit.
/// Encoder buffers may retain body bytes while idle. A zero idle budget
/// disables pooling. Neither dropping nor reusing an encoder promises erasure.
#[derive(Clone)]
pub struct EncoderPool(Arc<Pool>);
impl Default for EncoderPool {
    fn default() -> Self {
        static DEFAULT: LazyLock<EncoderPool> =
            LazyLock::new(|| EncoderPool::new(SPARE_ENCODERS, None));
        DEFAULT.clone()
    }
}
impl std::fmt::Debug for EncoderPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncoderPool")
            .field("budget", &self.0.budget)
            .field("live", &self.0.live)
            .finish()
    }
}
impl EncoderPool {
    /// An independent pool. Zero bytes disables retention. A stream reserves
    /// a live place from negotiation until completion or drop. This limits
    /// encoder count, since actual buffer sizes vary with level and input.
    pub fn new(idle_bytes: usize, max_live: Option<usize>) -> Self {
        Self(Arc::new(Pool {
            idle: EncodersLock::new(Spares::new()),
            budget: idle_bytes,
            live: max_live.map(Concurrency::new),
        }))
    }
    pub fn budget(&self) -> usize {
        self.0.budget
    }
    pub fn idle_bytes(&self) -> usize {
        self.0.idle.lock().bytes
    }
    pub(super) fn reserve(&self) -> Result<Lease, NoPlace> {
        let place = self
            .0
            .live
            .as_ref()
            .map(Concurrency::try_acquire)
            .transpose()?;
        Ok(Lease {
            pool: self.clone(),
            _place: place,
        })
    }
}
pub(super) struct Lease {
    pub pool: EncoderPool,
    _place: Option<Place>,
}

impl Spares {
    const fn new() -> Self {
        Self {
            idle: VecDeque::new(),
            bytes: 0,
        }
    }
    /// The last one used that `fits`, which is the likeliest to be in a cache.
    fn take(&mut self, fits: impl Fn(&Idle) -> bool) -> Option<Idle> {
        let at = self.idle.iter().rposition(|entry| fits(&entry.idle))?;
        let entry = self.idle.remove(at)?;
        self.bytes -= entry.bytes;
        Some(entry.idle)
    }
    /// Give those back that it takes the place of. They are freed without the lock.
    fn keep(&mut self, entry: Charged, budget: usize) -> Vec<Charged> {
        let charge = entry.bytes;
        let mut gone = Vec::new();
        if charge > budget {
            gone.push(entry);
            return gone;
        }
        while self.bytes > budget - charge
            && let Some(oldest) = self.idle.pop_front()
        {
            self.bytes -= oldest.bytes;
            gone.push(oldest);
        }
        self.bytes += charge;
        self.idle.push_back(entry);
        gone
    }
}

impl EncoderPool {
    pub(super) fn keep(&self, idle: Idle) {
        let entry = Charged::from(idle);
        let gone = self.0.idle.lock().keep(entry, self.0.budget);
        drop(gone);
    }

    pub(super) fn gzip(&self) -> Box<Deflater> {
        let spare = self
            .0
            .idle
            .lock()
            .take(|idle| matches!(idle, Idle::Gzip(_)));
        if let Some(Idle::Gzip(mut enc)) = spare {
            enc.reset();
            return enc;
        }
        Box::new(Deflater::new())
    }

    pub(super) fn zstd(&self, level: mzstd::Level) -> io::Result<Box<mzstd::Compressor>> {
        let spare = self
            .0
            .idle
            .lock()
            .take(|idle| matches!(idle, Idle::Zstd(of, _) if *of == level));
        if let Some(Idle::Zstd(_, enc)) = spare {
            return Ok(enc);
        }
        let cfg = mzstd::EncoderConfig::default().with_level(level);
        // It refuses only a configuration, and this is none of those.
        let enc = mzstd::Compressor::new(cfg).map_err(io::Error::other)?;
        Ok(Box::new(enc))
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gzip_checkout_starts_with_empty_history() {
        let pool = EncoderPool::new(SPARE_ENCODERS, None);
        let mut previous = pool.gzip();
        let mut discarded = Vec::new();
        previous.push(&[42; 4096], &mut discarded);
        previous.flush(&mut discarded);
        previous.push(b"unfinished", &mut discarded);
        pool.keep(Idle::Gzip(previous));
        assert!(pool.idle_bytes() > 0);

        let encode = |mut encoder: Box<Deflater>| {
            let mut out = Vec::new();
            encoder.push(&[42; 1024], &mut out);
            encoder.finish(&mut out);
            out
        };
        assert_eq!(encode(pool.gzip()), encode(Box::new(Deflater::new())));
        assert_eq!(pool.idle_bytes(), 0);
    }

    #[test]
    fn pools_share_only_by_choice() {
        let pool = EncoderPool::new(SPARE_ENCODERS, Some(1));
        let other = EncoderPool::new(0, Some(1));
        let shared = pool.clone();
        let lease = pool.reserve().unwrap();
        assert!(shared.reserve().is_err());
        assert!(other.reserve().is_ok());
        drop(lease);
        assert!(shared.reserve().is_ok());
        pool.keep(Idle::Gzip(pool.gzip()));
        assert!(shared.idle_bytes() > 0);
        other.keep(Idle::Gzip(shared.gzip()));
        assert_eq!(pool.idle_bytes(), 0);
        assert_eq!(other.idle_bytes(), 0);
        assert_eq!(EncoderPool::default().budget(), SPARE_ENCODERS);
    }

    fn at(level: i32) -> Idle {
        let level = mzstd::Level::try_from(level).unwrap();
        let cfg = mzstd::EncoderConfig::default().with_level(level);
        Idle::Zstd(level, Box::new(mzstd::Compressor::new(cfg).unwrap()))
    }
    fn sized(idle: Idle, bytes: usize) -> Charged {
        Charged { idle, bytes }
    }

    #[test]
    fn charged_bytes_follow_every_return_and_checkout() {
        let mut spares = Spares::new();
        for n in 0..80 {
            if n % 3 == 0 {
                drop(spares.take(|_| true));
            } else {
                drop(spares.keep(sized(at(1), (n * 13) % 47), 35));
            }
            assert_eq!(
                spares.bytes,
                spares.idle.iter().map(|e| e.bytes).sum::<usize>()
            );
            assert!(spares.bytes <= 35);
        }
    }

    fn levels(spares: &Spares) -> Vec<Option<i32>> {
        let of = |entry: &Charged| match &entry.idle {
            Idle::Gzip(_) => None,
            Idle::Zstd(level, _) => (1..=22).find(|n| mzstd::Level::try_from(*n) == Ok(*level)),
        };
        spares.idle.iter().map(of).collect()
    }

    #[test]
    fn the_oldest_make_room_and_the_newest_is_taken() {
        let mut spares = Spares::new();
        for level in [1, 2, 3] {
            assert!(spares.keep(sized(at(level), 10), 35).is_empty());
        }
        assert_eq!(levels(&spares), [Some(1), Some(2), Some(3)]);
        // Two have to go for it.
        assert_eq!(
            spares
                .keep(sized(Idle::Gzip(Box::new(Deflater::new())), 20), 35)
                .len(),
            2
        );
        assert_eq!((levels(&spares), spares.bytes), (vec![Some(3), None], 30));
        // It is larger than everything may be together.
        assert_eq!(spares.keep(sized(at(19), 36), 35).len(), 1);
        assert_eq!(spares.bytes, 30);

        assert!(spares.take(|idle| matches!(idle, Idle::Gzip(_))).is_some());
        assert!(spares.take(|idle| matches!(idle, Idle::Gzip(_))).is_none());
        assert_eq!((levels(&spares), spares.bytes), (vec![Some(3)], 10));
        assert!(spares.keep(sized(at(3), 11), 35).is_empty());
        assert!(spares.take(|_| true).is_some());
        assert_eq!(spares.bytes, 10, "the last one that came");
    }

    /// A gzip encoder and one for zstd at the default level fit into the default budget,
    /// after a long body as well.
    #[test]
    fn the_default_pool_has_room_for_one_of_each_kind() {
        let level = mzstd::Level::try_from(crate::tuning::application::DEFAULT_ZSTD_LEVEL).unwrap();
        let mut enc = EncoderPool::default()
            .zstd(level)
            .unwrap()
            .into_session(Default::default());
        let mut x = 1_u32;
        let data: Vec<u8> = std::iter::repeat_with(|| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            b"0123456789abcdef"[(x >> 28) as usize]
        })
        .take(2 << 20)
        .collect();
        super::super::session::zstd(
            &mut enc,
            &data,
            super::super::EncoderOperation::End,
            &mut Vec::new(),
        )
        .unwrap();
        let used = Idle::Zstd(level, Box::new(enc.into_compressor()));
        let both = used.charge() + Idle::Gzip(Box::new(Deflater::new())).charge();
        assert!(both <= SPARE_ENCODERS, "{both}");
    }
}
