//! Encoders that no body needs at the moment. To make a new one for each body is the
//! costliest allocation of the web layer, and one so large goes through `mmap` under glibc.
//!
//! All threads have them together. Encoding takes the processor and waits for nothing, so
//! about as many encoders are at work at once as there are cores, on however many threads
//! that is. An encoder for each thread would lie idle on most of them.
//!
//! What is bounded here is only what nobody uses. A body that is under way has an encoder of
//! its own for as long as it takes.
use super::deflate::Deflater;
use crate::{
    locks::EncodersLock,
    tuning::web::{SPARE_CHARGE, SPARE_ENCODERS},
};
use std::{collections::VecDeque, io, sync::OnceLock, thread};

/// Without anything of the body it had last but what the next [start](gzip) removes.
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
static SPARES: EncodersLock<Spares> = EncodersLock::new(Spares::new());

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

/// For the next body, whichever that is.
pub(super) fn keep(idle: Idle) {
    static BUDGET: OnceLock<usize> = OnceLock::new();
    let budget = *BUDGET.get_or_init(|| {
        let cores = thread::available_parallelism().map_or(1, usize::from);
        cores.saturating_mul(SPARE_ENCODERS)
    });
    let entry = Charged::from(idle);
    let gone = SPARES.lock().keep(entry, budget);
    drop(gone);
}

pub(super) fn gzip() -> Box<Deflater> {
    let spare = SPARES.lock().take(|idle| matches!(idle, Idle::Gzip(_)));
    if let Some(Idle::Gzip(mut enc)) = spare {
        enc.reset();
        return enc;
    }
    Box::new(Deflater::new())
}

pub(super) fn zstd(level: mzstd::Level) -> io::Result<Box<mzstd::Compressor>> {
    let spare = SPARES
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

#[cfg(test)]
mod tests {
    use super::*;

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

    /// A gzip encoder and one for zstd at the default level fit into the share of a core,
    /// after a long body as well.
    #[test]
    fn a_core_has_room_for_one_of_each_kind() {
        let level = mzstd::Level::try_from(crate::tuning::web::DEFAULT_ZSTD_LEVEL).unwrap();
        let mut enc = zstd(level).unwrap().into_session(Default::default());
        let mut x = 1_u32;
        let data: Vec<u8> = std::iter::repeat_with(|| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            b"0123456789abcdef"[(x >> 28) as usize]
        })
        .take(2 << 20)
        .collect();
        super::super::zstd(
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
