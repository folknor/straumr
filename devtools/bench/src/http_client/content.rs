//! What the bodies of this family are made of. Both ends know it, so each can
//! check what it was sent at the ends of every piece, whatever its size.

use crate::common::Failure;
use std::path::Path;
use std::sync::{Arc, LazyLock};

/// The most a peer sends in one frame or chunk, and more than one read of the
/// client takes.
pub const PIECE: usize = 16 * 1024;

/// A pattern with no period that a frame or a buffer has.
const PERIOD: usize = 251;

static PATTERN: LazyLock<Vec<u8>> = LazyLock::new(|| {
    (0..PERIOD + 4 * PIECE)
        .map(|i| u8::try_from(i % PERIOD).unwrap_or(0))
        .collect()
});

/// A body of a known length.
#[derive(Clone)]
pub enum Content {
    /// Byte `i` is `i` modulo a prime.
    Pattern(u64),
    File(Arc<[u8]>),
}

impl Content {
    pub fn pattern(len: u64) -> Self {
        Self::Pattern(len)
    }

    pub fn file(path: &Path) -> Result<Self, Failure> {
        Ok(Self::File(
            straumr_bench::fixture::Fixture::Roads.read(path)?.into(),
        ))
    }

    pub fn len(&self) -> u64 {
        match self {
            Self::Pattern(len) => *len,
            Self::File(bytes) => bytes.len() as u64,
        }
    }

    /// Up to `n` bytes, at most [`PIECE`], from `at` on. Past the end there is
    /// the pattern all the same, for an answer that is too long.
    pub fn piece(&self, at: u64, n: usize) -> &[u8] {
        let n = n.min(PIECE);
        match self {
            Self::Pattern(_) => {
                let from = usize::try_from(at % PERIOD as u64).unwrap_or(0);
                PATTERN.get(from..from + n).unwrap_or_default()
            }
            Self::File(bytes) => {
                let from = usize::try_from(at).unwrap_or(usize::MAX).min(bytes.len());
                bytes
                    .get(from..)
                    .unwrap_or_default()
                    .get(..n)
                    .unwrap_or_else(|| bytes.get(from..).unwrap_or_default())
            }
        }
    }

    fn at(&self, at: u64) -> Option<u8> {
        (at < self.len()).then(|| self.piece(at, 1).first().copied())?
    }

    /// Whether `piece` can be what comes at `at`, by its first and last byte.
    pub fn check(&self, at: u64, piece: &[u8]) -> Result<(), Failure> {
        let (Some(first), Some(last)) = (piece.first(), piece.last()) else {
            return Ok(());
        };
        let end = at + piece.len() as u64 - 1;
        if self.at(at) == Some(*first) && self.at(end) == Some(*last) {
            Ok(())
        } else {
            Err(format!(
                "the body has something else at bytes {at} to {end} of {}",
                self.len()
            )
            .into())
        }
    }
}
