//! Masking keys (RFC 6455 section 5.3).
//!
//! They come from an entropy source, the system's or the caller's, in batches of 256.
//! An idle connection can release the batch. A failed refill refuses the send.
//!
//! The purpose of masking is that a peer cannot predict the keys of frames
//! it has not seen; it is not encryption.

use straumr_base::entropy::EntropyError;
use straumr_base::entropy::EntropySource as _;
use straumr_base::wipe::{Zeroize, Zeroizing};

use crate::tuning::OS_BATCH;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct MaskKey(pub(super) [u8; 4]);

impl core::fmt::Debug for MaskKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MaskKey(..)")
    }
}

impl Zeroize for MaskKey {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

const WIDTH: usize = size_of::<MaskKey>();
const _: () = assert!(OS_BATCH > 0 && OS_BATCH.is_multiple_of(WIDTH));

pub(super) struct MaskGen {
    /// Empty, or one batch, whose size is fixed.
    pool: Zeroizing<Vec<u8>>,
    /// How many keys of the batch are spent.
    used: usize,
    source: straumr_base::entropy::SharedEntropy,
}

impl MaskGen {
    pub(super) fn from_source(
        source: straumr_base::entropy::SharedEntropy,
    ) -> Result<Self, EntropyError> {
        // configured: one batch
        let mut pool = Zeroizing::new(vec![0u8; OS_BATCH]);
        crate::reports::draw(&source, &mut pool)?;
        Ok(Self {
            pool,
            used: 0,
            source,
        })
    }

    /// Overwrites unused keys before teardown. The next draw refills.
    pub(super) fn wipe(&mut self) {
        self.pool.zeroize();
        self.used = 0;
    }

    /// Frees the batch, forcing a refill on the next draw.
    pub(super) fn release(&mut self) {
        self.pool = Zeroizing::default();
        self.used = 0;
    }

    /// Heap bytes held.
    pub(super) fn heap(&self) -> usize {
        self.pool.capacity()
    }

    /// The next key, or an error when the source fails on a refill.
    pub(super) fn next_key(&mut self) -> Result<MaskKey, EntropyError> {
        let Self { pool, used, source } = self;
        if *used == pool.as_chunks::<WIDTH>().0.len() {
            if pool.len() < OS_BATCH {
                // configured: one batch
                pool.resize(OS_BATCH, 0);
            }
            *used = 0;
            if let Err(error) = source.try_fill(pool) {
                // An empty batch, so that the next draw fills it again.
                pool.zeroize();
                return Err(error);
            }
        }
        let spent: &mut [u8; 4] = &mut pool.as_chunks_mut::<WIDTH>().0[*used];
        let key = *spent;
        spent.zeroize();
        *used += 1;
        Ok(MaskKey(key))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use straumr_base::entropy::entropy_source;

    #[test]
    fn test_os_keys_distinct_across_refills() {
        let mut g = MaskGen::from_source(straumr_base::entropy::SharedEntropy::default()).unwrap();
        let mut seen = BTreeSet::new();
        for _ in 0..2_000 {
            let _ = seen.insert(g.next_key().unwrap());
        }
        assert!(seen.len() > 1_990);
        assert_eq!(g.heap(), OS_BATCH);
        g.release();
        assert_eq!(g.heap(), 0);
        assert!(g.next_key().is_ok());
        g.wipe();
    }

    /// A batch that is used up and cannot be filled again gives no key, however
    /// often it is asked, and then only keys of the next good batch.
    #[test]
    fn failed_refills_of_a_used_batch_give_no_key() {
        use std::sync::atomic::{AtomicU8, Ordering};

        let calls = AtomicU8::new(0);
        let mut masks = MaskGen::from_source(entropy_source(move |bytes| {
            let call = calls.fetch_add(1, Ordering::Relaxed);
            bytes.fill(call + 1);
            if (1..=2).contains(&call) {
                Err(EntropyError::Os(7))
            } else {
                Ok(())
            }
        }))
        .unwrap();
        for _ in 0..OS_BATCH / 4 {
            assert_eq!(masks.next_key(), Ok(MaskKey([1; 4])));
        }
        assert_eq!(masks.next_key(), Err(EntropyError::Os(7)));
        assert_eq!(masks.next_key(), Err(EntropyError::Os(7)));
        assert_eq!(masks.next_key(), Ok(MaskKey([4; 4])));
        // A wiped batch gives none of its keys either.
        masks.wipe();
        assert_eq!(masks.next_key(), Ok(MaskKey([5; 4])));
    }

    #[test]
    fn failed_refill_after_release_discards_partial_output() {
        use std::sync::atomic::{AtomicU8, Ordering};

        let calls = AtomicU8::new(0);
        let mut masks = MaskGen::from_source(entropy_source(move |bytes| {
            let call = calls.fetch_add(1, Ordering::Relaxed);
            bytes.fill(call + 1);
            if call == 1 {
                Err(EntropyError::Os(7))
            } else {
                Ok(())
            }
        }))
        .unwrap();
        assert_eq!(masks.next_key(), Ok(MaskKey([1; 4])));
        masks.release();
        assert_eq!(masks.next_key(), Err(EntropyError::Os(7)));
        assert_eq!(masks.next_key(), Ok(MaskKey([3; 4])));
    }
}
