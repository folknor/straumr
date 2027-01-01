//! How far the cached walk of a key has come, for the tests here and, through the
//! probe, those of straumr-tls.
use super::{BlindingCache, REFRESH_INTERVAL};
use crate::ct::ConstantTimeEq;
use crate::rsa::RsaPrivateKey;
use core::sync::atomic::Ordering;

impl BlindingCache {
    /// Pairs to come before the next refresh. Waits for whoever has the cache.
    pub(in crate::rsa) fn uses_left(&self) -> u32 {
        let walk = self.walk.lock();
        if self.discarded.load(Ordering::Relaxed) {
            return 0;
        }
        walk.as_ref().map_or(0, |walk| walk.uses_left)
    }
}

/// Signs with two copies of `key` and returns what `sign` made of each. The
/// copies are alike in all that could tell their signatures apart, so whoever
/// draws nothing fresh for the blinding blinds both alike.
///
/// # Panics
/// Unless each signature took one blinding pair, the first of a new walk, and
/// the pairs differ.
pub fn assert_fresh_blinding<R>(
    key: &RsaPrivateKey,
    mut sign: impl FnMut(&RsaPrivateKey) -> R,
) -> [R; 2] {
    let copies = [key.clone(), key.clone()];
    let counters = copies
        .each_ref()
        .map(|copy| copy.blinding.counter.load(Ordering::SeqCst));
    assert_eq!(counters[0], counters[1], "the copies count alike");
    assert!(
        copies
            .iter()
            .all(|copy| copy.blinding.cache.uses_left() == 0)
    );

    let made = copies.each_ref().map(&mut sign);
    let used = copies.each_ref().map(|copy| {
        assert_eq!(
            copy.blinding.cache.uses_left(),
            REFRESH_INTERVAL - 1,
            "one signature by each copy"
        );
        let walk = copy.blinding.cache.walk.lock();
        let walk = walk.as_ref().expect("the walk of that signature");
        walk.pair.a.clone()
    });
    // Not `assert_ne!`, which would print them.
    assert!(
        !used[0].ct_eq(&used[1]).declassify(),
        "both signatures were blinded alike"
    );
    made
}
