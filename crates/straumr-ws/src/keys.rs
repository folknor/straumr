//! Unpredictable values a client needs: masking keys (RFC 6455 section
//! 5.3) and the handshake nonce (section 4.1).
//!
//! Two key sources, chosen at construction:
//!
//! - **The OS, in batches** (`Connection::client`): 1 KiB (256 keys) per
//!   refill through the `getrandom` crate. The batch lives on the heap, so an
//!   idle connection can release it. A refill that fails refuses the send;
//!   there is never a weaker fallback.
//! - **A caller seed** (`Connection::client_with_seed`, tests): SHA-1 in
//!   counter mode over the 32-byte secret seed, five keys per digest,
//!   deterministic for a given seed.
//!
//! The purpose of masking is that a peer cannot predict the keys of frames
//! it has not seen; it is not encryption.
use std::{fmt, sync::Arc, vec::Vec};

use straumr_tls::hash::{Digest, Sha1};

use crate::WsError;

/// The GUID RFC 6455 section 1.3 appends to the client's key.
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// A `Sec-WebSocket-Accept` value: base64 of
/// `SHA-1(key || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")`, always 28 ASCII
/// characters.
///
/// # Examples
///
/// ```
/// let accept = straumr_ws::accept_key(b"dGhlIHNhbXBsZSBub25jZQ==");
/// assert_eq!(accept.as_str(), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="); // RFC 6455 section 1.3
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AcceptKey([u8; 28]);

impl AcceptKey {
    /// The value as text.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::accept_key(b"x").as_str().len(), 28);
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).unwrap_or("")
    }

    /// The value as bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::accept_key(b"x").as_bytes().len(), 28);
    /// ```
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for AcceptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AcceptKey").field(&self.as_str()).finish()
    }
}

impl fmt::Display for AcceptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Computes the `Sec-WebSocket-Accept` value for a client's
/// `Sec-WebSocket-Key`. Validation of the key is
/// [`ServerHandshake`](crate::ServerHandshake)'s job; this is the bare computation.
///
/// # Examples
///
/// ```
/// assert_eq!(
///     straumr_ws::accept_key(b"dGhlIHNhbXBsZSBub25jZQ==").as_str(),
///     "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
/// );
/// ```
#[must_use]
pub fn accept_key(key: &[u8]) -> AcceptKey {
    let mut h = Sha1::new();
    h.update(key);
    h.update(GUID);
    let digest = h.finalize();
    AcceptKey(encode_base64(&digest))
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn is_opening_key(key: &[u8]) -> bool {
    // A 16-byte nonce uses 21 full sextets and two bits in the last
    // sextet. Its four unused bits must be zero before the two pads.
    let [prefix @ .., tail, b'=', b'='] = key else {
        return false;
    };
    prefix.len() == 21
        && prefix.iter().all(|byte| BASE64_ALPHABET.contains(byte))
        && matches!(tail, b'A' | b'Q' | b'g' | b'w')
}

pub(crate) fn encode_base64<const N: usize>(input: &[u8]) -> [u8; N] {
    assert_eq!(N, input.len().div_ceil(3) * 4);
    let mut output = [b'='; N];
    for (bytes, encoded) in input.chunks(3).zip(output.as_chunks_mut::<4>().0) {
        let a = bytes[0];
        let b = bytes.get(1).copied().unwrap_or(0);
        let c = bytes.get(2).copied().unwrap_or(0);
        encoded[0] = BASE64_ALPHABET[usize::from(a >> 2)];
        encoded[1] = BASE64_ALPHABET[usize::from((a & 3) << 4 | b >> 4)];
        if bytes.len() >= 2 {
            encoded[2] = BASE64_ALPHABET[usize::from((b & 15) << 2 | c >> 6)];
        }
        if bytes.len() == 3 {
            encoded[3] = BASE64_ALPHABET[usize::from(c & 63)];
        }
    }
    output
}

pub(crate) type Entropy = dyn Fn(&mut [u8]) -> Result<(), WsError> + Send + Sync;

pub(crate) fn fill_entropy(source: Option<&Entropy>, dest: &mut [u8]) -> Result<(), WsError> {
    match source {
        Some(fill) => fill(dest),
        None => getrandom::fill(dest)
            .inspect_err(|_| {
                straumr_diagnostics::report!(straumr_diagnostics::Event::EntropyUnavailable);
            })
            .map_err(|_| WsError::RandomUnavailable),
    }
}

pub(crate) fn opening_nonce(source: Option<&Entropy>) -> Result<[u8; 16], WsError> {
    let mut nonce = [0; 16];
    fill_entropy(source, &mut nonce)?;
    Ok(nonce)
}

/// Keys drawn from the OS per refill: 256 keys.
const OS_BATCH: usize = 1024;

pub(crate) enum MaskGen {
    /// SHA-1 counter mode over a caller seed.
    Derived {
        seed: [u8; 32],
        counter: u64,
        pool: [u8; 20],
        used: usize,
    },
    /// Batches from a caller-supplied source or the operating system.
    Batched {
        pool: Vec<u8>,
        used: usize,
        source: Option<Arc<Entropy>>,
    },
}

impl MaskGen {
    pub(crate) const fn new(seed: [u8; 32]) -> Self {
        Self::Derived {
            seed,
            counter: 0,
            pool: [0; 20],
            used: 20,
        }
    }

    /// Keys from the OS, the first batch drawn now so a failing source is
    /// reported at construction. `None` when the source fails.
    pub(crate) fn from_os() -> Option<Self> {
        Self::from_source(None).ok()
    }

    pub(crate) fn from_source(source: Option<Arc<Entropy>>) -> Result<Self, WsError> {
        // budget: fixed: `OS_BATCH`
        let mut pool = std::vec![0u8; OS_BATCH];
        if let Err(error) = fill_entropy(source.as_deref(), &mut pool) {
            pool.fill(0);
            let _wiped = core::hint::black_box(&mut pool);
            return Err(error);
        }
        Ok(Self::Batched {
            pool,
            used: 0,
            source,
        })
    }

    /// Overwrites the secret state and the unused keys with zeros.
    pub(crate) fn wipe(&mut self) {
        match self {
            Self::Derived {
                seed, pool, used, ..
            } => {
                *seed = [0; 32];
                *pool = [0; 20];
                *used = pool.len();
                let _ = core::hint::black_box(seed);
                let _ = core::hint::black_box(pool);
            }
            Self::Batched { pool, used, .. } => {
                pool.iter_mut().for_each(|b| *b = 0);
                *used = pool.len();
                let _ = core::hint::black_box(pool);
            }
        }
    }

    /// Frees an OS batch; the next key refills it.
    pub(crate) fn release(&mut self) {
        if let Self::Batched { pool, used, .. } = self {
            pool.iter_mut().for_each(|b| *b = 0);
            drop(core::mem::take(pool));
            *used = 0;
        }
    }

    /// Heap bytes held.
    pub(crate) fn heap(&self) -> usize {
        match self {
            Self::Derived { .. } => 0,
            Self::Batched { pool, .. } => pool.capacity(),
        }
    }

    /// The next key, or `None` when the OS source fails on a refill.
    pub(crate) fn next_key(&mut self) -> Option<[u8; 4]> {
        match self {
            Self::Derived {
                seed,
                counter,
                pool,
                used,
            } => {
                if *used + 4 > pool.len() {
                    let mut h = Sha1::new();
                    h.update(seed.as_slice());
                    h.update(&counter.to_le_bytes());
                    *pool = h.finalize();
                    *counter = counter.wrapping_add(1);
                    *used = 0;
                }
                let k = take4(pool, *used);
                *used += 4;
                Some(k)
            }
            Self::Batched { pool, used, source } => {
                if *used + 4 > pool.len() {
                    if pool.len() < OS_BATCH {
                        // budget: fixed: `OS_BATCH`
                        pool.resize(OS_BATCH, 0);
                    }
                    *used = pool.len();
                    if fill_entropy(source.as_deref(), pool).is_err() {
                        pool.fill(0);
                        return None;
                    }
                    *used = 0;
                }
                let k = take4(pool, *used);
                // Each key is used once: clear it from the batch.
                if let Some(spent) = pool.get_mut(*used..*used + 4) {
                    spent.fill(0);
                }
                *used += 4;
                Some(k)
            }
        }
    }
}

fn take4(pool: &[u8], at: usize) -> [u8; 4] {
    let mut k = [0u8; 4];
    if let Some(src) = pool.get(at..at + 4) {
        k.copy_from_slice(src);
    }
    k
}

/// A 32-byte seed from the operating system's cryptographic random
/// source, or `None` when that source fails.
#[cfg(test)]
pub(crate) fn os_seed() -> Option<[u8; 32]> {
    let mut seed = [0u8; 32];
    fill_entropy(None, &mut seed).ok()?;
    Some(seed)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn test_mask_keys_same_seed_deterministic_and_distinct() {
        let mut a = MaskGen::new([1; 32]);
        let mut b = MaskGen::new([1; 32]);
        let mut c = MaskGen::new([2; 32]);
        let mut seen = BTreeSet::new();
        for _ in 0..10_000 {
            let k = a.next_key().unwrap();
            assert_eq!(Some(k), b.next_key());
            assert_ne!(Some(k), c.next_key());
            let _ = seen.insert(k);
        }
        // 10,000 draws from 2^32 values: collisions are possible but rare.
        assert!(seen.len() > 9_980);
    }
    #[test]
    fn test_os_keys_distinct_across_refills() {
        let mut g = MaskGen::from_os().unwrap();
        let mut seen = BTreeSet::new();
        for _ in 0..2_000 {
            let _ = seen.insert(g.next_key().unwrap());
        }
        assert!(seen.len() > 1_990);
        assert_eq!(g.heap(), OS_BATCH);
        g.release();
        assert_eq!(g.heap(), 0);
        assert!(g.next_key().is_some());
        g.wipe();
    }
    #[test]
    fn failed_refill_after_release_discards_partial_output() {
        use std::sync::atomic::{AtomicU8, Ordering};

        let calls = AtomicU8::new(0);
        let mut masks = MaskGen::from_source(Some(Arc::new(move |bytes| {
            let call = calls.fetch_add(1, Ordering::Relaxed);
            bytes.fill(call + 1);
            if call == 1 {
                Err(WsError::RandomUnavailable)
            } else {
                Ok(())
            }
        })))
        .unwrap();
        assert_eq!(masks.next_key(), Some([1; 4]));
        masks.release();
        assert_eq!(masks.next_key(), None);
        assert_eq!(masks.next_key(), Some([3; 4]));
    }

    #[test]
    fn test_os_seed_two_draws_differ() {
        let (a, b) = (os_seed().unwrap(), os_seed().unwrap());
        assert_ne!(a, b);
        assert_ne!(a, [0; 32]);
    }
}
