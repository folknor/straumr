//! Unpredictable values a client needs: masking keys (RFC 6455 section
//! 5.3) and the handshake nonce (section 4.1).
//!
//! Masking keys come from an entropy source, the system's or the caller's, in batches of 256.
//! An idle connection can release the batch. A failed refill refuses the send.
//!
//! The purpose of masking is that a peer cannot predict the keys of frames
//! it has not seen; it is not encryption.
use std::{fmt, sync::Arc, vec::Vec};

use straumr_crypto::{
    Zeroize, Zeroizing,
    hash::{Digest, Sha1},
    rng::{EntropySource, RngError},
};

use crate::{WsError, tuning::OS_BATCH};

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

fn fill_entropy(source: &dyn EntropySource, dest: &mut [u8]) -> Result<(), RngError> {
    source.try_fill(dest).inspect_err(|_| {
        // It has no connection: a source can be asked before there is one, and by others.
        crate::reports::Report::EntropyUnavailable.send(0);
    })
}

pub(crate) fn opening_nonce(source: &dyn EntropySource) -> Result<[u8; 16], WsError> {
    let mut nonce = [0; 16];
    fill_entropy(source, &mut nonce).map_err(WsError::RandomUnavailable)?;
    Ok(nonce)
}

pub(crate) struct MaskGen {
    pool: Zeroizing<Vec<u8>>,
    used: usize,
    source: Arc<dyn EntropySource>,
}

impl MaskGen {
    pub(crate) fn from_source(source: Arc<dyn EntropySource>) -> Result<Self, WsError> {
        // budget: fixed: `OS_BATCH`
        let mut pool = Zeroizing::new(std::vec![0u8; OS_BATCH]);
        fill_entropy(&*source, &mut pool).map_err(WsError::RandomUnavailable)?;
        Ok(Self {
            pool,
            used: 0,
            source,
        })
    }

    /// Overwrites unused keys before teardown. The next draw refills.
    pub(crate) fn wipe(&mut self) {
        self.pool.zeroize();
        self.used = 0;
    }

    /// Frees the batch, forcing a refill on the next draw.
    pub(crate) fn release(&mut self) {
        self.pool = Zeroizing::default();
        self.used = 0;
    }

    /// Heap bytes held.
    pub(crate) fn heap(&self) -> usize {
        self.pool.capacity()
    }

    /// The next key, or an error when the source fails on a refill.
    pub(crate) fn next_key(&mut self) -> Result<[u8; 4], RngError> {
        let Self { pool, used, source } = self;
        if *used + 4 > pool.len() {
            if pool.len() < OS_BATCH {
                // budget: fixed: `OS_BATCH`
                pool.resize(OS_BATCH, 0);
            }
            *used = 0;
            if let Err(error) = fill_entropy(&**source, pool) {
                // An empty batch, so that the next draw fills it again.
                pool.zeroize();
                return Err(error);
            }
        }
        let k = take4(pool, *used);
        // Each key is used once: clear it from the batch.
        if let Some(spent) = pool.get_mut(*used..*used + 4) {
            spent.zeroize();
        }
        *used += 4;
        Ok(k)
    }
}

fn take4(pool: &[u8], at: usize) -> [u8; 4] {
    let mut k = [0u8; 4];
    if let Some(src) = pool.get(at..at + 4) {
        k.copy_from_slice(src);
    }
    k
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use straumr_crypto::rng::{OsRng, entropy_source};

    #[test]
    fn test_os_keys_distinct_across_refills() {
        let mut g = MaskGen::from_source(Arc::new(OsRng)).unwrap();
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
                Err(RngError::Os(7))
            } else {
                Ok(())
            }
        }))
        .unwrap();
        for _ in 0..OS_BATCH / 4 {
            assert_eq!(masks.next_key(), Ok([1; 4]));
        }
        assert_eq!(masks.next_key(), Err(RngError::Os(7)));
        assert_eq!(masks.next_key(), Err(RngError::Os(7)));
        assert_eq!(masks.next_key(), Ok([4; 4]));
        // A wiped batch gives none of its keys either.
        masks.wipe();
        assert_eq!(masks.next_key(), Ok([5; 4]));
    }

    #[test]
    fn failed_refill_after_release_discards_partial_output() {
        use std::sync::atomic::{AtomicU8, Ordering};

        let calls = AtomicU8::new(0);
        let mut masks = MaskGen::from_source(entropy_source(move |bytes| {
            let call = calls.fetch_add(1, Ordering::Relaxed);
            bytes.fill(call + 1);
            if call == 1 {
                Err(RngError::Os(7))
            } else {
                Ok(())
            }
        }))
        .unwrap();
        assert_eq!(masks.next_key(), Ok([1; 4]));
        masks.release();
        assert_eq!(masks.next_key(), Err(RngError::Os(7)));
        assert_eq!(masks.next_key(), Ok([3; 4]));
    }
}
