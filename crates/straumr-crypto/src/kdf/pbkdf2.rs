//! PBKDF2 - Password-Based Key Derivation Function 2 (RFC 8018 §5.2).

use super::{Password, Salt};
use crate::hash::{Digest, PreparedHmac};
use core::num::NonZeroU32;

/// Error returned by [`pbkdf2`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// RFC 8018 §5.2 requires a positive derived key length.
    EmptyOutput,
    /// `out.len()` would need more than `2^32 - 1` output blocks, which the
    /// RFC 8018 §5.2 32-bit block counter cannot address.
    OutputTooLong,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::EmptyOutput => f.write_str("PBKDF2 requires a nonempty output"),
            Error::OutputTooLong => {
                f.write_str("PBKDF2 output length exceeds RFC 8018 §5.2 limit (2^32 - 1 blocks)")
            }
        }
    }
}

impl core::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Error {}

/// Derives a key of length `out.len()` from `password` and `salt` using
/// PBKDF2 with `iterations` rounds of HMAC-`D` as the PRF.
///
/// Higher iteration counts increase the cost of brute-force guessing; pick the
/// largest value tolerable for your latency budget.
///
/// Returns [`Error::EmptyOutput`] when `out` is empty, and
/// [`Error::OutputTooLong`] when `out.len()` exceeds the RFC 8018 §5.2
/// block-counter limit (`(2^32 - 1) * hlen` bytes); `out` is left untouched
/// on error.
///
/// ```
/// use straumr_crypto::hash::Sha256;
/// use straumr_crypto::kdf::{Password,Salt, pbkdf2_array};
/// use core::num::NonZeroU32;
///
/// let mut key = [0; 32];
/// pbkdf2_array::<Sha256, 32>(Password(b"password"), Salt(b"salt"), NonZeroU32::new(4096).unwrap(), &mut key);
/// ```
pub fn pbkdf2<D: Digest>(
    Password(password): Password<'_>,
    Salt(salt): Salt<'_>,
    iterations: NonZeroU32,
    out: &mut [u8],
) -> Result<(), Error> {
    if out.is_empty() {
        return Err(Error::EmptyOutput);
    }

    let hlen = D::OUTPUT_LEN;
    // RFC 8018 §5.2 step 1: derived-key length must fit within the
    // 32-bit block counter. The maximum is (2^32 - 1) * hlen bytes.
    let max_len = (u32::MAX as usize).saturating_mul(hlen);
    if out.len() > max_len {
        return Err(Error::OutputTooLong);
    }

    derive::<D>(password, salt, iterations, out);
    Ok(())
}

/// Derives a fixed-size key into caller-owned storage. The length must
/// be positive and fit the RFC 8018 block counter at compile time.
pub fn pbkdf2_array<D: Digest, const N: usize>(
    Password(password): Password<'_>,
    Salt(salt): Salt<'_>,
    iterations: NonZeroU32,
    out: &mut [u8; N],
) {
    const {
        assert!(N > 0 && N.div_ceil(D::OUTPUT_LEN) <= u32::MAX as usize);
    }
    derive::<D>(password, salt, iterations, out);
}

fn derive<D: Digest>(password: &[u8], salt: &[u8], iterations: NonZeroU32, out: &mut [u8]) {
    let hlen = D::OUTPUT_LEN;
    // Key the HMAC with the password exactly once. Each U_j is then a cheap
    // `clone()` of this keyed state, which skips re-deriving the ipad/opad
    // key schedule (two extra compressions) on every one of the `iterations`
    // rounds. `prf` holds password-derived state and is wiped on drop.
    let prf = PreparedHmac::<D>::new(crate::hash::HmacKey::new(password));

    // The length check above bounds the chunk count by 2^32 - 1, the length
    // of `block_counters()`, so the zip never truncates `out`. (The previous
    // `checked_add(1).expect(..)` after every block panicked right after
    // filling the very last legal block, at exactly (2^32 - 1)·hLen bytes.)
    debug_assert!(out.len().div_ceil(hlen) <= u32::MAX as usize);
    for (chunk, block_index) in out.chunks_mut(hlen).zip(block_counters()) {
        derive_block::<D>(&prf, salt, iterations, block_index, chunk);
    }
}

/// The RFC 8018 §5.2 block counters `1, 2, ..., 2^32 − 1`, without ever
/// computing the out-of-range successor of the last one.
fn block_counters() -> core::ops::RangeInclusive<u32> {
    1..=u32::MAX
}

/// Computes one PBKDF2 output block `T_i = U_1 ^ U_2 ^ ... ^ U_c` and copies its
/// leading bytes into `out` (which is at most one digest long). `prf` is the
/// HMAC already keyed with the password; each `U_j` clones it.
fn derive_block<D: Digest>(
    prf: &PreparedHmac<D>,
    salt: &[u8],
    iterations: core::num::NonZeroU32,
    index: u32,
    out: &mut [u8],
) {
    // U_1 = PRF(password, salt || INT_32_BE(index))
    let mut u = prf.mac_parts(&[salt, &index.to_be_bytes()]).into_secret();

    let mut acc = u.clone(); // running XOR, starts at U_1
    // U_j = PRF(password, U_{j-1}) for j = 2..=c, XORed into `acc` - on bare
    // compressions over a pre-padded block for SHA-1/SHA-2.
    let remaining = iterations.get() - 1;
    prf.iterate_xor(&mut u, &mut acc, remaining);

    let n = out.len().min((*acc).as_ref().len());
    out[..n].copy_from_slice(&(*acc).as_ref()[..n]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use straumr_test_support::from_hex;

    /// The counter sequence covers exactly the 2^32 - 1 legal block indices
    /// and ends at u32::MAX without overflowing (the old per-block
    /// `checked_add(1).expect(..)` panicked after the last legal block). The
    /// full-length output itself (~137 GB for SHA-256) is not testable.
    #[test]
    fn block_counters_cover_full_range_without_overflow() {
        let mut c = block_counters();
        assert_eq!(c.next(), Some(1));
        assert_eq!(
            c.size_hint(),
            (u32::MAX as usize - 1, Some(u32::MAX as usize - 1))
        );
        let mut tail = block_counters().skip(u32::MAX as usize - 2);
        assert_eq!(tail.next(), Some(u32::MAX - 1));
        assert_eq!(tail.next(), Some(u32::MAX));
        assert_eq!(tail.next(), None);
    }

    // Well-known PBKDF2-HMAC-SHA256 test vectors.

    #[test]
    fn sha256_c1() {
        let mut out = [0u8; 32];
        pbkdf2::<Sha256>(
            Password(b"password"),
            Salt(b"salt"),
            NonZeroU32::new(1).unwrap(),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out,
            from_hex::<32>("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
        );
    }

    #[test]
    fn sha256_c2() {
        let mut out = [0u8; 32];
        pbkdf2::<Sha256>(
            Password(b"password"),
            Salt(b"salt"),
            NonZeroU32::new(2).unwrap(),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out,
            from_hex::<32>("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")
        );
    }

    #[test]
    fn sha256_c4096() {
        let mut out = [0u8; 32];
        pbkdf2::<Sha256>(
            Password(b"password"),
            Salt(b"salt"),
            NonZeroU32::new(4096).unwrap(),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out,
            from_hex::<32>("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
        );
    }

    #[test]
    fn sha256_multiblock_output() {
        // 40-byte output spans two SHA-256 digest blocks.
        let mut out = [0u8; 40];
        pbkdf2::<Sha256>(
            Password(b"passwordPASSWORDpassword"),
            Salt(b"saltSALTsaltSALTsaltSALTsaltSALTsalt"),
            NonZeroU32::new(4096).unwrap(),
            &mut out,
        )
        .unwrap();
        assert_eq!(
            out,
            from_hex::<40>(
                "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1\
                 c635518c7dac47e9"
            )
        );
    }

    #[test]
    fn request_boundary_requires_positive_key_length() {
        assert_eq!(
            pbkdf2::<Sha256>(
                Password(b"pw"),
                Salt(b"salt"),
                NonZeroU32::new(1).unwrap(),
                &mut []
            ),
            Err(Error::EmptyOutput)
        );
        let mut byte = [0];
        pbkdf2::<Sha256>(
            Password(b"password"),
            Salt(b"salt"),
            NonZeroU32::new(1).unwrap(),
            &mut byte,
        )
        .unwrap();
        assert_eq!(byte, [0x12]);
    }

    #[test]
    fn partial_block_output() {
        // Output shorter than one digest must match the prefix of a full block.
        let mut full = [0u8; 32];
        pbkdf2::<Sha256>(
            Password(b"pw"),
            Salt(b"salt"),
            NonZeroU32::new(10).unwrap(),
            &mut full,
        )
        .unwrap();
        let mut short = [0u8; 20];
        pbkdf2::<Sha256>(
            Password(b"pw"),
            Salt(b"salt"),
            NonZeroU32::new(10).unwrap(),
            &mut short,
        )
        .unwrap();
        assert_eq!(short, full[..20]);
    }
}
