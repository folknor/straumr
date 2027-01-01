//! HKDF - HMAC-based Extract-and-Expand KDF (RFC 5869).

use super::Salt;
use crate::hash::{Digest, Hmac, PreparedHmac};
use straumr_base::wipe::Zeroizing;

/// Error returned by the fallible HKDF entry point [`hkdf_expand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The requested output length exceeds the RFC 5869 maximum of
    /// `255 * HashLen` bytes, which the `L/HashLen` block counter (a single
    /// octet) cannot address.
    OutputTooLong,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::OutputTooLong => f.write_str("HKDF output length exceeds 255 * HashLen"),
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

/// An HKDF pseudorandom key for digest `D`.
pub struct Prk<D: Digest>(Zeroizing<D::Output>);
crate::secret_type!(Prk<D>, 0);

impl<D: Digest> Prk<D> {
    /// Expand to a fixed output whose length is checked at compile time.
    pub fn expand_array<const N: usize>(&self, info: &[u8]) -> Zeroizing<[u8; N]> {
        const {
            assert!(N <= Prk::<D>::MAX_OUTPUT_LEN);
        }
        let mut out = Zeroizing::new([0; N]);
        expand_checked(self, info, &mut out[..]);
        out
    }

    /// Maximum number of bytes addressable by the single-octet block counter.
    pub const MAX_OUTPUT_LEN: usize = 255 * D::OUTPUT_LEN;

    /// Imports an existing pseudorandom secret that is one digest output long, such as a
    /// TLS 1.3 derived secret. The caller is responsible for the secret's provenance.
    pub fn from_output(secret: Zeroizing<D::Output>) -> Self {
        Self(secret)
    }

    /// The key itself, for whoever keeps it in a type of their own.
    pub fn into_output(self) -> Zeroizing<D::Output> {
        self.0
    }

    /// Borrows the pseudorandom key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        (*self.0).as_ref()
    }
}

/// HKDF-Extract: derives a pseudorandom key from input keying material `ikm`
/// and an optional `salt`. HMAC's key padding makes an empty salt equivalent
/// to the `HashLen` zero bytes specified by RFC 5869.
pub fn hkdf_extract<D: Digest>(Salt(salt): Salt<'_>, ikm: &[u8]) -> Prk<D> {
    Prk(Hmac::<D>::mac(crate::hash::HmacKey::new(salt), ikm).into_secret())
}

/// HKDF-Expand: expands a pseudorandom key `prk` into output keying material of
/// length `out.len()`, bound to the context `info`.
///
/// # Errors
/// Returns [`Error::OutputTooLong`] without modifying the destination if
/// it exceeds [`Prk::MAX_OUTPUT_LEN`].
pub fn hkdf_expand<D: Digest>(prk: &Prk<D>, info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    if out.len() > Prk::<D>::MAX_OUTPUT_LEN {
        return Err(Error::OutputTooLong);
    }

    expand_checked(prk, info, out);
    Ok(())
}

fn expand_checked<D: Digest>(prk: &Prk<D>, info: &[u8], out: &mut [u8]) {
    // Key the HMAC with `prk` once; each T(i) block clones this keyed state
    // rather than re-deriving the ipad/opad key schedule. `prf` holds
    // key-derived state and is wiped on drop.
    let prf = PreparedHmac::<D>::new(crate::hash::HmacKey::new(prk.as_bytes()));

    let mut prev = Zeroizing::new(D::zeroed_output());
    let mut has_prev = false;
    let mut counter: u8 = 1;
    let mut filled = 0;

    while filled < out.len() {
        // T(i) = HMAC(PRK, T(i-1) ‖ info ‖ i), on the keyed state's
        // short-message path when it fits one block.
        let ctr = [counter];
        prev = prf
            .mac_parts(&[if has_prev { (*prev).as_ref() } else { &[] }, info, &ctr])
            .into_secret();
        has_prev = true;

        let block = (*prev).as_ref();
        let take = (out.len() - filled).min(block.len());
        out[filled..filled + take].copy_from_slice(&block[..take]);
        filled += take;
        counter = counter.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use straumr_test_support::from_hex;

    #[test]
    fn oversized_expansion_preserves_output() {
        let prk = hkdf_extract::<Sha256>(Salt(b"salt"), b"ikm");
        let mut out = [0xa5; 255 * 32 + 1];
        assert_eq!(hkdf_expand(&prk, b"", &mut out), Err(Error::OutputTooLong));
        assert!(out.iter().all(|&b| b == 0xa5));
    }

    #[test]
    fn rfc5869_case1() {
        let ikm = from_hex::<22>("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let salt = from_hex::<13>("000102030405060708090a0b0c");
        let info = from_hex::<10>("f0f1f2f3f4f5f6f7f8f9");

        let prk = hkdf_extract::<Sha256>(Salt(&salt), &ikm);
        assert_eq!(
            prk.as_bytes(),
            &from_hex::<32>("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );

        let mut okm = [0u8; 42];
        hkdf_expand::<Sha256>(&prk, &info, &mut okm).unwrap();
        assert_eq!(
            okm,
            from_hex::<42>(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                 34007208d5b887185865"
            )
        );
    }

    #[test]
    fn rfc5869_case3_empty_salt_info() {
        let ikm = from_hex::<22>("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        let mut okm = [0u8; 42];
        hkdf_expand::<Sha256>(&hkdf_extract::<Sha256>(Salt(&[]), &ikm), &[], &mut okm).unwrap();
        assert_eq!(
            okm,
            from_hex::<42>(
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d\
                 9d201395faa4b61a96c8"
            )
        );
    }

    /// A key that was taken out and put back expands to the same.
    #[test]
    fn a_key_goes_out_and_comes_back() {
        let [mut direct, mut around] = [[0u8; 42]; 2];
        let prk = hkdf_extract::<Sha256>(Salt(b"salt"), b"ikm");
        hkdf_expand::<Sha256>(&prk, b"info", &mut direct).unwrap();
        let output = prk.into_output();
        assert_eq!(
            Prk::<Sha256>::from_output(output.clone()).as_bytes(),
            &output[..]
        );
        hkdf_expand::<Sha256>(&Prk::from_output(output), b"info", &mut around).unwrap();
        assert_eq!(direct, around);
    }

    #[test]
    fn short_and_zero_length_output() {
        let prk = hkdf_extract::<Sha256>(Salt(b"salt"), b"ikm");
        let mut one = [0u8; 1];
        hkdf_expand::<Sha256>(&prk, b"", &mut one).unwrap();
        // Zero-length output is a no-op (and must not panic).
        let mut none = [0u8; 0];
        hkdf_expand::<Sha256>(&prk, b"", &mut none).unwrap();
    }
}
