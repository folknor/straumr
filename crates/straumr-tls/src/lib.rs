//! Pure-Rust TLS 1.2 and 1.3 with X.509 path validation and a sans-IO core.
#![no_std]
#![deny(unsafe_code)]
#![allow(clippy::chunks_exact_to_as_chunks)]
extern crate alloc;
extern crate std;
pub mod bignum;
pub mod cipher;
mod cpu;
pub mod ct;
pub mod der;
pub mod ec;
pub mod hash;
pub mod kdf;
pub mod mlkem;
pub mod rng;
pub mod rsa;
pub mod signature_registry;
// The two roles share the connection state machine and handover helpers.
#[cfg_attr(not(all(feature = "client", feature = "server")), allow(dead_code))]
pub mod tls;
pub mod x509;
pub mod zeroize;

mod stream;
pub use stream::TlsStream;
#[cfg(feature = "ureq")]
mod connector;
mod roots;
#[cfg(feature = "ureq")]
pub use connector::TlsConnector;

/// Shared test-only helpers.
///
/// The two hex decoders are used by the tests of almost every module, but
/// *which* modules is a function of the enabled feature set - a lean
/// `--no-default-features --features der` build compiles no caller of
/// `from_hex` at all. Rather than mirror a `#[cfg(any(...))]` list of every
/// feature with such a test (which would silently go stale), those two opt out
/// of `dead_code`. The feature-specific fixtures below stay gated to exactly
/// their callers.
#[cfg(test)]
pub(crate) mod test_util {
    /// Decodes a hex string into a fixed-size byte array.
    #[allow(dead_code)]
    pub(crate) fn from_hex<const N: usize>(s: &str) -> [u8; N] {
        let bytes = s.as_bytes();
        assert_eq!(bytes.len(), 2 * N, "hex string has wrong length");
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            let hi = (bytes[2 * i] as char).to_digit(16).expect("invalid hex") as u8;
            let lo = (bytes[2 * i + 1] as char)
                .to_digit(16)
                .expect("invalid hex") as u8;
            out[i] = (hi << 4) | lo;
            i += 1;
        }
        out
    }

    /// Decodes a hex string (ignoring ASCII whitespace) into a byte vector,
    /// for variable-length fixtures such as the RFC 8448 record traces.
    #[allow(dead_code)]
    pub(crate) fn from_hex_vec(s: &str) -> alloc::vec::Vec<u8> {
        let digits: alloc::vec::Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(digits.len() % 2, 0, "hex string has odd length");
        digits
            .chunks(2)
            .map(|pair| {
                let hi = (pair[0] as char).to_digit(16).expect("invalid hex") as u8;
                let lo = (pair[1] as char).to_digit(16).expect("invalid hex") as u8;
                (hi << 4) | lo
            })
            .collect()
    }

    /// A fixed 2048-bit RSA test key (32 limbs), parsed from an embedded
    /// PKCS#1 PEM fixture. Avoids per-test key generation while keeping tests
    /// at a realistic key size.
    pub(crate) fn rsa_test_key_a() -> crate::rsa::RsaPrivateKey<32> {
        crate::rsa::RsaPrivateKey::from_pkcs1_pem(include_str!("../testdata/rsa2048_test_a.pem"))
            .expect("parse RSA-2048 test key A")
    }

    /// A second, distinct 2048-bit RSA test key.
    pub(crate) fn rsa_test_key_b() -> crate::rsa::RsaPrivateKey<32> {
        crate::rsa::RsaPrivateKey::from_pkcs1_pem(include_str!("../testdata/rsa2048_test_b.pem"))
            .expect("parse RSA-2048 test key B")
    }
}
