//! Pure-Rust TLS 1.2 and 1.3 with X.509 path validation and a sans-IO core.
// `no_std` with an explicit `extern crate std`: the crate needs std (OS
// entropy, CPU-feature probes, files, threads) and does not build without
// it, but every std path is spelled out rather than taken from the prelude.
#![no_std]
#![deny(unsafe_code)]
extern crate alloc;
// Keep the built-in test attribute unambiguous for source scanners.
#[cfg_attr(test, macro_use(vec, format, println))]
extern crate std;
pub mod algorithm_oid;
// The benchmark instruments' way in (devtools/bench), compiled only when a
// bench's rustflags pass the cfg: the CPU mask outside tests and the
// selected-kernel report. No other build has this module.
#[cfg(straumr_bench)]
pub mod bench;
pub mod bignum;
mod cipher;
mod cpu;
pub mod ct;
pub use ct::Choice;
pub mod der;
pub mod ec;
pub mod hash;
mod ident;
pub mod jose;
pub mod kdf;
pub mod keys;
pub mod mldsa;
pub mod mlkem;
pub mod rng;
pub mod rsa;
pub mod signature_registry;
// The two roles share the connection state machine.
pub mod tls;

/// Compiles the examples of the README.
#[cfg(all(
    doctest,
    feature = "ureq",
    feature = "webpki-roots",
    feature = "system-trust"
))]
#[doc = include_str!("../README.md")]
struct Readme;

/// ALPN protocol identifier for HTTP/1.1.
pub const ALPN_HTTP_11: &[u8] = b"http/1.1";
/// HTTP/2 over TLS. This stack negotiates it only with TLS 1.3.
pub const ALPN_H2: &[u8] = b"h2";
pub mod x509;
mod zeroize;
pub use zeroize::{SharedSecret, Zeroize, ZeroizeOnDrop, Zeroizing};

mod stream;
pub use stream::{Awaited, SignerPause, SignerWait, TlsStream, transport_error};
#[cfg(feature = "ureq")]
mod connector;
mod roots;
#[cfg(feature = "ureq")]
pub use connector::{Secured, TlsConnector, UreqFailure};
pub use roots::{CertSha256, InvalidFingerprint, SpkiSha256};
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub use roots::{NativeRoots, RootSetting, RootsError, SkipReason, Skipped};
#[cfg(feature = "webpki-roots")]
pub use roots::{SkippedRoot, WebpkiRoots};
#[cfg(feature = "system-trust")]
mod system;
#[cfg(feature = "system-trust")]
pub use system::{ExtraRootError, ExtraRootFault, PlatformError, PlatformOperation, SystemTrust};

#[cfg(test)]
pub(crate) mod test_util {
    /// Decodes a hex string into a fixed-size byte array.
    pub(crate) fn from_hex<const N: usize>(s: &str) -> [u8; N] {
        let bytes = s.as_bytes();
        assert_eq!(bytes.len(), 2 * N, "hex string has wrong length");
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            let hi =
                u8::try_from((bytes[2 * i] as char).to_digit(16).expect("invalid hex")).unwrap();
            let lo = u8::try_from(
                (bytes[2 * i + 1] as char)
                    .to_digit(16)
                    .expect("invalid hex"),
            )
            .unwrap();
            out[i] = (hi << 4) | lo;
            i += 1;
        }
        out
    }

    /// Decodes a hex string (ignoring ASCII whitespace) into a byte vector,
    /// for variable-length fixtures such as the RFC 8448 record traces.
    pub(crate) fn from_hex_vec(s: &str) -> alloc::vec::Vec<u8> {
        let digits: alloc::vec::Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(digits.len() % 2, 0, "hex string has odd length");
        digits
            .chunks(2)
            .map(|pair| {
                let hi =
                    u8::try_from((pair[0] as char).to_digit(16).expect("invalid hex")).unwrap();
                let lo =
                    u8::try_from((pair[1] as char).to_digit(16).expect("invalid hex")).unwrap();
                (hi << 4) | lo
            })
            .collect()
    }

    /// The P-384 test key `label` names: the same key for the same label.
    pub(crate) fn p384_key(label: &[u8]) -> crate::ec::BoxedEcdsaPrivateKey {
        let mut rng = crate::rng::HmacDrbg::<crate::hash::Sha256>::fixed(label, b"p384", &[]);
        crate::ec::BoxedEcdsaPrivateKey::try_generate(crate::ec::CurveId::P384, &mut rng).unwrap()
    }

    /// A fixed 2048-bit RSA test key (32 limbs), parsed from an embedded
    /// PKCS#1 PEM fixture. Avoids per-test key generation while keeping tests
    /// at a realistic key size.
    pub(crate) fn rsa_test_key_a() -> crate::rsa::BoxedRsaPrivateKey {
        crate::rsa::BoxedRsaPrivateKey::from_pkcs1_pem(include_str!(
            "../testdata/rsa2048_test_a.pem"
        ))
        .expect("parse RSA-2048 test key A")
    }

    /// A second, distinct 2048-bit RSA test key.
    pub(crate) fn rsa_test_key_b() -> crate::rsa::BoxedRsaPrivateKey {
        crate::rsa::BoxedRsaPrivateKey::from_pkcs1_pem(include_str!(
            "../testdata/rsa2048_test_b.pem"
        ))
        .expect("parse RSA-2048 test key B")
    }
}

#[cfg(test)]
mod wycheproof;
