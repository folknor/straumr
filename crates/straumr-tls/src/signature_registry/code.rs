//! The code points of signature schemes, as they are on the wire.

/// A TLS signature scheme code point (RFC 8446 §4.2.3).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct SignatureScheme(u16);

impl SignatureScheme {
    /// The number that it has on the wire.
    pub const fn codepoint(self) -> u16 {
        self.0
    }
}

macro_rules! signature_schemes {
    ($( $(#[$doc:meta])* $name:ident = $code:literal, )*) => {
        impl SignatureScheme {
            $(
                $(#[$doc])*
                pub const $name: Self = Self($code);
            )*

            /// The scheme with this number, if it has a name here. That says nothing of
            /// whether anything here supports it. The codec skips unknown offers and rejects unknown selections.
            pub const fn from_codepoint(codepoint: u16) -> Option<Self> {
                match codepoint {
                    $($code => Some(Self::$name),)*
                    _ => None,
                }
            }
        }

        impl core::fmt::Display for SignatureScheme {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match *self {
                    $(Self::$name => write!(f, "{} ({:#06x})", stringify!($name), self.0),)*
                    _ => write!(f, "{:#06x}", self.0),
                }
            }
        }
    };
}

signature_schemes! {
    /// rsa_pkcs1_sha1. Only a name, for the `CertificateRequest` of TLS 1.2: a chain that is
    /// signed with it is only sent to a client that lists it. Nothing is offered or signed
    /// with it.
    RSA_PKCS1_SHA1 = 0x0201,
    /// rsa_pkcs1_sha256 (RFC 8446 §4.4.3 forbids in `CertificateVerify`,
    /// retained for the wire-level rejection check in `is_rsa_pkcs1`).
    RSA_PKCS1_SHA256 = 0x0401,
    /// ecdsa_secp256r1_sha256.
    ECDSA_SECP256R1_SHA256 = 0x0403,
    /// rsa_pkcs1_sha384 (same rationale as `RSA_PKCS1_SHA256`).
    RSA_PKCS1_SHA384 = 0x0501,
    /// rsa_pkcs1_sha512 (same rationale).
    RSA_PKCS1_SHA512 = 0x0601,
    /// ecdsa_secp384r1_sha384.
    ECDSA_SECP384R1_SHA384 = 0x0503,
    /// ecdsa_secp521r1_sha512.
    ECDSA_SECP521R1_SHA512 = 0x0603,
    /// ed25519 (PureEdDSA). Only a name, to say what a peer offered or used:
    /// no engine signs with it or accepts it.
    ED25519 = 0x0807,
    /// rsa_pss_rsae_sha256.
    RSA_PSS_RSAE_SHA256 = 0x0804,
    /// rsa_pss_rsae_sha384.
    RSA_PSS_RSAE_SHA384 = 0x0805,
    /// rsa_pss_rsae_sha512.
    RSA_PSS_RSAE_SHA512 = 0x0806,
    /// rsa_pss_pss_sha256 (RFC 8446 §4.2.3): RSASSA-PSS under a key the
    /// certificate carries as `id-RSASSA-PSS` (RFC 4055), where the
    /// `rsa_pss_rsae_*` schemes require an `rsaEncryption` SPKI.
    RSA_PSS_PSS_SHA256 = 0x0809,
    /// rsa_pss_pss_sha384.
    RSA_PSS_PSS_SHA384 = 0x080A,
    /// rsa_pss_pss_sha512.
    RSA_PSS_PSS_SHA512 = 0x080B,
    /// ecdsa_brainpoolP256r1tls13_sha256 (RFC 8734). TLS 1.3 only: RFC
    /// 8734 §2 forbids these code points in TLS 1.2 `signature_algorithms`.
    ECDSA_BRAINPOOLP256R1TLS13_SHA256 = 0x081A,
    /// ecdsa_brainpoolP384r1tls13_sha384 (RFC 8734). TLS 1.3 only.
    ECDSA_BRAINPOOLP384R1TLS13_SHA384 = 0x081B,
    /// ecdsa_brainpoolP512r1tls13_sha512 (RFC 8734). TLS 1.3 only.
    ECDSA_BRAINPOOLP512R1TLS13_SHA512 = 0x081C,
    /// ml-dsa-44, as the
    /// [IANA registry](https://www.iana.org/assignments/tls-parameters/#tls-signaturescheme)
    /// has it. The TLS 1.3 wire format for
    /// these schemes carries the raw ML-DSA signature bytes in the
    /// `CertificateVerify` body (no DER wrapping).
    MLDSA44 = 0x0904,
    /// ml-dsa-65 (IANA registry).
    MLDSA65 = 0x0905,
    /// ml-dsa-87 (IANA registry).
    MLDSA87 = 0x0906,
}

#[cfg(test)]
impl SignatureScheme {
    /// Any number, for tests of what is unknown or wrong.
    pub(crate) const fn numbered(number: u16) -> Self {
        Self(number)
    }
}

#[test]
fn only_a_number_with_a_name_makes_a_scheme() {
    let scheme = SignatureScheme::from_codepoint;
    assert_eq!(
        scheme(0x0403),
        Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
    );
    // A name is no support.
    assert_eq!(scheme(0x0201), Some(SignatureScheme::RSA_PKCS1_SHA1));
    assert!(!crate::signature_registry::SCHEMES.contains(&SignatureScheme::RSA_PKCS1_SHA1));
    for unnamed in [0, 0x0202, 0x0808, 0xffff] {
        assert_eq!(scheme(unnamed), None);
    }
    for number in 0..=u16::MAX {
        assert!(scheme(number).is_none_or(|known| known.codepoint() == number));
    }
}
