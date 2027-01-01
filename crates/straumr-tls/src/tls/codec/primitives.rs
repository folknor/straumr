//! TLS wire primitives: identifiers carried as fixed-width integers.

// The number in an identifier is private to this file, so outside the codec an identifier was
// read from the wire or has a name in one of the tables here.

/// What every identifier can do with its number.
macro_rules! wire_id {
    ($vis:vis $name:ident) => {
        impl $name {
            /// The number that it has on the wire.
            $vis const fn codepoint(self) -> u16 {
                self.0
            }
        }
    };
}

macro_rules! open_wire_id {
    ($vis:vis $name:ident) => {
        wire_id!($vis $name);
        impl $name {
            /// What a peer sent, including values we do not implement.
            pub(in crate::tls::codec) const fn from_wire(number: u16) -> Self {
                Self(number)
            }
        }
    };
}

/// Defines a `u16` newtype identifier with named constants that still
/// round-trips unknown values.
macro_rules! u16_id {
    ($(#[$m:meta])* $name:ident { $($(#[$cm:meta])* $variant:ident = $value:expr),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Copy, Clone, PartialEq, Eq, Debug)]
        pub(crate) struct $name(u16);
        open_wire_id!(pub(crate) $name);
        impl $name {
            $($(#[$cm])* pub(crate) const $variant: $name = $name($value);)+
        }
    };
}

u16_id!(
    /// A TLS cipher suite code.
    CipherSuite {
        /// TLS_AES_128_GCM_SHA256.
        AES_128_GCM_SHA256 = 0x1301,
        /// TLS_AES_256_GCM_SHA384.
        AES_256_GCM_SHA384 = 0x1302,
        /// TLS_CHACHA20_POLY1305_SHA256.
        CHACHA20_POLY1305_SHA256 = 0x1303,
        /// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (TLS 1.2, RFC 5289).
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = 0xC02B,
        /// TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (TLS 1.2, RFC 5289).
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 = 0xC02C,
        /// TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (TLS 1.2, RFC 5289).
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xC02F,
        /// TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (TLS 1.2, RFC 5289).
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 = 0xC030,
        /// TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (TLS 1.2, RFC 7905).
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCA8,
        /// TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 (TLS 1.2, RFC 7905).
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 = 0xCCA9,
        /// TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746 §3.3): a signalling
        /// value standing for an empty `renegotiation_info`, never a suite.
        EMPTY_RENEGOTIATION_INFO_SCSV = 0x00FF,
        /// RFC 7507 §4 signals a deliberate fallback.
        TLS_FALLBACK_SCSV = 0x5600,
    }
);

/// The names of CBC suites that a peer may offer, for diagnostics only: they are no
/// [`CipherSuite`] of ours, and cannot be negotiated.
pub(crate) fn legacy_suite_name(codepoint: u16) -> &'static str {
    match codepoint {
        0x000A => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        0x002F => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        0x003C => "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003D => "TLS_RSA_WITH_AES_256_CBC_SHA256",
        0xC012 => "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        0xC013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xC014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xC027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        0xC028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA256",
        _ => "UNKNOWN",
    }
}

macro_rules! wire_groups {
    ($($id:ident $wire:ident $code:literal $name:literal $exchange:tt $sign:tt),+;
        $peer:ident $number:literal $curve:ident) => {
        u16_id!(GroupCode { $($wire = $code,)+ $peer = $number });
    };
}
crate::tls::groups::group_rows!(wire_groups);

impl From<crate::tls::NamedGroup> for GroupCode {
    fn from(group: crate::tls::NamedGroup) -> Self {
        group.to_wire()
    }
}

/// A TLS signature scheme code point (RFC 8446 §4.2.3).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct SignatureScheme(u16);

wire_id!(pub SignatureScheme);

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

/// The type of a handshake extension, as in the
/// [IANA registry](https://www.iana.org/assignments/tls-extensiontype-values/). The constants are
/// those that this crate knows.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct ExtensionType(u16);

open_wire_id!(pub ExtensionType);

macro_rules! extension_types {
    ($( $(#[$doc:meta])* $name:ident = $code:literal => $text:literal [$($place:ident),*] $(=> $old:ident)?, )*) => {
        /// The TLS 1.2 ServerHello responses implemented here.
        pub(crate) enum Response12 { $( $($old,)? )* }
        impl ExtensionType {
            pub(super) fn response12(self) -> Option<Response12> {
                match self {
                    $($(Self::$name => Some(Response12::$old),)? )*
                    _ => None,
                }
            }
            /// TLS 1.3 response and independent request placements (RFC 8446 §4.2).
            /// The server_name in a CertificateRequest for exported authenticators
            /// (RFC 9261) does not apply to this handshake.
            pub(super) fn places(self) -> Option<&'static [crate::tls::HandshakeMessage]> {
                match self {
                    $(Self::$name => Some(&[$(crate::tls::HandshakeMessage::$place),*]),)*
                    _ => None,
                }
            }

            $(
                $(#[$doc])*
                pub const $name: Self = Self($code);
            )*

            /// The type with this number, if it has a name here. That says nothing of
            /// whether anything here supports it. One without a name can only come from a peer.
            pub const fn from_codepoint(codepoint: u16) -> Option<Self> {
                match codepoint {
                    $($code => Some(Self::$name),)*
                    _ => None,
                }
            }
        }

        /// The name, if it is known here, and the number.
        impl core::fmt::Display for ExtensionType {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match *self {
                    $(Self::$name => write!(f, "{} ({})", $text, self.0),)*
                    _ => write!(f, "{}", self.0),
                }
            }
        }
    };
}

extension_types! {
    /// server_name (SNI).
    SERVER_NAME = 0x0000 => "server_name" [EncryptedExtensions] => ServerName,
    /// status_request (OCSP stapling - RFC 6066 §8). In ClientHello, an
    /// empty-ish body (`status_type=1, responder_id_list=[], request_extensions=[]`)
    /// opts the client into stapling. In TLS 1.2 ServerHello, an empty
    /// body signals the server will staple via a subsequent
    /// `CertificateStatus` handshake message (RFC 6066). In TLS 1.3, the
    /// staple is carried as a per-certificate extension on the leaf
    /// CertificateEntry with body equal to the RFC 6066
    /// `CertificateStatus` struct (RFC 8446 §4.4.2.1).
    STATUS_REQUEST = 0x0005 => "status_request" [Certificate, CertificateRequest] => Status,
    /// supported_groups.
    SUPPORTED_GROUPS = 0x000a => "supported_groups" [EncryptedExtensions] => Groups,
    /// ec_point_formats (RFC 4492 §5.1.2). TLS 1.2 ECDHE peers require
    /// this extension; we always offer/answer `uncompressed` (0).
    EC_POINT_FORMATS = 0x000b => "ec_point_formats" [] => Formats,
    /// signature_algorithms.
    SIGNATURE_ALGORITHMS = 0x000d => "signature_algorithms" [CertificateRequest],
    /// signature_algorithms_cert (RFC 8446 §4.2.3).
    SIGNATURE_ALGORITHMS_CERT = 0x0032 => "signature_algorithms_cert" [CertificateRequest],
    /// application_layer_protocol_negotiation (ALPN).
    ALPN = 0x0010 => "application_layer_protocol_negotiation" [EncryptedExtensions] => Alpn,
    /// record_size_limit (RFC 8449).
    RECORD_SIZE_LIMIT = 0x001c => "record_size_limit" [EncryptedExtensions] => RecordLimit,
    /// compress_certificate (RFC 8879 §3, IANA 27 = 0x001b). TLS 1.3 only.
    /// Body: a `u8`-length list of `u16` algorithm IDs the sender can
    /// DECOMPRESS. Direction is unidirectional: in `ClientHello` it covers
    /// the SERVER's `Certificate` message; in `CertificateRequest` it
    /// covers the CLIENT's mTLS `Certificate`. When a peer chooses one of
    /// the offered algorithms, it sends a `CompressedCertificate`
    /// handshake message (type 25) in place of `Certificate`.
    COMPRESS_CERTIFICATE = 0x001b => "compress_certificate" [CertificateRequest],
    /// ClientHello padding (RFC 7685).
    PADDING = 0x0015 => "padding" [],
    /// extended_master_secret (RFC 7627). Empty-body extension that, when
    /// echoed by both peers in CH/SH, switches the TLS 1.2 master-secret
    /// derivation to `PRF(premaster, "extended master secret",
    /// session_hash)` (RFC 7627 §4) - closing the Triple Handshake
    /// attack class.
    EXTENDED_MASTER_SECRET = 0x0017 => "extended_master_secret" [] => ExtendedMasterSecret,
    /// session_ticket (RFC 5077). A TLS 1.2 client asks for a ticket with
    /// it or resumes one. Known so that it is recognized out of place.
    SESSION_TICKET = 0x0023 => "session_ticket" [],
    /// pre_shared_key (RFC 8446 §4.2.11). Checked where a client offers
    /// one, and never selected.
    PRE_SHARED_KEY = 0x0029 => "pre_shared_key" [ServerHello],
    /// early_data (RFC 8446 §4.2.10). Empty body in CH/EE; carries a
    /// `uint32 max_early_data_size` in NewSessionTicket.
    EARLY_DATA = 0x002a => "early_data" [EncryptedExtensions, NewSessionTicket],
    /// supported_versions.
    SUPPORTED_VERSIONS = 0x002b => "supported_versions" [ServerHello, HelloRetryRequest],
    /// cookie (RFC 8446 §4.2.2): sent in a HelloRetryRequest and echoed
    /// verbatim in the retried ClientHello.
    COOKIE = 0x002c => "cookie" [HelloRetryRequest],
    /// psk_key_exchange_modes (RFC 8446 §4.2.9). Body: a `u8`-length list
    /// of mode bytes (0 = psk_ke, 1 = psk_dhe_ke).
    PSK_KEY_EXCHANGE_MODES = 0x002d => "psk_key_exchange_modes" [],
    /// client_certificate_type (RFC 7250 §3). Known so that it is
    /// recognized out of place: every certificate here is X.509.
    CLIENT_CERTIFICATE_TYPE = 0x0013 => "client_certificate_type" [EncryptedExtensions],
    /// server_certificate_type (RFC 7250 §3), as `CLIENT_CERTIFICATE_TYPE`.
    SERVER_CERTIFICATE_TYPE = 0x0014 => "server_certificate_type" [EncryptedExtensions],
    /// key_share.
    KEY_SHARE = 0x0033 => "key_share" [ServerHello, HelloRetryRequest],
    /// renegotiation_info (RFC 5746). In an initial TLS 1.2 ClientHello or
    /// ServerHello, the body is one zero byte encoding the length of the
    /// empty `renegotiated_connection` vector.
    RENEGOTIATION_INFO = 0xff01 => "renegotiation_info" [] => Renegotiation,
    /// CRL stapling, an extension of this crate alone, under a code point
    /// from IANA's private-use range (0xff00 to 0xffff): nothing keeps
    /// another program from using it for something else. In a ClientHello
    /// an empty body asks for the staple. A TLS 1.3 server answers in the
    /// `Certificate` message (RFC 8446 §4.4.2), on the entry of an X.509
    /// leaf and nowhere else, with a DER-encoded RFC 5280
    /// `CertificateList` (CRL).
    STAPLED_CRL = 0xffc7 => "stapled_crl" [Certificate],
    /// encrypted_client_hello (draft-ietf-tls-esni-22 §5).
    /// Carries the HPKE-sealed inner ClientHello (in the outer CH) or
    /// the empty marker that signals "this is the inner CH"
    /// (in the inner CH). On the server side, EncryptedExtensions
    /// carries the `retry_configs` form when the server rejects ECH.
    ENCRYPTED_CLIENT_HELLO = 0xfe0d => "encrypted_client_hello" [HelloRetryRequest, EncryptedExtensions],
    /// ech_outer_extensions (draft-ietf-tls-esni-22 §5.1). In the
    /// inner CH only, lists outer-CH extension types that the inner
    /// CH wants to inherit verbatim; the server's decompression step
    /// substitutes the named outer extensions for this entry to
    /// reconstruct the canonical inner CH.
    ECH_OUTER_EXTENSIONS = 0xfd00 => "ech_outer_extensions" [],
}

#[test]
fn only_a_number_with_a_name_makes_an_identifier() {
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

    let extension = ExtensionType::from_codepoint;
    assert_eq!(extension(0), Some(ExtensionType::SERVER_NAME));
    assert_eq!(extension(0xff01), Some(ExtensionType::RENEGOTIATION_INFO));
    for unnamed in [1, 0x0a0a, 0xffff] {
        assert_eq!(extension(unnamed), None);
    }
    for number in 0..=u16::MAX {
        assert!(scheme(number).is_none_or(|known| known.codepoint() == number));
        assert!(extension(number).is_none_or(|known| known.codepoint() == number));
    }
}

#[cfg(test)]
macro_rules! any_number {
    ($($name:ident),+) => {
        $(impl $name {
            /// Any number, for tests of what is unknown or wrong.
            pub(crate) const fn numbered(number: u16) -> Self {
                Self(number)
            }
        })+
    };
}
#[cfg(test)]
any_number!(CipherSuite, ExtensionType, GroupCode, SignatureScheme);
