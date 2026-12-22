//! TLS wire primitives: identifiers carried as fixed-width integers.

/// The 32-byte ClientHello/ServerHello `Random`.
pub(crate) type Random = [u8; 32];

/// Defines a `u16` newtype identifier with named constants that still
/// round-trips unknown values.
macro_rules! u16_id {
    ($(#[$m:meta])* $name:ident { $($(#[$cm:meta])* $variant:ident = $value:expr),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Copy, Clone, PartialEq, Eq, Debug)]
        pub(crate) struct $name(pub u16);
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

        // --- Legacy CBC suites (SSLv3 / TLS 1.0 / 1.1, deprecated by RFC
        // 8996). Named only; no engine negotiates them. ---
        /// TLS_RSA_WITH_3DES_EDE_CBC_SHA (static RSA, 3DES-CBC, HMAC-SHA1).
        #[expect(dead_code)]
        TLS_RSA_WITH_3DES_EDE_CBC_SHA = 0x000A,
        /// TLS_RSA_WITH_AES_128_CBC_SHA (static RSA, AES-128-CBC, HMAC-SHA1).
        #[expect(dead_code)]
        TLS_RSA_WITH_AES_128_CBC_SHA = 0x002F,
        /// TLS_RSA_WITH_AES_256_CBC_SHA (static RSA, AES-256-CBC, HMAC-SHA1).
        #[expect(dead_code)]
        TLS_RSA_WITH_AES_256_CBC_SHA = 0x0035,
        /// TLS_RSA_WITH_AES_128_CBC_SHA256 (static RSA, AES-128-CBC, HMAC-SHA256).
        #[expect(dead_code)]
        TLS_RSA_WITH_AES_128_CBC_SHA256 = 0x003C,
        /// TLS_RSA_WITH_AES_256_CBC_SHA256 (static RSA, AES-256-CBC, HMAC-SHA256).
        #[expect(dead_code)]
        TLS_RSA_WITH_AES_256_CBC_SHA256 = 0x003D,
        /// TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA (ECDHE-RSA, 3DES-CBC, HMAC-SHA1).
        #[expect(dead_code)]
        TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA = 0xC012,
        /// TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA (ECDHE-RSA, AES-128-CBC, HMAC-SHA1).
        #[expect(dead_code)]
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA = 0xC013,
        /// TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA (ECDHE-RSA, AES-256-CBC, HMAC-SHA1).
        #[expect(dead_code)]
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA = 0xC014,
        /// TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 (ECDHE-RSA, AES-128-CBC, HMAC-SHA256).
        #[expect(dead_code)]
        TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 = 0xC027,
        /// TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA256 (ECDHE-RSA, AES-256-CBC, HMAC-SHA256).
        #[expect(dead_code)]
        TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA256 = 0xC028,
    }
);

u16_id!(
    /// A named (EC)DHE group.
    NamedGroup {
        /// secp256r1 (NIST P-256).
        SECP256R1 = 0x0017,
        /// secp384r1 (NIST P-384). Slower than the other curves we
        /// support, so offered after X25519 and SECP256R1 by default.
        SECP384R1 = 0x0018,
        /// P-521 certificate curve. This does not enable P-521 key exchange.
        SECP521R1 = 0x0019,
        /// x25519.
        X25519 = 0x001d,
        /// X25519MLKEM768 hybrid (draft-ietf-tls-ecdhe-mlkem): ML-KEM-768
        /// combined with X25519.
        X25519MLKEM768 = 0x11ec,
    }
);

impl NamedGroup {
    /// Default TLS 1.3 preference, including all implemented TLS 1.3 groups.
    pub(crate) const TLS13: [Self; 4] = [
        Self::X25519MLKEM768,
        Self::X25519,
        Self::SECP256R1,
        Self::SECP384R1,
    ];

    /// Default TLS 1.2 preference, in the TLS 1.3 order without the hybrid.
    pub(crate) const TLS12: [Self; 3] = [Self::TLS13[1], Self::TLS13[2], Self::TLS13[3]];
}

/// A TLS signature scheme code point (RFC 8446 §4.2.3).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct SignatureScheme(pub u16);

impl SignatureScheme {
    /// rsa_pkcs1_sha256 (RFC 8446 §4.4.3 forbids in `CertificateVerify`,
    /// retained for the wire-level rejection check in [`Self::is_rsa_pkcs1`]).
    pub const RSA_PKCS1_SHA256: Self = Self(0x0401);
    /// ecdsa_secp256r1_sha256.
    pub const ECDSA_SECP256R1_SHA256: Self = Self(0x0403);
    /// rsa_pkcs1_sha384 (same rationale as `RSA_PKCS1_SHA256`).
    pub const RSA_PKCS1_SHA384: Self = Self(0x0501);
    /// rsa_pkcs1_sha512 (same rationale).
    pub const RSA_PKCS1_SHA512: Self = Self(0x0601);
    /// ecdsa_secp384r1_sha384.
    pub const ECDSA_SECP384R1_SHA384: Self = Self(0x0503);
    /// ecdsa_secp521r1_sha512.
    pub const ECDSA_SECP521R1_SHA512: Self = Self(0x0603);
    /// ed25519 (PureEdDSA).
    pub const ED25519: Self = Self(0x0807);
    /// rsa_pss_rsae_sha256.
    pub const RSA_PSS_RSAE_SHA256: Self = Self(0x0804);
    /// rsa_pss_rsae_sha384.
    pub const RSA_PSS_RSAE_SHA384: Self = Self(0x0805);
    /// rsa_pss_rsae_sha512.
    pub const RSA_PSS_RSAE_SHA512: Self = Self(0x0806);
    /// rsa_pss_pss_sha256 (RFC 8446 §4.2.3): RSASSA-PSS under a key the
    /// certificate carries as `id-RSASSA-PSS` (RFC 4055), where the
    /// `rsa_pss_rsae_*` schemes require an `rsaEncryption` SPKI.
    pub const RSA_PSS_PSS_SHA256: Self = Self(0x0809);
    /// rsa_pss_pss_sha384.
    pub const RSA_PSS_PSS_SHA384: Self = Self(0x080A);
    /// rsa_pss_pss_sha512.
    pub const RSA_PSS_PSS_SHA512: Self = Self(0x080B);
    /// ecdsa_brainpoolP256r1tls13_sha256 (RFC 8734). TLS 1.3 only: RFC
    /// 8734 §2 forbids these code points in TLS 1.2 `signature_algorithms`.
    pub const ECDSA_BRAINPOOLP256R1TLS13_SHA256: Self = Self(0x081A);
    /// ecdsa_brainpoolP384r1tls13_sha384 (RFC 8734). TLS 1.3 only.
    pub const ECDSA_BRAINPOOLP384R1TLS13_SHA384: Self = Self(0x081B);
    /// ecdsa_brainpoolP512r1tls13_sha512 (RFC 8734). TLS 1.3 only.
    pub const ECDSA_BRAINPOOLP512R1TLS13_SHA512: Self = Self(0x081C);
    /// ml-dsa-44 (draft-ietf-tls-mldsa). The TLS 1.3 wire format for
    /// these schemes carries the raw ML-DSA signature bytes in the
    /// `CertificateVerify` body (no DER wrapping).
    pub const MLDSA44: Self = Self(0x0904);
    /// ml-dsa-65 (draft-ietf-tls-mldsa).
    pub const MLDSA65: Self = Self(0x0905);
    /// ml-dsa-87 (draft-ietf-tls-mldsa).
    pub const MLDSA87: Self = Self(0x0906);
}

impl SignatureScheme {
    /// Whether this scheme is one of the `rsa_pkcs1_*` family (high byte
    /// `0x04`/`0x05`/`0x06`, low byte `0x01`). RFC 8446 §4.4.3 forbids
    /// these schemes in TLS 1.3 `CertificateVerify`; they may appear only
    /// in `signature_algorithms_cert` for chain signatures.
    pub(crate) fn is_rsa_pkcs1(self) -> bool {
        matches!(
            self,
            Self::RSA_PKCS1_SHA256 | Self::RSA_PKCS1_SHA384 | Self::RSA_PKCS1_SHA512
        )
    }

    /// Whether this scheme is one of the `rsa_pss_rsae_*` family (RFC 8446
    /// §4.2.3): RSASSA-PSS under a key certified as `rsaEncryption`.
    pub(crate) fn is_rsa_pss_rsae(self) -> bool {
        matches!(
            self,
            Self::RSA_PSS_RSAE_SHA256 | Self::RSA_PSS_RSAE_SHA384 | Self::RSA_PSS_RSAE_SHA512
        )
    }

    /// Whether this scheme is one of the `rsa_pss_pss_*` family (RFC 8446
    /// §4.2.3): RSASSA-PSS under a key certified as `id-RSASSA-PSS`.
    pub(crate) fn is_rsa_pss_pss(self) -> bool {
        matches!(
            self,
            Self::RSA_PSS_PSS_SHA256 | Self::RSA_PSS_PSS_SHA384 | Self::RSA_PSS_PSS_SHA512
        )
    }

    /// Whether this scheme is one of the RFC 8734 Brainpool code points,
    /// which are defined for TLS 1.3 only: RFC 8734 §2 says they "MUST NOT be
    /// used in TLS 1.2" (whose `signature_algorithms` are (hash, signature)
    /// pairs with no Brainpool assignment), so the TLS 1.2 engines refuse to
    /// negotiate under them.
    #[cfg(test)]
    pub(crate) fn is_brainpool_tls13(self) -> bool {
        matches!(
            self,
            Self::ECDSA_BRAINPOOLP256R1TLS13_SHA256
                | Self::ECDSA_BRAINPOOLP384R1TLS13_SHA384
                | Self::ECDSA_BRAINPOOLP512R1TLS13_SHA512
        )
    }
}

/// Certificate types implemented by the TLS engines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum CertType {
    /// A DER-encoded X.509 certificate chain.
    #[default]
    X509 = 0,
    /// A bare DER-encoded SubjectPublicKeyInfo.
    RawPublicKey = 2,
}

impl CertType {
    /// The TLS certificate type code point.
    pub const fn codepoint(self) -> u8 {
        self as u8
    }

    /// Recognizes certificate types supported locally.
    pub const fn from_codepoint(codepoint: u8) -> Option<Self> {
        match codepoint {
            0 => Some(Self::X509),
            2 => Some(Self::RawPublicKey),
            _ => None,
        }
    }
}

/// An ordered, nonempty list of supported certificate types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertTypePreference(alloc::vec::Vec<CertType>);

impl CertTypePreference {
    /// Keeps the first occurrence of each type, defaulting to X.509 for an empty slice.
    pub fn new(types: &[CertType]) -> Self {
        if types.is_empty() {
            Self::default()
        } else {
            // Keep first occurrence order. This also bounds the wire list
            // to the number of supported types, even for repeated inputs.
            let mut ordered = alloc::vec::Vec::new();
            for &ty in types {
                if !ordered.contains(&ty) {
                    ordered.push(ty);
                }
            }
            Self(ordered)
        }
    }

    /// The certificate types in preference order.
    pub fn as_slice(&self) -> &[CertType] {
        &self.0
    }

    pub(crate) fn select(&self, offered: &[u8], raw_available: bool) -> Option<CertType> {
        offered
            .iter()
            .copied()
            .filter_map(CertType::from_codepoint)
            .find(|ty| (*ty != CertType::RawPublicKey || raw_available) && self.0.contains(ty))
    }

    /// Whether this preference permits only X.509 certificates.
    pub fn is_x509_only(&self) -> bool {
        self.0.iter().all(|ty| *ty == CertType::X509)
    }
}

impl Default for CertTypePreference {
    fn default() -> Self {
        Self(alloc::vec![CertType::X509])
    }
}

u16_id!(
    /// A handshake extension type.
    ExtensionType {
        /// server_name (SNI).
        SERVER_NAME = 0x0000,
        /// status_request (OCSP stapling - RFC 6066 §8). In ClientHello, an
        /// empty-ish body (`status_type=1, responder_id_list=[], request_extensions=[]`)
        /// opts the client into stapling. In TLS 1.2 ServerHello, an empty
        /// body signals the server will staple via a subsequent
        /// `CertificateStatus` handshake message (RFC 6066). In TLS 1.3, the
        /// staple is carried as a per-certificate extension on the leaf
        /// CertificateEntry with body equal to the RFC 6066
        /// `CertificateStatus` struct (RFC 8446 §4.4.2.1).
        STATUS_REQUEST = 0x0005,
        /// supported_groups.
        SUPPORTED_GROUPS = 0x000a,
        /// ec_point_formats (RFC 4492 §5.1.2). TLS 1.2 ECDHE peers require
        /// this extension; we always offer/answer `uncompressed` (0).
        EC_POINT_FORMATS = 0x000b,
        /// signature_algorithms.
        SIGNATURE_ALGORITHMS = 0x000d,
        SIGNATURE_ALGORITHMS_CERT = 0x0032,
        /// application_layer_protocol_negotiation (ALPN).
        ALPN = 0x0010,
        /// record_size_limit (RFC 8449).
        RECORD_SIZE_LIMIT = 0x001c,
        /// compress_certificate (RFC 8879 §3, IANA 27 = 0x001b). TLS 1.3 only.
        /// Body: a `u8`-length list of `u16` algorithm IDs the sender can
        /// DECOMPRESS. Direction is unidirectional: in `ClientHello` it covers
        /// the SERVER's `Certificate` message; in `CertificateRequest` it
        /// covers the CLIENT's mTLS `Certificate`. When a peer chooses one of
        /// the offered algorithms, it sends a `CompressedCertificate`
        /// handshake message (type 25) in place of `Certificate`.
        COMPRESS_CERTIFICATE = 0x001b,
        /// ClientHello padding (RFC 7685).
        PADDING = 0x0015,
        /// extended_master_secret (RFC 7627). Empty-body extension that, when
        /// echoed by both peers in CH/SH, switches the TLS 1.2 master-secret
        /// derivation to `PRF(premaster, "extended master secret",
        /// session_hash)` (RFC 7627 §4) - closing the Triple Handshake
        /// attack class.
        EXTENDED_MASTER_SECRET = 0x0017,
        /// session_ticket (RFC 5077). Empty body in CH advertises ticket
        /// support; empty body in SH signals the server will issue one (and
        /// the NewSessionTicket follows in its plaintext flight); a non-empty
        /// body in CH carries the ticket the client wants to resume.
        SESSION_TICKET = 0x0023,
        /// pre_shared_key (RFC 8446 §4.2.11).
        PRE_SHARED_KEY = 0x0029,
        /// early_data (RFC 8446 §4.2.10). Empty body in CH/EE; carries a
        /// `uint32 max_early_data_size` in NewSessionTicket.
        EARLY_DATA = 0x002a,
        /// supported_versions.
        SUPPORTED_VERSIONS = 0x002b,
        /// cookie (RFC 8446 §4.2.2): sent in a HelloRetryRequest and echoed
        /// verbatim in the retried ClientHello.
        COOKIE = 0x002c,
        /// psk_key_exchange_modes (RFC 8446 §4.2.9). Body: a `u8`-length list
        /// of mode bytes (0 = psk_ke, 1 = psk_dhe_ke).
        PSK_KEY_EXCHANGE_MODES = 0x002d,
        /// client_certificate_type (RFC 7250 §3). Negotiates the type of
        /// certificate the client will send for mTLS. In ClientHello, a
        /// `u8`-length list of certificate-type IDs the client supports;
        /// in EncryptedExtensions, the server echoes the single byte it
        /// picked. Values: `0 = X509` (the default), `2 = RawPublicKey`.
        CLIENT_CERTIFICATE_TYPE = 0x0013,
        /// server_certificate_type (RFC 7250 §3). Same wire shape as
        /// `client_certificate_type`, but negotiates the type of certificate
        /// the SERVER will send (the common case for raw public keys, e.g.
        /// IoT devices presenting a bare SPKI to clients pre-provisioned
        /// with the device's key).
        SERVER_CERTIFICATE_TYPE = 0x0014,
        /// key_share.
        KEY_SHARE = 0x0033,
        /// renegotiation_info (RFC 5746). In TLS 1.2 ClientHello/ServerHello,
        /// an empty body advertises support for secure renegotiation.
        RENEGOTIATION_INFO = 0xff01,
        /// CRL stapling, an extension of this crate alone, under a code point
        /// from IANA's private-use range (0xff00 to 0xffff): nothing keeps
        /// another program from using it for something else. In a ClientHello
        /// an empty body asks for the staple. A TLS 1.3 server answers in the
        /// `Certificate` message (RFC 8446 §4.4.2), on the entry of an X.509
        /// leaf and nowhere else, with a DER-encoded RFC 5280
        /// `CertificateList` (CRL).
        STAPLED_CRL = 0xffc7,
        /// encrypted_client_hello (draft-ietf-tls-esni-22 §5).
        /// Carries the HPKE-sealed inner ClientHello (in the outer CH) or
        /// the empty marker that signals "this is the inner CH"
        /// (in the inner CH). On the server side, EncryptedExtensions
        /// carries the `retry_configs` form when the server rejects ECH.
        ENCRYPTED_CLIENT_HELLO = 0xfe0d,
        /// ech_outer_extensions (draft-ietf-tls-esni-22 §5.1). In the
        /// inner CH only, lists outer-CH extension types that the inner
        /// CH wants to inherit verbatim; the server's decompression step
        /// substitutes the named outer extensions for this entry to
        /// reconstruct the canonical inner CH.
        ECH_OUTER_EXTENSIONS = 0xfd00,
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_selection_filters_unknown_and_unusable_types_in_peer_order() {
        use super::super::extension::{parse_cert_type_list, parse_cert_type_selection};
        use CertType::{RawPublicKey, X509};
        let prefs = CertTypePreference::new(&[X509, RawPublicKey, X509]);
        assert_eq!(prefs.as_slice(), &[X509, RawPublicKey]);
        let offered = parse_cert_type_list(&[4, 255, 2, 1, 0]).unwrap();
        assert_eq!(offered, &[255, 2, 1, 0]);
        assert_eq!(prefs.select(offered, true), Some(RawPublicKey));
        assert_eq!(prefs.select(offered, false), Some(X509));
        assert_eq!(prefs.select(&offered[..1], true), None);
        let raw_only = CertTypePreference::new(&[RawPublicKey]);
        assert_eq!(
            super::super::extension::select_cert_type(None, &raw_only, true, true),
            Err(crate::tls::Error::NoCommonCertificateType)
        );
        // Without a certificate to send no type has to fit, but the offer has
        // to be one.
        use super::super::extension::select_client_cert_type as client_type;
        for (body, unsent) in [
            (Some(&[1, 2][..]), Ok((X509, false))),
            (Some(&[1, 0]), Ok((X509, false))),
            (None, Ok((X509, false))),
            (Some(&[0]), Err(crate::tls::Error::IllegalParameter)),
            (Some(&[2, 2]), Err(crate::tls::Error::Decode)),
            (Some(&[1, 2, 0]), Err(crate::tls::Error::Decode)),
        ] {
            assert_eq!(client_type(body, &raw_only, true, false), unsent);
        }
        assert_eq!(
            client_type(Some(&[1, 2]), &raw_only, true, true),
            Ok((RawPublicKey, true))
        );
        assert_eq!(
            client_type(Some(&[1, 0]), &raw_only, true, true),
            Err(crate::tls::Error::NoCommonCertificateType)
        );
        assert_eq!(
            parse_cert_type_selection(&[0], &raw_only),
            Err(crate::tls::Error::IllegalParameter)
        );
        assert_eq!(CertTypePreference::default().select(&[2], true), None);
        assert_eq!(
            parse_cert_type_selection(&[1], &prefs),
            Err(crate::tls::Error::IllegalParameter)
        );
        assert_eq!(
            parse_cert_type_selection(&[2, 0], &prefs),
            Err(crate::tls::Error::Decode)
        );
    }

    #[test]
    fn certificate_preferences_default_to_x509() {
        let defaults = CertTypePreference::new(&[]);
        assert_eq!(defaults.as_slice(), &[CertType::X509]);
        assert!(defaults.is_x509_only());

        let mixed = CertTypePreference::new(&[CertType::RawPublicKey, CertType::X509]);
        assert!(!mixed.is_x509_only());
        for &ty in mixed.as_slice() {
            assert_eq!(CertType::from_codepoint(ty.codepoint()), Some(ty));
        }
        assert_eq!(CertType::from_codepoint(1), None);
    }

    #[test]
    fn tls12_groups_exclude_the_tls13_hybrid() {
        assert_eq!(NamedGroup::TLS13[0], NamedGroup::X25519MLKEM768);
        assert_eq!(NamedGroup::TLS12, NamedGroup::TLS13[1..]);
    }
}
