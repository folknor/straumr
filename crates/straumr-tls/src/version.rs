//! TLS wire identifiers. Connections accept only TLS 1.2 and TLS 1.3.
//!
//! Every layer of this crate uses them, so this imports none of those.

/// A code without a protocol spelling. The identifier type prevents
/// moving an unknown code from one registry to another.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnknownCode<I, T>(T, core::marker::PhantomData<fn() -> I>);

impl<I, T: core::fmt::Debug> core::fmt::Debug for UnknownCode<I, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// A version for which a connection can actually install keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtocolVersion {
    /// TLS 1.2, RFC 5246.
    TLSv1_2,
    /// TLS 1.3, RFC 8446.
    TLSv1_3,
}

impl ProtocolVersion {
    /// Recognize only versions the engines can negotiate.
    pub const fn from_codepoint(code: u16) -> Option<Self> {
        match code {
            0x0303 => Some(Self::TLSv1_2),
            0x0304 => Some(Self::TLSv1_3),
            _ => None,
        }
    }
    /// The wire code of this version.
    pub const fn as_u16(self) -> u16 {
        match self {
            Self::TLSv1_2 => 0x0303,
            Self::TLSv1_3 => 0x0304,
        }
    }
    /// Protocol spelling.
    pub const fn name(self) -> &'static str {
        match self {
            Self::TLSv1_2 => "TLS 1.2",
            Self::TLSv1_3 => "TLS 1.3",
        }
    }

    pub(crate) const fn inner_type(self) -> u16 {
        match self {
            Self::TLSv1_2 => 0,
            Self::TLSv1_3 => 1,
        }
    }
}

// Each wire identifier has one code and one protocol spelling. Preserve
// unknown values for round trips and diagnostics.
macro_rules! wire_ids {
    ($(#[$attr:meta])* $vis:vis enum $id:ident($ty:ty, $encode:ident, $decode:ident) {
        $($(#[$note:meta])* $variant:ident = $code:literal => $name:literal,)*
    }) => {
        $(#[$attr])*
        $vis enum $id {
            $(
                #[doc = concat!("`", $name, "` (", stringify!($code), ").")]
                $(#[$note])*
                $variant,
            )*
            /// An unrecognized wire value.
            Unknown(UnknownCode<$id, $ty>),
        }

        impl $id {
            /// The wire encoding.
            $vis fn $encode(self) -> $ty {
                match self {
                    $(Self::$variant => $code,)*
                    Self::Unknown(value) => value.0,
                }
            }

            /// Decodes a wire value.
            $vis fn $decode(value: $ty) -> Self {
                match value {
                    $($code => Self::$variant,)*
                    other => Self::Unknown(UnknownCode(other, core::marker::PhantomData)),
                }
            }

            /// Protocol spelling, or `unknown` for an unrecognized value.
            $vis fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                    Self::Unknown(_) => "unknown",
                }
            }
        }
    };
}

impl core::fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({:#06x})", self.name(), self.as_u16())
    }
}

wire_ids! {
    /// A TLS record content type (the first byte of a record).
    #[derive(Copy, Clone, PartialEq, Eq, Debug)]
    pub(crate) enum ContentType(u8, as_u8, from_u8) {
        /// Ignored in TLS 1.3 (middlebox compat).
        ChangeCipherSpec = 20 => "change_cipher_spec",
        Alert = 21 => "alert",
        Handshake = 22 => "handshake",
        /// Also the outer type of all encrypted records.
        ApplicationData = 23 => "application_data",
    }
}

impl core::fmt::Display for ContentType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({})", self.name(), self.as_u8())
    }
}

wire_ids! {
    /// TLS alert description codes (RFC 8446 §6).
    #[derive(Copy, Clone, PartialEq, Eq, Debug)]
    #[non_exhaustive]
    pub enum AlertDescription(u8, as_u8, from_u8) {
        CloseNotify = 0 => "close_notify",
        UnexpectedMessage = 10 => "unexpected_message",
        BadRecordMac = 20 => "bad_record_mac",
        /// RFC 8446 §6: ciphertext > `2^14 + 256` or
        /// post-decrypt plaintext > `2^14` bytes.
        RecordOverflow = 22 => "record_overflow",
        HandshakeFailure = 40 => "handshake_failure",
        BadCertificate = 42 => "bad_certificate",
        UnsupportedCertificate = 43 => "unsupported_certificate",
        CertificateRevoked = 44 => "certificate_revoked",
        CertificateExpired = 45 => "certificate_expired",
        CertificateUnknown = 46 => "certificate_unknown",
        IllegalParameter = 47 => "illegal_parameter",
        UnknownCa = 48 => "unknown_ca",
        /// A valid certificate failed access control.
        AccessDenied = 49 => "access_denied",
        DecodeError = 50 => "decode_error",
        DecryptError = 51 => "decrypt_error",
        ProtocolVersion = 70 => "protocol_version",
        InternalError = 80 => "internal_error",
        /// RFC 7507 §3.
        InappropriateFallback = 86 => "inappropriate_fallback",
        MissingExtension = 109 => "missing_extension",
        UnsupportedExtension = 110 => "unsupported_extension",
        UnrecognizedName = 112 => "unrecognized_name",
        /// RFC 6066 §8 and RFC 8446 §6.2:
        /// the server's OCSP response is invalid or not acceptable.
        BadCertificateStatusResponse = 113 => "bad_certificate_status_response",
        NoApplicationProtocol = 120 => "no_application_protocol",
        /// RFC 8446 §6: server demanded a client
        /// certificate but the client offered none.
        CertificateRequired = 116 => "certificate_required",
        /// Benign at warning level in TLS 1.2
        /// (RFC 5246 §7.2.2) and at either level in TLS 1.3 (RFC 8446 §6.1).
        UserCanceled = 90 => "user_canceled",
        /// Benign only at warning level in
        /// TLS 1.2 (RFC 5246 §7.2.2).
        NoRenegotiation = 100 => "no_renegotiation",
    }
}

#[test]
fn wire_decoding_is_canonical() {
    for code in 0..=u8::MAX {
        assert_eq!(AlertDescription::from_u8(code).as_u8(), code);
        assert_eq!(ContentType::from_u8(code).as_u8(), code);
    }
    assert_eq!(
        ProtocolVersion::from_codepoint(0x0304),
        Some(ProtocolVersion::TLSv1_3)
    );
    assert_eq!(AlertDescription::from_u8(48), AlertDescription::UnknownCa);
}

/// The versions an endpoint speaks. Never none.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum Versions {
    Tls12,
    Tls13,
    Both,
}

impl Versions {
    /// Those that `keep` says to keep.
    pub(crate) fn filter(self, keep: impl Fn(ProtocolVersion) -> bool) -> Option<Self> {
        let left = |v| self.each().contains(&v) && keep(v);
        Self::from_flags(
            left(ProtocolVersion::TLSv1_2),
            left(ProtocolVersion::TLSv1_3),
        )
    }

    pub(crate) fn each(self) -> &'static [ProtocolVersion] {
        match self {
            Self::Tls12 => &[ProtocolVersion::TLSv1_2],
            Self::Tls13 => &[ProtocolVersion::TLSv1_3],
            Self::Both => &[ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2],
        }
    }

    pub(crate) fn from_flags(tls12: bool, tls13: bool) -> Option<Self> {
        match (tls12, tls13) {
            (true, true) => Some(Versions::Both),
            (true, false) => Some(Versions::Tls12),
            (false, true) => Some(Versions::Tls13),
            (false, false) => None,
        }
    }
}
