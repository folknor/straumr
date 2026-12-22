//! TLS errors and alerts.

/// The wire severity of a TLS alert. TLS 1.3 infers severity from the description.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum AlertLevel {
    /// Warning (1).
    Warning = 1,
    /// Fatal (2).
    Fatal = 2,
}

/// A TLS alert as carried on the wire.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Alert {
    /// The encoded severity.
    pub level: AlertLevel,
    /// The alert description.
    pub description: AlertDescription,
}

/// TLS alert description codes (RFC 8446 §6).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum AlertDescription {
    /// `close_notify` (0).
    CloseNotify,
    /// `unexpected_message` (10).
    UnexpectedMessage,
    /// `bad_record_mac` (20).
    BadRecordMac,
    /// `record_overflow` (22) - RFC 8446 §6: ciphertext > `2^14 + 256` or
    /// post-decrypt plaintext > `2^14` bytes.
    RecordOverflow,
    /// `handshake_failure` (40).
    HandshakeFailure,
    /// `bad_certificate` (42).
    BadCertificate,
    /// `unsupported_certificate` (43).
    UnsupportedCertificate,
    /// `certificate_revoked` (44).
    CertificateRevoked,
    /// `certificate_expired` (45).
    CertificateExpired,
    /// `certificate_unknown` (46).
    CertificateUnknown,
    /// `illegal_parameter` (47).
    IllegalParameter,
    /// `unknown_ca` (48).
    UnknownCa,
    /// `access_denied` (49) - a valid certificate failed access control.
    AccessDenied,
    /// `decode_error` (50).
    DecodeError,
    /// `decrypt_error` (51).
    DecryptError,
    /// `protocol_version` (70).
    ProtocolVersion,
    /// `internal_error` (80).
    InternalError,
    /// `inappropriate_fallback` (86) - RFC 7507 §3.
    InappropriateFallback,
    /// `missing_extension` (109).
    MissingExtension,
    /// `unsupported_extension` (110).
    UnsupportedExtension,
    /// `unrecognized_name` (112).
    UnrecognizedName,
    /// `bad_certificate_status_response` (113) - RFC 6066 §8 and RFC 8446 §6.2:
    /// the server's OCSP response is invalid or not acceptable.
    BadCertificateStatusResponse,
    /// `no_application_protocol` (120).
    NoApplicationProtocol,
    /// `certificate_required` (116) - RFC 8446 §6: server demanded a client
    /// certificate but the client offered none.
    CertificateRequired,
    /// `user_canceled` (90). Benign at warning level in TLS 1.2
    /// (RFC 5246 §7.2.2) and at either level in TLS 1.3 (RFC 8446 §6.1).
    UserCanceled,
    /// `no_renegotiation` (100). Benign only at warning level in
    /// TLS 1.2 (RFC 5246 §7.2.2).
    NoRenegotiation,
    /// An unrecognized alert code.
    Unknown(u8),
}

impl AlertDescription {
    /// RFC 8446 section 6.1 gives closure codes their meaning even at
    /// fatal level. Check the wire value so Unknown cannot alias one.
    pub(crate) fn for_abort(self) -> Self {
        match self.as_u8() {
            0 | 90 => Self::InternalError,
            _ => self,
        }
    }

    /// The 8-bit wire encoding.
    pub fn as_u8(self) -> u8 {
        match self {
            AlertDescription::CloseNotify => 0,
            AlertDescription::UnexpectedMessage => 10,
            AlertDescription::BadRecordMac => 20,
            AlertDescription::RecordOverflow => 22,
            AlertDescription::HandshakeFailure => 40,
            AlertDescription::BadCertificate => 42,
            AlertDescription::UnsupportedCertificate => 43,
            AlertDescription::CertificateRevoked => 44,
            AlertDescription::CertificateExpired => 45,
            AlertDescription::CertificateUnknown => 46,
            AlertDescription::IllegalParameter => 47,
            AlertDescription::UnknownCa => 48,
            AlertDescription::AccessDenied => 49,
            AlertDescription::DecodeError => 50,
            AlertDescription::DecryptError => 51,
            AlertDescription::ProtocolVersion => 70,
            AlertDescription::InternalError => 80,
            AlertDescription::InappropriateFallback => 86,
            AlertDescription::MissingExtension => 109,
            AlertDescription::UnsupportedExtension => 110,
            AlertDescription::UnrecognizedName => 112,
            AlertDescription::BadCertificateStatusResponse => 113,
            AlertDescription::NoApplicationProtocol => 120,
            AlertDescription::CertificateRequired => 116,
            AlertDescription::UserCanceled => 90,
            AlertDescription::NoRenegotiation => 100,
            AlertDescription::Unknown(v) => v,
        }
    }

    /// Decodes an 8-bit alert code.
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => AlertDescription::CloseNotify,
            10 => AlertDescription::UnexpectedMessage,
            20 => AlertDescription::BadRecordMac,
            22 => AlertDescription::RecordOverflow,
            40 => AlertDescription::HandshakeFailure,
            42 => AlertDescription::BadCertificate,
            43 => AlertDescription::UnsupportedCertificate,
            44 => AlertDescription::CertificateRevoked,
            45 => AlertDescription::CertificateExpired,
            46 => AlertDescription::CertificateUnknown,
            47 => AlertDescription::IllegalParameter,
            48 => AlertDescription::UnknownCa,
            49 => AlertDescription::AccessDenied,
            50 => AlertDescription::DecodeError,
            51 => AlertDescription::DecryptError,
            70 => AlertDescription::ProtocolVersion,
            80 => AlertDescription::InternalError,
            86 => AlertDescription::InappropriateFallback,
            109 => AlertDescription::MissingExtension,
            110 => AlertDescription::UnsupportedExtension,
            112 => AlertDescription::UnrecognizedName,
            113 => AlertDescription::BadCertificateStatusResponse,
            120 => AlertDescription::NoApplicationProtocol,
            116 => AlertDescription::CertificateRequired,
            90 => AlertDescription::UserCanceled,
            100 => AlertDescription::NoRenegotiation,
            other => AlertDescription::Unknown(other),
        }
    }
}

/// Errors produced by the TLS state machine.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Error {
    /// A message could not be decoded (maps to `decode_error`).
    Decode,
    /// A message arrived out of sequence (maps to `unexpected_message`).
    UnexpectedMessage,
    /// Record decryption / AEAD authentication failed (`bad_record_mac`).
    BadRecordMac,
    /// The peer offered no acceptable parameters (`handshake_failure`).
    HandshakeFailure,
    /// The negotiated/offered version is unsupported.
    UnsupportedVersion,
    /// The peer's certificate or raw public key was refused, or a chain that
    /// does not lead from it to a trust anchor.
    /// [`CertificateError::reason`](super::CertificateError::reason) says why,
    /// and [`alert`](super::CertificateError::alert) is sent.
    Certificate(super::CertificateError),
    /// The [`CertificateVerifier`](crate::tls::CertificateVerifier) could not
    /// check the peer's certificate, which says nothing about it. The cause is
    /// the `source()`. Maps to `internal_error`.
    VerifierUnavailable(super::VerifierUnavailable),
    /// The peer signed the handshake under a scheme that is refused by this
    /// side's [`SignaturePolicy`](crate::signature_registry::SignaturePolicy).
    /// Nothing is said about its certificate. In TLS 1.2 an ECDSA scheme
    /// stands for a hash with any curve, a different algorithm to the policy
    /// than the one with a fixed curve that TLS 1.3 knows by the same number.
    /// Maps to `decrypt_error`, as a signature that does not verify.
    DisallowedSignature {
        /// The scheme on the wire.
        scheme: crate::signature_registry::SignatureScheme,
        /// What the policy would have to permit for handshakes.
        algorithm: crate::signature_registry::AlgorithmId,
    },
    /// The two sides have no kind of certificate in common, X.509 or raw
    /// public key (RFC 7250). Maps to `unsupported_certificate`.
    NoCommonCertificateType,
    /// The stream received too many bytes without application data.
    QuietLimit,
    /// The transport ended before the peer sent close_notify.
    Truncated,
    /// A stream handoff would lose queued ciphertext.
    OutputQueued,
    /// The peer exceeded a control, empty-record or KeyUpdate budget.
    PeerFlood,
    /// Invalid peer key material, signature parameters or record contents.
    PeerMisbehaved,
    /// A fatal alert was received from the peer.
    AlertReceived(AlertDescription),
    /// Misuse of the API (e.g. writing before the handshake completes).
    InappropriateState,
    /// The peer supplied a syntactically valid value that is forbidden by the
    /// spec (e.g. an unknown `KeyUpdate` request byte). Maps to
    /// `illegal_parameter`.
    IllegalParameter,
    /// A record's plaintext exceeded `2^14` bytes (RFC 8446 §5.1) or its
    /// ciphertext exceeded `2^14 + 256` bytes (RFC 8446 §5.2). Maps to
    /// `record_overflow`.
    RecordOverflow,
    /// The per-key record-sequence cap has been reached without a `KeyUpdate`.
    /// Maps to `internal_error`; the connection should rekey before continuing.
    TooManyRecords,
    /// The client offered `TLS_FALLBACK_SCSV` (0x5600) in a ClientHello that
    /// asks for a lower version than this server can actually negotiate -
    /// the signature of a downgrade attack driven by an in-path attacker
    /// forcing retries. Maps to `inappropriate_fallback` (RFC 7507 §3).
    InappropriateFallback,
    /// The peer's ALPN list contains nothing acceptable. Maps to
    /// `no_application_protocol` (RFC 7301).
    NoApplicationProtocol,
    /// The server answered with an extension this client did not send (RFC
    /// 8446 §4.2: "Upon receiving such an extension, an endpoint MUST abort
    /// the handshake with an unsupported_extension alert"). In TLS 1.3 one that
    /// was sent but has no place in the message is
    /// [`IllegalParameter`](Self::IllegalParameter). Maps to
    /// `unsupported_extension`.
    UnsupportedExtension,
    /// A handshake message lacks an extension the specification makes
    /// mandatory for it (RFC 8446 §9.2 - e.g. a `CertificateRequest`
    /// without `signature_algorithms`, §4.3.2). Maps to `missing_extension`.
    MissingExtension,
    /// A PSK binder, a `Finished` or the peer's handshake signature failed to
    /// verify. Maps to `decrypt_error` (RFC 8446 §6).
    DecryptError,
    /// Server required a client certificate but the client did not present
    /// one. Maps to `certificate_required`, which TLS 1.2 does not have:
    /// there it is `handshake_failure` (RFC 5246 §7.4.6).
    CertificateRequired,
    /// There is no time to check the peer's certificate validity at: no
    /// [`Config::verification_time`](crate::tls::Config::verification_time)
    /// is pinned and the [`Clock`](crate::tls::Clock) has no reading (a
    /// `no_std` build without one). Says nothing about the certificate.
    /// Maps to `internal_error`.
    NoVerificationTime,
    /// A verifying client was configured without a reference identity.
    /// Neither a missing name nor an empty string identifies a peer.
    MissingServerName,
    /// The [`Config`](crate::tls::Config) handed to a connection constructor
    /// cannot be used: the same refusal
    /// [`ConfigBuilder::build`](crate::tls::ConfigBuilder::build) gives, for
    /// a configuration edited after `build`, plus the rules that depend on
    /// the role. Never caused by the peer.
    Config(super::config::ConfigError),
    /// The configured entropy source could not fulfill a request.
    Entropy(crate::rng::RngError),
    /// The signing key cannot produce a handshake signature for this version.
    UnsupportedKeyType,
    /// The local signer cannot sign under the requested IANA scheme.
    UnsupportedSignatureScheme(u16),
    /// TLS 1.2 peer did not negotiate RFC 7627.
    ExtendedMasterSecretRequired,
    /// More than 4 MiB of plaintext is waiting for the application.
    PlaintextBufferFull,
    /// The write exceeds the remaining 0-RTT allowance of the ticket.
    EarlyDataLimit,
    /// More than 4 MiB of sealed output is waiting to be popped; nothing was
    /// queued, and the connection stays usable once the caller drains it.
    OutputBufferFull,
    /// [`Connection::import_established`](crate::tls::Connection::import_established)
    /// was handed a state blob whose format version this build does not
    /// understand (an exporter newer than the importer, or not an exported
    /// state at all). Nothing was imported; close the connection.
    UnsupportedExportFormat,
    /// The first byte received cannot begin a TLS record: the peer speaks
    /// another protocol, such as plain HTTP. Maps to `unexpected_message`.
    NotTls,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Decode => f.write_str("TLS decode error"),
            Error::UnexpectedMessage => f.write_str("unexpected TLS message"),
            Error::BadRecordMac => f.write_str("TLS record authentication failed"),
            Error::HandshakeFailure => f.write_str("TLS handshake failure"),
            Error::UnsupportedVersion => f.write_str("unsupported TLS version"),
            Error::Certificate(refusal) => refusal.fmt(f),
            Error::VerifierUnavailable(cause) => cause.fmt(f),
            Error::DisallowedSignature { scheme, algorithm } => write!(
                f,
                "the peer signed under scheme {:#06x} ({algorithm}), which the signature policy refuses",
                scheme.0
            ),
            Error::NoCommonCertificateType => {
                f.write_str("no certificate type in common with the peer")
            }
            Error::QuietLimit => f.write_str("too much TLS traffic without data"),
            Error::Truncated => f.write_str("TLS EOF without close_notify"),
            Error::OutputQueued => f.write_str("TLS output is still queued"),
            Error::PeerFlood => f.write_str("TLS peer exceeded receive budget"),
            Error::PeerMisbehaved => f.write_str("invalid TLS peer parameters or record contents"),
            Error::AlertReceived(a) => write!(f, "received fatal alert: {a:?}"),
            Error::InappropriateState => f.write_str("operation not valid in this state"),
            Error::IllegalParameter => f.write_str("TLS illegal parameter"),
            Error::RecordOverflow => f.write_str("TLS record-size limit exceeded"),
            Error::TooManyRecords => f.write_str("per-key record-sequence cap reached"),
            Error::NoApplicationProtocol => f.write_str("no ALPN overlap with peer"),
            Error::UnsupportedExtension => f.write_str("peer sent an extension we did not offer"),
            Error::MissingExtension => f.write_str("peer omitted a mandatory extension"),
            Error::DecryptError => f.write_str("TLS handshake signature, binder or MAC is wrong"),
            Error::InappropriateFallback => {
                f.write_str("TLS_FALLBACK_SCSV offered below our maximum version")
            }
            Error::CertificateRequired => f.write_str("server required a client certificate"),
            Error::NoVerificationTime => {
                f.write_str("no clock reading or verification_time to check certificates at")
            }
            Error::MissingServerName => {
                f.write_str("client Config has no server_name (SNI / verify reference)")
            }
            Error::Config(_) => f.write_str("the TLS configuration cannot be used"),
            Error::Entropy(_) => f.write_str("no entropy for the TLS connection"),
            Error::UnsupportedSignatureScheme(scheme) => {
                write!(f, "signing key cannot sign under scheme {scheme:#06x}")
            }
            Error::UnsupportedKeyType => {
                f.write_str("signing key has no TLS signature scheme for this protocol version")
            }
            Error::ExtendedMasterSecretRequired => {
                f.write_str("TLS 1.2 requires Extended Master Secret (RFC 7627)")
            }
            Error::EarlyDataLimit => f.write_str("TLS early data allowance exceeded"),
            Error::PlaintextBufferFull => f.write_str("TLS plaintext receive buffer full"),
            Error::OutputBufferFull => f.write_str("TLS output buffer full; pop before sending"),
            Error::UnsupportedExportFormat => {
                f.write_str("unsupported exported connection-state format version")
            }
            Error::NotTls => f.write_str("peer is not speaking TLS (plain HTTP on a TLS port?)"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Certificate(refusal) => refusal.source(),
            Self::VerifierUnavailable(cause) => cause.source(),
            Self::Config(cause) => Some(cause),
            Self::Entropy(cause) => Some(cause),
            _ => None,
        }
    }
}

/// Every fallible call of the engines returns one, so what a refusal carries is
/// behind a pointer.
const _: () = assert!(size_of::<Error>() <= size_of::<[usize; 8]>());

impl From<super::CertificateError> for Error {
    fn from(refusal: super::CertificateError) -> Self {
        Error::Certificate(refusal)
    }
}

impl From<super::pki::Fault> for Error {
    fn from(fault: super::pki::Fault) -> Self {
        Error::Certificate(fault.into())
    }
}

impl From<super::config::ConfigError> for Error {
    fn from(error: super::config::ConfigError) -> Self {
        Error::Config(error)
    }
}

impl Error {
    /// The TLS error that a [`TlsStream`](crate::TlsStream) returned `error`
    /// for, the first time or any later one. `None` if `error` is about the
    /// connection under it, even if TLS runs there too, as in a tunnel through
    /// an https proxy: see [`transport_error`](crate::transport_error).
    ///
    /// It looks at the payload of `error` and never further down its chain, so
    /// hand it the error as the stream returned it.
    pub fn of(error: &std::io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }

    /// The refusal, if the peer's certificate was refused here. An alert the
    /// peer sent about our own certificate is none, and neither is a verifier
    /// that could not check.
    pub fn certificate(&self) -> Option<&super::CertificateError> {
        match self {
            Error::Certificate(refusal) => Some(refusal),
            _ => None,
        }
    }

    /// The fatal alert for a local failure, shared across roles and versions.
    /// Drivers handle peer alerts and recoverable backpressure without sending
    /// a reply. Local API and configuration failures have no peer cause.
    pub(crate) fn alert(&self) -> AlertDescription {
        use AlertDescription as A;
        match self {
            Self::Decode => A::DecodeError,
            Self::UnexpectedMessage | Self::NotTls => A::UnexpectedMessage,
            Self::BadRecordMac => A::BadRecordMac,
            Self::HandshakeFailure | Self::ExtendedMasterSecretRequired => A::HandshakeFailure,
            Self::UnsupportedVersion => A::ProtocolVersion,
            Self::Certificate(refusal) => refusal.alert(),
            Self::NoCommonCertificateType => A::UnsupportedCertificate,
            Self::PeerFlood | Self::PeerMisbehaved | Self::IllegalParameter => A::IllegalParameter,
            Self::RecordOverflow => A::RecordOverflow,
            Self::InappropriateFallback => A::InappropriateFallback,
            Self::NoApplicationProtocol => A::NoApplicationProtocol,
            Self::UnsupportedExtension => A::UnsupportedExtension,
            Self::MissingExtension => A::MissingExtension,
            Self::DecryptError | Self::DisallowedSignature { .. } => A::DecryptError,
            Self::CertificateRequired => A::CertificateRequired,
            Self::QuietLimit
            | Self::Truncated
            | Self::OutputQueued
            | Self::AlertReceived(_)
            | Self::InappropriateState
            | Self::TooManyRecords
            | Self::NoVerificationTime
            | Self::VerifierUnavailable(_)
            | Self::MissingServerName
            | Self::Config(_)
            | Self::Entropy(_)
            | Self::UnsupportedSignatureScheme(_)
            | Self::UnsupportedKeyType
            | Self::EarlyDataLimit
            | Self::PlaintextBufferFull
            | Self::OutputBufferFull
            | Self::UnsupportedExportFormat => A::InternalError,
        }
    }

    /// [`alert`](Self::alert) in TLS 1.2, which has no `certificate_required`.
    /// By the error and not by its alert: a verifier may choose any code.
    pub(crate) fn alert_tls12(&self) -> AlertDescription {
        match self {
            Self::CertificateRequired => AlertDescription::HandshakeFailure,
            _ => self.alert(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AlertDescription as A, Error};
    use crate::tls::pki::{CertificateReason as Reason, OcspRefusal, PathLimit};

    #[test]
    fn shared_failure_alerts() {
        for (error, code) in [
            (Error::NotTls, 10),
            (Error::ExtendedMasterSecretRequired, 40),
            (Error::NoCommonCertificateType, 43),
            (Error::DecryptError, 51),
            (Error::NoVerificationTime, 80),
            (Error::OutputBufferFull, 80),
            (Error::UnsupportedKeyType, 80),
            (Error::UnsupportedSignatureScheme(0xffff), 80),
            (Error::InappropriateFallback, 86),
            (Error::MissingExtension, 109),
            (Error::UnsupportedExtension, 110),
        ] {
            assert_eq!(error.alert(), A::from_u8(code));
            assert_eq!(error.alert().as_u8(), code);
            assert_eq!(error.alert_tls12(), error.alert());
            assert_eq!(error.certificate(), None);
        }
        assert_eq!(Error::CertificateRequired.alert(), A::CertificateRequired);
        assert_eq!(
            Error::CertificateRequired.alert_tls12(),
            A::HandshakeFailure
        );
    }

    #[test]
    fn built_in_refusals_have_these_alerts() {
        for (reason, code) in [
            (Reason::Limit(PathLimit::Signatures), 42),
            (Reason::Purpose, 42),
            (Reason::NameMismatch, 42),
            (Reason::KeyNotPinned, 42),
            (Reason::Revoked, 44),
            (Reason::Expired, 45),
            (Reason::UnknownIssuer, 48),
            (Reason::SelfSigned, 48),
            (Reason::OcspResponse(OcspRefusal::StatusUnknown), 113),
        ] {
            let error = Error::Certificate(reason.into());
            assert_eq!(error.alert().as_u8(), code, "{error:?}");
            assert_eq!(error.certificate().unwrap().alert(), error.alert());
        }
        // A verifier's `certificate_required` is its own choice.
        let chosen = crate::tls::CertificateError::new(Reason::Verifier { code: None })
            .with_alert(A::CertificateRequired);
        assert_eq!(
            Error::Certificate(chosen).alert_tls12(),
            A::CertificateRequired
        );
    }
}
