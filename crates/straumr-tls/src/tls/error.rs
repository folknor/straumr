//! TLS errors and alerts.
use straumr_diagnostics::{TlsFailure, TlsFailureClass, TlsFailureLimit};

/// The wire severity of a TLS alert. TLS 1.3 infers severity from the description.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(u8)]
pub(crate) enum AlertLevel {
    /// Warning (1).
    Warning = 1,
    /// Fatal (2).
    Fatal = 2,
}

/// A TLS alert as carried on the wire.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) struct Alert {
    /// The encoded severity.
    pub(crate) level: AlertLevel,
    /// The alert description.
    pub(crate) description: AlertDescription,
}

super::version::wire_ids! {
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

impl core::fmt::Display for AlertDescription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({})", self.name(), self.as_u8())
    }
}

impl AlertDescription {
    /// RFC 8446 section 6.1 gives closure codes their meaning even at
    /// fatal level. Check the wire value so Unknown cannot alias one.
    pub(crate) fn for_abort(self) -> Self {
        match Self::from_u8(self.as_u8()) {
            Self::CloseNotify | Self::UserCanceled => Self::InternalError,
            _ => self,
        }
    }
}

/// What a server and a client have to have in common, in
/// [`Error::NothingInCommon`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Negotiated {
    /// The group of the key exchange. In TLS 1.2 the client's list says which curves a
    /// certificate can be on as well, and one that leaves out the server's is this too.
    Group,
    CipherSuite,
    /// What the server can sign with, or a TLS 1.2 client that lists none.
    SignatureScheme,
    /// The client offers nothing but a pre-shared key without a key exchange. No PSK is ever
    /// accepted.
    PskOnly,
}

/// What a TLS 1.3 server asked for with a HelloRetryRequest.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum RetryRequest {
    /// A key share for this group.
    Group(super::NamedGroup),
    /// Its cookie back, and no other change.
    Cookie,
}

/// A server that ended the handshake before a hello of its own, in
/// [`Error::OfferRefused`].
///
/// An alert has no words for what was wrong. This has what there is to go by: the alert,
/// what was offered, and how far the server came.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OfferRefused {
    alert: AlertDescription,
    offer: alloc::sync::Arc<super::Offer>,
    after_retry: Option<RetryRequest>,
}

impl OfferRefused {
    pub(crate) fn new(
        alert: AlertDescription,
        offer: alloc::sync::Arc<super::Offer>,
        after_retry: Option<RetryRequest>,
    ) -> Self {
        Self {
            alert,
            offer,
            after_retry,
        }
    }

    /// The server's alert.
    pub fn alert(&self) -> AlertDescription {
        self.alert
    }

    /// What the first hello offered.
    pub fn offer(&self) -> &super::Offer {
        &self.offer
    }

    /// What the server had asked for before the alert, if it asked for a second hello. It had
    /// found a version and a suite then.
    pub fn after_retry(&self) -> Option<RetryRequest> {
        self.after_retry
    }
}

impl core::fmt::Display for OfferRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "the server refused the offer with the alert {}",
            self.alert
        )?;
        match self.after_retry {
            None => f.write_str(". Offered: ")?,
            Some(RetryRequest::Cookie) => f.write_str(" after a retry for a cookie. Offered: ")?,
            Some(RetryRequest::Group(group)) => {
                write!(f, " after a retry for {}. Offered: ", group.name())?;
            }
        }
        for version in &self.offer.versions {
            write!(f, "{version}, ")?;
        }
        for group in &self.offer.groups {
            write!(f, "{}, ", group.name())?;
        }
        f.write_str("cipher suites [")?;
        for (i, suite) in self.offer.cipher_suites.iter().enumerate() {
            if i != 0 {
                f.write_str(", ")?;
            }
            f.write_str(suite.name())?;
        }
        f.write_str("], signature schemes [")?;
        for (i, scheme) in self.offer.signature_schemes.iter().enumerate() {
            if i != 0 {
                f.write_str(", ")?;
            }
            write!(f, "{scheme}")?;
        }
        f.write_str("]")
    }
}

/// An invariant of the TLS engine failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InternalFault {
    /// Our ClientHello session ID exceeds its wire length.
    SessionIdLength,
    /// Our ClientHello cipher suites exceed their wire length.
    CipherSuitesLength,
    /// A ClientHello extension we built exceeds its wire length.
    ExtensionLength,
    /// Our ClientHello extension list exceeds its wire length.
    ExtensionsLength,
    /// An ALPN name we configured is outside 1 to 255 bytes.
    AlpnNameLength,
    /// Our ALPN list exceeds its wire length.
    AlpnListLength,
    /// Our server name exceeds the SNI extension length.
    ServerNameLength,
    /// The engine selected a key exchange group it cannot use.
    UnsupportedGroup,
    /// Our ClientHello lacked extended_master_secret at TLS 1.2 handoff.
    MissingEmsOffer,
    /// The engine has no traffic secrets for KeyUpdate.
    MissingTrafficSecrets,
    /// The engine has no application read key for KeyUpdate.
    MissingApplicationEpoch,
    /// The peer's point was read for one curve, and our key is on another.
    KeyExchangeCurve,
    /// The verifier of a signature scheme does not take the key that the scheme was found to fit.
    SchemeWithoutVerifier,
    /// The server answered an extension that we sent, and nothing here reads the answer.
    UnreadExtension,
    /// The server answered our record_size_limit, and none is configured.
    MissingRecordSizeLimit,
    /// A record we built is longer than TLS allows.
    RecordLength,
    /// The cipher did not seal a record we built. The cause is the `source()`.
    RecordSeal(straumr_crypto::cipher::AeadLengthError),
}

/// A bound that ended a call or the connection, in [`Error::Limit`]. Most are this
/// implementation's own, and what a peer did to reach one need not be forbidden by TLS. A few are
/// what TLS lets a key or a connection have. A certificate list that was read and has too many or
/// too large certificates is an [`Error::Certificate`]. A message that is too long to be read at all
/// is [`CertificateMessage`](Self::CertificateMessage), the one bound that can be set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsLimit {
    /// A ClientHello says that it is longer than 64 KiB, its handshake header included. Maps to
    /// `decode_error`.
    ClientHello,
    /// A client that offers TLS 1.2 and 1.3 would have to keep more than 64 KiB of what the
    /// server sent, record headers included, before it can tell which of them is spoken. Maps to
    /// `decode_error`.
    VersionSelection,
    /// A list of more than 64 extensions. Maps to `decode_error`.
    Extensions,
    /// The Certificate message of the peer says that it is longer than
    /// [`ClientConfigBuilder::max_certificate_message`](super::ClientConfigBuilder::max_certificate_message)
    /// or, at a server,
    /// [`ClientAuth::max_certificate_message`](super::ClientAuth::max_certificate_message)
    /// permits. A long chain with much stapled to it can be. Maps to `certificate_unknown`.
    CertificateMessage,
    /// Any other handshake message says that it is longer than 128 KiB, its header included. Maps
    /// to `decode_error`.
    HandshakeMessage,
    /// The body of the cookie extension of a HelloRetryRequest is longer than 8 KiB. Maps to
    /// `illegal_parameter`.
    RetryCookie,
    /// A client offered early data, which is always declined, and more bytes followed in records
    /// that do not open than are skipped for it. Maps to `bad_record_mac`.
    EarlyDataSkip,
    /// The same between a HelloRetryRequest and the second ClientHello, where nothing can be
    /// opened yet. Maps to `unexpected_message`.
    EarlyDataSkipAfterRetry,
    /// More than 1024 handshake messages, alerts, empty records and the like without
    /// application data. Maps to `illegal_parameter`.
    QuietMessages,
    /// More than 32 empty application records with neither data nor a part of a handshake message
    /// among them. An alert that ends nothing does not start the count again.
    /// Maps to `illegal_parameter`.
    EmptyApplicationRecords,
    /// More than 64 `KeyUpdate`s in a run. One that comes behind another record under its key
    /// starts a new run, and an answer to a request of ours does not count. Maps to
    /// `illegal_parameter`.
    ConsecutiveKeyUpdates,
    /// A [`TlsStream`](crate::TlsStream) read more than 1 MiB without getting application data
    /// out of it. The last record can be incomplete. No alert is sent.
    QuietBytes,
    /// The next record would take plaintext past 4 MiB that nobody has collected. Maps to
    /// `internal_error`.
    UnreadPlaintext,
    /// The write key may not protect as many records as the call needs, and no `KeyUpdate` can
    /// help. A smaller write, or the `close_notify`, can still fit.
    WriteKeyRecords,
    /// The sequence number for the records of the peer cannot go on without wrapping. Maps to
    /// `internal_error`.
    ReadKeyRecords,
    /// This side has sent every `KeyUpdate` that a connection may have (RFC 9846 §4.7.3).
    SentKeyUpdates,
}

impl TlsLimit {
    fn alert(self) -> AlertDescription {
        use AlertDescription as A;
        match self {
            Self::ClientHello
            | Self::VersionSelection
            | Self::Extensions
            | Self::HandshakeMessage => A::DecodeError,
            // Nothing is wrong with the message, and nothing is known of the certificates.
            Self::CertificateMessage => A::CertificateUnknown,
            Self::RetryCookie
            | Self::QuietMessages
            | Self::EmptyApplicationRecords
            | Self::ConsecutiveKeyUpdates => A::IllegalParameter,
            Self::EarlyDataSkip => A::BadRecordMac,
            Self::EarlyDataSkipAfterRetry => A::UnexpectedMessage,
            Self::QuietBytes
            | Self::UnreadPlaintext
            | Self::WriteKeyRecords
            | Self::ReadKeyRecords
            | Self::SentKeyUpdates => A::InternalError,
        }
    }

    fn diagnostic(self) -> TlsFailureLimit {
        match self {
            Self::ClientHello => TlsFailureLimit::ClientHello,
            Self::VersionSelection => TlsFailureLimit::VersionSelection,
            Self::Extensions => TlsFailureLimit::Extensions,
            Self::CertificateMessage => TlsFailureLimit::CertificateMessage,
            Self::HandshakeMessage => TlsFailureLimit::HandshakeMessage,
            Self::RetryCookie => TlsFailureLimit::RetryCookie,
            Self::EarlyDataSkip => TlsFailureLimit::EarlyDataSkip,
            Self::EarlyDataSkipAfterRetry => TlsFailureLimit::EarlyDataSkipAfterRetry,
            Self::QuietMessages => TlsFailureLimit::QuietMessages,
            Self::EmptyApplicationRecords => TlsFailureLimit::EmptyApplicationRecords,
            Self::ConsecutiveKeyUpdates => TlsFailureLimit::ConsecutiveKeyUpdates,
            Self::QuietBytes => TlsFailureLimit::QuietBytes,
            Self::UnreadPlaintext => TlsFailureLimit::UnreadPlaintext,
            Self::WriteKeyRecords => TlsFailureLimit::WriteKeyRecords,
            Self::ReadKeyRecords => TlsFailureLimit::ReadKeyRecords,
            Self::SentKeyUpdates => TlsFailureLimit::SentKeyUpdates,
        }
    }
}

impl core::fmt::Display for TlsLimit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use super::limits as l;
        match self {
            Self::ClientHello => write!(
                f,
                "the ClientHello is longer than the {} bytes accepted here",
                l::MAX_CLIENT_HELLO.max()
            ),
            Self::VersionSelection => write!(
                f,
                "the client would have to keep more than {} bytes before it can tell the TLS version",
                l::MAX_HS_PEEK.max()
            ),
            Self::Extensions => write!(
                f,
                "the peer sent a list of more than {} TLS extensions",
                l::MAX_EXTENSIONS.max()
            ),
            Self::CertificateMessage => f.write_str(
                "the peer's certificate message, with its chain, is longer than max_certificate_message permits",
            ),
            Self::HandshakeMessage => write!(
                f,
                "the peer sent a handshake message longer than the {} bytes accepted here",
                l::MAX_HANDSHAKE_MESSAGE.max()
            ),
            Self::RetryCookie => write!(
                f,
                "the body of the HelloRetryRequest's cookie extension is longer than the {} bytes accepted here",
                l::MAX_HRR_COOKIE_LEN.max()
            ),
            Self::EarlyDataSkip => f.write_str(
                "more bytes in records that do not open than are skipped for declined early data",
            ),
            Self::EarlyDataSkipAfterRetry => f.write_str(
                "more bytes before the second ClientHello than are skipped for declined early data",
            ),
            Self::QuietMessages => write!(
                f,
                "the peer sent more than {} TLS messages without application data",
                l::MAX_QUIET_MESSAGES.max()
            ),
            Self::EmptyApplicationRecords => write!(
                f,
                "the peer sent more than {} empty application records without data or a handshake message among them",
                l::MAX_EMPTY_RECORDS.max()
            ),
            Self::ConsecutiveKeyUpdates => write!(
                f,
                "the peer sent more than {} key updates in a row",
                l::MAX_CONSECUTIVE_KEY_UPDATES.max()
            ),
            Self::QuietBytes => write!(
                f,
                "more than {} bytes of TLS were read without getting application data",
                l::MAX_QUIET_BYTES.max()
            ),
            Self::UnreadPlaintext => write!(
                f,
                "more than {} bytes of received plaintext would wait to be collected",
                l::MAX_PENDING_PLAINTEXT.max()
            ),
            Self::WriteKeyRecords => {
                f.write_str("the TLS write key may not protect as many records as this needs")
            }
            Self::ReadKeyRecords => write!(
                f,
                "the sequence number for the peer's TLS records cannot go on after {}",
                l::MAX_READ_KEY_RECORDS.max()
            ),
            Self::SentKeyUpdates => write!(
                f,
                "this side has sent the {} TLS key updates that a connection may have",
                l::MAX_SENT_KEY_UPDATES.max()
            ),
        }
    }
}

/// Why exporting key material is unavailable or an argument was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExporterFault {
    /// The handshake can still complete.
    Handshaking,
    /// The connection ended or its handshake was cancelled.
    Ended,
    /// The TLS 1.2 handshake omitted extended master secret.
    NoExtendedMasterSecret,
    /// TLS 1.2 reserves this exporter label for the handshake.
    ReservedLabel,
    /// The TLS 1.2 exporter context exceeds 65535 bytes.
    ContextLength,
    /// The TLS 1.3 exporter output exceeds 255 hash outputs.
    OutputLength,
    /// The TLS 1.3 exporter label is outside 1 to 249 bytes.
    LabelLength,
}

impl core::fmt::Display for InternalFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::SessionIdLength => "our ClientHello session ID exceeds its wire length",
            Self::CipherSuitesLength => "our ClientHello cipher suites exceed their wire length",
            Self::ExtensionLength => "a ClientHello extension we built exceeds its wire length",
            Self::ExtensionsLength => "our ClientHello extension list exceeds its wire length",
            Self::AlpnNameLength => "an ALPN name we configured is outside 1 to 255 bytes",
            Self::AlpnListLength => "our ALPN list exceeds its wire length",
            Self::ServerNameLength => "our server name exceeds the SNI extension length",
            Self::UnsupportedGroup => "the engine selected a key exchange group it cannot use",
            Self::MissingEmsOffer => {
                "our ClientHello lacked extended_master_secret at TLS 1.2 handoff"
            }
            Self::MissingTrafficSecrets => "the engine has no traffic secrets for KeyUpdate",
            Self::MissingApplicationEpoch => "the engine has no application read key for KeyUpdate",
            Self::KeyExchangeCurve => "our key and the peer's point were read for two curves",
            Self::SchemeWithoutVerifier => {
                "the verifier of a signature scheme does not take a key that fits the scheme"
            }
            Self::UnreadExtension => "nothing here reads an extension that the server answered",
            Self::MissingRecordSizeLimit => {
                "the server answered a record_size_limit that is not configured"
            }
            Self::RecordLength => "a TLS record we built is longer than TLS allows",
            Self::RecordSeal(_) => "could not seal an outgoing TLS record",
        })
    }
}

impl core::fmt::Display for ExporterFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Handshaking => "the handshake has not completed",
            Self::Ended => "the TLS session ended before export",
            Self::NoExtendedMasterSecret => "TLS 1.2 did not negotiate extended master secret",
            Self::ReservedLabel => "TLS 1.2 reserves this exporter label for the handshake",
            Self::ContextLength => "the TLS 1.2 exporter context exceeds 65535 bytes",
            Self::OutputLength => "the TLS 1.3 exporter output exceeds 255 hash outputs",
            Self::LabelLength => "the TLS 1.3 exporter label is outside 1 to 249 bytes",
        })
    }
}

/// Errors produced by the TLS state machine.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Error {
    /// A TLS engine invariant failed locally.
    Internal(InternalFault),
    /// The exporter is unavailable or its arguments were refused. No alert is queued.
    Exporter(ExporterFault),
    /// Our RSA signer failed before it could produce a signature.
    RsaSigning(straumr_crypto::rsa::Error),
    /// A bound on what this side takes, keeps or may protect was reached, and which. The rest
    /// of what is wrong with a message has other variants.
    Limit(TlsLimit),
    /// The peer broke a rule of TLS, and which. The alert goes by the rule:
    /// [`ProtocolFault::alert`](super::ProtocolFault::alert).
    Protocol(super::ProtocolFault),
    /// Record decryption / AEAD authentication failed (`bad_record_mac`).
    BadRecordMac,
    /// A server that has nothing in common with what the client offers, and in what. Maps to
    /// `handshake_failure`.
    NothingInCommon(Negotiated),
    /// The server answered the first hello with an alert that ends the connection instead of
    /// its own hello. As a rule something in the offer did not suit it, but the alert can also
    /// be a `close_notify`. One after the server's hello, and any that a server gets, is
    /// [`AlertReceived`](Self::AlertReceived).
    OfferRefused(OfferRefused),
    /// There is no version of TLS to speak with the peer, and why. Most of the reasons break no
    /// rule: the other side offers or selects a version that this one does not. Maps to
    /// `protocol_version`.
    UnsupportedVersion(super::VersionFault),
    /// The peer's certificate was refused, or a chain that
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
    /// The transport ended before the peer sent close_notify.
    Truncated,
    /// A stream handoff would lose queued ciphertext.
    OutputQueued,
    /// The peer ended the connection with this alert. During the handshake that can be a
    /// `close_notify`.
    ///
    /// An alert that came in plaintext can be from anybody on the path. So it is with every
    /// one that a server gets before it has opened a record of the client, a client's
    /// refusal of the certificate among them, and with one that a client gets before the
    /// server's hello.
    AlertReceived(AlertDescription),
    /// Misuse of the API (e.g. writing before the handshake completes).
    InappropriateState,
    /// The client offered `TLS_FALLBACK_SCSV` (0x5600) in a ClientHello that
    /// asks for a lower version than this server can actually negotiate -
    /// the signature of a downgrade attack driven by an in-path attacker
    /// forcing retries. Maps to `inappropriate_fallback` (RFC 7507 §3).
    InappropriateFallback,
    /// The peer's ALPN list contains nothing acceptable. Maps to
    /// `no_application_protocol` (RFC 7301).
    NoApplicationProtocol,
    /// The peer's `Finished` is not the one of this handshake. Maps to
    /// `decrypt_error` (RFC 8446 §4.4.4).
    FinishedInvalid,
    /// What the peer signed the handshake with is no signature by the key of its
    /// certificate. The cause says whether it is malformed or another one, which is the
    /// same to the protocol: either maps to `decrypt_error` (RFC 8446 §4.4.3).
    PeerSignatureInvalid(crate::x509::Error),
    /// Server required a client certificate but the client did not present
    /// one. Maps to `certificate_required`, which TLS 1.2 does not have:
    /// there it is `handshake_failure` (RFC 5246 §7.4.6).
    CertificateRequired,
    /// There is no time to check the peer's certificate validity at: no
    /// [`verification_time`](crate::tls::ClientConfigBuilder::verification_time)
    /// is pinned and the [`WallClock`](crate::tls::WallClock) has no reading.
    /// Says nothing about the certificate.
    /// Maps to `internal_error`.
    NoVerificationTime,
    /// A verifying client was configured without a reference identity.
    /// Neither a missing name nor an empty string identifies a peer.
    MissingServerName,
    /// There was no usable randomness for a key, a random or a signature. The entropy source
    /// failed, or what it gave, or what the nonce of an ECDSA signature was derived from, led
    /// to no usable value. The cause tells which.
    Entropy(straumr_crypto::rng::RngError),
    /// The [`HandshakeSigner`](super::HandshakeSigner) of this side did not sign. The cause
    /// is the `source()`, and what it says is about the signer: a TLS error in there is not
    /// this connection's. Maps to `internal_error`.
    SignerFailed(super::SignerFailure),
    /// What this side was to sign the handshake with is no signature by the key of its own
    /// leaf certificate, and was not sent. The signer has another key or a fault. Maps to
    /// `internal_error`.
    OwnSignatureInvalid,
    /// [`Connection::drive`](super::Connection::drive) cannot go on by itself: the identity
    /// has a [`SigningKey::External`](super::SigningKey::External), and the caller has to
    /// answer [`signature_request`](super::Connection::signature_request). The connection
    /// goes on after that. A [`TlsStream`](crate::TlsStream) has nobody to ask and ends.
    ManualSignatureRequired,
    /// The signing key cannot produce a handshake signature for this version.
    UnsupportedKeyType,
    /// The local signer cannot sign under the requested IANA scheme.
    UnsupportedSignatureScheme(crate::signature_registry::SignatureScheme),
    /// TLS 1.2 peer did not negotiate RFC 7627.
    ExtendedMasterSecretRequired,
    /// The write would take a nonempty output queue past 4 MiB. Nothing
    /// was queued and the connection stays usable once the caller drains it.
    OutputBufferFull,
    /// The first byte received cannot begin a TLS record: the peer speaks
    /// another protocol, such as plain HTTP. Maps to `unexpected_message`.
    NotTls,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Internal(fault) => fault.fmt(f),
            Error::Exporter(fault) => fault.fmt(f),
            Error::RsaSigning(_) => f.write_str("could not sign the TLS handshake with our RSA key"),
            Error::Limit(limit) => limit.fmt(f),
            Error::Protocol(fault) => fault.fmt(f),
            Error::BadRecordMac => f.write_str("TLS record authentication failed"),
            Error::NothingInCommon(what) => f.write_str(match what {
                Negotiated::Group => {
                    "the client offers no key-exchange group of this server, or in TLS 1.2 not the curve of its certificate"
                }
                Negotiated::CipherSuite => "the client offers no cipher suite of this server",
                Negotiated::SignatureScheme => {
                    "the client offers no signature scheme that this server can sign with"
                }
                Negotiated::PskOnly => {
                    "the client offers a pre-shared key without a key exchange, and none is accepted"
                }
            }),
            Error::OfferRefused(refusal) => refusal.fmt(f),
            Error::UnsupportedVersion(fault) => fault.fmt(f),
            Error::Certificate(refusal) => refusal.fmt(f),
            Error::VerifierUnavailable(cause) => cause.fmt(f),
            Error::DisallowedSignature { scheme, algorithm } => write!(
                f,
                "the peer signed under scheme {:#06x} ({algorithm}), which the signature policy refuses",
                scheme.codepoint()
            ),
            Error::Truncated => f.write_str("TLS EOF without close_notify"),
            Error::OutputQueued => f.write_str("TLS output is still queued"),
            Error::AlertReceived(a) => {
                write!(f, "the TLS peer ended the connection with an alert: {a}")
            }
            Error::InappropriateState => f.write_str("operation not valid in this state"),
            Error::NoApplicationProtocol => f.write_str("no ALPN overlap with peer"),
            Error::FinishedInvalid => f.write_str("the peer's Finished is wrong"),
            Error::PeerSignatureInvalid(_) => {
                f.write_str("the peer's handshake signature is not by the key of its certificate")
            }
            Error::InappropriateFallback => {
                f.write_str("TLS_FALLBACK_SCSV offered below our maximum version")
            }
            Error::CertificateRequired => f.write_str("client certificate required"),
            Error::NoVerificationTime => {
                f.write_str("no clock reading or verification_time to check certificates at")
            }
            Error::MissingServerName => {
                f.write_str("the client configuration has no server name to verify")
            }
            Error::Entropy(_) => f.write_str("no usable randomness for the TLS connection"),
            Error::SignerFailed(failure) => failure.fmt(f),
            Error::OwnSignatureInvalid => {
                f.write_str("the signature for our own certificate is not by its key")
            }
            Error::ManualSignatureRequired => {
                f.write_str("the handshake waits for a signature that the caller has to provide")
            }
            Error::UnsupportedSignatureScheme(scheme) => {
                write!(f, "signing key cannot sign under scheme {scheme}")
            }
            Error::UnsupportedKeyType => {
                f.write_str("signing key has no TLS signature scheme for this protocol version")
            }
            Error::ExtendedMasterSecretRequired => {
                f.write_str("TLS 1.2 requires Extended Master Secret (RFC 7627)")
            }
            Error::OutputBufferFull => f.write_str("TLS output buffer full; pop before sending"),
            Error::NotTls => f.write_str("peer is not speaking TLS (plain HTTP on a TLS port?)"),
        }
    }
}

impl core::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Certificate(refusal) => refusal.source(),
            Self::VerifierUnavailable(cause) => cause.source(),
            Self::SignerFailed(failure) => failure.source(),
            Self::RsaSigning(cause) => Some(cause),
            Self::Internal(InternalFault::RecordSeal(cause)) => Some(cause),
            Self::Entropy(cause) => Some(cause),
            Self::PeerSignatureInvalid(cause) => Some(cause),
            // For those who do not know this type, such as straumr-ws.
            _ if self.peer_alert().is_some() => Some(straumr_base::SaidByPeer::by::<Self>()),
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

impl Error {
    /// The alert that the peer ended the connection with, whether it had read more
    /// than the first hello ([`AlertReceived`](Self::AlertReceived)) or not
    /// ([`OfferRefused`](Self::OfferRefused)). `None` if the fault was found on this side.
    /// Early in a handshake it is not authenticated: see
    /// [`AlertReceived`](Self::AlertReceived).
    ///
    /// The `source()` of these two is a [`SaidByPeer`](straumr_base::SaidByPeer), so that code
    /// without this type can ask as well.
    pub fn peer_alert(&self) -> Option<AlertDescription> {
        match self {
            Error::AlertReceived(alert) => Some(*alert),
            Error::OfferRefused(refusal) => Some(refusal.alert()),
            _ => None,
        }
    }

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

    /// This as an I/O error, with this as its payload. The kind goes by the
    /// [class](TlsFailure::class) of the failure:
    ///
    /// - [`UnexpectedEof`](std::io::ErrorKind::UnexpectedEof) for [`Truncated`](Self::Truncated)
    ///   alone
    /// - [`InvalidData`](std::io::ErrorKind::InvalidData) for what did not work out with this
    ///   peer, also if all that it sent was well-formed, such as an alert
    /// - [`Other`](std::io::ErrorKind::Other) for what this side could not do, such as a signer
    ///   that failed or a verifier that could not check
    ///
    /// A [`TlsStream`](crate::TlsStream) makes its errors with this. There is no `From` for it,
    /// so that `?` makes none unnoticed: [`of`](Self::of) goes by the payload and cannot tell
    /// whose it is. A driver of your own over a transport that can be TLS as well, as in a tunnel,
    /// has to wrap the errors of that one, or they pass for its own.
    pub fn into_io(self) -> std::io::Error {
        use std::io::ErrorKind;
        let kind = match self.diagnostic().class() {
            TlsFailureClass::Truncated => ErrorKind::UnexpectedEof,
            TlsFailureClass::Peer => ErrorKind::InvalidData,
            TlsFailureClass::Local => ErrorKind::Other,
        };
        std::io::Error::new(kind, self)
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

    /// The failure as the diagnostics have it. Nothing here tells of one: whoever runs the
    /// connection does, and says with it which connection that was.
    pub fn diagnostic(&self) -> TlsFailure {
        use straumr_diagnostics::TlsMismatch as Mismatch;
        match self {
            Self::AlertReceived(alert) => TlsFailure::PeerAlert(alert.as_u8()),
            Self::OfferRefused(refusal) => TlsFailure::OfferRefused(refusal.alert().as_u8()),
            Self::Certificate(refusal) => TlsFailure::Certificate {
                judgement: refusal.judgement(),
                cause: refusal.reason().diagnostic(),
            },
            Self::CertificateRequired => TlsFailure::CertificateRequired,
            Self::NothingInCommon(what) => TlsFailure::NothingInCommon(match what {
                Negotiated::Group => Mismatch::Group,
                Negotiated::CipherSuite => Mismatch::CipherSuite,
                Negotiated::SignatureScheme => Mismatch::SignatureScheme,
                Negotiated::PskOnly => Mismatch::PskOnly,
            }),
            Self::UnsupportedVersion(_) => TlsFailure::NothingInCommon(Mismatch::Version),
            Self::NoApplicationProtocol => TlsFailure::NothingInCommon(Mismatch::Protocol),
            Self::ExtendedMasterSecretRequired => {
                TlsFailure::NothingInCommon(Mismatch::ExtendedMasterSecret)
            }
            Self::InappropriateFallback => TlsFailure::InappropriateFallback,
            Self::NotTls => TlsFailure::NotTls,
            Self::Protocol(fault) => TlsFailure::Protocol {
                alert: fault.alert().as_u8(),
            },
            Self::BadRecordMac => TlsFailure::RecordAuthentication,
            Self::PeerSignatureInvalid(_) => TlsFailure::PeerSignature,
            Self::DisallowedSignature { .. } => TlsFailure::PeerSignatureDisallowed,
            Self::FinishedInvalid => TlsFailure::Finished,
            Self::Limit(limit) => TlsFailure::Limit(limit.diagnostic()),
            Self::Truncated => TlsFailure::Truncated,
            Self::VerifierUnavailable(_) => TlsFailure::VerifierUnavailable,
            Self::NoVerificationTime => TlsFailure::NoTime,
            Self::Entropy(_) => TlsFailure::Entropy,
            Self::RsaSigning(_) | Self::SignerFailed(_) => TlsFailure::Signer,
            Self::OwnSignatureInvalid => TlsFailure::OwnSignature,
            Self::MissingServerName
            | Self::UnsupportedKeyType
            | Self::UnsupportedSignatureScheme(_) => TlsFailure::Configuration,
            Self::Exporter(_)
            | Self::OutputQueued
            | Self::InappropriateState
            | Self::ManualSignatureRequired
            | Self::OutputBufferFull => TlsFailure::Misuse,
            Self::Internal(_) => TlsFailure::Internal,
        }
    }

    /// The fatal alert for a local failure, shared across roles and versions.
    /// Drivers handle peer alerts and recoverable backpressure without sending
    /// a reply. Local API and configuration failures have no peer cause.
    pub(crate) fn alert(&self) -> AlertDescription {
        use AlertDescription as A;
        match self {
            Self::Internal(fault) => match fault {
                InternalFault::SessionIdLength
                | InternalFault::CipherSuitesLength
                | InternalFault::ExtensionLength
                | InternalFault::ExtensionsLength
                | InternalFault::AlpnNameLength
                | InternalFault::AlpnListLength
                | InternalFault::ServerNameLength
                | InternalFault::UnsupportedGroup => A::HandshakeFailure,
                InternalFault::MissingTrafficSecrets
                | InternalFault::MissingEmsOffer
                | InternalFault::KeyExchangeCurve
                | InternalFault::SchemeWithoutVerifier
                | InternalFault::UnreadExtension => A::IllegalParameter,
                InternalFault::MissingApplicationEpoch => A::UnexpectedMessage,
                InternalFault::MissingRecordSizeLimit => A::UnsupportedExtension,
                InternalFault::RecordLength | InternalFault::RecordSeal(_) => A::RecordOverflow,
            },
            Self::Limit(limit) => limit.alert(),
            Self::Exporter(_) => A::IllegalParameter,
            Self::RsaSigning(_) => A::HandshakeFailure,
            Self::Protocol(fault) => fault.alert(),
            Self::NotTls => A::UnexpectedMessage,
            Self::BadRecordMac => A::BadRecordMac,
            Self::NothingInCommon(_) | Self::ExtendedMasterSecretRequired => A::HandshakeFailure,
            Self::UnsupportedVersion(_) => A::ProtocolVersion,
            Self::Certificate(refusal) => refusal.alert(),
            Self::InappropriateFallback => A::InappropriateFallback,
            Self::NoApplicationProtocol => A::NoApplicationProtocol,
            Self::FinishedInvalid
            | Self::PeerSignatureInvalid(_)
            | Self::DisallowedSignature { .. } => A::DecryptError,
            Self::CertificateRequired => A::CertificateRequired,
            Self::Truncated
            | Self::OutputQueued
            | Self::AlertReceived(_)
            | Self::OfferRefused(_)
            | Self::InappropriateState
            | Self::NoVerificationTime
            | Self::VerifierUnavailable(_)
            | Self::MissingServerName
            | Self::Entropy(_)
            | Self::SignerFailed(_)
            | Self::OwnSignatureInvalid
            | Self::ManualSignatureRequired
            | Self::UnsupportedSignatureScheme(_)
            | Self::UnsupportedKeyType
            | Self::OutputBufferFull => A::InternalError,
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
mod tests;
