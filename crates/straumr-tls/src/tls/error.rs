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
    /// The server attempted a second HelloRetryRequest.
    SecondRetry,
    /// The server lost its outstanding HelloRetryRequest.
    MissingRetry,
    /// The server lost the cipher suite selected for retry.
    MissingRetrySuite,
    /// Our ClientHello lacked extended_master_secret at TLS 1.2 handoff.
    MissingEmsOffer,
    /// The engine has no traffic secrets for KeyUpdate.
    MissingTrafficSecrets,
    /// The engine has no application read key for KeyUpdate.
    MissingApplicationEpoch,
    /// The TLS 1.2 engine waits for the peer's Finished and has no key for it.
    MissingStagedKey,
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
    RecordSeal(straumr_crypto::cipher::AeadError),
}

/// A bound that ended a call or the connection, in [`Error::Limit`]. Most are this
/// implementation's own, and what a peer did to reach one need not be forbidden by TLS. A few are
/// what TLS lets a key or a connection have. A certificate list that was read and has too many or
/// too large certificates is an [`Error::Certificate`]. One that is too long to be kept until it can be read
/// is [`HandshakeReassembly`](Self::HandshakeReassembly).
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
    /// More than 128 KiB of handshake messages would have to be kept at once until one is
    /// complete. A long certificate chain can do that. Maps to `record_overflow`.
    HandshakeReassembly,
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
            Self::ClientHello | Self::VersionSelection | Self::Extensions => A::DecodeError,
            Self::HandshakeReassembly => A::RecordOverflow,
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
            Self::HandshakeReassembly => TlsFailureLimit::HandshakeReassembly,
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
            Self::HandshakeReassembly => write!(
                f,
                "more than {} bytes of handshake messages, such as a certificate chain, would have to be kept at once",
                l::MAX_HANDSHAKE_REASSEMBLY.max()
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

/// An argument to the TLS exporter was invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExporterFault {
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
            Self::SecondRetry => "the server attempted a second HelloRetryRequest",
            Self::MissingRetry => "the server lost its outstanding HelloRetryRequest",
            Self::MissingRetrySuite => "the server lost the cipher suite selected for retry",
            Self::MissingEmsOffer => {
                "our ClientHello lacked extended_master_secret at TLS 1.2 handoff"
            }
            Self::MissingTrafficSecrets => "the engine has no traffic secrets for KeyUpdate",
            Self::MissingApplicationEpoch => "the engine has no application read key for KeyUpdate",
            Self::MissingStagedKey => "the engine has no key for the peer's Finished",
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
    /// The exporter's arguments were refused. No alert is queued.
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
                scheme.0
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

impl core::error::Error for Error {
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
                | InternalFault::UnsupportedGroup
                | InternalFault::SecondRetry
                | InternalFault::MissingRetry
                | InternalFault::MissingRetrySuite => A::HandshakeFailure,
                InternalFault::MissingTrafficSecrets
                | InternalFault::MissingEmsOffer
                | InternalFault::KeyExchangeCurve
                | InternalFault::SchemeWithoutVerifier
                | InternalFault::UnreadExtension => A::IllegalParameter,
                InternalFault::MissingApplicationEpoch | InternalFault::MissingStagedKey => {
                    A::UnexpectedMessage
                }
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
mod tests {
    use super::{AlertDescription as A, Error};
    use crate::signature_registry::SignatureScheme;
    use crate::tls::pki::{CertificateReason as Reason, OcspRefusal, PathLimit};

    /// The mark for those who do not know this type says what `peer_alert` does, whatever
    /// a signer or a verifier gives as its cause.
    #[test]
    fn an_alert_of_the_peer_is_marked_and_nothing_else_is() {
        use crate::tls::{Offer, OfferRefused, SignerFailure, VerifierUnavailable};
        use straumr_base::SaidByPeer;

        let refused = || {
            let offer = alloc::sync::Arc::new(Offer {
                versions: alloc::vec::Vec::new(),
                groups: alloc::vec::Vec::new(),
                first_shares: alloc::vec::Vec::new(),
                cipher_suites: alloc::vec::Vec::new(),
                signature_schemes: alloc::vec::Vec::new(),
                certificate_schemes: None,
            });
            Error::OfferRefused(OfferRefused::new(A::CloseNotify, offer, None))
        };
        let alert = || Error::AlertReceived(A::BadCertificate);
        for error in [alert(), refused()] {
            assert!(error.peer_alert().is_some());
            assert!(SaidByPeer::marks(&error), "{error:?}");
        }
        let nested = || std::io::Error::other(alert());
        let mark = SaidByPeer::by::<Error>;
        for error in [
            Error::SignerFailed(SignerFailure::new(alert())),
            Error::SignerFailed(SignerFailure::new(nested())),
            Error::SignerFailed(SignerFailure::new(mark())),
            Error::VerifierUnavailable(VerifierUnavailable::new(alert())),
            Error::VerifierUnavailable(VerifierUnavailable::new(nested())),
            Error::VerifierUnavailable(VerifierUnavailable::new(mark())),
            Error::Certificate(Reason::Expired.into()),
            Error::Truncated,
            Error::BadRecordMac,
            Error::FinishedInvalid,
            Error::PeerSignatureInvalid(crate::x509::Error::Rsa(
                straumr_crypto::rsa::Error::Verification,
            )),
        ] {
            assert_eq!(error.peer_alert(), None);
            assert!(!SaidByPeer::marks(&error), "{error:?}");
        }
    }

    /// What a peer can bring about is for debugging. What is wrong on this side is louder.
    #[test]
    fn the_diagnostics_tell_whose_failure_it_was() {
        use super::{InternalFault, Negotiated, TlsLimit};
        use crate::tls::SignerFailure;
        use straumr_diagnostics::{
            CertificateRejection, Level, TlsFailure as F, TlsFailureLimit, TlsMismatch,
        };
        let signer = Error::SignerFailed(SignerFailure::new(std::io::Error::other("no token")));
        for (error, expected, level) in [
            (
                Error::AlertReceived(A::UnknownCa),
                F::PeerAlert(48),
                Level::Debug,
            ),
            (
                Error::Certificate(Reason::Expired.into()),
                F::Certificate {
                    judgement: None,
                    cause: CertificateRejection::Expired,
                },
                Level::Debug,
            ),
            (
                Error::NothingInCommon(Negotiated::Group),
                F::NothingInCommon(TlsMismatch::Group),
                Level::Debug,
            ),
            (
                Error::NoApplicationProtocol,
                F::NothingInCommon(TlsMismatch::Protocol),
                Level::Debug,
            ),
            (
                Error::Limit(TlsLimit::ClientHello),
                F::Limit(TlsFailureLimit::ClientHello),
                Level::Debug,
            ),
            (Error::Truncated, F::Truncated, Level::Debug),
            (signer, F::Signer, Level::Warn),
            (Error::NoVerificationTime, F::NoTime, Level::Warn),
            (Error::OwnSignatureInvalid, F::OwnSignature, Level::Error),
            (
                Error::Internal(InternalFault::SecondRetry),
                F::Internal,
                Level::Error,
            ),
        ] {
            let told = error.diagnostic();
            assert_eq!((told, told.level()), (expected, level), "{error:?}");
        }
    }

    /// Could not check is not refused, and nobody but the end of the transport is an end.
    #[test]
    fn the_kind_of_an_io_error_blames_no_peer_for_this_side() {
        use super::Negotiated;
        use crate::tls::{SignerFailure, VerifierUnavailable};
        use std::io::ErrorKind::{InvalidData, Other, UnexpectedEof};
        use straumr_crypto::rng::RngError;
        use straumr_diagnostics::{Level, TlsFailureClass};
        for (error, kind) in [
            (Error::Truncated, UnexpectedEof),
            (Error::AlertReceived(A::CloseNotify), InvalidData),
            (Error::Certificate(Reason::Expired.into()), InvalidData),
            (Error::NothingInCommon(Negotiated::Group), InvalidData),
            (Error::BadRecordMac, InvalidData),
            (Error::NotTls, InvalidData),
            (Error::CertificateRequired, InvalidData),
            (Error::ExtendedMasterSecretRequired, InvalidData),
            (Error::SignerFailed(SignerFailure::new("no token")), Other),
            (Error::OwnSignatureInvalid, Other),
            (Error::Entropy(RngError::Unavailable), Other),
            (Error::NoVerificationTime, Other),
            (
                Error::VerifierUnavailable(VerifierUnavailable::new("busy")),
                Other,
            ),
            (Error::ManualSignatureRequired, Other),
            (Error::MissingServerName, Other),
            (Error::UnsupportedKeyType, Other),
            (Error::OutputQueued, Other),
            (Error::InappropriateState, Other),
            (Error::OutputBufferFull, Other),
        ] {
            // Whatever is louder than debug is about this side.
            let told = error.diagnostic();
            assert!(told.level() == Level::Debug || told.class() == TlsFailureClass::Local);
            let io = error.clone().into_io();
            assert_eq!(io.kind(), kind, "{error:?}");
            assert_eq!(Error::of(&io), Some(&error));
        }
    }

    #[test]
    fn unsupported_scheme_names_known_codes() {
        use alloc::string::ToString;

        let known = Error::UnsupportedSignatureScheme(SignatureScheme::RSA_PSS_RSAE_SHA256);
        assert!(known.to_string().ends_with("RSA_PSS_RSAE_SHA256 (0x0804)"));
        let unknown = Error::UnsupportedSignatureScheme(SignatureScheme(0xffff));
        assert!(unknown.to_string().ends_with("0xffff"));
    }

    #[test]
    fn local_failures_keep_their_alerts() {
        use super::{ExporterFault as E, InternalFault as I};
        for (error, code) in [
            (Error::Internal(I::SessionIdLength), 40),
            (Error::Internal(I::CipherSuitesLength), 40),
            (Error::Internal(I::ExtensionLength), 40),
            (Error::Internal(I::ExtensionsLength), 40),
            (Error::Internal(I::AlpnNameLength), 40),
            (Error::Internal(I::AlpnListLength), 40),
            (Error::Internal(I::ServerNameLength), 40),
            (Error::Internal(I::UnsupportedGroup), 40),
            (Error::Internal(I::SecondRetry), 40),
            (Error::Internal(I::MissingRetry), 40),
            (Error::Internal(I::MissingRetrySuite), 40),
            (Error::Internal(I::MissingEmsOffer), 47),
            (Error::Internal(I::MissingTrafficSecrets), 47),
            (Error::Internal(I::MissingApplicationEpoch), 10),
            (Error::Internal(I::MissingStagedKey), 10),
            (Error::Internal(I::KeyExchangeCurve), 47),
            (Error::Internal(I::SchemeWithoutVerifier), 47),
            (Error::Internal(I::UnreadExtension), 47),
            (Error::Internal(I::MissingRecordSizeLimit), 110),
            (Error::Internal(I::RecordLength), 22),
            (
                Error::Internal(I::RecordSeal(
                    straumr_crypto::cipher::AeadError::InputTooLong,
                )),
                22,
            ),
            (Error::Exporter(E::ReservedLabel), 47),
            (Error::Exporter(E::ContextLength), 47),
            (Error::Exporter(E::OutputLength), 47),
            (Error::Exporter(E::LabelLength), 47),
            (
                Error::RsaSigning(straumr_crypto::rsa::Error::MessageTooLong),
                40,
            ),
        ] {
            assert_eq!(error.alert().as_u8(), code);
            assert_eq!(error.alert_tls12(), error.alert());
            assert_eq!(error.peer_alert(), None);
            assert!(
                !core::error::Error::source(&error)
                    .is_some_and(<dyn core::error::Error>::is::<straumr_base::SaidByPeer>)
            );
            assert_eq!(error.into_io().kind(), std::io::ErrorKind::Other);
        }
    }

    /// Each limit has the alert that its refusal had when it had no name, and the numbers of
    /// its sentence are those of the engines.
    #[test]
    fn a_limit_says_which_it_is() {
        use super::TlsLimit as L;
        use alloc::string::ToString;
        for (limit, code, peer, about, number) in [
            (L::ClientHello, 50, true, "ClientHello is", Some("65536")),
            (L::VersionSelection, 50, true, "version", Some("65536")),
            (L::Extensions, 50, true, "extensions", Some("64")),
            (
                L::HandshakeReassembly,
                22,
                true,
                "certificate chain",
                Some("131072"),
            ),
            (L::RetryCookie, 47, true, "cookie", Some("8192")),
            (L::EarlyDataSkip, 20, true, "do not open", None),
            (
                L::EarlyDataSkipAfterRetry,
                10,
                true,
                "second ClientHello",
                None,
            ),
            (L::QuietMessages, 47, true, "messages without", Some("1024")),
            (
                L::EmptyApplicationRecords,
                47,
                true,
                "empty application",
                Some("32"),
            ),
            (L::ConsecutiveKeyUpdates, 47, true, "in a row", Some("64")),
            (L::QuietBytes, 80, true, "bytes of TLS", Some("1048576")),
            (
                L::UnreadPlaintext,
                80,
                false,
                "received plaintext",
                Some("4194304"),
            ),
            (L::WriteKeyRecords, 80, false, "write key", None),
            (
                L::ReadKeyRecords,
                80,
                false,
                "sequence number",
                Some("18446744073709551615"),
            ),
            (
                L::SentKeyUpdates,
                80,
                false,
                "this side has sent",
                Some("281474976710655"),
            ),
        ] {
            let error = Error::Limit(limit);
            assert_eq!(error.alert().as_u8(), code, "{limit:?}");
            assert_eq!(error.alert_tls12(), error.alert());
            assert_eq!(error.peer_alert(), None);
            assert!(core::error::Error::source(&error).is_none());
            let said = error.to_string();
            assert!(said.contains(about), "{limit:?}: {said}");
            let found = said.split(' ').find(|word| word.parse::<u64>().is_ok());
            assert_eq!(found, number, "{said}");
            let kind = if peer {
                std::io::ErrorKind::InvalidData
            } else {
                std::io::ErrorKind::Other
            };
            assert_eq!(error.into_io().kind(), kind, "{limit:?}");
        }
    }

    #[test]
    fn a_failed_seal_keeps_its_cause() {
        use straumr_crypto::cipher::AeadError;
        let error = Error::Internal(super::InternalFault::RecordSeal(AeadError::InputTooLong));
        let cause = core::error::Error::source(&error).unwrap();
        assert_eq!(cause.downcast_ref(), Some(&AeadError::InputTooLong));
    }

    #[test]
    fn shared_failure_alerts() {
        for (error, code) in [
            (Error::NotTls, 10),
            (Error::ExtendedMasterSecretRequired, 40),
            (Error::FinishedInvalid, 51),
            (
                Error::PeerSignatureInvalid(crate::x509::Error::Rsa(
                    straumr_crypto::rsa::Error::Verification,
                )),
                51,
            ),
            (Error::NoVerificationTime, 80),
            (Error::OutputBufferFull, 80),
            (Error::UnsupportedKeyType, 80),
            (Error::OwnSignatureInvalid, 80),
            (Error::ManualSignatureRequired, 80),
            (
                Error::UnsupportedSignatureScheme(SignatureScheme(0xffff)),
                80,
            ),
            (Error::InappropriateFallback, 86),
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

    #[test]
    fn descriptions_preserve_wire_codes() {
        use crate::tls::ProtocolVersion;
        use alloc::format;

        for code in 0..=u8::MAX {
            assert_eq!(A::from_u8(code).as_u8(), code);
        }
        assert_eq!(format!("{}", A::UnknownCa), "unknown_ca (48)");
        assert!(format!("{}", Error::AlertReceived(A::UnknownCa)).ends_with("unknown_ca (48)"));
        assert_eq!(format!("{}", A::Unknown(115)), "unknown (115)");
        for code in 0..=u16::MAX {
            assert_eq!(ProtocolVersion::from_u16(code).as_u16(), code);
        }
        assert_eq!(format!("{}", ProtocolVersion::TLSv1_3), "TLS 1.3 (0x0304)");
    }
}
