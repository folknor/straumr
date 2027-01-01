//! TLS errors and alerts.
use crate::model::{TlsFailure, TlsFailureClass};

/// Consequence of an error on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// The operation was refused. The connection retains its prior state.
    Unchanged,
    /// The peer ended the connection. No alert is sent back.
    Peer(AlertDescription),
    /// The transport ended or made no progress. No alert is requested.
    Abandoned,
    /// This side failed. See [`super::Connection::fatal_alert_outcome`] for the
    /// actual alert and whether it was queued.
    Failed,
}

/// Which budget prevented a write before any output changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteLimit {
    Records(u64),
    KeyUpdates,
}
impl WriteLimit {
    fn bound(self) -> TlsLimit {
        match self {
            Self::Records(n) => TlsLimit::WriteKeyRecords(n),
            Self::KeyUpdates => TlsLimit::SentKeyUpdates,
        }
    }
}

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

pub use crate::version::AlertDescription;

impl core::fmt::Display for AlertDescription {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({})", self.name(), self.as_u8())
    }
}

impl AlertDescription {
    /// RFC 8446 section 6.1 gives closure codes their meaning even at
    /// fatal level. Decoding canonicalizes every recognized code.
    pub(crate) fn for_abort(self) -> Self {
        match self {
            Self::CloseNotify | Self::UserCanceled => Self::InternalError,
            _ => self,
        }
    }
}

/// What a server and a client have to have in common, in
/// [`Error::NothingInCommon`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Mismatch {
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
    /// A key share for this group and whether a cookie was also requested.
    Group {
        group: super::NamedGroup,
        cookie: bool,
    },
    /// Its cookie back, and no other change.
    Cookie,
}

/// A server that ended the handshake before a hello of its own, in
/// [`Error::OfferRefused`].
///
/// An alert has no words for what was wrong. This has what there is to go by: the alert,
/// what was offered, and how far the server came. Alternate display (`{:#}`)
/// includes the full offer, including the first shares and certificate schemes.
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
            None => {}
            Some(RetryRequest::Cookie) => f.write_str(" after a retry for a cookie")?,
            Some(RetryRequest::Group { group, cookie }) => {
                write!(f, " after a retry for {}", group.name())?;
                if cookie {
                    f.write_str(" and a cookie")?;
                }
            }
        }
        if !f.alternate() {
            return Ok(());
        }
        f.write_str(". First shares [")?;
        for (i, group) in self.offer.first_shares.iter().enumerate() {
            if i != 0 {
                f.write_str(", ")?;
            }
            write!(f, "{group}")?;
        }
        f.write_str("]. Offered ")?;
        for version in self.offer.versions() {
            write!(f, "{version}, ")?;
        }
        for group in self.offer.groups() {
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
        f.write_str("], certificate schemes ")?;
        let Some(schemes) = self.offer.certificate_schemes() else {
            return f.write_str("as above");
        };
        f.write_str("[")?;
        for (i, scheme) in schemes.iter().enumerate() {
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
    /// The handshake engine entered an invalid state.
    HandshakeState,
    /// The record layer used the wrong key epoch.
    RecordEpoch,
    /// The opening buffer lost previously received bytes.
    OpeningBuffer,
    /// Our ClientHello has no key_share to replace on retry.
    MissingKeyShare,
    /// The client has no ephemeral key for the selected group.
    MissingEphemeral,
    /// The client selected a signature scheme without a prepared signer.
    MissingSigner,
    /// A TLS 1.2 signature requires an external signer.
    ExternalSigner12,
    /// A key was asked to sign in a way that its kind does not provide for: an external one in
    /// this process, or an RSA or ML-DSA key without randomness.
    SigningMode,
    /// The first key shares are not groups of our offer, in its order.
    FirstShares,
    /// Our ClientHello session ID exceeds its wire length.
    SessionIdLength,
    /// Our ClientHello cipher suites exceed their wire length.
    CipherSuitesLength,
    /// A ClientHello extension we built exceeds its wire length.
    ExtensionLength,
    /// Our ClientHello extension list exceeds its wire length.
    ExtensionsLength,
    /// Our server name exceeds the SNI extension length.
    ServerNameLength,
    /// A record we built is longer than TLS allows.
    RecordLength,
    /// The cipher did not seal a record we built. The cause is the `source()`.
    RecordSeal(straumr_crypto::cipher::AeadLengthError),
}

macro_rules! driver_limits {
    ($( $(#[$doc:meta])* $name:ident $(($value:ty))? => $alert:ident, )+) => {
        /// A bound that ended the connection, in [`Error::Limit`]. Most are this
        /// implementation's own, and what a peer did to reach one need not be forbidden by TLS. A few are
        /// what TLS lets a key or a connection have. A certificate list that was read and has too many or
        /// too large certificates is an [`Error::Certificate`]. A message that is too long to be read at all
        /// is [`CertificateMessage`](Self::CertificateMessage), the one bound that can be set.
        /// Display the error to see the applicable limit.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum TlsLimit { $($(#[$doc])* $name $(($value))?,)+ }

        impl TlsLimit {
            fn failure(self) -> (TlsFailure, AlertDescription) {
                match self {
                    $(Self::$name { .. } => (TlsFailure::Limit(self), AlertDescription::$alert),)+
                }
            }
        }
    };
}
driver_limits! {
            /// The ClientHello exceeds its limit, including its handshake header. Maps to
            /// `decode_error`.
            ClientHello => DecodeError,
            /// A client offering TLS 1.2 and 1.3 reached its input limit, record headers
            /// included, before it could determine the version. Maps to
            /// `decode_error`.
            VersionSelection => DecodeError,
            /// The list has too many extensions. Maps to `decode_error`.
            Extensions => DecodeError,
            /// The Certificate message of the peer says that it is longer than
            /// [`ClientConfigBuilder::max_certificate_message`](super::ClientConfigBuilder::max_certificate_message)
            /// or, at a server,
            /// [`ClientAuth::max_certificate_message`](super::ClientAuth::max_certificate_message)
            /// permits. A long chain with much stapled to it can be. Maps to `certificate_unknown`.
            CertificateMessage(usize) => CertificateUnknown,
            /// Another handshake message exceeds its limit, including its header. Maps
            /// to `decode_error`.
            HandshakeMessage => DecodeError,
            /// The cookie extension of a HelloRetryRequest exceeds its size limit. Maps to
            /// `illegal_parameter`.
            RetryCookie => IllegalParameter,
            /// A client offered early data, which is always declined, and more bytes followed in records
            /// that do not open than are skipped for it. Maps to `bad_record_mac`.
            EarlyDataSkip => BadRecordMac,
            /// The same between a HelloRetryRequest and the second ClientHello, where nothing can be
            /// opened yet. Maps to `unexpected_message`.
            EarlyDataSkipAfterRetry => UnexpectedMessage,
            /// Too many handshake messages, alerts, empty records and the like without
            /// application data. Maps to `illegal_parameter`.
            QuietMessages => IllegalParameter,
            /// Too many empty application records with neither data nor a part of a handshake message
            /// among them. An alert that ends nothing does not start the count again.
            /// Maps to `illegal_parameter`.
            EmptyApplicationRecords => IllegalParameter,
            /// Too many `KeyUpdate`s in a run. One that comes behind another record under its key
            /// starts a new run, and an answer to a request of ours does not count. Maps to
            /// `illegal_parameter`.
            ConsecutiveKeyUpdates => IllegalParameter,
            /// A [`TlsStream`](crate::TlsStream) reached its read limit without receiving application data. The last record can be incomplete. No alert is sent.
            QuietBytes => InternalError,
            /// The next record would exceed the limit on uncollected plaintext. Maps to
            /// `internal_error`.
            UnreadPlaintext => InternalError,
            /// The write key may not protect as many records as the call needs, and no `KeyUpdate` can
            /// help. A refusal before sealing is reported as [`Error::WriteRefused`].
            WriteKeyRecords(u64) => InternalError,
            /// The sequence number for the records of the peer cannot go on without wrapping. Maps to
            /// `internal_error`.
            ReadKeyRecords => InternalError,
            /// This side has sent every `KeyUpdate` that a connection may have (RFC 9846 §4.7.3).
            SentKeyUpdates => InternalError,
}

impl TlsLimit {
    pub(crate) const fn class(self) -> TlsFailureClass {
        self.meaning().0
    }
    const fn meaning(self) -> (TlsFailureClass, Disposition) {
        use Disposition::{Abandoned, Failed};
        use TlsFailureClass::{Local, Peer};
        match self {
            Self::UnreadPlaintext
            | Self::WriteKeyRecords(_)
            | Self::ReadKeyRecords
            | Self::SentKeyUpdates => (Local, Failed),
            Self::ClientHello
            | Self::VersionSelection
            | Self::Extensions
            | Self::CertificateMessage(_)
            | Self::HandshakeMessage
            | Self::RetryCookie
            | Self::EarlyDataSkip
            | Self::EarlyDataSkipAfterRetry
            | Self::QuietMessages
            | Self::EmptyApplicationRecords
            | Self::ConsecutiveKeyUpdates => (Peer, Failed),
            Self::QuietBytes => (Peer, Abandoned),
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
                "the client received more than {} bytes without learning the TLS version",
                l::MAX_VERSION_SELECTION.max()
            ),
            Self::Extensions => write!(
                f,
                "the peer sent a list of more than {} TLS extensions",
                l::MAX_EXTENSIONS.max()
            ),
            Self::CertificateMessage(max) => write!(
                f,
                "the peer's certificate message, with its chain, is longer than the {max} bytes allowed by max_certificate_message",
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
            Self::EarlyDataSkip => write!(
                f,
                "more bytes in records that do not open than are skipped for declined early data, a budget of {} bytes",
                l::REJECTED_EARLY_DATA_BUDGET,
            ),
            Self::EarlyDataSkipAfterRetry => write!(
                f,
                "more bytes before the second ClientHello than are skipped for declined early data, a budget of {} bytes",
                l::REJECTED_EARLY_DATA_BUDGET,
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
            Self::WriteKeyRecords(max) => {
                write!(
                    f,
                    "the TLS write key may protect at most {max} records for this operation"
                )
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
    /// The TLS 1.2 exporter context length does not fit its two octets.
    ContextLength,
    /// The TLS 1.3 exporter output exceeds the HKDF output limit.
    OutputLength,
    /// The TLS 1.3 exporter label is empty or too long with its prefix.
    LabelLength,
}

impl From<InternalFault> for Error {
    fn from(fault: InternalFault) -> Self {
        Self::Internal(fault)
    }
}

impl core::fmt::Display for InternalFault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::HandshakeState => "the handshake engine entered an invalid state",
            Self::RecordEpoch => "the record layer used the wrong key epoch",
            Self::OpeningBuffer => "the opening buffer lost previously received bytes",
            Self::MissingKeyShare => "our ClientHello has no key_share to replace on retry",
            Self::MissingEphemeral => "the client has no ephemeral key for the selected group",
            Self::MissingSigner => "the client has no signer for its selected signature scheme",
            Self::ExternalSigner12 => "a TLS 1.2 signature requires an external signer",
            Self::SigningMode => "a key was asked to sign in a way that it does not provide for",
            Self::FirstShares => "the first key shares do not follow the groups of our offer",
            Self::SessionIdLength => "our ClientHello session ID exceeds its wire length",
            Self::CipherSuitesLength => "our ClientHello cipher suites exceed their wire length",
            Self::ExtensionLength => "a ClientHello extension we built exceeds its wire length",
            Self::ExtensionsLength => "our ClientHello extension list exceeds its wire length",
            Self::ServerNameLength => "our server name exceeds the SNI extension length",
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
            Self::ContextLength => {
                return write!(f, "the TLS 1.2 exporter context exceeds {} bytes", u16::MAX);
            }
            Self::OutputLength => {
                return write!(
                    f,
                    "the TLS 1.3 exporter output exceeds {} hash outputs",
                    super::limits::EXPORTER_BLOCKS
                );
            }
            Self::LabelLength => {
                return write!(
                    f,
                    "the TLS 1.3 exporter label is outside 1 to {} bytes",
                    super::limits::EXPORTER_LABEL_BYTES
                );
            }
        })
    }
}

/// Errors produced by TLS and its drivers.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum Error {
    /// A TLS engine invariant failed locally.
    Internal(InternalFault),
    /// The exporter is unavailable or its arguments were refused. No alert is queued.
    Exporter(ExporterFault),
    /// Deterministic ECDSA exhausted its nonce attempts.
    EcdsaSigning(straumr_crypto::rng::NonceExhausted),
    /// Our RSA signer failed before it could produce a signature.
    RsaSigning(straumr_crypto::rsa::SignError),
    /// ML-DSA signing failed after the random draw.
    MlDsaSigning(straumr_crypto::mldsa::SignError),
    /// A bound on what this side takes, keeps or may protect was reached, and which. The rest
    /// of what is wrong with a message has other variants.
    Limit(TlsLimit),
    /// The write was refused before any records were sealed. A smaller write
    /// or another operation can still succeed.
    WriteRefused(WriteLimit),
    /// The peer broke a rule of TLS, and which. The alert goes by the rule:
    /// [`ProtocolFault::alert`](super::ProtocolFault::alert).
    Protocol(super::ProtocolFault),
    /// Record decryption / AEAD authentication failed (`bad_record_mac`).
    BadRecordMac,
    /// A server that has nothing in common with what the client offers, and in what. Maps to
    /// `handshake_failure`.
    NothingInCommon(Mismatch),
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
    /// A local failure of the asynchronous driver. Maps to `internal_error`.
    Worker(crate::model::TlsWorkerFailure),
    /// The peer signed the handshake under a scheme that is refused by this
    /// side's [`SignaturePolicy`](straumr_pki::signature_registry::SignaturePolicy).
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
    /// Misuse of the API (e.g. writing before the handshake completes). It changes nothing, and
    /// is also what a connection says that is over already.
    InappropriateState,
    /// This side had said goodbye in the middle of the handshake, and then a message came that
    /// would go on with it. The connection is over. The peer hears no more than the goodbye, so
    /// the `internal_error` of this is always suppressed.
    HandshakeCancelled,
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
    /// There is no time to check the peer's certificate validity at: the trust fixes no
    /// [`verification_time`](crate::tls::RootTrust::verification_time)
    /// and the [`WallClock`](crate::tls::WallClock) has no reading.
    /// Says nothing about the certificate, which was not looked at. It is the same whether this
    /// crate or the system would have judged the peer.
    /// Maps to `internal_error`.
    NoVerificationTime,
    /// A check of the server's certificate has no name to compare it with. A configuration that
    /// verifies servers cannot be [used without one](crate::tls::ConfigError::NameRequired), so
    /// this is for a [`SoleVerifier`](crate::tls::SoleVerifier) that calls
    /// [`verify_with`](crate::tls::PeerCertificates::verify_with) on an
    /// [unnamed](crate::tls::ClientConfig::unnamed) target.
    MissingServerName,
    /// The entropy source failed or the generator required reseeding.
    Entropy(straumr_crypto::rng::RngError),
    /// Every candidate for an EC private key was outside the scalar range.
    ScalarExhausted,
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
            Error::MlDsaSigning(_)=> f.write_str("could not sign the TLS handshake with our ML-DSA key"),
            Error::EcdsaSigning(_) => f.write_str("could not sign the TLS handshake with our ECDSA key"),
            Error::RsaSigning(_) => f.write_str("could not sign the TLS handshake with our RSA key"),
            Error::Limit(limit) => limit.fmt(f), Error::WriteRefused(limit) => limit.bound().fmt(f),
            Error::Protocol(fault) => fault.fmt(f),
            Error::BadRecordMac => f.write_str("TLS record authentication failed"),
            Error::NothingInCommon(what) => f.write_str(match what {
                Mismatch::Group => {
                    "the client offers no key-exchange group of this server, or in TLS 1.2 not the curve of its certificate"
                }
                Mismatch::CipherSuite => "the client offers no cipher suite of this server",
                Mismatch::SignatureScheme => {
                    "the client offers no signature scheme that this server can sign with"
                }
                Mismatch::PskOnly => {
                    "the client offers a pre-shared key without a key exchange, and none is accepted"
                }
            }),
            Error::OfferRefused(refusal) => refusal.fmt(f),
            Error::UnsupportedVersion(fault) => fault.fmt(f),
            Error::Certificate(refusal) => refusal.fmt(f),
            Error::Worker(failure) => failure.fmt(f),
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
            Error::HandshakeCancelled => {
                f.write_str("this side had closed the connection before its handshake was complete")
            }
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
            Error::ScalarExhausted => f.write_str("EC key generation exhausted its scalar draws"),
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
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Certificate(refusal) => refusal.source(),
            Self::VerifierUnavailable(cause) => cause.source(),
            Self::SignerFailed(failure) => failure.source(),
            Self::MlDsaSigning(cause) => Some(cause),
            Self::EcdsaSigning(cause) => Some(cause),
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
impl straumr_base::QuotesNobody for Error {}

/// Every fallible call of the engines returns one, so what a refusal carries is
/// behind a pointer.
const _: () = assert!(size_of::<Error>() <= size_of::<[usize; 8]>());

impl From<super::CertificateError> for Error {
    fn from(refusal: super::CertificateError) -> Self {
        Error::Certificate(refusal)
    }
}

impl From<straumr_pki::CertificateError> for Error {
    fn from(fault: straumr_pki::CertificateError) -> Self {
        Error::Certificate(fault.into())
    }
}

impl Error {
    /// Only a capacity check before the first seal can promise this.
    pub(super) fn before_write(self) -> Self {
        match self {
            Self::Limit(TlsLimit::WriteKeyRecords(n)) => Self::WriteRefused(WriteLimit::Records(n)),
            Self::Limit(TlsLimit::SentKeyUpdates) => Self::WriteRefused(WriteLimit::KeyUpdates),
            other => other,
        }
    }

    /// The alert that the peer ended the connection with, whether it had read more
    /// than the first hello ([`AlertReceived`](Self::AlertReceived)) or not
    /// ([`OfferRefused`](Self::OfferRefused)). `None` if the fault was found on this side.
    /// Early in a handshake it is not authenticated: see
    /// [`AlertReceived`](Self::AlertReceived).
    ///
    /// The `source()` of these two is a [`SaidByPeer`](straumr_base::SaidByPeer), so that code
    /// without this type can ask as well.
    pub fn peer_alert(&self) -> Option<AlertDescription> {
        match self.disposition() {
            Disposition::Peer(alert) => Some(alert),
            Disposition::Unchanged | Disposition::Abandoned | Disposition::Failed => None,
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

    /// Which side the failure describes. Diagnostics report this decision.
    pub fn class(&self) -> TlsFailureClass {
        self.meaning().0
    }

    /// A refusal preserves the prior state, including a connection already closed.
    pub fn disposition(&self) -> Disposition {
        self.meaning().1
    }

    // Every new error must choose both a class and a connection outcome.
    fn meaning(&self) -> (TlsFailureClass, Disposition) {
        use Disposition::{Abandoned, Failed, Unchanged};
        use TlsFailureClass::{Local, Peer, Truncated};
        match self {
            Self::Truncated => (Truncated, Abandoned),
            Self::Limit(limit) => limit.meaning(),
            Self::AlertReceived(alert) => (Peer, Disposition::Peer(*alert)),
            Self::OfferRefused(offer) => (Peer, Disposition::Peer(offer.alert())),
            Self::Certificate(_)
            | Self::CertificateRequired
            | Self::NothingInCommon(_)
            | Self::UnsupportedVersion(_)
            | Self::NoApplicationProtocol
            | Self::ExtendedMasterSecretRequired
            | Self::InappropriateFallback
            | Self::NotTls
            | Self::Protocol(_)
            | Self::BadRecordMac
            | Self::PeerSignatureInvalid(_)
            | Self::DisallowedSignature { .. }
            | Self::FinishedInvalid => (Peer, Failed),
            Self::Worker(_)
            | Self::VerifierUnavailable(_)
            | Self::NoVerificationTime
            | Self::ScalarExhausted
            | Self::Entropy(_)
            | Self::EcdsaSigning(_)
            | Self::RsaSigning(_)
            | Self::MlDsaSigning(_)
            | Self::SignerFailed(_)
            | Self::OwnSignatureInvalid
            | Self::MissingServerName
            | Self::UnsupportedKeyType
            | Self::UnsupportedSignatureScheme(_)
            | Self::HandshakeCancelled
            | Self::Internal(_) => (Local, Failed),
            Self::Exporter(_)
            | Self::OutputQueued
            | Self::InappropriateState
            | Self::ManualSignatureRequired
            | Self::OutputBufferFull
            | Self::WriteRefused(_) => (Local, Unchanged),
        }
    }

    /// This as an I/O error, with this as its payload. The kind goes by the
    /// [class](Self::class) of the failure:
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
        let kind = match self.class() {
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
        self.failure().0
    }

    /// The alert TLS requests in response to this error in the given version.
    /// No reply is made to a peer alert, a refused operation or an abandoned transport.
    /// For the actual result, see [`super::Connection::fatal_alert_outcome`].
    pub fn reply(&self, version: super::ProtocolVersion) -> Option<AlertDescription> {
        match self.disposition() {
            Disposition::Failed => Some(match version {
                super::ProtocolVersion::TLSv1_2 => self.alert_tls12(),
                super::ProtocolVersion::TLSv1_3 => self.alert(),
            }),
            Disposition::Unchanged | Disposition::Peer(_) | Disposition::Abandoned => None,
        }
    }

    /// The fatal alert for a local failure, shared across roles and versions.
    /// Drivers handle peer alerts and recoverable backpressure without sending a reply.
    pub(crate) fn alert(&self) -> AlertDescription {
        self.failure().1
    }

    /// Choose the diagnostic and the wire alert together. In particular a signing
    /// failure is local whether the key signed directly or through a device.
    ///
    fn failure(&self) -> (TlsFailure, AlertDescription) {
        use crate::model::TlsFailure as F;
        use AlertDescription as A;
        let internal_error = |failure| (failure, A::InternalError);
        match self {
            Self::AlertReceived(alert) => internal_error(F::PeerAlert(*alert)),
            Self::OfferRefused(refusal) => internal_error(F::OfferRefused {
                alert: refusal.alert(),
                retry: refusal.after_retry(),
            }),
            Self::Certificate(refusal) => (
                F::Certificate {
                    judgement: refusal.judgement(),
                    index: refusal.position(),
                    ocsp_index: refusal.ocsp_position(),
                    cause: refusal.reason().diagnostic(),
                },
                refusal.alert(),
            ),
            Self::CertificateRequired => (F::CertificateRequired, A::CertificateRequired),
            Self::NothingInCommon(what) => (F::NothingInCommon(*what), A::HandshakeFailure),
            Self::UnsupportedVersion(_) => (F::UnsupportedVersion, A::ProtocolVersion),
            Self::NoApplicationProtocol => (F::NoApplicationProtocol, A::NoApplicationProtocol),
            Self::ExtendedMasterSecretRequired => {
                (F::ExtendedMasterSecretRequired, A::HandshakeFailure)
            }
            Self::InappropriateFallback => (F::InappropriateFallback, A::InappropriateFallback),
            Self::NotTls => (F::NotTls, A::UnexpectedMessage),
            Self::Protocol(fault) => {
                let alert = fault.alert();
                (F::Protocol { alert }, alert)
            }
            Self::BadRecordMac => (F::RecordAuthentication, A::BadRecordMac),
            Self::PeerSignatureInvalid(_) => (F::PeerSignature, A::DecryptError),
            Self::DisallowedSignature { .. } => (F::PeerSignatureDisallowed, A::DecryptError),
            Self::FinishedInvalid => (F::Finished, A::DecryptError),
            Self::Limit(limit) => limit.failure(),
            Self::WriteRefused(limit) => limit.bound().failure(),
            Self::Truncated => internal_error(F::Truncated),
            Self::Worker(failure) => internal_error(F::Worker(*failure)),
            Self::VerifierUnavailable(_) => internal_error(F::VerifierUnavailable),
            Self::NoVerificationTime => internal_error(F::NoTime),
            Self::Entropy(_) | Self::ScalarExhausted => internal_error(F::Entropy),
            Self::EcdsaSigning(_)
            | Self::RsaSigning(_)
            | Self::MlDsaSigning(_)
            | Self::SignerFailed(_) => internal_error(F::Signer),
            Self::OwnSignatureInvalid => internal_error(F::OwnSignature),
            Self::MissingServerName
            | Self::UnsupportedKeyType
            | Self::UnsupportedSignatureScheme(_) => internal_error(F::Configuration),
            Self::Exporter(_)
            | Self::OutputQueued
            | Self::InappropriateState
            | Self::ManualSignatureRequired
            | Self::OutputBufferFull => internal_error(F::Misuse),
            Self::HandshakeCancelled => internal_error(F::Cancelled),
            Self::Internal(_) => internal_error(F::Internal),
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

impl From<straumr_crypto::rng::DrawError> for Error {
    fn from(error: straumr_crypto::rng::DrawError) -> Self {
        match error {
            straumr_crypto::rng::DrawError::Source(cause) => Self::Entropy(cause),
            straumr_crypto::rng::DrawError::Exhausted => Self::ScalarExhausted,
        }
    }
}

#[cfg(test)]
mod tests;
