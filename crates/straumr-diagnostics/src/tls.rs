//! How TLS with a peer failed, in the words that the events of every crate share.
use crate::{CertificateRejection, Level};
/// Wire value, including unknown codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsVersionCode(pub u16);
/// Wire value, including unknown codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsSuiteCode(pub u16);
/// Wire value, including unknown codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsGroupCode(pub u16);
/// Wire value, including unknown codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsAlertCode(pub u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRetry {
    Cookie,
    Group { group: TlsGroupCode, cookie: bool },
}

/// A local failure while scheduling or retrieving asynchronous TLS work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsWorkerFailure {
    /// No worker was free to wait for a signer.
    SignerWaits,
    /// The OS refused a thread. Keep the code when the error has one.
    Start {
        kind: std::io::ErrorKind,
        code: Option<i32>,
    },
    /// The job ended before publishing its result.
    Lost,
    /// The result slot had already been consumed.
    AlreadyTaken,
    /// The clock could not arm a finite retry deadline.
    MissingDeadline,
}

impl core::fmt::Display for TlsWorkerFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SignerWaits => f.write_str("no TLS worker thread is free to wait for a signer"),
            Self::Start { kind, code } => {
                write!(f, "could not start a TLS worker ({kind})")?;
                if let Some(code) = code {
                    write!(f, " (OS error {code})")?;
                }
                Ok(())
            }
            Self::Lost => f.write_str("TLS worker ended without a result"),
            Self::AlreadyTaken => f.write_str("TLS worker result already taken"),
            Self::MissingDeadline => f.write_str("finite TLS signer deadline could not be armed"),
        }
    }
}

impl core::error::Error for TlsWorkerFailure where Self: Send + Sync + 'static {}

/// How TLS failed, on whichever side and in whichever version, in the handshake or later.
///
/// The TLS crate tells no event for a failure as such. It returns the error, and whoever runs
/// the connection tells of it once, together with which one it was. A refused certificate
/// also has [`Event::TlsPeerRefused`](crate::Event::TlsPeerRefused), and worker limits
/// have rate-limited warnings across connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsFailure {
    /// The peer ended the connection with this alert. Before the peer's hello is confirmed it
    /// can be from anybody on the path.
    PeerAlert(TlsAlertCode),
    /// The server answered the first hello with this alert, and not with a hello of its own. As a
    /// rule something in the offer did not suit it.
    OfferRefused {
        alert: TlsAlertCode,
        retry: Option<TlsRetry>,
    },
    /// This side refused the certificate of the peer.
    Certificate {
        /// The number in [`Event::TlsPeerRefused`](crate::Event::TlsPeerRefused) and in the
        /// details of that judgement. `None` if nobody listened as it began.
        judgement: Option<crate::JudgementId>,
        /// Zero-based peer certificate and response entry on the attempted path.
        index: Option<crate::ChainIndex>,
        ocsp_index: Option<crate::OcspIndex>,
        cause: CertificateRejection,
    },
    /// The client has to have a certificate, and sent none.
    CertificateRequired,
    /// The two sides have nothing in common, and in what.
    NothingInCommon(TlsMismatch),
    /// The client came back with an older version than both sides have, as after an attempt that
    /// somebody on the path made fail.
    InappropriateFallback,
    /// The first byte was none of TLS, as from a peer that speaks plain HTTP.
    NotTls,
    /// The peer broke a rule of TLS. The alert that goes with that rule.
    Protocol { alert: TlsAlertCode },
    /// A record of the peer does not open.
    RecordAuthentication,
    /// The peer's signature on the handshake is none by the key of its certificate.
    PeerSignature,
    /// The peer signed under a scheme that the policy of this side refuses.
    PeerSignatureDisallowed,
    /// The peer's `Finished` is not the one of this handshake.
    Finished,
    /// A bound on what this side takes or keeps, or on what one key may protect.
    Limit(TlsFailureLimit),
    /// The connection ended without the peer's `close_notify`.
    Truncated,
    /// Nobody could check the certificate of the peer. That says nothing about it.
    VerifierUnavailable,
    /// The asynchronous driver could not schedule work or retrieve its result.
    Worker(TlsWorkerFailure),
    /// This side has no time to check the certificate of the peer at.
    NoTime,
    /// There was no usable randomness.
    Entropy,
    /// What signs for this side did not.
    Signer,
    /// What this side was to sign with is no signature by the key of its own certificate, and was
    /// not sent. The signer has another key, or a fault.
    OwnSignature,
    /// This side is not set up for it: a client without a name to check, or a key that cannot
    /// sign for this version.
    Configuration,
    /// The application drove TLS against its contract.
    Misuse,
    /// The TLS engine broke an invariant of its own. This is a bug in straumr.
    Internal,
}

impl TlsFailure {
    /// How much the event that has it matters. What a peer can bring about is for debugging, and
    /// what is wrong on this side is not.
    pub const fn level(self) -> Level {
        match self {
            Self::OwnSignature | Self::Internal => Level::Error,
            Self::Worker(failure) => match failure {
                TlsWorkerFailure::SignerWaits | TlsWorkerFailure::Start { .. } => Level::Warn,
                TlsWorkerFailure::Lost
                | TlsWorkerFailure::AlreadyTaken
                | TlsWorkerFailure::MissingDeadline => Level::Error,
            },
            Self::Limit(limit) => match limit.class() {
                TlsFailureClass::Local => Level::Warn,
                TlsFailureClass::Peer | TlsFailureClass::Truncated => Level::Debug,
            },
            Self::VerifierUnavailable
            | Self::NoTime
            | Self::Entropy
            | Self::Signer
            | Self::Configuration
            | Self::Misuse => Level::Warn,
            Self::PeerAlert(_)
            | Self::OfferRefused { .. }
            | Self::Certificate { .. }
            | Self::CertificateRequired
            | Self::NothingInCommon(_)
            | Self::InappropriateFallback
            | Self::NotTls
            | Self::Protocol { .. }
            | Self::RecordAuthentication
            | Self::PeerSignature
            | Self::PeerSignatureDisallowed
            | Self::Finished
            | Self::Truncated => Level::Debug,
        }
    }

    /// What the failure is evidence of. It does not follow [`level`](Self::level): the peer can
    /// help to bring about some of what this side cannot do.
    pub const fn class(self) -> TlsFailureClass {
        match self {
            Self::Truncated => TlsFailureClass::Truncated,
            Self::Limit(limit) => limit.class(),
            Self::PeerAlert(_)
            | Self::OfferRefused { .. }
            | Self::Certificate { .. }
            | Self::CertificateRequired
            | Self::NothingInCommon(_)
            | Self::InappropriateFallback
            | Self::NotTls
            | Self::Protocol { .. }
            | Self::RecordAuthentication
            | Self::PeerSignature
            | Self::PeerSignatureDisallowed
            | Self::Finished => TlsFailureClass::Peer,
            Self::VerifierUnavailable
            | Self::Worker(_)
            | Self::NoTime
            | Self::Entropy
            | Self::Signer
            | Self::OwnSignature
            | Self::Configuration
            | Self::Misuse
            | Self::Internal => TlsFailureClass::Local,
        }
    }

    /// The number of the judgement that refused the certificate.
    pub const fn judgement(self) -> Option<crate::JudgementId> {
        match self {
            Self::Certificate {
                judgement: Some(id),
                ..
            } => Some(id),
            _ => None,
        }
    }
}

/// What a [`TlsFailure`] is evidence of, for a client and a server alike.
///
/// This names nobody who has to change something. A client that refuses a wrong certificate
/// tells the server so with an alert, and that is [`Peer`](Self::Peer) to the server, whose
/// certificate it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsFailureClass {
    /// The connection under TLS ended, and the peer had not said that it would.
    Truncated,
    /// It did not work out with this peer: it sent an alert, or something that TLS, the policy or
    /// a limit of this side does not permit, or the two have nothing in common. What came before
    /// the handshake was authenticated can be from anybody on the path.
    Peer,
    /// This side could not do its part, or not what it was asked for. That says nothing about the
    /// peer.
    Local,
}

/// What a completed TLS handshake settled, in the numbers that TLS has for it. It says nothing
/// about trust: a configuration without verification completes its handshakes too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsHandshake {
    /// 0x0303 is TLS 1.2, and 0x0304 is TLS 1.3.
    pub version: TlsVersionCode,
    pub cipher_suite: TlsSuiteCode,
    /// Of the key exchange.
    pub group: TlsGroupCode,
    /// There was a HelloRetryRequest of TLS 1.3, which costs a round trip. Another connection is
    /// not meant.
    pub retried: bool,
}

/// What a client and a server have nothing in common in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsMismatch {
    Version,
    /// The group of the key exchange, or in TLS 1.2 the curve of the server's certificate.
    Group,
    CipherSuite,
    /// What the server can sign with.
    SignatureScheme,
    /// The client offers a pre-shared key and no key exchange.
    PskOnly,
    /// The protocol inside of TLS, by ALPN.
    Protocol,
    /// The peer speaks TLS 1.2 without the extended master secret.
    ExtendedMasterSecret,
}

/// Shared declaration of TLS bounds. The driver retains the value and chooses
/// the alert. Only the discriminant crosses the diagnostic boundary.
#[doc(hidden)]
#[macro_export]
macro_rules! tls_limits {
    ($emit:ident) => {
        $emit! {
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
    };
}

macro_rules! failure_limits {
    ($( $(#[$doc:meta])* $name:ident $(($value:ty))? => $alert:ident, )+) => {
        /// Which bound was reached, in [`TlsFailure::Limit`]. `TlsLimit` of the TLS crate says of each what
        /// it is and how large.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum TlsFailureLimit { $($name,)+ }
    };
}
tls_limits!(failure_limits);

impl TlsFailureLimit {
    /// The bound is one of this side in any case. This goes by what reached it.
    const fn class(self) -> TlsFailureClass {
        match self {
            Self::ClientHello
            | Self::VersionSelection
            | Self::Extensions
            | Self::CertificateMessage
            | Self::HandshakeMessage
            | Self::RetryCookie
            | Self::EarlyDataSkip
            | Self::EarlyDataSkipAfterRetry
            | Self::QuietMessages
            | Self::EmptyApplicationRecords
            | Self::ConsecutiveKeyUpdates
            | Self::QuietBytes => TlsFailureClass::Peer,
            // Nobody collected it here, and keys can be used up in either direction.
            Self::UnreadPlaintext
            | Self::WriteKeyRecords
            | Self::ReadKeyRecords
            | Self::SentKeyUpdates => TlsFailureClass::Local,
        }
    }
}

/// What ended a TLS stream, by whose failure it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsCause {
    /// A write after local closure.
    Closed,
    /// TLS itself.
    Tls(TlsFailure),
    /// The connection under it.
    Transport(std::io::ErrorKind),
    /// Whoever ran it did not say.
    Unknown,
}

impl TlsCause {
    /// As [`TlsFailure::level`].
    pub const fn level(self) -> Level {
        self.diagnostic().0
    }

    /// As [`TlsFailure::judgement`].
    pub const fn judgement(self) -> Option<crate::JudgementId> {
        self.diagnostic().1
    }

    pub(crate) const fn diagnostic(self) -> (Level, Option<crate::JudgementId>) {
        match self {
            Self::Tls(failure) => (failure.level(), failure.judgement()),
            Self::Closed | Self::Transport(_) | Self::Unknown => (Level::Debug, None),
        }
    }
}
