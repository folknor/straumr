//! Types shared by tls operations and their reports.
use straumr_base::ids::*;
// How TLS with a peer failed, in the words that the events of every crate share.

use crate::tls::error::{Mismatch, RetryRequest, TlsLimit};
use crate::version::AlertDescription;
use straumr_pki::CertificateRejection;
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

impl core::error::Error for TlsWorkerFailure
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for TlsWorkerFailure {}

/// How TLS failed, on whichever side and in whichever version, in the handshake or later.
///
/// The TLS crate tells no event for a failure as such. It returns the error, and whoever runs
/// the connection tells of it once, together with which one it was. A refused certificate
/// also has [`Event::TlsPeerRefused`](crate::telemetry::Event::TlsPeerRefused), and worker limits
/// have rate-limited warnings across connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsFailure {
    /// The peer ended the connection with this alert. Before the peer's hello is confirmed it
    /// can be from anybody on the path.
    PeerAlert(AlertDescription),
    /// The server answered the first hello with this alert, and not with a hello of its own. As a
    /// rule something in the offer did not suit it.
    OfferRefused {
        alert: AlertDescription,
        retry: Option<RetryRequest>,
    },
    /// This side refused the certificate of the peer.
    Certificate {
        /// The number in [`Event::TlsPeerRefused`](crate::telemetry::Event::TlsPeerRefused) and in the
        /// details of that judgement. `None` if nobody listened as it began.
        judgement: Option<JudgementId>,
        /// Zero-based peer certificate and response entry on the attempted path.
        index: Option<ChainIndex>,
        ocsp_index: Option<OcspIndex>,
        cause: CertificateRejection,
    },
    /// The client has to have a certificate, and sent none.
    CertificateRequired,
    /// The two sides have nothing in common, and in what.
    NothingInCommon(Mismatch),
    UnsupportedVersion,
    NoApplicationProtocol,
    ExtendedMasterSecretRequired,
    /// The client came back with an older version than both sides have, as after an attempt that
    /// somebody on the path made fail.
    InappropriateFallback,
    /// The first byte was none of TLS, as from a peer that speaks plain HTTP.
    NotTls,
    /// The peer broke a rule of TLS. The alert that goes with that rule.
    Protocol {
        alert: AlertDescription,
    },
    /// A record of the peer does not open.
    RecordAuthentication,
    /// The peer's signature on the handshake is none by the key of its certificate.
    PeerSignature,
    /// The peer signed under a scheme that the policy of this side refuses.
    PeerSignatureDisallowed,
    /// The peer's `Finished` is not the one of this handshake.
    Finished,
    /// A bound on what this side takes or keeps, or on what one key may protect.
    Limit(TlsLimit),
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
    /// This side closed the connection in the middle of the handshake, and the peer went on with it.
    Cancelled,
    /// The TLS engine broke an invariant of its own. This is a bug in straumr.
    Internal,
}

impl TlsFailure {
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
            | Self::UnsupportedVersion
            | Self::NoApplicationProtocol
            | Self::ExtendedMasterSecretRequired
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
            | Self::Cancelled
            | Self::Internal => TlsFailureClass::Local,
        }
    }

    /// The number of the judgement that refused the certificate.
    pub const fn judgement(self) -> Option<JudgementId> {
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

/// What ended a TLS stream, by whose failure it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsCause {
    /// A write after local closure.
    Closed,
    /// A TLS 1.2 peer closed both directions.
    PeerClosed,
    /// An earlier driver call unwound.
    EarlierPanic,
    /// The wait for a signature ended.
    Wait(straumr_base::IoCode),
    /// TLS itself.
    Tls(TlsFailure),
    /// The connection under it.
    Transport(straumr_base::IoCode),
    /// Whoever ran it did not say.
    Unknown,
}

/// The side of a TLS connection that a configuration is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRole {
    Client,
    Server,
}

/// Which limit on the threads for verifiers that block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsVerifierLimit {
    /// On those at work for handshakes that were given up, as when a verifier hangs.
    Abandoned,
    /// On all that are at work, for whomever. A few threads are kept for waits for signers.
    AtOnce,
}

/// Why a key log will accept no more lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLogEnd {
    /// Its allowance of bytes is spent.
    Exhausted,
    /// The writer, or whoever was told of its failure, panicked.
    Unwound,
}

/// A failed line, or the permanent end of logging for this writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLogFailure {
    Write(straumr_base::IoCode),
    Flush(straumr_base::IoCode),
    Both {
        write: straumr_base::IoCode,
        flush: straumr_base::IoCode,
    },
    Ended(KeyLogEnd),
}

pub(crate) use straumr_pki::model::{ChainIndex, OcspIndex};
