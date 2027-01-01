//! Structured observations of tls operations.
use crate::model::*;
use crate::tls::{AlertDescription, CertificateRejection};
use straumr_base::ids::*;
use straumr_diagnostics::{
    EventSubject as Subject, Level,
    Level::{Debug, Warn},
    Metadata as Meta,
};
impl TlsCause {
    /// As [`TlsFailure::level`].
    pub const fn level(self) -> Level {
        self.diagnostic().0
    }

    /// As [`TlsFailure::judgement`].
    pub const fn judgement(self) -> Option<JudgementId> {
        self.diagnostic().1
    }

    pub const fn diagnostic(self) -> (Level, Option<JudgementId>) {
        match self {
            Self::Tls(failure) => (failure.level(), failure.judgement()),
            Self::EarlierPanic => (Level::Error, None),
            Self::Closed
            | Self::PeerClosed
            | Self::Wait(_)
            | Self::Transport(_)
            | Self::Unknown => (Level::Debug, None),
        }
    }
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
            | Self::UnsupportedVersion
            | Self::NoApplicationProtocol
            | Self::ExtendedMasterSecretRequired
            | Self::InappropriateFallback
            | Self::NotTls
            | Self::Protocol { .. }
            | Self::RecordAuthentication
            | Self::PeerSignature
            | Self::PeerSignatureDisallowed
            | Self::Finished
            | Self::Cancelled
            | Self::Truncated => Level::Debug,
        }
    }
}
const JUDGEMENT: Level = Debug;
straumr_diagnostics::events! {Event {
    /// A configuration was built that hands the secrets of its connections to a key
    /// log. Whoever has them can read the traffic.
    TlsKeyLogEnabled {
        role: TlsRole,
    } => Meta::new(Warn, None),
    /// A line of a key log was lost, or the log takes no more of them. Told when the failure is
    /// not that of the line before.
    TlsKeyLogFailed {
        sink: KeyLogId,
        failure: KeyLogFailure,
    } => Meta::new(Warn, Some(Subject::KeyLog(sink))),
    /// A handshake judged the certificate of its peer and refused it, whoever did: the
    /// built-in verification, the system or a verifier of the application's. This is the end
    /// of the judgement and says the same as the error, whose `CertificateError::judgement`
    /// is this number. It can come after the handshake was given up, and then no error does.
    TlsPeerRefused {
        judgement: JudgementId,
        /// Of this side. A client refused a server.
        role: TlsRole,
        cause: CertificateRejection,
        /// The alert that tells the peer.
        alert: AlertDescription,
        /// The certificate that the failed check was about, in the chain as the peer sent it, if
        /// it was one of those. It need not be the one to replace: a signature can fail for the
        /// issuer that was tried.
        index: Option<ChainIndex>,
        /// The entry of that chain whose stapled OCSP response led to this.
        ocsp_index: Option<OcspIndex>,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
    /// A handshake found no thread for a verifier that blocks, since too many are at work
    /// already. Told for the first one, and after that for the first that comes a minute or more
    /// after this was told.
    TlsVerifierLimitReached {
        limit: TlsVerifierLimit,
        /// So many were refused for this limit since the event before, this one included.
        refused: u64,
        /// The time since that event, if there was one.
        since: Option<std::time::Duration>,
    } => Meta::new(Warn, None),
    /// A handshake found no thread to wait for its signer. Told as often as
    /// [`TlsVerifierLimitReached`](Self::TlsVerifierLimitReached), and with the same numbers.
    TlsSignerWaitLimitReached {
        refused: u64,
        since: Option<std::time::Duration>,
    } => Meta::new(Warn, None),
}}
