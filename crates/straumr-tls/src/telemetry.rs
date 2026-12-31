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
            Self::Closed | Self::Transport(_) | Self::Unknown => (Level::Debug, None),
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
impl Event {
    pub fn judgement_enabled() -> bool {
        straumr_diagnostics::enabled_for(JUDGEMENT)
    }
}

straumr_diagnostics::events! {Event {
    /// So many of the compiled-in roots cannot be used and are not trusted.
    TlsBundledRootsSkipped {
        count: usize,
    } => Meta::new(Warn, None),
    /// A certificate that the peer sent beside its own cannot be an issuer. The peer may be
    /// accepted without it.
    ///
    /// This is a detail of a judgement, as [`TlsPathRejected`](Self::TlsPathRejected) and
    /// [`TlsCrlSkipped`](Self::TlsCrlSkipped) are. All events about one judgement of a peer
    /// have its number, and the details also that of the search for a path that they are from:
    /// a verifier of the application's can have the peer checked again, against other roots
    /// and lists. A handshake judges its peer once. The numbers say nothing else, and those of
    /// a judgement and of a search are never the same.
    TlsCertificateRejected {
        judgement: JudgementId,
        search: SearchId,
        /// In the chain as the peer sent it.
        index: ChainIndex,
        cause: CertificateRejection,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
    /// A try to use a revocation list came to nothing. The same list can count for another
    /// issuer of that name, and it may have shown before that a certificate is revoked.
    TlsCrlSkipped {
        judgement: JudgementId,
        search: SearchId,
        child_index: Option<ChainIndex>,
        /// Zero-based within the search, shared with path rejections.
        issuer: IssuerOrdinal,
        list: TlsCrl,
        cause: CrlRejection,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
    /// This search had more to tell than it may. Each different detail is told once, and no
    /// more than 32 of them. A [`TlsPeerRefused`](Self::TlsPeerRefused) is never left out for that.
    TlsDetailOmitted {
        judgement: JudgementId,
        search: SearchId,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
    /// So many files or entries of the system's trust store cannot be used. What
    /// only they vouch for is not trusted.
    TlsInstalledRootsSkipped {
        count: usize,
        load: TlsRootLoad,
    } => Meta::new(Warn, None),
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
    /// A candidate path was given up at the certificate at `child_index` in the peer's
    /// chain, which would have come below a trust anchor (`anchor`) or below another
    /// certificate of that chain. The fault can lie with either of the two, or with
    /// another certificate below, and may have been found before the two were
    /// compared. A certificate that is trusted as itself is its own anchor, and there is
    /// nothing below. Other paths may still succeed.
    TlsPathRejected {
        judgement: JudgementId,
        search: SearchId,
        child_index: ChainIndex,
        anchor: bool,
        /// Zero-based within the search.
        issuer: IssuerOrdinal,
        cause: CertificateRejection,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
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
    /// Windows or macOS trusts a server by itself, and a try to learn from this stapled OCSP
    /// response whether a certificate of the path is revoked came to nothing. The system has it
    /// too, and what it makes of it decides. The built-in verification would refuse a server for
    /// it. This is a detail too, and `search` is the number of the checks after the verdict.
    TlsStapleSkipped {
        judgement: JudgementId,
        search: SearchId,
        /// The entry that the response came with, in the chain as the server sent it.
        index: OcspIndex,
        child_index: ChainIndex,
        /// Issuer key within the platform search, if available.
        issuer: Option<IssuerOrdinal>,
        cause: StapleRejection,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
    /// What the platform adapter could supply or recover.
    TlsSystemDetail {
        judgement: JudgementId,
        detail: TlsSystemDetail,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
    /// What Windows or macOS had decided about a peer that is refused. If it had accepted,
    /// a rule of this stack refuses.
    TlsSystemVerdict {
        judgement: JudgementId,
        verdict: TlsSystemVerdict,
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
