//! Structured observations of certificate verification.
use crate::CertificateRejection;
use crate::model::*;
use straumr_base::ids::*;
use straumr_diagnostics::{
    EventSubject as Subject, Level,
    Level::{Debug, Warn},
    Metadata as Meta,
};
const JUDGEMENT: Level = Debug;
impl Event {
    pub fn judgement_enabled() -> bool {
        straumr_diagnostics::enabled_for(JUDGEMENT)
    }
}

straumr_diagnostics::events! {Event {
    /// So many of the compiled-in roots cannot be used and are not trusted.
    PkiBundledRootsSkipped {
        count: usize,
    } => Meta::new(Warn, None),
    /// A certificate that the peer sent beside its own cannot be an issuer. The peer may be
    /// accepted without it.
    ///
    /// This is a detail of a judgement, as [`PkiPathRejected`](Self::PkiPathRejected) and
    /// [`PkiCrlSkipped`](Self::PkiCrlSkipped) are. All events about one judgement of a peer
    /// have its number, and the details also that of the search for a path that they are from:
    /// a verifier of the application's can have the peer checked again, against other roots
    /// and lists. A handshake judges its peer once. The numbers say nothing else, and those of
    /// a judgement and of a search are never the same.
    PkiCertificateRejected {
        judgement: JudgementId,
        search: SearchId,
        /// In the chain as the peer sent it.
        index: ChainIndex,
        cause: CertificateRejection,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
    /// A try to use a revocation list came to nothing. The same list can count for another
    /// issuer of that name, and it may have shown before that a certificate is revoked.
    PkiCrlSkipped {
        judgement: JudgementId,
        search: SearchId,
        child_index: Option<ChainIndex>,
        /// Zero-based within the search, shared with path rejections.
        issuer: IssuerOrdinal,
        list: PkiCrl,
        cause: CrlRejection,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
    /// This search had more to tell than it may. Each different detail is told once, and no
    /// more than 32 of them. A peer refusal is never left out for that.
    PkiDetailOmitted {
        judgement: JudgementId,
        search: SearchId,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
    /// Files or entries of the system's trust store cannot be used, or the load was given up.
    /// What only they vouch for is not trusted.
    PkiInstalledRootsSkipped {
        load: PkiRootLoad,
        /// The load was stopped, for instance by a limit or a source that had to be there, and
        /// the store got nothing of it. Nothing need have been skipped then.
        aborted: bool,
    } => Meta::new(Warn, None),
    /// A candidate path was given up at the certificate at `child_index` in the peer's
    /// chain, which would have come below a trust anchor (`anchor`) or below another
    /// certificate of that chain. The fault can lie with either of the two, or with
    /// another certificate below, and may have been found before the two were
    /// compared. A certificate that is trusted as itself is its own anchor, and there is
    /// nothing below. Other paths may still succeed.
    PkiPathRejected {
        judgement: JudgementId,
        search: SearchId,
        child_index: ChainIndex,
        anchor: bool,
        /// Zero-based within the search.
        issuer: IssuerOrdinal,
        cause: CertificateRejection,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
    /// Windows or macOS trusts a server by itself, and a try to learn from this stapled OCSP
    /// response whether a certificate of the path is revoked came to nothing. The system has it
    /// too, and what it makes of it decides. The built-in verification would refuse a server for
    /// it. This is a detail too, and `search` is the number of the checks after the verdict.
    PkiStapleSkipped {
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
    PkiSystemDetail {
        judgement: JudgementId,
        detail: PkiSystemDetail,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
    /// What Windows or macOS had decided about a peer that is refused. If it had accepted,
    /// a rule of this stack refuses.
    PkiSystemVerdict {
        judgement: JudgementId,
        verdict: PkiSystemVerdict,
    } => Meta::new(JUDGEMENT, Some(Subject::Judgement(judgement))).judged(Some(judgement)),
}}
