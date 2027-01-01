//! Certificate-chain verification against a [`RootCertStore`].
//!
//! [`CertificatePolicy`] is the way in for chains that come from elsewhere than a handshake. Here are also the time
//! that a check is made for, the signature of one certificate under a key, and what is asked of
//! a leaf whoever judges its path, this crate or a platform, in `JudgedLeaf::new`. In a
//! leaf that has the extension,
//!   * `keyUsage` must include `digitalSignature`, since either side authenticates with a
//!     signature,
//!   * `extKeyUsage` must include the purpose that is asked for, `id-kp-serverAuth` where a server
//!     is judged and `id-kp-clientAuth` where a client is. `anyExtendedKeyUsage` alone does not do.
//!
//! The path from there to an anchor is found in `search.rs` and checked in `search/judge.rs`. Only the first
//! certificate of the peer has a fixed place. The rules for issuers are there too, and it calls
//! on other modules for revocation, name constraints, certificate policies and issuer keys.
//!
//! The name of a server is matched against its leaf apart from the path, and only where one is asked for:
//! [`CertificatePolicy::verify_server_path`] checks none, and whom a client's certificate stands
//! for is up to the application.

use super::StapledCrl;
use super::error::{CertificateReason, Fault, SignatureFault};
use super::store::RootCertStore;
use super::{
    ChainRules, CrlStore, DistrustList, IssuerPolicy, Judgement,
    search::{ChainPurpose, Verifier},
};
use crate::pki::profile::CertRole;
use crate::signature_registry::{SignaturePolicy, Use};
use crate::x509::cert::{AdmissionError, CertFields, CertificateRef};
use crate::x509::{CaStatus, KeyUsageBit, Time};
use crate::{CertificateError, ExpectedName, ReferenceName};
use alloc::vec::Vec;
use straumr_crypto::keys::AnyPublicKey;

/// A borrowed certificate policy. The revocation check also needs the time
/// and any staples from this presentation, and has no issuer policy of its own.
#[derive(Clone, Copy)]
pub struct CertificatePolicyRef<'a> {
    pub(crate) roots: &'a RootCertStore,
    pub(super) distrust: &'a DistrustList,
    /// The configured CRLs, without any the peer stapled.
    pub(crate) crls: &'a CrlStore,
    /// The one that whoever judges was given, and never what it has in common with
    /// another. Fewer signatures are not always stricter: a list that revokes would no
    /// longer count if its own were left out.
    policy: &'a SignaturePolicy,
    issuers: &'a IssuerPolicy,
}

impl<'a> CertificatePolicyRef<'a> {
    /// The engines and offline setters have validated the pair before storing it.
    pub fn new(
        roots: &'a RootCertStore,
        distrust: &'a DistrustList,
        crls: &'a CrlStore,
        rules: &'a ChainRules,
    ) -> Self {
        Self {
            roots,
            distrust,
            crls,
            policy: rules.signatures(),
            issuers: rules.issuers(),
        }
    }

    pub(super) fn policies(self) -> (&'a SignaturePolicy, &'a IssuerPolicy) {
        (self.policy, self.issuers)
    }
}

#[cfg(test)]
impl<'a> CertificatePolicyRef<'a> {
    pub(super) fn implicit(
        roots: &'a RootCertStore,
        crls: &'a CrlStore,
        policy: &'a SignaturePolicy,
    ) -> Self {
        static NOTHING: std::sync::LazyLock<DistrustList> =
            std::sync::LazyLock::new(DistrustList::new);
        Self {
            roots,
            distrust: &NOTHING,
            crls,
            policy,
            issuers: IssuerPolicy::implicit(policy),
        }
    }
}

/// Validates a server's chain for [`ChainPurpose::Server`] with the OCSP
/// responses stapled to it and matches its leaf against `name` if there is
/// one to compare, all at `time`: the one sequence live handshakes and a
/// verifier's own policy share. Returns the leaf key.
///
/// Every response on a certificate of the path has to vouch for it, on an
/// intermediate as on the leaf: both `revoked` and `unknown` are refused, and
/// so is one that cannot be verified. It is checked against the issuer within
/// the validated path, never the certificate sent next. A path a response
/// refuses gives way to another that holds, as with a CRL. Responses on
/// certificates off the path are not judged.
///
/// A stapled CRL must be one that can be read, whatever it covers and whether
/// or not the path needs it: what the server offered as evidence is never
/// dropped unread. Once read it covers its issuer as a configured one does, also
/// if it has no number or no readable signature parameters, for which
/// [`CrlStore::add`] refuses a configured one. Such a list decides nothing, so
/// without another the certificates of its issuer fail. A list that cannot be
/// read is reported last, since any other fault says more about the certificate.
pub(crate) fn verify_server(
    trust: &CertificatePolicyRef<'_>,
    sent: &super::Presentation<'_>,
    crl: Option<&[u8]>,
    name: Option<&ReferenceName>,
    time: &Time,
    judgement: Judgement,
) -> Result<(AnyPublicKey, VerifiedPath), Fault> {
    let (crl, unreadable) = match crl.map(StapledCrl::from_der) {
        None => (None, None),
        Some(Ok(crl)) => (Some(crl), None),
        Some(Err(refusal)) => (None, Some(refusal)),
    };
    let path = Verifier::of(trust, time, ChainPurpose::Server, judgement)
        .with_stapled_crl(crl.as_ref())
        .presented(sent)?;
    if let Some(name) = name {
        path.verify_hostname(name)?;
    }
    if let Some(refusal) = unreadable {
        return Err(Fault::from(CertificateReason::StapledCrl(refusal)));
    }
    Ok((path.leaf_key, path.path))
}

/// Validates a client's chain for [`ChainPurpose::Client`] (a leaf carrying
/// `extKeyUsage` must list `id-kp-clientAuth`) and returns the leaf key.
pub(crate) fn verify_client(
    trust: &CertificatePolicyRef<'_>,
    chain: &[Vec<u8>],
    time: &Time,
    judgement: Judgement,
) -> Result<(AnyPublicKey, VerifiedPath), Fault> {
    Verifier::of(trust, time, ChainPurpose::Client, judgement)
        .verify(chain)
        .map(|path| (path.leaf_key, path.path))
}

/// Evidence from the selected path. Discarded alternatives do not count.
///
/// ```compile_fail,E0616
/// fn change(mut path: straumr_pki::VerifiedPath) {
///     path.ocsp_checked = 1;
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedPath {
    /// Fingerprint of the configured trust anchor, including an exact pin.
    pub(super) anchor: crate::CertSha256,
    /// Number of certificates on this path whose status a current CRL established.
    pub(super) crl_checked: usize,
    /// Number of authenticated OCSP responses on this path, including repeats.
    pub(super) ocsp_checked: usize,
}

impl VerifiedPath {
    /// Fingerprint of the configured trust anchor, including an exact pin.
    pub fn anchor(self) -> crate::CertSha256 {
        self.anchor
    }
    /// Certificates whose status a current CRL established on this path.
    pub fn crl_checked(self) -> usize {
        self.crl_checked
    }
    /// Authenticated OCSP responses on this path, including repeats.
    pub fn ocsp_checked(self) -> usize {
        self.ocsp_checked
    }
}

/// The result of a successful chain verification.
#[derive(Debug)]
pub(crate) struct VerifiedLeaf<'a> {
    pub(super) leaf: CertFields<'a>,
    pub(super) path: VerifiedPath,
    /// The end-entity (leaf) public key - the key whose possession the peer
    /// proves in its `CertificateVerify`.
    pub(crate) leaf_key: AnyPublicKey,
}

impl VerifiedLeaf<'_> {
    /// Authenticate the service against the SANs of the selected leaf.
    pub(crate) fn verify_hostname(&self, name: &ReferenceName) -> Result<(), Fault> {
        crate::pki::identity::verify_hostname(&self.leaf.san, name)
    }
}

/// Admit the signature before spending any of the verification budget.
///
/// A mismatch is an admission refusal here. The path judgement reports
/// it as an invalid signature on the child, as on platform paths.
pub(super) fn admit_certificate<'a>(
    cert: &CertFields<'a>,
    issuer_key: &'a AnyPublicKey,
    policy: &SignaturePolicy,
) -> Result<crate::x509::Admitted<'a>, SignatureFault> {
    cert.signed
        .admit(issuer_key, policy)
        .map_err(SignatureFault::Refused)
}

/// Whether `cert` names itself as its issuer and its own key signed it.
pub(crate) fn is_self_signed(cert: &CertificateRef<'_>, policy: &SignaturePolicy) -> bool {
    cert.fields.self_issued()
        && policy.admit_key(Use::Chain, &cert.key).is_ok()
        && admit_certificate(&cert.fields, &cert.key, policy)
            .is_ok_and(|pair| pair.verify().is_ok())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LeafKind {
    EndEntity,
    /// A CA may authenticate only as the exact locally configured certificate.
    ExactAnchor,
}

fn check_leaf_profile(
    cert: &CertFields<'_>,
    purpose: ChainPurpose,
) -> Result<LeafKind, CertificateReason> {
    let ca = cert.constraints.status;
    let usage = cert.usage;
    if cert.ca_only {
        return Err(CertificateReason::CaExtensionOnLeaf);
    }
    let role = CertRole::Leaf;
    // An exact pin cannot cure keyCertSign without CA status. For a
    // declared CA that bit is legitimate. Only the trust decision can
    // say whether this particular CA may authenticate as the peer, so
    // return ExactAnchor below and leave ExactAnchorRequired to the path.
    if !role.permits(ca, usage) {
        return Err(CertificateReason::ForbiddenKeyUsage(
            KeyUsageBit::KeyCertSign,
        ));
    }
    if !role.permits_usage(usage) {
        return Err(CertificateReason::MissingKeyUsage(
            KeyUsageBit::DigitalSignature,
        ));
    }
    if !role.permits_eku(&cert.constraints.eku, &purpose.required_eku()) {
        return Err(CertificateReason::Purpose);
    }
    Ok(match ca {
        CaStatus::Ca { .. } => LeafKind::ExactAnchor,
        _ => LeafKind::EndEntity,
    })
}

/// A leaf after its intrinsic checks. Only a path can establish an exact pin.
pub(crate) struct JudgedLeaf<'a> {
    pub(super) parsed: CertificateRef<'a>,
    pub(super) kind: LeafKind,
}

impl core::fmt::Debug for JudgedLeaf<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("JudgedLeaf")
    }
}

impl<'a> JudgedLeaf<'a> {
    pub(super) fn new(
        der: &'a [u8],
        purpose: ChainPurpose,
        policy: &SignaturePolicy,
        time: ValidityCheck<'_>,
    ) -> Result<Self, CertificateReason> {
        let parsed = decode_peer(der, PeerRole::Leaf(policy, time))?;
        let kind = check_leaf_profile(&parsed.fields, purpose)?;
        Ok(Self { parsed, kind })
    }
    pub(crate) fn key(&self) -> &AnyPublicKey {
        &self.parsed.key
    }
    pub(crate) fn into_key(self) -> AnyPublicKey {
        self.parsed.key
    }
    pub(crate) fn self_signed(&self, policy: &SignaturePolicy) -> bool {
        is_self_signed(&self.parsed, policy)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeafSource {
    Peer,
    Extra,
}
impl From<Option<&super::store::TrustAnchor>> for LeafSource {
    fn from(anchor: Option<&super::store::TrustAnchor>) -> Self {
        match anchor {
            Some(_) => Self::Extra,
            None => Self::Peer,
        }
    }
}
/// What TLS checks of a leaf before it asks a platform verifier. The
/// exemption is from the name alone, and `supplied` says that the caller gave the
/// verifier this very certificate as a root.
pub(crate) fn platform_leaf<'a>(
    der: &'a [u8],
    name: ExpectedName<'_>,
    supplied: LeafSource,
    policy: &SignaturePolicy,
) -> Result<JudgedLeaf<'a>, CertificateError> {
    let at_leaf = |reason| CertificateError::from(Fault::at(reason, crate::ChainIndex(0)));
    let leaf = JudgedLeaf::new(der, ChainPurpose::Server, policy, ValidityCheck::Platform)
        .map_err(at_leaf)?;
    if leaf.kind == LeafKind::ExactAnchor && supplied == LeafSource::Peer {
        return Err(at_leaf(CertificateReason::ExactAnchorRequired));
    }
    if let Some(name) = name.compared() {
        crate::pki::identity::verify_hostname(&leaf.parsed.fields.san, name)?;
    }
    Ok(leaf)
}

/// Checks a server on the path on which a platform accepted it for a root that the caller
/// supplied, and for no trust of its own. Everything counts that would if the root were in
/// a [`RootCertStore`] and the server were judged here, but for the name, which
/// [`platform_leaf`] checks.
///
/// `path` goes from the server's own certificate up to that of `anchor`, both included,
/// with none on it twice.
#[cfg(feature = "system-trust")]
pub(crate) fn supplied_path(
    chosen: super::presentation::SuppliedPath<'_>,
    leaf: JudgedLeaf<'_>,
    time: &Time,
    judgement: Judgement,
    rules: &ChainRules,
) -> Result<(), CertificateError> {
    // The anchor comes with the path. A configuration with this trust has no lists.
    let roots = RootCertStore::new();
    let distrust = DistrustList::new();
    let crls = CrlStore::new();
    let trust = CertificatePolicyRef::new(&roots, &distrust, &crls, rules);
    Verifier::of(&trust, time, ChainPurpose::Server, judgement)
        .verify_chosen(chosen, leaf)
        .map_err(CertificateError::from)
}

/// A machine owns the time check only for a path to its own anchor.
/// On a supplied path the same leaf must also pass our validity check.
#[derive(Clone, Copy)]
pub(crate) enum ValidityCheck<'a> {
    At(&'a Time),
    Platform,
}

/// Where a certificate of the peer stands, and the policy that its key is held to there.
#[derive(Clone, Copy)]
pub(crate) enum PeerRole<'a> {
    /// The leaf of a peer that is not to be authenticated. Its key has to do for the proof of the
    /// handshake, and nothing else is asked of it.
    Unchecked(&'a SignaturePolicy),
    Leaf(&'a SignaturePolicy, ValidityCheck<'a>),
    Intermediate(&'a SignaturePolicy, ValidityCheck<'a>),
}

/// Decodes a certificate the peer sent, and checks what can be told of its role from the
/// certificate alone. It says whether its fields or its key are at fault: only the fields have to
/// do with a signature algorithm.
pub(crate) fn decode_peer<'a>(
    der: &'a [u8],
    role: PeerRole<'_>,
) -> Result<CertificateRef<'a>, CertificateReason> {
    let (usage, policy, judged) = match role {
        PeerRole::Unchecked(policy) => (Use::Proof, policy, None),
        PeerRole::Leaf(policy, time) => (Use::Proof, policy, Some((CertRole::Leaf, time))),
        PeerRole::Intermediate(policy, time) => {
            (Use::Chain, policy, Some((CertRole::Intermediate, time)))
        }
    };
    let cert = CertificateRef::with_positive_serial(der).map_err(|error| match error {
        AdmissionError::Fields(error) => CertificateReason::of_fields(error),
        AdmissionError::Key(error) => CertificateReason::of_key(error),
        AdmissionError::Forbidden(bit) => CertificateReason::ForbiddenKeyUsage(bit),
        AdmissionError::Serial => CertificateReason::InvalidSerial,
    })?;
    policy
        .admit_key(usage, &cert.key)
        .map_err(CertificateReason::of_key)?;
    let Some((authority, validity)) = judged else {
        return Ok(cert);
    };
    authority
        .check_critical_extensions(&cert.fields)
        .map_err(CertificateReason::UnsupportedCritical)?;
    if let ValidityCheck::At(now) = validity {
        cert.valid_at(now)?;
    }
    if authority == CertRole::Intermediate {
        let status = cert.fields.constraints.status;
        if !authority.permits(status, cert.fields.usage) {
            return Err(if matches!(status, CaStatus::Ca { .. }) {
                CertificateReason::MissingKeyUsage(KeyUsageBit::KeyCertSign)
            } else {
                CertificateReason::NotCa
            });
        }
    }
    Ok(cert)
}

/// What makes a certificate chain trusted: roots, the distrust list, CRLs, the signature
/// algorithms and key sizes allowed, and which keys may issue certificates.
///
/// The caller supplies the verification time. Checks perform no network I/O.
#[derive(Clone)]
pub struct CertificatePolicy {
    roots: RootCertStore,
    distrust: DistrustList,
    crls: CrlStore,
    rules: ChainRules,
}

impl CertificatePolicy {
    /// Trusts `roots` but for what is on `distrust`, with these CRLs and rules. The rule for issuers stays as it is if the
    /// signatures are changed later.
    pub fn configured(
        roots: RootCertStore,
        distrust: DistrustList,
        crls: CrlStore,
        rules: ChainRules,
    ) -> Self {
        Self {
            roots,
            distrust,
            crls,
            rules: rules.fixed(),
        }
    }

    /// Trusts `roots`, with nothing distrusted, no CRLs, [`SignaturePolicy::modern`] and the default
    /// [`IssuerPolicy`].
    pub fn new(roots: RootCertStore) -> Self {
        Self {
            roots,
            distrust: DistrustList::new(),
            crls: CrlStore::new(),
            rules: ChainRules::implicit(SignaturePolicy::modern()),
        }
    }

    /// Replaces the roots and pins, all of them, as after loading them again. What is
    /// distrusted, the CRLs and the rules stay.
    pub fn with_roots(mut self, roots: RootCertStore) -> Self {
        self.roots = roots;
        self
    }

    /// Replaces the list of what is distrusted.
    pub fn with_distrust(mut self, distrust: DistrustList) -> Self {
        self.distrust = distrust;
        self
    }

    /// Replaces the CRLs consulted.
    pub fn with_crls(mut self, crls: CrlStore) -> Self {
        self.crls = crls;
        self
    }

    /// Changes permitted signatures. An explicit issuer rule allowing a
    /// prohibited curve is a configuration error in either setter order.
    pub fn with_signature_policy(
        mut self,
        policy: SignaturePolicy,
    ) -> Result<Self, crate::IssuerConflict> {
        self.rules = self.rules.with_signatures(policy)?;
        Ok(self)
    }

    /// Replaces the rule for issuer keys. Rejects exceptions for a curve
    /// excluded from the configured chain signatures.
    pub fn with_issuer_policy(
        mut self,
        policy: IssuerPolicy,
    ) -> Result<Self, crate::IssuerConflict> {
        self.rules = self.rules.with_issuers(policy)?;
        Ok(self)
    }

    /// This policy for a chain with stapled evidence: see [`CertificatePolicyRef::server`] and
    /// [`CertificatePolicyRef::client`].
    pub fn borrowed(&self) -> CertificatePolicyRef<'_> {
        CertificatePolicyRef::new(&self.roots, &self.distrust, &self.crls, &self.rules)
    }

    fn judge_server(
        &self,
        chain: &[Vec<u8>],
        time: &Time,
        name: Option<&ReferenceName>,
    ) -> Result<VerifiedPath, CertificateError> {
        let judgement = Judgement::begin();
        judgement.certificate(
            super::Presentation::bare(chain)
                .and_then(|sent| {
                    verify_server(&self.borrowed(), &sent, None, name, time, judgement)
                })
                .map(|(_, path)| path),
        )
    }

    /// Checks a leaf-first server chain and that its leaf is for `name`, at
    /// `time`.
    pub fn verify_server_chain(
        &self,
        chain: &[Vec<u8>],
        name: &ReferenceName,
        time: &Time,
    ) -> Result<VerifiedPath, CertificateError> {
        self.judge_server(chain, time, Some(name))
    }

    /// Checks a leaf-first server chain at `time` without a service identity.
    /// This alone does not authenticate any host: see
    /// [`verify_server_chain`](Self::verify_server_chain).
    pub fn verify_server_path(
        &self,
        chain: &[Vec<u8>],
        time: &Time,
    ) -> Result<VerifiedPath, CertificateError> {
        self.judge_server(chain, time, None)
    }

    /// Checks a leaf-first chain for the TLS client purpose at `time`. The
    /// application still has to authorize the certified identity.
    pub fn verify_client_chain(
        &self,
        chain: &[Vec<u8>],
        time: &Time,
    ) -> Result<VerifiedPath, CertificateError> {
        let judgement = Judgement::begin();
        judgement.certificate(
            verify_client(&self.borrowed(), chain, time, judgement).map(|(_, path)| path),
        )
    }
}

#[cfg(test)]
mod tests;
