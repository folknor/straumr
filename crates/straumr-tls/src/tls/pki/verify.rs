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
//! The path from there to an anchor is found and checked in `search.rs`, where only the first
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
    ChainRules, CrlStore, IssuerPolicy, Judgement,
    search::{ChainPurpose, Verifier},
};
use crate::signature_registry::{SignaturePolicy, Use};
use crate::tls::config::NameCheck;
use crate::tls::pki::profile::CaRole;
use crate::tls::{CertificateError, Error, ReferenceName};
use crate::x509::cert::{AdmissionError, PeerError, PeerRole, ValidityCheck};
use crate::x509::cert::{CertFields, CertificateRef};
use crate::x509::{CaStatus, KeyUsageBit, Time};
use alloc::vec::Vec;
use straumr_crypto::keys::AnyPublicKey;

#[derive(Clone, Copy)]
pub(crate) enum ServerIdentityCheck<'a> {
    PathOnly,
    Named(&'a ReferenceName, NameCheck),
}

/// What a chain is checked against.
#[derive(Clone, Copy)]
pub(crate) struct Trust<'a> {
    pub(crate) roots: &'a RootCertStore,
    /// The configured CRLs, without any the peer stapled.
    pub(crate) crls: &'a CrlStore,
    /// The one that whoever judges was given, and never what it has in common with
    /// another. Fewer signatures are not always stricter: a list that revokes would no
    /// longer count if its own were left out.
    policy: &'a SignaturePolicy,
    issuers: &'a IssuerPolicy,
}

impl<'a> Trust<'a> {
    /// The engines and offline setters have validated the pair before storing it.
    pub(crate) fn new(roots: &'a RootCertStore, crls: &'a CrlStore, rules: &'a ChainRules) -> Self {
        Self {
            roots,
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
impl<'a> Trust<'a> {
    pub(super) fn implicit(
        roots: &'a RootCertStore,
        crls: &'a CrlStore,
        policy: &'a SignaturePolicy,
    ) -> Self {
        Self {
            roots,
            crls,
            policy,
            issuers: IssuerPolicy::implicit(policy),
        }
    }
}

/// Validates a server's chain for [`ChainPurpose::Server`] with the OCSP
/// responses stapled to it and matches its leaf against `name` unless `check`
/// exempts it, all at `time`: the one sequence live handshakes and a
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
    trust: &Trust<'_>,
    sent: &super::Presentation<'_>,
    crl: Option<&[u8]>,
    identity: ServerIdentityCheck<'_>,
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
    match identity {
        ServerIdentityCheck::Named(name, NameCheck::Required) => path.verify_hostname(name)?,
        ServerIdentityCheck::Named(_, NameCheck::Exempt) | ServerIdentityCheck::PathOnly => {}
    }
    if let Some(refusal) = unreadable {
        return Err(Fault::from(CertificateReason::StapledCrl(refusal)));
    }
    Ok((path.leaf_key, path.path))
}

/// Validates a client's chain for [`ChainPurpose::Client`] (a leaf carrying
/// `extKeyUsage` must list `id-kp-clientAuth`) and returns the leaf key.
pub(crate) fn verify_client(
    trust: &Trust<'_>,
    chain: &[Vec<u8>],
    time: &Time,
    judgement: Judgement,
) -> Result<(AnyPublicKey, VerifiedPath), Fault> {
    Verifier::of(trust, time, ChainPurpose::Client, judgement)
        .verify(chain)
        .map(|path| (path.leaf_key, path.path))
}

/// Evidence from the selected path. Discarded alternatives do not count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedPath {
    /// Fingerprint of the configured trust anchor, including an exact pin.
    pub anchor: crate::CertSha256,
    /// Number of certificates on this path whose status a current CRL established.
    pub crl_checked: usize,
    /// Number of authenticated OCSP responses on this path, including repeats.
    pub ocsp_checked: usize,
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
        crate::tls::pki::identity::verify_hostname(&self.leaf.san, name)
    }
}

/// The one rule for the time a live verification checks validity at, in
/// every engine: the pinned `verification_time` if there is one, else the
/// configured clock. Neither is [`Error::NoVerificationTime`]: checking with no
/// time would skip every notBefore, notAfter and OCSP freshness check, so it
/// fails closed.
pub(crate) fn verification_time(
    pinned: Option<&Time>,
    clock: &dyn crate::tls::WallClock,
) -> Result<Time, Error> {
    pinned
        .copied()
        .or_else(|| straumr_base::time::unix(clock).map(|now| Time::from_unix(now.as_secs())))
        .ok_or(Error::NoVerificationTime)
}

/// Verifies the signature on `cert` under `issuer_key`, gating on `policy`.
///
/// Both take the entry that the certificate's `signatureAlgorithm` resolves to
/// under the issuer key ([`resolve`](crate::signature_registry::resolve())). Policy refusal and a
/// failed signature have distinct verdicts, and so do an algorithm and an issuer
/// key that the policy refuses.
pub(super) fn verify_cert_against_issuer(
    cert: &CertFields<'_>,
    issuer_key: &AnyPublicKey,
    policy: &SignaturePolicy,
) -> Result<(), SignatureFault> {
    cert.signed
        .admit(issuer_key, policy)
        .map_err(|reason| match reason {
            crate::signature_registry::SignatureRefusal::Mismatch => {
                SignatureFault::Invalid(crate::x509::Error::KeyMismatch)
            }
            other => SignatureFault::Refused(other),
        })?
        .verify()
        .map_err(SignatureFault::Invalid)
}

/// Whether `cert` names itself as its issuer and its own key signed it.
pub(crate) fn is_self_signed(cert: &CertificateRef<'_>, policy: &SignaturePolicy) -> bool {
    cert.fields.self_issued()
        && policy.admit_key(Use::Chain, &cert.key).is_ok()
        && verify_cert_against_issuer(&cert.fields, &cert.key, policy).is_ok()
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
    let role = CaRole::Leaf;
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
/// What TLS checks of a leaf before it asks a platform verifier. `check`
/// decides about the name alone, and `supplied` says that the caller gave the
/// verifier this very certificate as a root.
pub(crate) fn platform_leaf<'a>(
    der: &'a [u8],
    name: &ReferenceName,
    check: NameCheck,
    supplied: LeafSource,
    policy: &SignaturePolicy,
) -> Result<JudgedLeaf<'a>, CertificateError> {
    let at_leaf = |reason| CertificateError::from(Fault::at(reason, crate::tls::ChainIndex(0)));
    let leaf = JudgedLeaf::new(der, ChainPurpose::Server, policy, ValidityCheck::Platform)
        .map_err(at_leaf)?;
    if leaf.kind == LeafKind::ExactAnchor && supplied == LeafSource::Peer {
        return Err(at_leaf(CertificateReason::ExactAnchorRequired));
    }
    if check == NameCheck::Required {
        crate::tls::pki::identity::verify_hostname(&leaf.parsed.fields.san, name)?;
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
#[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
pub(crate) fn supplied_path(
    chosen: super::presentation::SuppliedPath<'_>,
    leaf: JudgedLeaf<'_>,
    time: &Time,
    judgement: Judgement,
    rules: &ChainRules,
) -> Result<(), CertificateError> {
    // The anchor comes with the path. A configuration with this trust has no lists.
    let roots = RootCertStore::new();
    let crls = CrlStore::new();
    let trust = Trust::new(&roots, &crls, rules);
    Verifier::of(&trust, time, ChainPurpose::Server, judgement)
        .verify_chosen(chosen, leaf)
        .map_err(CertificateError::from)
}

/// Decodes a certificate the peer sent, and says whether its fields or its key
/// are at fault: only the fields have to do with a signature algorithm.
pub(crate) fn decode_peer<'a>(
    der: &'a [u8],
    role: PeerRole<'_>,
) -> Result<CertificateRef<'a>, CertificateReason> {
    let parsed = CertificateRef::peer(der, role).map_err(|error| match error {
        PeerError::Read(AdmissionError::Fields(error)) => CertificateReason::of_fields(error),
        PeerError::Read(AdmissionError::Key(error)) => CertificateReason::of_key(error),
        PeerError::Read(AdmissionError::Forbidden(bit)) => {
            CertificateReason::ForbiddenKeyUsage(bit)
        }
        PeerError::Read(AdmissionError::Serial) => CertificateReason::InvalidSerial,
        PeerError::Critical(oid) => CertificateReason::UnsupportedCritical(oid),
        PeerError::Validity(error) => error.into(),
    })?;
    if let PeerRole::Intermediate(..) = role {
        let status = parsed.fields.constraints.status;
        if !CaRole::Intermediate.permits(status, parsed.fields.usage) {
            return Err(if matches!(status, CaStatus::Ca { .. }) {
                CertificateReason::MissingKeyUsage(KeyUsageBit::KeyCertSign)
            } else {
                CertificateReason::NotCa
            });
        }
    }
    Ok(parsed)
}

/// What makes a certificate chain trusted: roots, CRLs, the signature
/// algorithms and key sizes allowed, and which keys may issue certificates.
///
/// It holds no clock and no pinned time. Every check says at which moment the
/// chain is to be valid, and one that is part of a handshake uses the
/// handshake's: a [`CertificateVerifier`](crate::tls::CertificateVerifier)
/// calls
/// [`PeerCertificates::verify_with`](crate::tls::PeerCertificates::verify_with)
/// which also checks what the peer stapled. The checks here are for chains that
/// come from elsewhere. They perform no network I/O and call no application
/// verifier. A diagnostics observer may still receive details during the search.
///
/// ```
/// use straumr_tls::tls::{
///     CertificatePolicy, CertificateVerifier, PeerCertificates, VerifierError,
/// };
///
/// struct OwnRoots(CertificatePolicy);
///
/// impl CertificateVerifier for OwnRoots {
///     fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), VerifierError> {
///         peer.verify_with(&self.0)?;
///         Ok(())
///     }
/// }
/// ```
#[derive(Clone)]
pub struct CertificatePolicy {
    roots: RootCertStore,
    crls: CrlStore,
    rules: ChainRules,
}

impl CertificatePolicy {
    pub(crate) fn configured(roots: RootCertStore, crls: CrlStore, rules: ChainRules) -> Self {
        Self {
            roots,
            crls,
            rules: rules.fixed(),
        }
    }

    /// Trusts `roots`, with no CRLs, [`SignaturePolicy::modern`] and the default
    /// [`IssuerPolicy`].
    pub fn new(roots: RootCertStore) -> Self {
        Self {
            roots,
            crls: CrlStore::new(),
            rules: ChainRules::implicit(SignaturePolicy::modern()),
        }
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
    ) -> Result<Self, crate::tls::ConfigError> {
        self.rules = self.rules.with_signatures(policy)?;
        Ok(self)
    }

    /// Replaces the rule for issuer keys. Rejects exceptions for a curve
    /// excluded from the configured chain signatures.
    pub fn with_issuer_policy(
        mut self,
        policy: IssuerPolicy,
    ) -> Result<Self, crate::tls::ConfigError> {
        self.rules = self.rules.with_issuers(policy)?;
        Ok(self)
    }

    pub(crate) fn trust(&self) -> Trust<'_> {
        Trust::new(&self.roots, &self.crls, &self.rules)
    }

    fn judge_server(
        &self,
        chain: &[Vec<u8>],
        time: &Time,
        identity: ServerIdentityCheck<'_>,
    ) -> Result<VerifiedPath, CertificateError> {
        let judgement = Judgement::begin();
        judgement.certificate(
            super::Presentation::bare(chain)
                .and_then(|sent| {
                    verify_server(&self.trust(), &sent, None, identity, time, judgement)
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
        self.judge_server(
            chain,
            time,
            ServerIdentityCheck::Named(name, NameCheck::Required),
        )
    }

    /// Checks a leaf-first server chain at `time` without a service identity.
    /// This alone does not authenticate any host: see
    /// [`verify_server_chain`](Self::verify_server_chain).
    pub fn verify_server_path(
        &self,
        chain: &[Vec<u8>],
        time: &Time,
    ) -> Result<VerifiedPath, CertificateError> {
        self.judge_server(chain, time, ServerIdentityCheck::PathOnly)
    }

    /// Checks a leaf-first chain for the TLS client purpose at `time`. The
    /// application still has to authorize the certified identity.
    pub fn verify_client_chain(
        &self,
        chain: &[Vec<u8>],
        time: &Time,
    ) -> Result<VerifiedPath, CertificateError> {
        let judgement = Judgement::begin();
        judgement
            .certificate(verify_client(&self.trust(), chain, time, judgement).map(|(_, path)| path))
    }
}

#[cfg(test)]
mod tests;
