//! Peer authentication for every engine: what makes a peer's certificate
//! chain trusted, and the caller's verifier hook. The record layer and
//! handshake drivers call these checks.
//!
//! Both client engines collect a server's evidence unjudged and hand it to
//! [`judge_server`] with the message that proves possession of the leaf key,
//! so both versions run one sequence of checks.

use crate::signature_registry::{SignaturePolicy, Use};
use crate::tls::codec::{CertificateFormat, CertificateList};
use crate::tls::config::{ChainStatus, NameCheck};
use crate::tls::pki::search::{ChainPurpose, CheckTime, Verifier};
use crate::tls::pki::{
    CertificateReason, CrlStore, Fault, IssuerPolicy, Judgement, RootCertStore, decode_peer,
};
use crate::tls::{
    Error, ExtensionRule, HandshakeField, HandshakeMessage, ProtocolFault, VerifierError,
    VerifierUnavailable,
};
use crate::x509::Time;
use alloc::vec::Vec;
use straumr_crypto::keys::AnyPublicKey;
use straumr_diagnostics::TlsRole;

/// What a chain is checked against.
#[derive(Clone, Copy)]
pub(crate) struct Trust<'a> {
    pub(crate) roots: &'a RootCertStore,
    /// The configured CRLs, without any the peer stapled.
    pub(crate) crls: &'a CrlStore,
    /// The one that whoever judges was given, and never what it has in common with
    /// another. Fewer signatures are not always stricter: a list that revokes would no
    /// longer count if its own were left out.
    pub(crate) policy: &'a SignaturePolicy,
    pub(crate) issuers: &'a IssuerPolicy,
}

/// What a server stapled to its certificates, unjudged.
#[derive(Clone, Copy, Default)]
pub(crate) struct Stapled<'a> {
    /// The OCSP responses, by position in the chain. A certificate past the
    /// end has none.
    pub(crate) ocsp: &'a [Option<Vec<u8>>],
    /// The CRL, which counts beside the configured ones. Only what the peer
    /// sent, as it sent it: every judgement reads it and merges it with its
    /// own, so none can miss that it cannot be read.
    pub(crate) crl: Option<&'a [u8]>,
}

impl<'a> Stapled<'a> {
    /// The OCSP response that came with the certificate at `index`.
    pub(crate) fn ocsp(&self, index: usize) -> Option<&'a [u8]> {
        self.ocsp.get(index)?.as_deref()
    }
}

impl core::fmt::Debug for Stapled<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Stapled")
            .field(
                "ocsp",
                &self
                    .ocsp
                    .iter()
                    .map(|response| response.as_ref().map(Vec::len))
                    .collect::<Vec<_>>(),
            )
            .field("crl", &self.crl.map(<[u8]>::len))
            .finish()
    }
}

#[test]
fn stapled_debug_shows_lengths_by_certificate() {
    let responses = [Some(alloc::vec![123, 234]), None, Some(alloc::vec![98])];
    let stapled = Stapled {
        ocsp: &responses,
        crl: Some(&[90, 91, 92]),
    };
    assert_eq!(
        alloc::format!("{stapled:?}"),
        "Stapled { ocsp: [Some(2), None, Some(1)], crl: Some(3) }"
    );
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
/// A stapled CRL must be one [`CrlStore::add_der`] takes, whatever it covers
/// and whether or not the path needs it: what the server offered as evidence is
/// never dropped unread. Once read it counts like a configured one. A refusal
/// is reported last, since any other fault says more about the certificate.
pub(crate) fn verify_server(
    trust: &Trust<'_>,
    chain: &crate::tls::CertChain,
    stapled: Stapled<'_>,
    name: &crate::tls::ReferenceName,
    check: NameCheck,
    time: &Time,
    judgement: Judgement,
) -> Result<AnyPublicKey, Error> {
    let (merged, unreadable) = match stapled.crl.map(CrlStore::from_staple) {
        None => (None, None),
        Some(Ok(staple)) => (Some(trust.crls.merged_with(&staple)), None),
        Some(Err(refusal)) => (None, Some(refusal)),
    };
    let trust = Trust {
        crls: merged.as_ref().unwrap_or(trust.crls),
        ..*trust
    };
    let path = Verifier::of(&trust, CheckTime::At(time), ChainPurpose::Server, judgement)
        .with_staples(stapled.ocsp)
        .verify(chain.as_slice())?;
    match check {
        NameCheck::Required => path.verify_hostname(name)?,
        NameCheck::Exempt => {}
    }
    if let Some(refusal) = unreadable {
        return Err(Fault::from(CertificateReason::StapledCrl(refusal)).into());
    }
    Ok(path.leaf_key)
}

/// The certificates that the peer sent, at the side that is `role`. The list alone can be
/// refused, for its length, and that is a judgement like any other. A list that breaks the
/// rules of TLS is none.
///
/// Whatever refuses the list, it is told here and nowhere else.
pub(super) fn certificate_list(
    body: &[u8],
    format: CertificateFormat,
    role: TlsRole,
) -> Result<CertificateList<'_>, Error> {
    refused_unread(role, CertificateList::decode(body, format))
}

/// The chain of a TLS 1.2 server, which has to have one. That version lets the list be empty,
/// so to have sent none is a refusal of the certificate and no fault of the message.
pub(crate) fn server_chain12(body: &[u8]) -> Result<crate::tls::CertChain, Error> {
    let list = certificate_list(body, CertificateFormat::Tls12, TlsRole::Client)?;
    let chain = crate::tls::CertChain::new(list.into_chain());
    let missing = || Fault::from(CertificateReason::Missing).into();
    refused_unread(TlsRole::Client, chain.ok_or_else(missing))
}

/// A judgement that ends before anything is looked at. One that goes on is begun by
/// [`judge_server`] or [`judge_client`], so nothing is numbered here if there is no refusal.
fn refused_unread<T>(role: TlsRole, result: Result<T, Error>) -> Result<T, Error> {
    match result {
        Err(refused @ Error::Certificate(_)) => Judgement::begin().settle(role, Err(refused)),
        other => other,
    }
}

/// What a server identified itself with in a handshake, unjudged.
pub(super) struct ServerEvidence<'a> {
    pub(super) chain: &'a crate::tls::CertChain,
    pub(super) stapled: Stapled<'a>,
}

/// The one judgement of a server in a live handshake, for both versions, and
/// the only source of the key its handshake signature is checked under.
///
/// The certificate chain, its staple and the caller's verifier are all judged
/// at one reading of the clock, so there is a moment at which everything held.
/// `admit` refuses a key the negotiated parameters cannot use, before the
/// verifier is asked. That is a fault of the handshake, and nothing is said against
/// the certificate.
///
/// Whatever refuses the certificate once its list was taken, it is told here and nowhere else.
pub(super) fn judge_server(
    common: &crate::tls::opts::ClientCommon,
    name: Option<&crate::tls::ReferenceName>,
    evidence: &ServerEvidence<'_>,
    admit: impl FnOnce(&AnyPublicKey) -> Result<(), Error>,
) -> Result<AnyPublicKey, Error> {
    let judgement = Judgement::begin();
    let verdict = server_verdict(common, name, evidence, admit, judgement);
    judgement.settle(TlsRole::Client, verdict)
}

fn server_verdict(
    common: &crate::tls::opts::ClientCommon,
    name: Option<&crate::tls::ReferenceName>,
    evidence: &ServerEvidence<'_>,
    admit: impl FnOnce(&AnyPublicKey) -> Result<(), Error>,
    judgement: Judgement,
) -> Result<AnyPublicKey, Error> {
    let policy = &common.signature_policy;
    let chain = evidence.chain;
    let now = crate::tls::pki::verification_time(common.verification_time.as_ref(), &*common.clock);
    let key = if common.chain_status == ChainStatus::Verified {
        let trust = Trust {
            roots: &common.roots,
            crls: &common.crls,
            policy,
            issuers: &common.issuer_policy,
        };
        verify_server(
            &trust,
            chain,
            evidence.stapled,
            name.ok_or(Error::MissingServerName)?,
            common.name_check,
            now.as_ref().map_err(Clone::clone)?,
            judgement,
        )?
    } else {
        leaf_key(chain, policy)?
    };
    admit(&key)?;
    run_certificate_verifier(
        &common.peer_verifier,
        &crate::tls::PeerCertificates {
            chain,
            server_name: name,
            verification: common.server_verification(),
            name_exempt: common.name_check == NameCheck::Exempt,
            peer_is_server: true,
            stapled: evidence.stapled,
            verification_time: now.as_ref().ok(),
            judgement,
        },
    )?;
    Ok(key)
}

/// The one judgement of a client's certificate chain (RFC 8446 §4.4.2.4 / RFC
/// 5246 §7.4.6), for both versions: the built-in checks against the
/// client-auth `roots`, then the caller's verifier, at one reading of the
/// clock. Returns the leaf key its `CertificateVerify` is then checked under.
///
/// Whatever refuses the certificate once its list was taken, it is told here and nowhere else.
pub(super) fn judge_client(
    common: &crate::tls::opts::EngineCommon,
    roots: &RootCertStore,
    chain: &crate::tls::CertChain,
) -> Result<AnyPublicKey, Error> {
    let judgement = Judgement::begin();
    let verdict = client_verdict(common, roots, chain, judgement);
    judgement.settle(TlsRole::Server, verdict)
}

fn client_verdict(
    common: &crate::tls::opts::EngineCommon,
    roots: &RootCertStore,
    chain: &crate::tls::CertChain,
    judgement: Judgement,
) -> Result<AnyPublicKey, Error> {
    let now =
        crate::tls::pki::verification_time(common.verification_time.as_ref(), &*common.clock)?;
    let trust = Trust {
        roots,
        crls: &common.crls,
        policy: &common.signature_policy,
        issuers: &common.issuer_policy,
    };
    let key = verify_client(&trust, chain.as_slice(), &now, judgement)?;
    run_certificate_verifier(
        &common.peer_verifier,
        &crate::tls::PeerCertificates {
            chain,
            server_name: None,
            verification: crate::tls::CertificateVerification::Chain,
            name_exempt: false,
            peer_is_server: false,
            stapled: Stapled::default(),
            verification_time: Some(&now),
            judgement,
        },
    )?;
    Ok(key)
}

/// Validates a client's chain for [`ChainPurpose::Client`] (a leaf carrying
/// `extKeyUsage` must list `id-kp-clientAuth`) and returns the leaf key.
pub(crate) fn verify_client(
    trust: &Trust<'_>,
    chain: &[Vec<u8>],
    time: &Time,
    judgement: Judgement,
) -> Result<AnyPublicKey, Error> {
    Verifier::of(trust, CheckTime::At(time), ChainPurpose::Client, judgement)
        .verify(chain)
        .map(|path| path.leaf_key)
}

/// The key of the peer's leaf, which is held to the well-formedness every mode
/// requires, verified or not.
fn leaf_key(
    chain: &crate::tls::CertChain,
    policy: &SignaturePolicy,
) -> Result<AnyPublicKey, Error> {
    let at_leaf = |reason| Error::from(Fault::at(reason, 0));
    let key = decode_peer(chain.leaf()).map_err(at_leaf)?.key;
    policy
        .admit_key(Use::Handshake, &key)
        .map_err(|error| at_leaf(CertificateReason::of_key(error)))?;
    Ok(key)
}

/// What a TLS 1.3 client takes from a `CertificateRequest` (RFC 8446
/// §4.3.2), as parsed by [`parse_certificate_request_13`].
pub(crate) struct CertificateRequest13 {
    /// The `signature_algorithms` the client's `CertificateVerify` scheme is
    /// chosen from (§4.4.3).
    pub(crate) signature_algorithms: Vec<crate::tls::codec::SignatureScheme>,
}

/// Parses a TLS 1.3 `CertificateRequest` body received during the
/// handshake (RFC 8446 §4.3.2).
///
/// `certificate_request_context` MUST be empty in handshake authentication
/// (a non-empty one belongs to post-handshake authentication, which no
/// client of this crate opts into via `post_handshake_auth`), and "the
/// signature_algorithms extension MUST be specified"; a missing list is
/// [`ExtensionRule::Missing`]. "There MUST NOT be more than one extension
/// of the same type" (§4.2): a duplicated `signature_algorithms` or
/// `compress_certificate` is [`ExtensionRule::Twice`], and an
/// extension we know that does not belong here is [`ExtensionRule::Misplaced`]. Others that ask for something
/// we do not do (`status_request`, `compress_certificate`, `oid_filters`, ...)
/// are skipped, whatever their body.
pub(crate) fn parse_certificate_request_13(body: &[u8]) -> Result<CertificateRequest13, Error> {
    use crate::tls::codec::{Cursor, ExtensionType, extension as ext};
    const THIS: HandshakeMessage = HandshakeMessage::CertificateRequest;
    let mut c = Cursor::new(body);
    if !c
        .vec_u8(THIS.field(HandshakeField::RequestContext))?
        .is_empty()
    {
        return Err(ProtocolFault::RequestContext(THIS).into());
    }
    let exts = c.vec_u16(THIS.field(HandshakeField::Extensions))?;
    c.end(THIS.field(HandshakeField::Body))?;
    let mut sig_algs = None;
    for (ty, body) in crate::tls::codec::parse_extensions(exts, THIS)? {
        ext::check_request(ty, THIS)?;
        if ty == ExtensionType::SIGNATURE_ALGORITHMS {
            sig_algs = Some(ext::parse_signature_algorithms(&body, THIS.extension(ty))?);
        } else if ty == ExtensionType::SIGNATURE_ALGORITHMS_CERT {
            ext::parse_signature_algorithms(&body, THIS.extension(ty))?;
        }
    }
    let missing = ProtocolFault::Extension(
        THIS,
        ExtensionType::SIGNATURE_ALGORITHMS,
        ExtensionRule::Missing,
    );
    Ok(CertificateRequest13 {
        signature_algorithms: sig_algs.ok_or(missing)?,
    })
}

/// Runs the caller's [`CertificateVerifier`](crate::tls::CertificateVerifier)
/// (when one is installed) on the peer's X.509 chain, and is the one place that
/// interprets its answer. One that chose `internal_error` could not check,
/// whichever way it put that. A closure code, which goes out as the same alert,
/// was meant as a refusal.
pub(crate) fn run_certificate_verifier(
    verifier: &Option<alloc::sync::Arc<dyn crate::tls::CertificateVerifier>>,
    peer: &crate::tls::PeerCertificates<'_>,
) -> Result<(), Error> {
    let Some(verifier) = verifier else {
        return Ok(());
    };
    verifier.verify(peer).map_err(|answer| match answer {
        VerifierError::Refused(refusal) if refusal.chose_internal_error() => {
            Error::VerifierUnavailable(VerifierUnavailable::answered(refusal))
        }
        VerifierError::Refused(refusal) => Error::Certificate(refusal),
        VerifierError::Unavailable(cause) => Error::VerifierUnavailable(cause),
    })
}
