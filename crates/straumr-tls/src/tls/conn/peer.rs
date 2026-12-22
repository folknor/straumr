//! Peer authentication for every engine: what makes a peer's certificate
//! chain, raw public key or client chain trusted, and the caller's
//! verifier hook. The record layer and handshake drivers call these checks.
//!
//! Both client engines collect a server's evidence unjudged and hand it to
//! [`judge_server`] with the message that proves possession of the leaf key,
//! so both versions run one sequence of checks.

use crate::signature_registry::SignaturePolicy;
use crate::tls::config::{ChainStatus, NameCheck};
use crate::tls::pki::search::{ChainPurpose, CheckTime, Verifier};
use crate::tls::pki::{CertificateReason, CrlStore, Fault, RootCertStore, decode_peer};
use crate::tls::{CertType, Error, VerifierError, VerifierUnavailable};
use crate::x509::{AnyPublicKey, Time};
use alloc::vec::Vec;

/// What a chain is checked against.
pub(crate) struct Trust<'a> {
    pub(crate) roots: &'a RootCertStore,
    /// The configured CRLs, without any the peer stapled.
    pub(crate) crls: &'a CrlStore,
    pub(crate) policy: &'a SignaturePolicy,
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
            .field("ocsp", &self.ocsp)
            .field("crl", &self.crl.map(<[u8]>::len))
            .finish()
    }
}

/// Validates a server's chain for [`ChainPurpose::Server`] with the OCSP
/// responses stapled to it and matches its leaf against `name` unless `check`
/// exempts it, all at `time`: the one sequence live handshakes, resumption and
/// a verifier's own policy share. Returns the leaf key.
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
) -> Result<AnyPublicKey, Error> {
    let (merged, unreadable) = match stapled.crl.map(CrlStore::from_staple) {
        None => (None, None),
        Some(Ok(staple)) => (Some(trust.crls.merged_with(&staple)), None),
        Some(Err(refusal)) => (None, Some(refusal)),
    };
    let crls = merged.as_ref().unwrap_or(trust.crls);
    let path = Verifier::new(
        trust.roots,
        crls,
        CheckTime::At(time),
        trust.policy,
        ChainPurpose::Server,
    )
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

/// What a server identified itself with in a handshake, unjudged.
pub(super) struct ServerEvidence<'a> {
    /// The negotiated format of `chain`.
    pub(super) cert_type: CertType,
    /// The certificates, or one bare `SubjectPublicKeyInfo`.
    pub(super) chain: &'a crate::tls::CertChain,
    pub(super) stapled: Stapled<'a>,
}

/// The one judgement of a server in a live handshake, for both versions, and
/// the only source of the key its handshake signature is checked under.
///
/// A raw public key is trusted by its pin alone. A certificate chain, its
/// staple and the caller's verifier are all judged at one reading of the
/// clock, so there is a moment at which everything held. `admit` refuses a
/// key the negotiated parameters cannot use, before the verifier is asked.
pub(super) fn judge_server(
    common: &crate::tls::opts::EngineCommon,
    name: Option<&crate::tls::ReferenceName>,
    evidence: &ServerEvidence<'_>,
    admit: impl FnOnce(&AnyPublicKey) -> Result<(), Error>,
) -> Result<AnyPublicKey, Error> {
    let policy = &common.signature_policy;
    let chain = evidence.chain;
    if evidence.cert_type == CertType::RawPublicKey {
        // No chain, so no name, staple or CRL applies, and the certificate
        // verifier has no say.
        let key = peer_key(chain.leaf(), policy)?;
        check_raw_key(&common.expected_raw_public_keys, chain.leaf())?;
        admit(&key)?;
        return Ok(key);
    }
    let now = crate::tls::pki::verification_time(common.verification_time.as_ref(), &*common.clock);
    let key = if common.chain_status == ChainStatus::Verified {
        let trust = Trust {
            roots: &common.roots,
            crls: &common.crls,
            policy,
        };
        verify_server(
            &trust,
            chain,
            evidence.stapled,
            name.ok_or(Error::MissingServerName)?,
            common.name_check,
            now.as_ref().map_err(Clone::clone)?,
        )?
    } else {
        leaf_key(chain, policy)?
    };
    admit(&key)?;
    run_certificate_verifier(
        &common.client_verifier,
        &crate::tls::PeerCertificates {
            chain,
            server_name: name,
            verification: common.server_verification(),
            name_exempt: common.name_check == NameCheck::Exempt,
            peer_is_server: true,
            stapled: evidence.stapled,
            verification_time: now.as_ref().ok(),
        },
    )?;
    Ok(key)
}

/// The one judgement of a client's certificate chain (RFC 8446 §4.4.2.4 / RFC
/// 5246 §7.4.6), for both versions: the built-in checks against the
/// client-auth `roots`, then the caller's verifier, at one reading of the
/// clock. Returns the leaf key its `CertificateVerify` is then checked under.
pub(super) fn judge_client(
    common: &crate::tls::opts::EngineCommon,
    roots: &RootCertStore,
    chain: &crate::tls::CertChain,
) -> Result<AnyPublicKey, Error> {
    let now =
        crate::tls::pki::verification_time(common.verification_time.as_ref(), &*common.clock)?;
    let trust = Trust {
        roots,
        crls: &common.crls,
        policy: &common.signature_policy,
    };
    let key = verify_client(&trust, chain.as_slice(), &now)?;
    run_certificate_verifier(
        &common.certificate_verifier,
        &crate::tls::PeerCertificates {
            chain,
            server_name: None,
            verification: crate::tls::CertificateVerification::Chain,
            name_exempt: false,
            peer_is_server: false,
            stapled: Stapled::default(),
            verification_time: Some(&now),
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
) -> Result<AnyPublicKey, Error> {
    Verifier::new(
        trust.roots,
        trust.crls,
        CheckTime::At(time),
        trust.policy,
        ChainPurpose::Client,
    )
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
    let leaf = decode_peer(chain.leaf()).map_err(at_leaf)?.fields;
    let spki = leaf.spki;
    leaf.into_certificate()
        .check_well_formed()
        .map_err(|error| at_leaf(CertificateReason::of_fields(error)))?;
    peer_key(spki, policy)
}

/// The subject key of a bare `SubjectPublicKeyInfo` (an X.509 leaf's, or an
/// RFC 7250 raw key), admitted by `policy`.
pub(crate) fn peer_key(spki: &[u8], policy: &SignaturePolicy) -> Result<AnyPublicKey, Error> {
    policy
        .key_from_spki(spki)
        .map_err(|error| Fault::at(CertificateReason::of_key(error), 0).into())
}

/// What a (D)TLS 1.3 client takes from a `CertificateRequest` (RFC 8446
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
/// [`Error::MissingExtension`]. "There MUST NOT be more than one extension
/// of the same type" (§4.2): a duplicated `signature_algorithms` or
/// `compress_certificate` is [`Error::IllegalParameter`], and so is an
/// extension we know that does not belong here. Others that ask for something
/// we do not do (`status_request`, `compress_certificate`, `oid_filters`, ...)
/// are skipped, whatever their body.
pub(crate) fn parse_certificate_request_13(body: &[u8]) -> Result<CertificateRequest13, Error> {
    use crate::tls::codec::{ExtensionType, ReadCursor, extension as ext};
    let mut c = ReadCursor::new(body);
    if !c.vec_u8()?.is_empty() {
        return Err(Error::IllegalParameter);
    }
    let exts = c.vec_u16()?;
    c.expect_empty()?;
    let mut sig_algs = None;
    for (ty, body) in crate::tls::codec::parse_extensions(exts)? {
        ext::check_request(ty, ext::ServerMessage::CertificateRequest)?;
        if ty == ExtensionType::SIGNATURE_ALGORITHMS {
            sig_algs = Some(ext::parse_signature_algorithms(&body)?);
        } else if ty == ExtensionType::SIGNATURE_ALGORITHMS_CERT {
            ext::parse_signature_algorithms(&body)?;
        }
    }
    Ok(CertificateRequest13 {
        signature_algorithms: sig_algs.ok_or(Error::MissingExtension)?,
    })
}

/// The RFC 7250 trust decision for a peer's raw public key, for both roles
/// and versions: `spki` is the bare `SubjectPublicKeyInfo` DER the peer put in
/// its `Certificate`, `pins` the keys configured for that role. A raw key has
/// no chain, so the pins are all there is to trust it by, and without one it
/// is refused. Nothing said about certificates changes that: turning their
/// verification off, or installing a verifier for them, does not vouch for a
/// key.
///
/// Every pin is compared, in constant time (lengths are public), so the
/// position of a match does not leak.
pub(super) fn check_raw_key(pins: &[Vec<u8>], spki: &[u8]) -> Result<(), Error> {
    use crate::ct::ConstantTimeEq;
    let mut matched = crate::ct::Choice::from(0u8);
    for pin in pins {
        if pin.len() == spki.len() {
            matched |= pin.as_slice().ct_eq(spki);
        }
    }
    if matched.declassify() {
        Ok(())
    } else {
        Err(Fault::at(CertificateReason::KeyNotPinned, 0).into())
    }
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
