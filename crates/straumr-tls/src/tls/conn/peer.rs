//! Peer authentication for every engine: what makes a peer's certificate
//! chain, raw public key or client chain trusted, and the caller's
//! verifier hook. The record layer and handshake drivers call these checks.
//!
//! The engines keep their own mode decisions (verification off, raw public
//! keys, the TLS 1.2 key/suite and curve checks, which CRLs are in effect);
//! this module owns the verification steps those modes share, so the
//! engines and resumption run the same sequence.

use crate::signature_registry::SignaturePolicy;
use crate::tls::Error;
use crate::tls::pki::search::{ChainPurpose, CheckTime, Verifier};
use crate::tls::pki::{CrlStore, LeafIssuer, RootCertStore};
use crate::x509::{AnyPublicKey, Certificate, Time};
use alloc::vec::Vec;

/// What a server chain is checked against.
pub(crate) struct Trust<'a> {
    pub(crate) roots: &'a RootCertStore,
    /// The CRLs in effect: the configured ones, plus any the peer stapled
    /// when the engine accepts those.
    pub(crate) crls: &'a CrlStore,
    pub(crate) policy: &'a SignaturePolicy,
}

/// A server chain that passed path validation and the name check.
pub(crate) struct VerifiedServer {
    serial: crate::x509::SerialNumber,
    pub(crate) key: AnyPublicKey,
    issuer: LeafIssuer,
}

/// Validates a server's chain for [`ChainPurpose::Server`] at `time` and
/// matches its leaf against `name`: the one sequence the TLS 1.3 and 1.2
/// clients and resumption share. A stapled OCSP response is checked
/// separately ([`VerifiedServer::check_staple`]), since TLS 1.2 receives it
/// in a later message.
pub(crate) fn verify_server(
    trust: &Trust<'_>,
    chain: &crate::tls::CertChain,
    name: &crate::tls::ReferenceName,
    time: &Time,
) -> Result<VerifiedServer, Error> {
    let path = Verifier::new(
        trust.roots,
        trust.crls,
        CheckTime::At(time),
        trust.policy,
        ChainPurpose::Server,
    )
    .verify(chain.as_slice())?;
    path.verify_hostname(name)?;
    Ok(VerifiedServer {
        serial: path.serial().clone(),
        key: path.leaf_key,
        issuer: path.leaf_issuer,
    })
}

impl VerifiedServer {
    /// Checks a stapled OCSP response against the leaf's issuer within the
    /// validated path (the matched anchor when the leaf anchors directly),
    /// never the peer's `chain[1]`, which is unvalidated when the path
    /// closed at the leaf. `time` is the instant the staple is judged at,
    /// which TLS 1.2 reads when the staple arrives. Rejects `revoked` and
    /// `unknown` outright.
    pub(crate) fn check_staple(
        &self,
        trust: &Trust<'_>,
        staple: &[u8],
        time: &Time,
    ) -> Result<(), Error> {
        crate::tls::pki::check_stapled_ocsp_for_issuer(
            trust.roots,
            trust.crls,
            &self.issuer,
            &self.serial,
            staple,
            trust.policy,
            time,
        )
    }
}

/// Validates the certificate chain a client presented to a server that
/// requested one (RFC 8446 §4.4.2.4 / RFC 5246 §7.4.6) for
/// [`ChainPurpose::Client`] (a leaf carrying `extKeyUsage` must list
/// `id-kp-clientAuth`), and returns the leaf key its `CertificateVerify` is
/// then checked under. Shared by the TLS 1.2 and TLS 1.3 servers.
pub(crate) fn verify_client(
    roots: &RootCertStore,
    crls: &CrlStore,
    chain: &crate::tls::CertChain,
    time: &Time,
    policy: &SignaturePolicy,
) -> Result<AnyPublicKey, Error> {
    Verifier::new(
        roots,
        crls,
        CheckTime::At(time),
        policy,
        ChainPurpose::Client,
    )
    .verify(chain.as_slice())
    .map(|path| path.leaf_key)
}

/// The peer's leaf, parsed and held to the well-formedness every mode
/// requires, verified or not.
pub(crate) fn parse_leaf(chain: &crate::tls::CertChain) -> Result<Certificate, Error> {
    let leaf = Certificate::parse_der(chain.leaf()).map_err(|_| Error::BadCertificate)?;
    leaf.check_well_formed()
        .map_err(|_| Error::BadCertificate)?;
    Ok(leaf)
}

/// The subject key of a bare `SubjectPublicKeyInfo` (an X.509 leaf's, or an
/// RFC 7250 raw key), admitted by `policy`.
pub(crate) fn peer_key(spki: &[u8], policy: &SignaturePolicy) -> Result<AnyPublicKey, Error> {
    policy
        .key_from_spki(spki)
        .map_err(|_| Error::BadCertificate)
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
/// `compress_certificate` is [`Error::IllegalParameter`]. Other extensions
/// (`certificate_authorities`, `oid_filters`, ...) are advisory and skipped.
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

/// RFC 7250 trust decision for a peer's raw public key, shared by every
/// engine that negotiates `RawPublicKey`: `spki` is the bare
/// `SubjectPublicKeyInfo` DER the peer put in its `Certificate`, `allowlist`
/// the operator-configured pins. A raw key has no chain to validate, so the
/// allowlist is the entire trust root:
///
/// * a non-empty allowlist must contain `spki` - checked in constant time
///   over every entry so the match position does not leak (lengths are
///   public), and enforced whether or not X.509 verification is on, since a
///   configured pin is the out-of-band authentication that
///   `verify_certificates(false)` defers to;
/// * an empty allowlist with verification on has nothing to establish trust
///   against, so the key is refused;
/// * an empty allowlist with verification off accepts the key unverified,
///   exactly as an X.509 leaf is accepted in that mode.
///
/// Errors with [`Error::BadCertificate`].
pub(super) enum RawKeyTrust<'a> {
    Pinned(&'a [Vec<u8>]),
    RefuseAll,
    AcceptUnverified,
}
impl<'a> RawKeyTrust<'a> {
    pub(super) fn pins(keys: &'a [Vec<u8>]) -> Self {
        if keys.is_empty() {
            Self::RefuseAll
        } else {
            Self::Pinned(keys)
        }
    }

    pub(super) fn client(status: crate::tls::config::ChainStatus, keys: &'a [Vec<u8>]) -> Self {
        if keys.is_empty() && status == crate::tls::config::ChainStatus::Unchecked {
            Self::AcceptUnverified
        } else {
            Self::pins(keys)
        }
    }

    pub(super) fn check(self, spki: &[u8]) -> Result<(), Error> {
        use crate::ct::ConstantTimeEq;
        let allowlist = match self {
            Self::Pinned(keys) => keys,
            Self::RefuseAll => return Err(Error::BadCertificate),
            Self::AcceptUnverified => return Ok(()),
        };
        let mut matched = crate::ct::Choice::from(0u8);
        for accepted in allowlist {
            if accepted.len() == spki.len() {
                matched |= accepted.as_slice().ct_eq(spki);
            }
        }
        if matched.declassify() {
            Ok(())
        } else {
            Err(Error::BadCertificate)
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum PeerRole {
    Client,
    Server,
}

/// Runs the caller's [`CertificateVerifier`](crate::tls::CertificateVerifier)
/// (when one is installed) on the peer's X.509 `chain`; a rejection becomes
/// [`Error::CertificateRejected`], which the engines answer with the alert
/// the verifier chose unless it is a closure code (see `Error::alert`).
/// `verified` says whether the built-in chain
/// verification ran (and passed) before this call. `verification_time` is
/// the time the engine resolved with `pki::verification_time`.
pub(crate) fn run_certificate_verifier(
    verifier: &Option<alloc::sync::Arc<dyn crate::tls::CertificateVerifier>>,
    chain: &crate::tls::CertChain,
    server_name: Option<&crate::tls::ReferenceName>,
    status: crate::tls::config::ChainStatus,
    role: PeerRole,
    ocsp_response: Option<&[u8]>,
    verification_time: Option<&crate::x509::Time>,
) -> Result<(), Error> {
    let Some(verifier) = verifier else {
        return Ok(());
    };
    verifier.check(&crate::tls::PeerCertificates {
        chain,
        server_name,
        verified: status == crate::tls::config::ChainStatus::Verified,
        peer_is_server: matches!(role, PeerRole::Server),
        ocsp_response,
        verification_time,
    })
}
