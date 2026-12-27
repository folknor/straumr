//! Certificate-chain verification against a [`RootCertStore`].
//!
//! Search the supplied issuer pool with a shared work budget. Only the
//! first certificate is positional. Every selected path is checked up to
//! a local anchor, whose own validity window is outside the path.
//!
//! Per RFC 5280:
//!   * every non-leaf certificate must carry `basicConstraints.cA = true`
//!     (or it cannot issue subordinates),
//!   * `pathLenConstraint`, when present on a non-leaf, bounds the number
//!     of intermediates that may follow it,
//!   * the inner `signature` AlgorithmIdentifier inside `TBSCertificate`
//!     MUST equal the outer `signatureAlgorithm` (RFC 5280 §4.1.1.2 /
//!     §4.1.2.3),
//!   * any `critical` extension we don't understand MUST cause rejection
//!     (RFC 5280 §4.2),
//!   * every non-leaf MUST have `keyUsage.keyCertSign` when it carries a
//!     `keyUsage` extension (RFC 5280 §4.2.1.3),
//!   * if the leaf carries a `keyUsage` extension it must include
//!     `digitalSignature` (TLS 1.3 servers authenticate with a signature),
//!   * if the leaf carries an `extKeyUsage` extension it must include
//!     `id-kp-serverAuth`.
//!
//! Hostname verification separately matches the end-entity certificate against
//! the expected DNS or IP subject alternative name.

use super::error::{CertificateReason, Fault, SignatureFault};
use super::store::RootCertStore;
use super::{
    CrlStore, IssuerPolicy, Judgement,
    search::{ChainPurpose, CheckTime, Verifier},
};
use crate::signature_registry::{SignaturePolicy, Use};
use crate::tls::config::NameCheck;
use crate::tls::conn::peer::{Trust, verify_client};
use crate::tls::{CertificateError, Error, ReferenceName};
use crate::x509::cert::{CertFields, ParsedCert};
use crate::x509::{CaStatus, Certificate, KeyUsageBit, Time, cert::CaRole};
use alloc::vec::Vec;
use straumr_crypto::keys::AnyPublicKey;

/// The result of a successful chain verification.
#[derive(Debug)]
pub(crate) struct VerifiedChain<'a> {
    pub(super) leaf: CertFields<'a>,
    /// The end-entity (leaf) public key - the key whose possession the peer
    /// proves in its `CertificateVerify`.
    pub(crate) leaf_key: AnyPublicKey,
}

impl VerifiedChain<'_> {
    /// Authenticate the service against the SANs of the selected leaf.
    pub(crate) fn verify_hostname(&self, name: &ReferenceName) -> Result<(), Error> {
        self.leaf.san.verify_hostname(name).map_err(Error::from)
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
        .or_else(|| clock.unix().map(|now| Time::from_unix(now.as_secs())))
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
    policy
        .check_chain_signature(issuer_key, &cert.algorithm)
        .map_err(SignatureFault::Refused)?;
    cert.verify_signature_with(issuer_key)
        .map_err(SignatureFault::Invalid)
}

/// Whether `cert` names itself as its issuer and its own key signed it.
pub(crate) fn is_self_signed(cert: &Certificate, policy: &SignaturePolicy) -> bool {
    cert.is_self_issued() == Ok(true)
        && cert
            .spki_der()
            .and_then(|spki| policy.key_from_spki(Use::Chain, spki))
            .is_ok_and(|key| cert.verify_signature_with_policy(&key, policy).is_ok())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LeafKind {
    EndEntity,
    /// A CA may authenticate only as the exact locally configured certificate.
    ExactAnchor,
}

pub(super) fn check_leaf_profile(
    cert: &CertFields<'_>,
    purpose: ChainPurpose,
) -> Result<LeafKind, CertificateReason> {
    let ca = cert.constraints.status;
    let usage = cert.usage;
    if cert.constraints.names.is_some()
        || !cert.policies.mappings.is_empty()
        || cert.policies.limits.any.is_some()
    {
        return Err(CertificateReason::CaExtensionOnLeaf);
    }
    let role = CaRole::Leaf;
    if !ca.permits(usage, role) {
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

/// What TLS checks of a leaf before it asks a platform verifier. `check`
/// decides about the name alone, and `supplied` says that the caller gave the
/// verifier this very certificate as a root.
pub(crate) fn platform_leaf(
    der: &[u8],
    name: &ReferenceName,
    check: NameCheck,
    supplied: bool,
) -> Result<(), CertificateError> {
    let at_leaf = |reason| CertificateError::from(Fault::at(reason, 0));
    let cert = decode_peer(der).map_err(at_leaf)?.fields;
    CaRole::Leaf
        .check_critical_extensions(&cert)
        .map_err(|oid| at_leaf(CertificateReason::UnsupportedCritical(oid)))?;
    // What the platform trusts by itself is no proof of an exact local anchor.
    let kind = check_leaf_profile(&cert, ChainPurpose::Server).map_err(at_leaf)?;
    if kind == LeafKind::ExactAnchor && !supplied {
        return Err(at_leaf(CertificateReason::ExactAnchorRequired));
    }
    match check {
        NameCheck::Required => Ok(cert.san.verify_hostname(name)?),
        NameCheck::Exempt => Ok(()),
    }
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
    server: &crate::system::Server<'_>,
    path: &[Vec<u8>],
    anchor: &super::TrustAnchor,
    issuers: &IssuerPolicy,
    policy: &SignaturePolicy,
) -> Result<(), CertificateError> {
    // The anchor comes with the path. A configuration with this trust has no lists.
    let trust = Trust {
        roots: &RootCertStore::new(),
        crls: &CrlStore::new(),
        policy,
        issuers,
    };
    Verifier::of(
        &trust,
        CheckTime::At(server.time().instant()),
        ChainPurpose::Server,
        server.judgement(),
    )
    .with_staples(server.staples())
    .verify_chosen(server.chain().as_slice(), path, anchor)
    .map_err(CertificateError::from)
}

/// Decodes a certificate the peer sent, and says whether its fields or its key
/// are at fault: only the fields have to do with a signature algorithm.
pub(crate) fn decode_peer(der: &[u8]) -> Result<ParsedCert<'_>, CertificateReason> {
    let fields = Certificate::decode_fields(der).map_err(CertificateReason::of_fields)?;
    let key = fields.subject_key().map_err(CertificateReason::of_key)?;
    if let Some(bit) = fields.usage.forbidden_for(&key) {
        return Err(CertificateReason::ForbiddenKeyUsage(bit));
    }
    Ok(ParsedCert { key, fields })
}

/// What makes a certificate chain trusted: roots, CRLs, the signature
/// algorithms and key sizes allowed, and which keys may issue certificates.
///
/// It holds no clock and no pinned time. Every check says at which moment the
/// chain is to be valid, and one that is part of a handshake uses the
/// handshake's: a [`CertificateVerifier`](crate::tls::CertificateVerifier)
/// calls
/// [`PeerCertificates::verify_server_with`](crate::tls::PeerCertificates::verify_server_with)
/// or
/// [`PeerCertificates::verify_client_with`](crate::tls::PeerCertificates::verify_client_with),
/// which also check what the peer stapled. The checks here are for chains that
/// come from elsewhere. They run no callbacks and no network I/O.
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
///         Ok(peer.verify_server_with(&self.0)?)
///     }
/// }
/// ```
#[derive(Clone)]
pub struct CertificatePolicy {
    roots: RootCertStore,
    crls: CrlStore,
    signature_policy: SignaturePolicy,
    issuer_policy: IssuerPolicy,
}

impl CertificatePolicy {
    /// Trusts `roots`, with no CRLs, [`SignaturePolicy::modern`] and the default
    /// [`IssuerPolicy`].
    pub fn new(roots: RootCertStore) -> Self {
        Self {
            roots,
            crls: CrlStore::new(),
            signature_policy: SignaturePolicy::modern(),
            issuer_policy: IssuerPolicy::default(),
        }
    }

    /// Replaces the CRLs consulted.
    pub fn with_crls(mut self, crls: CrlStore) -> Self {
        self.crls = crls;
        self
    }

    /// Replaces the signature-algorithm policy.
    pub fn with_signature_policy(mut self, policy: SignaturePolicy) -> Self {
        self.signature_policy = policy;
        self
    }

    /// Replaces the rule for the keys of issuers.
    pub fn with_issuer_policy(mut self, policy: IssuerPolicy) -> Self {
        self.issuer_policy = policy;
        self
    }

    pub(crate) fn trust(&self) -> Trust<'_> {
        Trust {
            roots: &self.roots,
            crls: &self.crls,
            policy: &self.signature_policy,
            issuers: &self.issuer_policy,
        }
    }

    /// `then` is what is left to check of a path that holds.
    fn judge_server(
        &self,
        chain: &[Vec<u8>],
        time: &Time,
        then: impl FnOnce(&VerifiedChain<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let judgement = Judgement::begin();
        let (time, purpose) = (CheckTime::At(time), ChainPurpose::Server);
        let path = Verifier::of(&self.trust(), time, purpose, judgement).verify(chain);
        judgement.mark(path.and_then(|path| then(&path)))
    }

    /// Checks a leaf-first server chain and that its leaf is for `name`, at
    /// `time`.
    pub fn verify_server_chain(
        &self,
        chain: &[Vec<u8>],
        name: &ReferenceName,
        time: &Time,
    ) -> Result<(), Error> {
        self.judge_server(chain, time, |path| path.verify_hostname(name))
    }

    /// Checks a leaf-first server chain at `time` without a service identity.
    /// This alone does not authenticate any host: see
    /// [`verify_server_chain`](Self::verify_server_chain).
    pub fn verify_server_path(&self, chain: &[Vec<u8>], time: &Time) -> Result<(), Error> {
        self.judge_server(chain, time, |_| Ok(()))
    }

    /// Checks a leaf-first chain for the TLS client purpose at `time`. The
    /// application still has to authorize the certified identity.
    pub fn verify_client_chain(&self, chain: &[Vec<u8>], time: &Time) -> Result<(), Error> {
        let judgement = Judgement::begin();
        judgement.mark(verify_client(&self.trust(), chain, time, judgement).map(|_| ()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{rsa_test_key_a, rsa_test_key_b};
    use crate::tls::pki::test_support::*;
    use crate::tls::pki::verify_hostname;
    use crate::tls::refusal::expect::*;
    use crate::x509::{Certificate, DistinguishedName, Time};
    use crate::x509::{Validity, oid};
    use straumr_crypto::algorithm_oid;
    use straumr_crypto::der::Oid;
    use straumr_test_support::from_hex_vec;
    #[test]
    fn rfc8448_self_signed_anchor() {
        // The RFC 8448 server certificate is self-signed ("rsa" -> "rsa"); its
        // key is RSA-1024, so a default-policy verify would refuse it on the
        // min_rsa_bits check. Lower the floor for this single legacy fixture.
        let flight = from_hex_vec(include_str!(
            "../../../testdata/rfc8448_server_flight_payload.hex"
        ));
        let cert_der = flight[51..483].to_vec();

        let mut store = RootCertStore::new();
        store.add_der(cert_der.clone()).unwrap();

        let relaxed = SignaturePolicy::modern().with_min_rsa_bits(1024);
        let leaf_key = Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::Skip,
            &relaxed,
            ChainPurpose::Server,
        )
        .verify(&[cert_der])
        .map(|path| path.leaf_key)
        .unwrap();
        assert!(matches!(leaf_key, AnyPublicKey::Rsa(_)));
    }

    /// A policy can have a use for both the algorithm of a signature and a key of
    /// another kind. That the key did not make the signature is then found by verifying,
    /// and whoever asked the policy first tells the two refusals apart.
    #[test]
    fn a_key_of_another_kind_is_refused_by_the_verification() {
        use crate::signature_registry::SignatureRefusal;
        use crate::x509::ocsp::OcspCheckError;
        use crate::x509::{CertSigner, CrlBuilder, OcspResponseBuilder};
        let rsa = rsa_test_key_a();
        let signer = CertSigner::Rsa(&rsa);
        let name = DistinguishedName::common_name("namesake");
        let cert = Certificate::self_signed(&rsa, &name, &validity(), 1, true).unwrap();
        let other = AnyPublicKey::Ecdsa(crate::test_util::p384_key(b"namesake").public_key());
        let x25519 = straumr_crypto::ec::X25519PublicKey::from_bytes([9; 32]);
        let modern = SignaturePolicy::modern();

        let fields = Certificate::decode_checked(cert.to_der()).unwrap().fields;
        let judged = |key: &AnyPublicKey, policy| verify_cert_against_issuer(&fields, key, policy);
        assert_eq!(judged(&signer.public_key(), &modern), Ok(()));
        // The policy has let the pair pass, so the cause is about the two and not about it.
        let mismatch = crate::x509::Error::UnsupportedAlgorithm;
        assert_eq!(
            judged(&other, &modern),
            Err(SignatureFault::Invalid(mismatch))
        );
        for (key, policy, refusal) in [
            (
                &AnyPublicKey::X25519(x25519),
                &modern,
                SignatureRefusal::DisallowedKey,
            ),
            (
                &other,
                &SignaturePolicy::private(),
                SignatureRefusal::DisallowedAlgorithm,
            ),
        ] {
            assert_eq!(judged(key, policy), Err(SignatureFault::Refused(refusal)));
        }

        let unsupported = Err(crate::x509::Error::UnsupportedAlgorithm);
        assert_eq!(cert.verify_signature_with(&other), unsupported);
        assert_eq!(
            cert.verify_signature_with_policy(&other, &modern),
            unsupported
        );
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let crl = CrlBuilder::new(&name, now, Time::utc(2099, 1, 1, 0, 0, 0))
            .unwrap()
            .sign(&signer)
            .unwrap();
        assert_eq!(crl.verify_signature_with(&other), unsupported);
        let response = OcspResponseBuilder::good(&cert, &cert, now, None)
            .unwrap()
            .sign(&signer)
            .unwrap();
        assert_eq!(response.verify_signature_with(&other), unsupported);
        assert_eq!(
            response.verify_signature_with_policy(&other, &modern),
            Err(OcspCheckError::InvalidSignature(mismatch))
        );
        assert_eq!(
            response.verify_signature_with_policy(&other, &SignaturePolicy::private()),
            Err(OcspCheckError::SignaturePolicy)
        );
    }

    /// A root that is installed may have the serial number zero, and a peer's certificate may
    /// not, which is found before anybody asks what the policy thinks of its key.
    #[test]
    fn a_serial_of_zero_is_for_anchors_only() {
        use crate::x509::cert::{build_tbs_raw, legacy_extensions};
        use straumr_crypto::der::{algorithm_identifier, encode_bit_string, encode_sequence};
        use straumr_crypto::hash::Sha256;
        let key = rsa_test_key_a();
        let name = DistinguishedName::common_name("zero root");
        let algorithm = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let leaf = Certificate::issue(
            &key,
            &name,
            &DistinguishedName::common_name("leaf.example"),
            rsa_test_key_b().public_key(),
            &validity(),
            2,
            false,
        )
        .unwrap();
        for (serial, own, small_key) in [
            (
                0u64,
                Some(Fault::at(Reason::InvalidSerial, 0)),
                Reason::InvalidSerial,
            ),
            (1, None, Reason::DisallowedKey),
        ] {
            let tbs = build_tbs_raw(
                serial,
                &name.to_der(),
                &name.to_der(),
                &validity(),
                &AnyPublicKey::Rsa(key.public_key().clone()).to_spki_der(),
                &algorithm,
                &legacy_extensions(true, &[]),
            )
            .unwrap();
            let signature = encode_bit_string(&key.sign_pkcs1v15::<Sha256>(&tbs).unwrap());
            let root = encode_sequence(&[tbs, algorithm.clone(), signature].concat());
            let parsed = Certificate::decode_checked(&root).unwrap();
            assert_eq!(parsed.fields.serial, serial.into());

            let mut store = RootCertStore::new();
            store.add_der(root.clone()).unwrap();
            assert_eq!(store.len(), 1);
            let verify = |policy: &SignaturePolicy, der: &[u8]| {
                let (crls, time) = (CrlStore::new(), CheckTime::Skip);
                Verifier::new(&store, &crls, time, policy, ChainPurpose::Server)
                    .verify(&[der.to_vec()])
                    .err()
                    .map(why_err)
            };
            assert_eq!(verify(&policy(), leaf.to_der()), None);
            assert_eq!(verify(&policy(), &root), own);
            let refused = Some(Fault::at(small_key, 0));
            assert_eq!(verify(&policy().with_min_rsa_bits(4096), &root), refused);
        }
    }

    #[test]
    fn two_cert_chain_to_root() {
        let ca_key = rsa_test_key_a();
        let leaf_key = rsa_test_key_b();
        let ca_name = DistinguishedName::common_name("straumr Root");
        let leaf_name = DistinguishedName::common_name("leaf.example");

        let root = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();
        let leaf = Certificate::issue(
            &ca_key,
            &ca_name,
            &leaf_name,
            leaf_key.public_key(),
            &validity(),
            2,
            false,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();

        // Within the validity window (exercises the expiry check positively).
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let policy = policy();
        // Chain with the leaf alone (root supplied by the store).
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy,
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec()])
        .unwrap();
        // Chain that also carries the root certificate.
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy,
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), root.to_der().to_vec()])
        .unwrap();
    }

    #[test]
    fn platform_and_builtin_leaf_profiles_agree() {
        use crate::x509::{CertSigner, GeneralName, extension::*};

        let key = rsa_test_key_a();

        let signer = CertSigner::Rsa(&key);
        let issuer = DistinguishedName::common_name("profile issuer");
        let subject = DistinguishedName::common_name("leaf.example");
        let root = Certificate::self_signed(&key, &issuer, &validity(), 1, true).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_der(root.to_der().to_vec()).unwrap();

        for (extension, accepted) in [
            (basic_constraints(false, None).unwrap(), true),
            (basic_constraints(true, None).unwrap(), false),
            (
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_CERT_SIGN).unwrap(),
                false,
            ),
            (
                name_constraints(&[GeneralName::Dns(".example".into())], &[]).unwrap(),
                false,
            ),
            (
                policy_mappings(&[(
                    &PolicyOid::from_static(straumr_crypto::oid!(1, 2, 3)),
                    &PolicyOid::from_static(straumr_crypto::oid!(1, 2, 4)),
                )])
                .unwrap(),
                false,
            ),
            (inhibit_any_policy(1), false),
        ] {
            let leaf = Certificate::issue_with_extensions(
                &signer,
                &issuer,
                &subject,
                &AnyPublicKey::Rsa(key.public_key().clone()),
                &validity(),
                2,
                &[
                    subject_alt_name(&[GeneralName::Dns("leaf.example".into())]).unwrap(),
                    extension,
                ],
            )
            .unwrap();
            let der = leaf.to_der();
            assert_eq!(
                platform_leaf(
                    der,
                    &ReferenceName::parse("leaf.example").unwrap(),
                    NameCheck::Required,
                    false
                )
                .is_ok(),
                accepted
            );
            // An exemption is about the name and nothing else.
            let other = ReferenceName::parse("other.example").unwrap();
            assert!(platform_leaf(der, &other, NameCheck::Required, false).is_err());
            assert_eq!(
                platform_leaf(der, &other, NameCheck::Exempt, false).is_ok(),
                accepted
            );
            assert_eq!(
                Verifier::new(
                    &roots,
                    &CrlStore::new(),
                    CheckTime::Skip,
                    &policy(),
                    ChainPurpose::Server
                )
                .verify(&[der.to_vec()])
                .is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn external_leaf_pin_and_ca_leaf_require_the_exact_fingerprint() {
        use crate::x509::{CertSigner, GeneralName, extension::*};

        let key = rsa_test_key_a();
        let signer = CertSigner::Rsa(&key);
        let name = DistinguishedName::common_name("leaf.example");
        let external = DistinguishedName::common_name("issuer");
        for (issuer, ca) in [(&external, false), (&name, true)] {
            let issue = |serial| {
                Certificate::issue_with_extensions(
                    &signer,
                    issuer,
                    &name,
                    &signer.public_key(),
                    &validity(),
                    serial,
                    &[
                        basic_constraints(ca, None).unwrap(),
                        subject_alt_name(&[GeneralName::Dns("leaf.example".into())]).unwrap(),
                    ],
                )
                .unwrap()
                .to_der()
                .to_vec()
            };
            let pinned = issue(1);
            let mut roots = RootCertStore::new();
            roots.add_der(pinned.clone()).unwrap();
            for supplied in [false, true] {
                let ask = |name| {
                    let name = ReferenceName::parse(name).unwrap();
                    platform_leaf(&pinned, &name, NameCheck::Required, supplied).is_ok()
                };
                assert_eq!(ask("leaf.example"), !ca || supplied);
                assert!(!ask("other.example"));
            }
            Verifier::new(
                &roots,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy(),
                ChainPurpose::Server,
            )
            .verify(&[pinned])
            .unwrap();
            // Same subject, signing key, SAN and usages. Only the serial changed.
            assert!(
                Verifier::new(
                    &roots,
                    &CrlStore::new(),
                    CheckTime::Skip,
                    &policy(),
                    ChainPurpose::Server
                )
                .verify(&[issue(2)])
                .is_err()
            );
        }
    }

    #[test]
    fn rejects_untrusted_and_empty() {
        let ca_key = rsa_test_key_a();
        let ca_name = DistinguishedName::common_name("Untrusted Root");
        let root = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();

        // Empty store -> no anchor.
        let empty = RootCertStore::new();
        let policy = policy();
        assert_eq!(
            why(Verifier::new(
                &empty,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy,
                ChainPurpose::Server
            )
            .verify(&[root.to_der().to_vec()])),
            Fault::at(Reason::SelfSigned, 0)
        );

        // Empty chain.
        assert_eq!(
            why(Verifier::new(
                &empty,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy,
                ChainPurpose::Server
            )
            .verify(&[])),
            Fault::from(Reason::Missing)
        );
    }

    #[test]
    fn rejects_broken_signature() {
        let ca_key = rsa_test_key_a();
        let leaf_key = rsa_test_key_b();
        let ca_name = DistinguishedName::common_name("straumr Root");
        let leaf_name = DistinguishedName::common_name("leaf.example");

        let root = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();
        // Leaf "signed" by the leaf's own key, not the CA -> chain to root fails.
        let bogus = Certificate::issue(
            &leaf_key,
            &ca_name,
            &leaf_name,
            leaf_key.public_key(),
            &validity(),
            3,
            false,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[bogus.to_der().to_vec()])),
            Fault::at(
                Reason::InvalidSignature(Some(crate::x509::Error::Rsa(
                    straumr_crypto::rsa::Error::Verification
                ))),
                0
            )
        );
    }

    /// An "intermediate" that lacks `basicConstraints.cA = true` cannot sign
    /// the leaf - chain validation rejects.
    #[test]
    fn rejects_non_ca_as_intermediate() {
        let ca_key = rsa_test_key_a();
        let leaf_key = rsa_test_key_b();
        let ca_name = DistinguishedName::common_name("straumr Root");
        let leaf_name = DistinguishedName::common_name("leaf.example");

        let root = Certificate::self_signed(&ca_key, &ca_name, &validity(), 1, true).unwrap();
        // The "intermediate" is signed by the root but is itself marked as
        // a non-CA (is_ca = false). It still issues a leaf - a forged path.
        let bad_int = Certificate::issue(
            &ca_key,
            &ca_name,
            &DistinguishedName::common_name("fake-intermediate"),
            leaf_key.public_key(),
            &validity(),
            2,
            false,
        )
        .unwrap();
        let leaf = Certificate::issue(
            &leaf_key,
            &DistinguishedName::common_name("fake-intermediate"),
            &leaf_name,
            leaf_key.public_key(),
            &validity(),
            3,
            false,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let chain = alloc::vec![leaf.to_der().to_vec(), bad_int.to_der().to_vec()];
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::at(Reason::RejectedIssuerCandidate(Reason::NotCa.into()), 1)
        );
    }

    /// A trust anchor reached BELOW the top of the presented chain must
    /// terminate verification; certificates the peer supplied above it are
    /// discarded. This is the real-world `example.com` shape: the chain ends
    /// with a cross-signed root whose own issuer is some CA we don't carry,
    /// while an earlier "transit"/intermediate cert is issued by a root we DO
    /// trust. Regression for only ever anchoring `certs.last()`.
    #[test]
    fn anchors_at_first_trusted_ca_ignoring_cross_signed_tail() {
        let root_key = rsa_test_key_a(); // the root we trust
        let other_key = rsa_test_key_b(); // an unrelated CA we do NOT trust
        let root_name = DistinguishedName::common_name("SSL.com TLS ECC Root CA 2022");
        let transit_name = DistinguishedName::common_name("SSL.com TLS Transit ECC CA R2");
        let leaf_name = DistinguishedName::common_name("example.com");
        let other_ca_name = DistinguishedName::common_name("AAA Certificate Services");

        // The transit CA is issued by the trusted root.
        let transit = Certificate::issue(
            &root_key,
            &root_name,
            &transit_name,
            other_key.public_key(),
            &validity(),
            2,
            true,
        )
        .unwrap();
        // The leaf is issued by the transit CA (signed with other_key, whose
        // public half is the transit CA's subject key).
        let leaf = Certificate::issue(
            &other_key,
            &transit_name,
            &leaf_name,
            other_key.public_key(),
            &validity(),
            3,
            false,
        )
        .unwrap();
        // A cross-signed copy of the root: subject = root_name, but ISSUED BY a
        // different CA ("AAA Certificate Services") that is not in our store.
        // Its own signature therefore cannot anchor.
        let cross_root = Certificate::issue(
            &other_key,
            &other_ca_name,
            &root_name,
            root_key.public_key(),
            &validity(),
            4,
            true,
        )
        .unwrap();

        // Trust only the SSL.com root.
        let real_root =
            Certificate::self_signed(&root_key, &root_name, &validity(), 1, true).unwrap();
        let mut store = RootCertStore::new();
        store.add_der(real_root.to_der().to_vec()).unwrap();

        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        // Full presented chain, ending in the un-anchorable cross-signed root.
        let chain = alloc::vec![
            leaf.to_der().to_vec(),
            transit.to_der().to_vec(),
            cross_root.to_der().to_vec(),
        ];
        // Anchors at `transit` (issued by the trusted root); cross_root is
        // discarded. Before the fix this was refused because only
        // cross_root's issuer ("AAA Certificate Services") was tried.
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&chain)
        .unwrap();
    }

    /// A peer that appends an EXPIRED copy of the root above the trust anchor
    /// (cf. the 2021 "DST Root CA X3" cross-sign of ISRG Root X1) must still
    /// validate: certificates above the anchor are not part of the path and are
    /// never validity-checked. Regression for validity being enforced over the
    /// whole supplied chain instead of the validated path.
    #[test]
    fn ignores_expired_root_supplied_above_anchor() {
        let root_key = rsa_test_key_a();
        let int_key = rsa_test_key_b();
        let root_name = DistinguishedName::common_name("Root");
        let int_name = DistinguishedName::common_name("Intermediate");
        let leaf_name = DistinguishedName::common_name("leaf.example");

        let intermediate = Certificate::issue(
            &root_key,
            &root_name,
            &int_name,
            int_key.public_key(),
            &validity(),
            2,
            true,
        )
        .unwrap();
        let leaf = Certificate::issue(
            &int_key,
            &int_name,
            &leaf_name,
            int_key.public_key(),
            &validity(),
            3,
            false,
        )
        .unwrap();
        // An expired self-signed root with the same name + key as the anchor.
        let expired_root = Certificate::self_signed(
            &root_key,
            &root_name,
            &Validity::new(
                Time::utc(2020, 1, 1, 0, 0, 0),
                Time::utc(2021, 1, 1, 0, 0, 0),
            ),
            1,
            true,
        )
        .unwrap();

        // Trust the (valid) root; the chain carries the expired copy above the
        // anchor link.
        let valid_root =
            Certificate::self_signed(&root_key, &root_name, &validity(), 1, true).unwrap();
        let mut store = RootCertStore::new();
        store.add_der(valid_root.to_der().to_vec()).unwrap();

        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let chain = alloc::vec![
            leaf.to_der().to_vec(),
            intermediate.to_der().to_vec(),
            expired_root.to_der().to_vec(),
        ];
        // Without the anchor the unusable copy is what there is to report.
        for (store, expected) in [
            (store, Ok(())),
            (
                RootCertStore::new(),
                Err(Fault::at(Reason::RejectedIssuerCandidate(Reason::Expired.into()), 2).into()),
            ),
        ] {
            let verdict = Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server,
            )
            .verify(&chain)
            .map(|_| ());
            assert_eq!(verdict, expected);
        }
    }

    /// A trust anchor that appears only as an *intermediate* in the store (we
    /// trust the intermediate directly, not the root) terminates the path at
    /// that intermediate.
    #[test]
    fn anchors_at_trusted_intermediate() {
        let root_key = rsa_test_key_a();
        let int_key = rsa_test_key_b();
        let root_name = DistinguishedName::common_name("Root");
        let int_name = DistinguishedName::common_name("Intermediate");
        let leaf_name = DistinguishedName::common_name("leaf.example");

        let intermediate = Certificate::issue(
            &root_key,
            &root_name,
            &int_name,
            int_key.public_key(),
            &validity(),
            2,
            true,
        )
        .unwrap();
        let leaf = Certificate::issue(
            &int_key,
            &int_name,
            &leaf_name,
            int_key.public_key(),
            &validity(),
            3,
            false,
        )
        .unwrap();

        // Trust ONLY the intermediate.
        let mut store = RootCertStore::new();
        store.add_der(intermediate.to_der().to_vec()).unwrap();

        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        // chain = [leaf, intermediate]: anchors at the intermediate.
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), intermediate.to_der().to_vec()])
        .unwrap();
        // chain = [leaf] alone: leaf's issuer (the trusted intermediate) anchors.
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec()])
        .unwrap();
    }

    #[test]
    fn rejects_expired_certificate() {
        let ca_key = rsa_test_key_a();
        let name = DistinguishedName::common_name("expired.example");
        let past = Validity::new(
            Time::utc(2020, 1, 1, 0, 0, 0),
            Time::utc(2021, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed(&ca_key, &name, &past, 1, true).unwrap();

        let mut store = RootCertStore::new();
        store.add_der(cert.to_der().to_vec()).unwrap();

        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let policy = policy();
        // Expired at `now`.
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy,
                ChainPurpose::Server
            )
            .verify(&[cert.to_der().to_vec()])),
            Fault::at(Reason::Expired, 0)
        );
        // Accepted when no clock is supplied (expiry skipped).
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::Skip,
            &policy,
            ChainPurpose::Server,
        )
        .verify(&[cert.to_der().to_vec()])
        .unwrap();
    }

    #[test]
    fn excluded_curves_are_no_keys_for_any_use() {
        use crate::x509::oid;
        use straumr_crypto::der::{encode_bit_string, encode_oid, encode_sequence};
        for curve in [
            oid::SECP256K1,
            oid::SM2_P256V1,
            oid::SECP224R1,
            oid::BRAINPOOL_P224R1,
            oid::BRAINPOOL_P256R1,
            oid::BRAINPOOL_P320R1,
            oid::BRAINPOOL_P384R1,
            oid::BRAINPOOL_P512R1,
        ] {
            let alg = encode_sequence(
                &[encode_oid(algorithm_oid::EC_PUBLIC_KEY), encode_oid(curve)].concat(),
            );
            let spki = encode_sequence(&[alg, encode_bit_string(&[4; 65])].concat());
            // Reject the algorithm identifier before attempting point decoding.
            for usage in [Use::Handshake, Use::Chain] {
                assert!(matches!(
                    policy().key_from_spki(usage, &spki),
                    Err(crate::x509::Error::UnsupportedAlgorithm)
                ));
            }
        }
    }

    /// A SHA-1-RSA legacy chain verifies only when the policy explicitly
    /// opts in via `permit("rsa-pkcs1-sha1")`. The default `modern()`
    /// policy refuses (SHA-1 is in the registry, not on the whitelist).
    #[test]
    fn legacy_sha1_chain_only_under_opt_in() {
        use crate::test_util::rsa_test_key_a;
        use crate::x509::Certificate;
        use crate::x509::cert::build_tbs_raw;
        use straumr_crypto::der::algorithm_identifier;
        use straumr_crypto::der::{encode_bit_string, encode_sequence};
        use straumr_crypto::hash::Sha1;
        use straumr_crypto::keys::AnyPublicKey;
        use straumr_crypto::rsa::Pkcs1Digest;

        // Build a fully-consistent SHA-1-RSA self-signed cert: inner and
        // outer signature AlgorithmIdentifiers are BOTH `sha1WithRSAEncryption`
        // (RFC 5280 §4.1.1.2 requires equality, and chain validation enforces
        // it). The earlier version of this test crafted a mismatch on purpose
        // and is now rejected at the algid-consistency check before ever
        // reaching the policy whitelist - that's the desired behavior.
        assert_eq!(Sha1::DIGEST_INFO_PREFIX.len(), 15);
        let key = rsa_test_key_a();
        let subj = DistinguishedName::common_name("legacy.example");
        // Wrap the const-generic public key into a BoxedRsaPublicKey so we
        // can use the AnyPublicKey SPKI encoder.
        let mut n_bytes = alloc::vec![0u8; 256];
        key.public_key().modulus().write_be_bytes(&mut n_bytes);
        let mut e_bytes = alloc::vec![0u8; 256];
        key.public_key().exponent().write_be_bytes(&mut e_bytes);
        let boxed_pub = straumr_crypto::rsa::BoxedRsaPublicKey::try_new(
            straumr_crypto::bignum::BoxedUint::from_be_bytes(&n_bytes),
            straumr_crypto::bignum::BoxedUint::from_be_bytes(&e_bytes),
        )
        .unwrap();
        let spki = AnyPublicKey::Rsa(boxed_pub).to_spki_der();
        let algid = algorithm_identifier(algorithm_oid::SHA1_WITH_RSA, true);
        let exts = crate::x509::cert::legacy_extensions(true, &[]);
        let tbs = build_tbs_raw(
            1,
            &subj.to_der(),
            &subj.to_der(),
            &validity(),
            &spki,
            &algid,
            &exts,
        )
        .unwrap();
        let sig = key.sign_pkcs1v15::<Sha1>(&tbs).unwrap();
        let der = encode_sequence(&[tbs.clone(), algid.clone(), encode_bit_string(&sig)].concat());
        let legacy = Certificate::from_der(der).unwrap();

        let mut store = RootCertStore::new();
        store.add_der(legacy.to_der().to_vec()).unwrap();

        // Default policy refuses.
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[legacy.to_der().to_vec()])),
            Fault::at(Reason::DisallowedAlgorithm, 0)
        );
        // Opt-in permits.
        let with_sha1 =
            SignaturePolicy::modern().permit(crate::signature_registry::AlgorithmId::Pkcs1Sha1);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::Skip,
            &with_sha1,
            ChainPurpose::Server,
        )
        .verify(&[legacy.to_der().to_vec()])
        .unwrap();
    }

    /// A certificate whose inner `signature` AlgorithmIdentifier differs from
    /// its outer `signatureAlgorithm` is rejected at the consistency check,
    /// even when the signature itself would verify (RFC 5280 §4.1.1.2 /
    /// §4.1.2.3).
    #[test]
    fn rejects_inner_outer_algid_mismatch() {
        use crate::test_util::rsa_test_key_a;
        use crate::x509::Certificate;
        use crate::x509::cert::build_tbs_raw;
        use straumr_crypto::der::algorithm_identifier;
        use straumr_crypto::der::{encode_bit_string, encode_sequence};
        use straumr_crypto::hash::Sha1;
        use straumr_crypto::keys::AnyPublicKey;
        use straumr_crypto::rsa::Pkcs1Digest;
        assert_eq!(Sha1::DIGEST_INFO_PREFIX.len(), 15);
        let key = rsa_test_key_a();
        let subj = DistinguishedName::common_name("mismatch.example");
        // Wrap the const-generic public key into a BoxedRsaPublicKey so we
        // can use the AnyPublicKey SPKI encoder.
        let mut n_bytes = alloc::vec![0u8; 256];
        key.public_key().modulus().write_be_bytes(&mut n_bytes);
        let mut e_bytes = alloc::vec![0u8; 256];
        key.public_key().exponent().write_be_bytes(&mut e_bytes);
        let boxed_pub = straumr_crypto::rsa::BoxedRsaPublicKey::try_new(
            straumr_crypto::bignum::BoxedUint::from_be_bytes(&n_bytes),
            straumr_crypto::bignum::BoxedUint::from_be_bytes(&e_bytes),
        )
        .unwrap();
        let spki = AnyPublicKey::Rsa(boxed_pub).to_spki_der();
        // Inner = SHA-256, outer = SHA-1 - historically common in attempted
        // algorithm-substitution attacks.
        let inner = algorithm_identifier(algorithm_oid::SHA256_WITH_RSA, true);
        let outer = algorithm_identifier(algorithm_oid::SHA1_WITH_RSA, true);
        let exts = crate::x509::cert::legacy_extensions(true, &[]);
        let tbs = build_tbs_raw(
            1,
            &subj.to_der(),
            &subj.to_der(),
            &validity(),
            &spki,
            &inner,
            &exts,
        )
        .unwrap();
        let sig = key.sign_pkcs1v15::<Sha1>(&tbs).unwrap();
        let der = encode_sequence(&[tbs, outer, encode_bit_string(&sig)].concat());
        let mismatched = Certificate::from_der(der).unwrap();

        let mut store = RootCertStore::new();
        assert!(store.add_der(mismatched.to_der().to_vec()).is_err());

        let with_sha1 =
            SignaturePolicy::modern().permit(crate::signature_registry::AlgorithmId::Pkcs1Sha1);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::Skip,
                &with_sha1,
                ChainPurpose::Server
            )
            .verify(&[mismatched.to_der().to_vec()])),
            Fault::at(
                Reason::Malformed(Some(crate::x509::Error::Malformed(
                    crate::x509::Fault::SignatureAlgorithms
                ))),
                0
            )
        );
    }

    /// A key with which the policy permits no signature is refused, even when the
    /// signature itself would verify.
    #[test]
    fn rejects_a_key_without_a_permitted_algorithm() {
        let key = rsa_test_key_a();
        let cert = Certificate::self_signed(
            &key,
            &DistinguishedName::common_name("rsa.example"),
            &validity(),
            1,
            true,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(cert.to_der().to_vec()).unwrap();

        // The cert is `sha256WithRSAEncryption`. A policy that permits only
        // P-384 must reject it; the default policy must accept it.
        let p384_only = SignaturePolicy::empty()
            .permit(crate::signature_registry::AlgorithmId::EcdsaP384Sha384);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::Skip,
                &p384_only,
                ChainPurpose::Server
            )
            .verify(&[cert.to_der().to_vec()])),
            Fault::at(Reason::DisallowedKey, 0)
        );
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::Skip,
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[cert.to_der().to_vec()])
        .unwrap();
    }

    /// RFC 5937 trust-anchor constraints: a root that declares
    /// `pathLenConstraint` / `extKeyUsage` on itself has them honoured, while
    /// a root declaring neither is unconstrained exactly as before.
    #[test]
    fn anchor_self_constraints_are_honoured() {
        use crate::x509::{
            CertSigner, DistinguishedName, Extension, GeneralName, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        // `root_exts` varies per case; everything below the root is fixed:
        // root -> intermediate -> leaf, plus a leaf issued directly by the root.
        let build = |root_exts: &[Extension]| {
            let mut rng = crate::test_util::drbg(b"anchor-constraints", b"n");
            let root_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
            let int_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
            let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
            let root_signer = CertSigner::Ecdsa(&root_key);
            let int_signer = CertSigner::Ecdsa(&int_key);
            let root_name = DistinguishedName::common_name("anchor-root");
            let int_name = DistinguishedName::common_name("anchor-intermediate");
            let root = Certificate::self_signed_with_extensions(
                &root_signer,
                &root_name,
                &validity(),
                1,
                root_exts,
            )
            .unwrap();
            let int = Certificate::issue_with_extensions(
                &root_signer,
                &root_name,
                &int_name,
                &straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key()),
                &validity(),
                2,
                &[
                    basic_constraints(true, None).unwrap(),
                    key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
                ],
            )
            .unwrap();
            let leaf_exts = [
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[GeneralName::Dns("leaf.example".into())]).unwrap(),
            ];
            let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
            let deep = Certificate::issue_with_extensions(
                &int_signer,
                &int_name,
                &DistinguishedName::common_name("leaf.example"),
                &leaf_pub,
                &validity(),
                3,
                &leaf_exts,
            )
            .unwrap();
            let direct = Certificate::issue_with_extensions(
                &root_signer,
                &root_name,
                &DistinguishedName::common_name("leaf.example"),
                &leaf_pub,
                &validity(),
                4,
                &leaf_exts,
            )
            .unwrap();
            (root, int, deep, direct)
        };
        let check = |root: &Certificate, chain: alloc::vec::Vec<alloc::vec::Vec<u8>>| {
            let mut store = RootCertStore::new();
            store.add_der(root.to_der().to_vec()).unwrap();
            let now = Time::utc(2026, 1, 1, 0, 0, 0);
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server,
            )
            .verify(&chain)
            .map(|_| ())
        };

        let ku = key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap();
        // Baseline: no pathLen, no EKU on the root → both chains validate.
        let (root, int, deep, direct) =
            build(&[basic_constraints(true, None).unwrap(), ku.clone()]);
        assert_eq!(
            check(
                &root,
                alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
            ),
            Ok(())
        );
        assert_eq!(check(&root, alloc::vec![direct.to_der().to_vec()]), Ok(()));

        // pathlen:0 on the root → no intermediate may sit below it.
        let (root, int, deep, direct) =
            build(&[basic_constraints(true, Some(0)).unwrap(), ku.clone()]);
        assert_eq!(
            why(check(
                &root,
                alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
            )),
            Fault::at(Reason::PathLen, 1)
        );
        assert_eq!(check(&root, alloc::vec![direct.to_der().to_vec()]), Ok(()));

        // pathlen:1 leaves room for exactly that one intermediate.
        let (root, int, deep, _direct) =
            build(&[basic_constraints(true, Some(1)).unwrap(), ku.clone()]);
        assert_eq!(
            check(
                &root,
                alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
            ),
            Ok(())
        );

        // An EKU-scoped root must permit the purpose being validated for.
        let (root, int, deep, _direct) = build(&[
            basic_constraints(true, None).unwrap(),
            ku.clone(),
            extended_key_usage(&[oid::ID_KP_CLIENT_AUTH]).unwrap(),
        ]);
        assert_eq!(
            why(check(
                &root,
                alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
            )),
            Fault::from(Reason::Purpose),
            "clientAuth-only root must not anchor a serverAuth chain"
        );
        let (root, int, deep, _direct) = build(&[
            basic_constraints(true, None).unwrap(),
            ku,
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
        ]);
        assert_eq!(
            check(
                &root,
                alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
            ),
            Ok(())
        );
    }

    /// Regression: a `CA:FALSE` (or `keyUsage`-without-`keyCertSign`)
    /// certificate added to the store as a trust anchor - the pinning
    /// pattern - must anchor *itself* and nothing else. Before the store
    /// retained the anchor's `basicConstraints.cA` / `keyUsage`, the pinned
    /// key could sign a certificate for any other name and it validated.
    #[test]
    fn non_ca_anchor_cannot_issue_other_certificates() {
        use crate::x509::{
            CertSigner, DistinguishedName, Extension, GeneralName, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"non-ca-anchor", b"n");
        let pinned_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let other_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let pinned_signer = CertSigner::Ecdsa(&pinned_key);
        let pinned_name = DistinguishedName::common_name("pinned.example");
        let pinned_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(pinned_key.public_key());
        let other_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(other_key.public_key());
        let leaf_exts = |host: &str| {
            [
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[GeneralName::Dns(host.into())]).unwrap(),
            ]
        };
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let check = |anchor: &Certificate, chain: alloc::vec::Vec<alloc::vec::Vec<u8>>| {
            let mut store = RootCertStore::new();
            store.add_der(anchor.to_der().to_vec()).unwrap();
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server,
            )
            .verify(&chain)
            .map(|_| ())
        };
        // Certificates the pinned key signs for someone else: a different
        // name with a different key (the attack), the pinned name re-keyed,
        // and a CA:TRUE "intermediate" that then issues a leaf.
        let issue =
            |subject: &str, key: &straumr_crypto::keys::AnyPublicKey, exts: &[Extension]| {
                Certificate::issue_with_extensions(
                    &pinned_signer,
                    &pinned_name,
                    &DistinguishedName::common_name(subject),
                    key,
                    &validity(),
                    7,
                    exts,
                )
                .unwrap()
            };
        let victim = issue("victim.example", &other_pub, &leaf_exts("victim.example"));
        let rekeyed = issue("pinned.example", &other_pub, &leaf_exts("pinned.example"));
        let sub_ca = issue(
            "sub-ca",
            &other_pub,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            ],
        );
        let deep = Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(&other_key),
            &DistinguishedName::common_name("sub-ca"),
            &DistinguishedName::common_name("deep.example"),
            &pinned_pub,
            &validity(),
            8,
            &leaf_exts("deep.example"),
        )
        .unwrap();
        // A new serial changes the certificate and invalidates the pin.
        let renewed = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            9,
            &leaf_exts("pinned.example"),
        )
        .unwrap();

        // Case 1: CA:FALSE + digitalSignature - the pinned end-entity cert.
        let pinned = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            1,
            &leaf_exts("pinned.example"),
        )
        .unwrap();
        assert_eq!(
            check(&pinned, alloc::vec![pinned.to_der().to_vec()]),
            Ok(())
        );
        assert_eq!(
            why(check(&pinned, alloc::vec![renewed.to_der().to_vec()])),
            Fault::from(Reason::ExactAnchorRequired)
        );
        assert_eq!(
            why(check(&pinned, alloc::vec![victim.to_der().to_vec()])),
            Fault::from(Reason::ExactAnchorRequired),
            "a CA:FALSE anchor must not vouch for another name"
        );
        // Supplying the anchor's own certificate below the leaf changes
        // nothing: the path closes at the leaf.
        assert_eq!(
            why(check(
                &pinned,
                alloc::vec![victim.to_der().to_vec(), pinned.to_der().to_vec()]
            )),
            Fault::at(Reason::RejectedIssuerCandidate(Reason::NotCa.into()), 1)
        );
        assert_eq!(
            why(check(&pinned, alloc::vec![rekeyed.to_der().to_vec()])),
            Fault::from(Reason::ExactAnchorRequired),
            "a CA:FALSE anchor must not vouch for another key under its own name"
        );
        assert_eq!(
            why(check(
                &pinned,
                alloc::vec![deep.to_der().to_vec(), sub_ca.to_der().to_vec()]
            )),
            Fault::from(Reason::ExactAnchorRequired),
            "a CA:FALSE anchor must not issue an intermediate"
        );
        // The pinned key re-minting itself (same subject, same key) with a
        // different SAN - e.g. another pinned service's host name - is not
        // the pin.
        let san_swap = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            10,
            &leaf_exts("other-pinned.example"),
        )
        .unwrap();
        assert_eq!(
            why(check(&pinned, alloc::vec![san_swap.to_der().to_vec()])),
            Fault::from(Reason::ExactAnchorRequired),
            "a re-minted pin must not carry a SAN the anchor lacks"
        );
        // Adding a SAN on top of the pinned one is equally refused.
        let san_extra = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            11,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[
                    GeneralName::Dns("pinned.example".into()),
                    GeneralName::Dns("victim.example".into()),
                ])
                .unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(
            why(check(&pinned, alloc::vec![san_extra.to_der().to_vec()])),
            Fault::from(Reason::ExactAnchorRequired)
        );
        // Widening the EKU beyond the anchor's is refused.
        let eku_wide = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            12,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH, oid::ID_KP_CLIENT_AUTH]).unwrap(),
                subject_alt_name(&[GeneralName::Dns("pinned.example".into())]).unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(
            why(check(&pinned, alloc::vec![eku_wide.to_der().to_vec()])),
            Fault::from(Reason::ExactAnchorRequired),
            "a re-minted pin must not widen the anchor's EKU"
        );
        // Renewing the same identity still requires installing the new pin.
        let renewed_later = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &Validity::new(
                Time::utc(2025, 6, 1, 0, 0, 0),
                Time::utc(2040, 1, 1, 0, 0, 0),
            ),
            15,
            &leaf_exts("pinned.example"),
        )
        .unwrap();
        assert_eq!(
            why(check(&pinned, alloc::vec![renewed_later.to_der().to_vec()])),
            Fault::from(Reason::ExactAnchorRequired)
        );
        // A SAN-less anchor also rejects re-issues.
        let pinned_nosan = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            13,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            ],
        )
        .unwrap();
        let renewed_nosan = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            14,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(
            why(check(
                &pinned_nosan,
                alloc::vec![renewed_nosan.to_der().to_vec()]
            )),
            Fault::from(Reason::ExactAnchorRequired)
        );
        assert_eq!(
            why(check(&pinned_nosan, alloc::vec![renewed.to_der().to_vec()])),
            Fault::from(Reason::ExactAnchorRequired),
            "a SAN-less pin must not be re-minted with a SAN"
        );
        // The reverse: a SAN-bearing pin whose commonName is a *different*
        // host than its SAN. The pin authenticates `pinned.example` only
        // (the CN is ignored when a SAN extension is present). A re-mint by
        // the same key that drops the SAN extension would be matched by its
        // CN and so authenticate `other.example`; it must be refused.
        let cn_other = DistinguishedName::common_name("other.example");
        let pinned_cn_other = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &cn_other,
            &validity(),
            16,
            &leaf_exts("pinned.example"),
        )
        .unwrap();
        verify_hostname(&pinned_cn_other, "pinned.example").unwrap();
        assert!(verify_hostname(&pinned_cn_other, "other.example").is_err());
        let san_dropped = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &cn_other,
            &validity(),
            17,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
            ],
        )
        .unwrap();
        // This is what makes the re-mint dangerous if it were accepted.
        assert!(verify_hostname(&san_dropped, "other.example").is_err());
        assert_eq!(
            why(check(
                &pinned_cn_other,
                alloc::vec![san_dropped.to_der().to_vec()]
            )),
            Fault::from(Reason::ExactAnchorRequired),
            "a SAN-bearing pin must not be re-minted without its SAN"
        );
        // Only the exact pin validates, even for a SAN-preserving renewal.
        assert_eq!(
            check(
                &pinned_cn_other,
                alloc::vec![pinned_cn_other.to_der().to_vec()]
            ),
            Ok(())
        );
        let renewed_cn_other = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &cn_other,
            &validity(),
            18,
            &leaf_exts("pinned.example"),
        )
        .unwrap();
        assert_eq!(
            why(check(
                &pinned_cn_other,
                alloc::vec![renewed_cn_other.to_der().to_vec()]
            )),
            Fault::from(Reason::ExactAnchorRequired)
        );

        // Case 2: CA:TRUE but keyUsage without keyCertSign - may not issue.
        let ca_no_certsign = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            2,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::CRL_SIGN).unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(
            check(
                &ca_no_certsign,
                alloc::vec![ca_no_certsign.to_der().to_vec()]
            ),
            Ok(())
        );
        assert_eq!(
            why(check(
                &ca_no_certsign,
                alloc::vec![victim.to_der().to_vec()]
            )),
            Fault::from(Reason::ExactAnchorRequired),
            "keyUsage without keyCertSign must not issue"
        );

        // Case 3: neither extension present. A v3 certificate without
        // `basicConstraints` or a `keyCertSign` keyUsage is a pin (OpenSSL
        // `check_ca`), while a genuine v1 root keeps the legacy CA allowance.
        let bare = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            3,
            &[],
        )
        .unwrap();
        assert_eq!(check(&bare, alloc::vec![bare.to_der().to_vec()]), Ok(()));
        assert_eq!(
            why(check(&bare, alloc::vec![victim.to_der().to_vec()])),
            Fault::from(Reason::ExactAnchorRequired),
            "a bare v3 anchor must not issue"
        );
        // Strip the `[0] version` field (v3) to get the same body as v1.
        let v1 = {
            let tbs = bare.tbs_der().unwrap();
            let hdr = match tbs[1] {
                l if l < 0x80 => 2,
                0x81 => 3,
                0x82 => 4,
                _ => unreachable!(),
            };
            let body = &tbs[hdr..];
            assert_eq!(&body[..5], &[0xa0, 0x03, 0x02, 0x01, 0x02]);
            let tbs = straumr_crypto::der::encode_sequence(&body[5..]);
            let sig = pinned_signer.sign(&tbs).unwrap();
            let der = straumr_crypto::der::encode_sequence(
                &[
                    tbs,
                    pinned_signer.algorithm_identifier(),
                    straumr_crypto::der::encode_bit_string(&sig),
                ]
                .concat(),
            );
            Certificate::from_der(der).unwrap()
        };
        assert_eq!(v1.version(), Ok(1));
        assert_eq!(check(&v1, alloc::vec![victim.to_der().to_vec()]), Ok(()));
        assert_eq!(
            check(
                &v1,
                alloc::vec![deep.to_der().to_vec(), sub_ca.to_der().to_vec()]
            ),
            Ok(())
        );

        // Case 4: a proper CA anchor is unaffected.
        let ca = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            4,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(check(&ca, alloc::vec![victim.to_der().to_vec()]), Ok(()));
    }

    /// Regression: a self-signed v3 certificate with no `basicConstraints`
    /// (just a SAN - what many tools mint for a pinned server) used as a
    /// trust anchor was given the legacy "no basicConstraints ⇒ maybe CA"
    /// allowance and could issue a leaf for any host name. Only v1/v2
    /// retain that allowance.
    #[test]
    fn v3_anchor_without_basic_constraints_is_a_pin() {
        use crate::x509::{
            CertSigner, DistinguishedName, GeneralName, KeyUsageBits,
            extension::{key_usage, subject_alt_name},
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"v3-no-bc-anchor", b"n");
        let pinned_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let other_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let pinned_signer = CertSigner::Ecdsa(&pinned_key);
        let pinned_name = DistinguishedName::common_name("pinned.example");
        let other_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(other_key.public_key());
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let check = |anchor: &Certificate, leaf: &Certificate| {
            let mut store = RootCertStore::new();
            store.add_der(anchor.to_der().to_vec()).unwrap();
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server,
            )
            .verify(&[leaf.to_der().to_vec()])
            .map(|_| ())
        };
        let victim = Certificate::issue_with_extensions(
            &pinned_signer,
            &pinned_name,
            &DistinguishedName::common_name("victim.example"),
            &other_pub,
            &validity(),
            7,
            &[subject_alt_name(&[GeneralName::Dns("victim.example".into())]).unwrap()],
        )
        .unwrap();

        // SAN-only v3 anchor: anchors itself, issues nothing.
        let san_only = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            1,
            &[subject_alt_name(&[GeneralName::Dns("pinned.example".into())]).unwrap()],
        )
        .unwrap();
        assert_eq!(check(&san_only, &san_only), Ok(()));
        assert_eq!(
            why(check(&san_only, &victim)),
            Fault::from(Reason::ExactAnchorRequired),
            "a v3 anchor without basicConstraints or keyCertSign must not issue"
        );

        // A v3 CA must assert basicConstraints even with keyCertSign.
        let ku_ca = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            2,
            &[key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap()],
        )
        .unwrap();
        assert_eq!(
            why(check(&ku_ca, &victim)),
            Fault::from(Reason::ExactAnchorRequired)
        );
        let ca = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            3,
            &[
                crate::x509::extension::basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            ],
        )
        .unwrap();
        assert_eq!(check(&ca, &victim), Ok(()));
    }

    /// Builds a `[leaf, intermediate]` chain + anchored store where the
    /// intermediate carries the given EKU OIDs (none ⇒ no EKU extension). The
    /// leaf always has serverAuth. Returns `(store, chain_der)`.
    fn build_chain_with_int_eku(
        int_ekus: &[Oid<'_>],
    ) -> (RootCertStore, alloc::vec::Vec<alloc::vec::Vec<u8>>) {
        use crate::x509::GeneralName;
        use crate::x509::{
            CertSigner, DistinguishedName, Extension, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"eku-chain", b"n");
        let root_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let int_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_signer = CertSigner::Ecdsa(&root_key);
        let int_signer = CertSigner::Ecdsa(&int_key);

        let root_name = DistinguishedName::common_name("eku-root");
        let int_name = DistinguishedName::common_name("eku-int");
        let leaf_name = DistinguishedName::common_name("eku-leaf");

        let root = Certificate::self_signed_with_extensions(
            &root_signer,
            &root_name,
            &validity(),
            1,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            ],
        )
        .unwrap();

        let mut int_exts: alloc::vec::Vec<Extension> = alloc::vec![
            basic_constraints(true, Some(0)).unwrap(),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ];
        if !int_ekus.is_empty() {
            int_exts.push(extended_key_usage(int_ekus).unwrap());
        }
        let int_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key());
        let int = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            &int_name,
            &int_pub,
            &validity(),
            2,
            &int_exts,
        )
        .unwrap();

        let leaf = Certificate::issue_with_extensions(
            &int_signer,
            &int_name,
            &leaf_name,
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            3,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[GeneralName::Dns("eku-leaf".into())]).unwrap(),
            ],
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
        (store, chain)
    }

    fn verify_chain_now(store: &RootCertStore, chain: &[alloc::vec::Vec<u8>]) -> Result<(), Error> {
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        Verifier::new(
            store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(chain)
        .map(|_| ())
    }

    #[test]
    fn intermediate_with_no_eku_is_unconstrained() {
        // An intermediate carrying no extKeyUsage extension is unconstrained
        // and must still validate.
        let (store, chain) = build_chain_with_int_eku(&[]);
        verify_chain_now(&store, &chain).unwrap();
    }

    /// The store's distrust list refuses a chain through a distrusted
    /// intermediate (by key or by fingerprint), a distrusted leaf, and a
    /// chain anchored on a distrusted root key. Entries that match nothing
    /// in the path leave verification untouched.
    #[test]
    fn distrust_list_refuses_listed_keys_and_certificates() {
        use straumr_crypto::hash::sha256;
        let (store, chain) = build_chain_with_int_eku(&[]);
        verify_chain_now(&store, &chain).unwrap();
        let leaf = Certificate::from_der(chain[0].clone()).unwrap();
        let int = Certificate::from_der(chain[1].clone()).unwrap();
        let root = store
            .anchors_with_subject(int.issuer_der().unwrap())
            .next()
            .unwrap();
        let root_spki_hash = sha256(&root.spki_der);

        let with = |f: &dyn Fn(&mut RootCertStore)| {
            let mut s = store.clone();
            f(&mut s);
            s
        };
        let candidate = Reason::RejectedIssuerCandidate(Reason::Distrusted.into());
        for (what, s, expected) in [
            (
                "intermediate key",
                with(&|s| {
                    s.distrust_spki_sha256(crate::SpkiSha256(sha256(int.spki_der().unwrap())));
                }),
                Fault::at(candidate.clone(), 1),
            ),
            (
                "intermediate cert",
                with(&|s| s.distrust_cert_sha256(crate::CertSha256(sha256(&chain[1])))),
                Fault::at(candidate, 1),
            ),
            (
                "leaf key",
                with(&|s| {
                    s.distrust_spki_sha256(crate::SpkiSha256(sha256(leaf.spki_der().unwrap())));
                }),
                Fault::at(Reason::Distrusted, 0),
            ),
            (
                "root key",
                with(&|s| s.distrust_spki_sha256(crate::SpkiSha256(root_spki_hash))),
                Fault::from(Reason::Distrusted),
            ),
        ] {
            assert_eq!(
                why(verify_chain_now(&s, &chain)),
                expected,
                "{what} not refused"
            );
        }

        // Unrelated entries change nothing; the original store is untouched
        // by the clones above (copy-on-write).
        let s = with(&|s| {
            s.distrust_spki_sha256(crate::SpkiSha256([0x11; 32]));
            s.distrust_cert_sha256(crate::CertSha256([0x22; 32]));
        });
        verify_chain_now(&s, &chain).unwrap();
        verify_chain_now(&store, &chain).unwrap();

        // `is_distrusted` reports the same thing for a single certificate.
        let s = with(&|s| s.distrust_cert_sha256(crate::CertSha256(sha256(&chain[1]))));
        assert!(s.is_distrusted(&chain[1]));
        assert!(!s.is_distrusted(&chain[0]));
        assert!(!store.is_distrusted(&chain[1]));
    }

    #[test]
    fn distrust_ec_key_in_either_point_encoding() {
        use straumr_crypto::der::{Reader, encode_bit_string, encode_sequence};
        use straumr_crypto::hash::sha256;
        let (store, chain) = build_chain_with_int_eku(&[]);
        let leaf = Certificate::parse_der(&chain[0]).unwrap();
        let int = Certificate::parse_der(&chain[1]).unwrap();
        let root = store
            .anchors_with_subject(int.issuer_der().unwrap())
            .next()
            .unwrap();
        let compressed = |spki: &[u8]| {
            let mut seq = Reader::new(spki).read_sequence().unwrap();
            let alg = seq.read_element().unwrap();
            let point = seq.read_bit_string().unwrap();
            assert_eq!(point.len(), 65);
            let mut short = point[..33].to_vec();
            short[0] = 2 | (point[64] & 1);
            encode_sequence(&[alg, &encode_bit_string(&short)].concat())
        };
        for (spki, fault) in [
            (leaf.spki_der().unwrap(), Fault::at(Reason::Distrusted, 0)),
            (
                int.spki_der().unwrap(),
                Fault::at(
                    Reason::RejectedIssuerCandidate(Reason::Distrusted.into()),
                    1,
                ),
            ),
            (root.spki_der.as_slice(), Fault::from(Reason::Distrusted)),
        ] {
            let mut listed = store.clone();
            listed.distrust_spki_sha256(crate::SpkiSha256(sha256(&compressed(spki))));
            assert_eq!(why(verify_chain_now(&listed, &chain)), fault);
            assert_eq!(listed.has_issuer(), spki != root.spki_der);
            assert_eq!(
                listed.is_distrusted(&chain[0]),
                spki == leaf.spki_der().unwrap()
            );
        }
        // The reverse direction, with a valid compressed self-signed leaf.
        use crate::x509::{
            CertSigner,
            cert::{build_tbs_raw, legacy_extensions},
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};
        let mut rng = crate::test_util::drbg(b"compressed", b"n");
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let signer = CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("compressed.example");
        let alg = signer.algorithm_identifier();
        let spki = signer.public_key().to_spki_der();
        let tbs = build_tbs_raw(
            1,
            &name.to_der(),
            &name.to_der(),
            &validity(),
            &compressed(&spki),
            &alg,
            &legacy_extensions(false, &["compressed.example"]),
        )
        .unwrap();
        let signature = signer.sign(&tbs).unwrap();
        let chain = [encode_sequence(
            &[tbs, alg, encode_bit_string(&signature)].concat(),
        )];
        let mut listed = RootCertStore::new();
        listed.add_der(chain[0].clone()).unwrap();
        verify_chain_now(&listed, &chain).unwrap();
        // A reissued pin still needs exact certificate trust. The same
        // key in the store rules out a namesake with a different key.
        let reissued = Certificate::self_signed_general(
            &signer,
            &name,
            &validity(),
            2,
            false,
            &["compressed.example"],
        )
        .unwrap();
        assert_eq!(
            why(verify_chain_now(&listed, &[reissued.to_der().to_vec()])),
            Fault::from(Reason::ExactAnchorRequired)
        );

        listed.distrust_spki_sha256(crate::SpkiSha256(sha256(&spki)));
        assert!(listed.is_distrusted(&chain[0]));
        assert_eq!(
            why(verify_chain_now(&listed, &chain)),
            Fault::at(Reason::Distrusted, 0)
        );
    }

    /// A fingerprint-only distrust entry for a root that is *in the store*
    /// must take that root out of service. The root certificate is never
    /// part of the validated path (the path closes at the first anchored
    /// certificate), so it has to be honoured at anchor selection.
    #[test]
    fn distrust_cert_fingerprint_applies_to_a_root_in_the_store() {
        use crate::x509::{
            CertSigner, DistinguishedName, KeyUsageBits,
            extension::{basic_constraints, key_usage},
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};
        use straumr_crypto::hash::sha256;

        let mut rng = crate::test_util::drbg(b"distrust-root", b"n");
        let root_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let int_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_signer = CertSigner::Ecdsa(&root_key);
        let int_signer = CertSigner::Ecdsa(&int_key);
        let root_name = DistinguishedName::common_name("distrust-root");
        let int_name = DistinguishedName::common_name("distrust-int");
        let ca_exts = [
            basic_constraints(true, None).unwrap(),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ];
        // Two root certificates for the same name and key (a re-issue):
        // only the serial differs, so their fingerprints differ.
        let mk_root = |serial| {
            Certificate::self_signed_with_extensions(
                &root_signer,
                &root_name,
                &validity(),
                serial,
                &ca_exts,
            )
            .unwrap()
            .to_der()
            .to_vec()
        };
        let root_der = mk_root(1);
        let reissued_root_der = mk_root(9);
        assert_ne!(root_der, reissued_root_der);
        let int = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            &int_name,
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key()),
            &validity(),
            2,
            &ca_exts,
        )
        .unwrap();
        let leaf = Certificate::issue_with_extensions(
            &int_signer,
            &int_name,
            &DistinguishedName::common_name("distrust-leaf"),
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            3,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            ],
        )
        .unwrap();
        let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
        let mut with_root = chain.clone();
        with_root.push(root_der.clone());

        let mut store = RootCertStore::new();
        store.add_der(root_der.clone()).unwrap();
        verify_chain_now(&store, &chain).unwrap();
        verify_chain_now(&store, &with_root).unwrap();

        // Distrusted after it was added.
        let mut s = store.clone();
        s.distrust_cert_sha256(crate::CertSha256(sha256(&root_der)));
        assert!(s.is_distrusted(&root_der));
        assert_eq!(
            why(verify_chain_now(&s, &chain)),
            Fault::from(Reason::Distrusted)
        );
        assert_eq!(
            why(verify_chain_now(&s, &with_root)),
            Fault::from(Reason::Distrusted)
        );
        // A certificate issued directly by the distrusted root has no
        // issuer to resolve either.
        assert!(verify_chain_now(&s, &chain[1..]).is_err());
        assert!(verify_chain_now(&store, &chain[1..]).is_err()); // CA cannot be a TLS leaf

        // Distrusted before it was added: the order does not matter.
        let mut s = RootCertStore::new();
        s.distrust_cert_sha256(crate::CertSha256(sha256(&root_der)));
        s.add_der(root_der.clone()).unwrap();
        assert_eq!(
            why(verify_chain_now(&s, &chain)),
            Fault::from(Reason::Distrusted)
        );

        // A fingerprint names one certificate, not its key: a re-issued
        // root for the same key that is also in the store still anchors
        // the chain, whichever of the two was added first.
        for first_is_distrusted in [true, false] {
            let mut s = RootCertStore::new();
            s.distrust_cert_sha256(crate::CertSha256(sha256(&root_der)));
            if first_is_distrusted {
                s.add_der(root_der.clone()).unwrap();
                s.add_der(reissued_root_der.clone()).unwrap();
            } else {
                s.add_der(reissued_root_der.clone()).unwrap();
                s.add_der(root_der.clone()).unwrap();
            }
            verify_chain_now(&s, &chain).unwrap();
        }

        // The original store is untouched.
        verify_chain_now(&store, &chain).unwrap();
    }

    #[test]
    fn intermediate_with_serverauth_eku_passes() {
        // serverAuth on the intermediate covers the server chain purpose.
        let (store, chain) = build_chain_with_int_eku(&[oid::ID_KP_SERVER_AUTH]);
        verify_chain_now(&store, &chain).unwrap();
    }

    #[test]
    fn intermediate_with_any_eku_passes() {
        // anyExtendedKeyUsage on the intermediate satisfies every purpose.
        let (store, chain) = build_chain_with_int_eku(&[oid::ANY_EXTENDED_KEY_USAGE]);
        verify_chain_now(&store, &chain).unwrap();
    }

    #[test]
    fn intermediate_eku_without_serverauth_is_rejected() {
        // A TLS-scoped intermediate that carries an extKeyUsage NOT including
        // serverAuth (here only clientAuth) must NOT be usable to issue a
        // serverAuth leaf - EKU is now chained to intermediates.
        let (store, chain) = build_chain_with_int_eku(&[oid::ID_KP_CLIENT_AUTH]);
        assert_eq!(
            why(verify_chain_now(&store, &chain)),
            Fault::at(Reason::Purpose, 1)
        );
    }

    /// A CA certified as plain `rsaEncryption` issues an intermediate and a
    /// leaf with `id-RSASSA-PSS` signatures over SHA-384 and SHA-512: the
    /// signature's own `RSASSA-PSS-params` select the registry entry, so
    /// the chain validates under `modern()` (it used to be verified as
    /// SHA-256 and fail), and a policy without those entries refuses it.
    #[test]
    fn rsa_encryption_ca_issuing_pss_sha384_chain_validates() {
        use crate::x509::CertSigner;
        use straumr_crypto::keys::AnyPublicKey;
        use straumr_crypto::rsa::BoxedRsaPrivateKey;

        let ca_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let int_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_b().to_pkcs1_der()).unwrap();
        let mut rng = crate::test_util::drbg(b"pss-rsae-chain", b"n");
        let leaf_key = straumr_crypto::ec::BoxedEcdsaPrivateKey::try_generate(
            straumr_crypto::ec::CurveId::P256,
            &mut rng,
        )
        .unwrap();
        let ca_name = DistinguishedName::common_name("rsae-root");
        let int_name = DistinguishedName::common_name("rsae-int");
        let leaf_name = DistinguishedName::common_name("rsae-leaf");
        // The root certifies its key as `rsaEncryption` (PKCS#1 v1.5
        // self-signature) but signs what it issues with PSS-SHA-384.
        let root = Certificate::self_signed_general(
            &CertSigner::Rsa(&ca_key),
            &ca_name,
            &validity(),
            1,
            true,
            &[],
        )
        .unwrap();
        assert!(matches!(
            root.subject_public_key().unwrap(),
            AnyPublicKey::Rsa(_)
        ));
        let int = Certificate::issue_general(
            &CertSigner::RsaPss(&ca_key, straumr_crypto::hash::HashId::Sha384),
            &ca_name,
            &int_name,
            &AnyPublicKey::Rsa(int_key.public_key().clone()),
            &validity(),
            2,
            true,
            &[],
        )
        .unwrap();
        let leaf = Certificate::issue_general(
            &CertSigner::RsaPss(&int_key, straumr_crypto::hash::HashId::Sha512),
            &int_name,
            &leaf_name,
            &AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            3,
            false,
            &["pss.example"],
        )
        .unwrap();
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let leaf_pub = Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&chain)
        .map(|path| path.leaf_key)
        .unwrap();
        assert!(matches!(leaf_pub, AnyPublicKey::Ecdsa(_)));
        // Gated as `rsa-pss-rsae-sha384` / `-sha512`, for the form of the CAs'
        // keys: a policy with only the SHA-256 entry refuses the chain, and so
        // does one for keys certified for PSS.
        let sha256_only = SignaturePolicy::empty()
            .permit(crate::signature_registry::AlgorithmId::EcdsaSha256AnyCurve)
            .permit(crate::signature_registry::AlgorithmId::Pkcs1Sha256)
            .permit(crate::signature_registry::AlgorithmId::PssRsaeSha256)
            .permit(crate::signature_registry::AlgorithmId::PssPssSha384)
            .permit(crate::signature_registry::AlgorithmId::PssPssSha512);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &sha256_only,
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::at(Reason::DisallowedAlgorithm, 1)
        );
        let with_both = sha256_only
            .permit(crate::signature_registry::AlgorithmId::PssRsaeSha384)
            .permit(crate::signature_registry::AlgorithmId::PssRsaeSha512);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &with_both,
            ChainPurpose::Server,
        )
        .verify(&chain)
        .unwrap();
    }

    /// A CA whose SPKI is `id-RSASSA-PSS` (RFC 4055, SHA-256-restricted)
    /// issues an intermediate and a leaf with `id-RSASSA-PSS` signatures; the
    /// chain validates under the default `modern()` policy through the
    /// `rsa-pss-pss-sha256` entry. Under the same PSS-restricted key a
    /// PKCS#1 v1.5 signature is refused, and a leaf issued with SHA-256 PSS
    /// is refused when the CA's SPKI pins the key to SHA-384 instead.
    #[test]
    fn pss_restricted_ca_chain_validates_under_modern_policy() {
        use crate::x509::CertSigner;
        use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
        use straumr_crypto::rsa::BoxedRsaPrivateKey;

        let ca_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let int_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_b().to_pkcs1_der()).unwrap();
        let mut rng = crate::test_util::drbg(b"pss-ca-chain", b"n");
        let leaf_key = straumr_crypto::ec::BoxedEcdsaPrivateKey::try_generate(
            straumr_crypto::ec::CurveId::P256,
            &mut rng,
        )
        .unwrap();
        let ca_signer = CertSigner::RsaPss(&ca_key, straumr_crypto::hash::HashId::Sha256);
        let int_signer = CertSigner::RsaPss(&int_key, straumr_crypto::hash::HashId::Sha256);
        let ca_name = DistinguishedName::common_name("pss-root");
        let int_name = DistinguishedName::common_name("pss-int");
        let leaf_name = DistinguishedName::common_name("pss-leaf");

        let root =
            Certificate::self_signed_general(&ca_signer, &ca_name, &validity(), 1, true, &[])
                .unwrap();
        // The CA certifies itself as a PSS-restricted key, and the
        // certificate's own signature is `id-RSASSA-PSS`.
        assert!(matches!(
            root.subject_public_key().unwrap(),
            AnyPublicKey::RsaPss(_, r) if r == PssRestriction::for_hash(straumr_crypto::hash::HashId::Sha256)
        ));
        assert_eq!(
            root.signature_algorithm_oid().unwrap(),
            algorithm_oid::ID_RSASSA_PSS
        );
        let int = Certificate::issue_general(
            &ca_signer,
            &ca_name,
            &int_name,
            &int_signer.public_key(),
            &validity(),
            2,
            true,
            &[],
        )
        .unwrap();
        let leaf = Certificate::issue_general(
            &int_signer,
            &int_name,
            &leaf_name,
            &AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            3,
            false,
            &["pss.example"],
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let chain = alloc::vec![leaf.to_der().to_vec(), int.to_der().to_vec()];
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let leaf_pub = Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&chain)
        .map(|path| path.leaf_key)
        .unwrap();
        assert!(matches!(leaf_pub, AnyPublicKey::Ecdsa(_)));
        // The chain's signatures are gated as `rsa-pss-pss-sha256`, which a
        // policy without it refuses. No other signature is possible with these keys.
        let no_pss = SignaturePolicy::empty()
            .permit(crate::signature_registry::AlgorithmId::EcdsaP256Sha256)
            .permit(crate::signature_registry::AlgorithmId::EcdsaSha256AnyCurve)
            .permit(crate::signature_registry::AlgorithmId::Pkcs1Sha256)
            .permit(crate::signature_registry::AlgorithmId::PssRsaeSha256);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &no_pss,
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::at(
                Reason::RejectedIssuerCandidate(Reason::DisallowedKey.into()),
                1
            )
        );

        // PKCS#1 v1.5 under the PSS-restricted CA key: the leaf is signed
        // with `sha256WithRSAEncryption` by the same private key, and the
        // chain is refused (RFC 4055 §1.2).
        let leaf_v15 = Certificate::issue_general(
            &CertSigner::Rsa(&ca_key),
            &ca_name,
            &leaf_name,
            &AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            4,
            false,
            &["pss.example"],
        )
        .unwrap();
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf_v15.to_der().to_vec()])),
            Fault::at(Reason::UnsupportedAlgorithm, 0)
        );
        // ... whereas the same certificate under the CA's `rsaEncryption`
        // form would verify - the refusal is the restriction, not the math.
        leaf_v15
            .verify_signature_with(&AnyPublicKey::Rsa(ca_key.public_key().clone()))
            .unwrap();

        // Mismatched restriction: a trust anchor certifying the same CA key
        // pinned to SHA-384 refuses the SHA-256 PSS signature on the leaf.
        let ca_sha384 = AnyPublicKey::RsaPss(
            ca_key.public_key().clone(),
            PssRestriction::for_hash(straumr_crypto::hash::HashId::Sha384),
        );
        let leaf_direct = Certificate::issue_general(
            &ca_signer,
            &ca_name,
            &leaf_name,
            &AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            5,
            false,
            &["pss.example"],
        )
        .unwrap();
        let root_sha384 = Certificate::issue_general(
            &ca_signer,
            &ca_name,
            &ca_name,
            &ca_sha384,
            &validity(),
            6,
            true,
            &[],
        )
        .unwrap();
        let mut store_384 = RootCertStore::new();
        store_384.add_der(root_sha384.to_der().to_vec()).unwrap();
        assert_eq!(
            why(Verifier::new(
                &store_384,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf_direct.to_der().to_vec()])),
            Fault::at(Reason::UnsupportedAlgorithm, 0)
        );
        assert!(leaf_direct.verify_signature_with(&ca_sha384).is_err());
        // Sanity: the correctly-restricted anchor accepts the same leaf.
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf_direct.to_der().to_vec()])
        .unwrap();
    }
}
