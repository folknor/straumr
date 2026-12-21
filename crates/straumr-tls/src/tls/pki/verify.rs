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
//! [`verify_hostname`] separately matches the end-entity certificate against
//! the expected DNS or IP subject alternative name.

use super::error::PathError;
use super::store::{RootCertStore, TrustAnchor};
use super::{
    CrlStore,
    identity::verify_hostname,
    search::{CheckTime, Verifier},
};
use crate::signature_registry::SignaturePolicy;
use crate::tls::Error;
use crate::x509::{
    AnyPublicKey, CaStatus, Certificate, ExtendedKeyUsageRole, KeyUsage, KeyUsageBit, Time,
    cert::CaRole, oid,
};
use alloc::vec::Vec;

/// The selected issuer and the path signature allowance available for the
/// single leaf staple. TLS 1.2 can receive it in a later handshake message.
#[derive(Debug)]
pub(crate) struct LeafIssuer {
    pub(super) identity: IssuerIdentity,
    pub(super) signatures: super::search::SignatureWork,
}

/// The identity of the certificate that issued the end-entity certificate of
/// a validated chain - what an OCSP `CertID` (RFC 6960 §4.1.1) and a
/// delegated-responder check must be evaluated against.
///
/// The verifier closes the path at the FIRST certificate anchored by the
/// store and discards everything the peer supplied above it. When the leaf
/// anchors directly on a stored root, `chain[1]` (if present) is therefore an
/// arbitrary, never-validated, peer-chosen blob and MUST NOT be used as the
/// leaf's issuer; this value carries the *actual* issuer - the in-chain
/// certificate that signed the leaf, or the matched trust anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct IssuerIdentity {
    /// The issuer's subject `Name` - full DER TLV, byte-exact as encoded in
    /// the issuing certificate (what `issuerNameHash` is computed over).
    pub(super) name_der: Vec<u8>,
    /// The issuer's `SubjectPublicKeyInfo` - full DER TLV, byte-exact as
    /// encoded in the issuing certificate (its `subjectPublicKey` BIT STRING
    /// content is what `issuerKeyHash` is computed over).
    pub(super) spki_der: Vec<u8>,
    /// The issuer's keyUsage, which decides whether a CRL it signed
    /// can speak for a delegated OCSP responder it certified.
    pub(super) key_usage: KeyUsage,
}

impl IssuerIdentity {
    pub(super) fn from_anchor(anchor: &TrustAnchor) -> Self {
        IssuerIdentity {
            name_der: anchor.subject_der.clone(),
            spki_der: anchor.spki_der.clone(),
            key_usage: anchor.key_usage,
        }
    }

    pub(super) fn from_cert(cert: &Certificate) -> Result<Self, PathError> {
        Ok(IssuerIdentity {
            name_der: cert.subject_der()?.to_vec(),
            spki_der: cert.spki_der()?.to_vec(),
            key_usage: cert.key_usage()?,
        })
    }
}

/// The subject key of `cert`, read and admitted by `policy`
/// ([`SignaturePolicy::key_from_spki`]).
pub(crate) fn cert_key(
    cert: &Certificate,
    policy: &SignaturePolicy,
) -> Result<AnyPublicKey, crate::x509::Error> {
    policy.key_from_spki(cert.spki_der()?)
}

/// [`cert_key`] for a bare `SubjectPublicKeyInfo` (RFC 7250 raw keys).
pub(crate) fn spki_key(
    spki: &[u8],
    policy: &SignaturePolicy,
) -> Result<AnyPublicKey, crate::x509::Error> {
    policy.key_from_spki(spki)
}

/// The result of a successful chain verification.
#[derive(Debug)]
pub(crate) struct VerifiedChain {
    /// The end-entity (leaf) public key - the key whose possession the peer
    /// proves in its `CertificateVerify`.
    pub(crate) leaf_key: AnyPublicKey,
    /// The leaf's actual issuer within the validated path (see
    /// [`LeafIssuer`]).
    pub(crate) leaf_issuer: LeafIssuer,
}

#[cfg(test)]
pub(super) fn leaf_issuer(
    store: &RootCertStore,
    chain: &[Vec<u8>],
    policy: &SignaturePolicy,
) -> Result<LeafIssuer, Error> {
    Verifier::new(
        store,
        &CrlStore::new(),
        CheckTime::Skip,
        policy,
        ChainPurpose::Server,
    )
    .verify(chain)
    .map(|v| v.leaf_issuer)
}

/// TLS clients need both the authenticated key and the issuer for stapling.
pub(crate) fn verify_chain_with_crls_verified(
    store: &RootCertStore,
    crls: &CrlStore,
    chain: &[Vec<u8>],
    now: Option<&Time>,
    policy: &SignaturePolicy,
) -> Result<VerifiedChain, Error> {
    let now = now.ok_or(Error::NoVerificationTime)?;
    Verifier::new(
        store,
        crls,
        CheckTime::At(now),
        policy,
        ChainPurpose::Server,
    )
    .verify(chain)
}

/// Whether the leaf is the *server* (verified by a TLS client) or the
/// *client* (verified by a TLS server in mTLS). The distinction matters for
/// the leaf's `extKeyUsage`: server certs need `id-kp-serverAuth`, client
/// certs need `id-kp-clientAuth` (RFC 5280 §4.2.1.12). Conflating the two
/// would let a server cert authenticate as a client (or vice versa).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ChainPurpose {
    /// The leaf is a TLS server certificate. Requires `id-kp-serverAuth`
    /// EKU when an EKU extension is present.
    Server,
    /// The leaf is a TLS client certificate (mTLS). Requires
    /// `id-kp-clientAuth` EKU when an EKU extension is present.
    Client,
}

impl ChainPurpose {
    pub(super) fn required_eku(self) -> &'static [u64] {
        match self {
            Self::Server => oid::ID_KP_SERVER_AUTH,
            Self::Client => oid::ID_KP_CLIENT_AUTH,
        }
    }
}

/// Verifies the certificate chain a client presented to a server that
/// requested one (RFC 8446 §4.4.2.4 / RFC 5246 §7.4.6) and returns the leaf
/// key its `CertificateVerify` is then checked under. Shared by the TLS 1.2
/// and TLS 1.3 servers.
///
/// The chain is validated against `roots` for [`ChainPurpose::Client`] (a
/// leaf carrying `extKeyUsage` must list `id-kp-clientAuth`), every chain
/// signature is held to `policy`, and `crls` is consulted. The validity
/// period is checked at `now`, from [`verification_time`].
pub(crate) fn verify_client_chain(
    roots: &RootCertStore,
    crls: &CrlStore,
    chain: &[Vec<u8>],
    now: &Time,
    policy: &SignaturePolicy,
) -> Result<AnyPublicKey, Error> {
    Verifier::new(
        roots,
        crls,
        CheckTime::At(now),
        policy,
        ChainPurpose::Client,
    )
    .verify(chain)
    .map(|path| path.leaf_key)
}

/// The one rule for the time a live verification checks validity at, in
/// every engine and every `Config` entry point: the pinned
/// `verification_time` if there is one, else the configured clock. Neither
/// is [`Error::NoVerificationTime`]: checking with no time would skip every
/// notBefore, notAfter and OCSP freshness check, so it fails closed.
pub(crate) fn verification_time(
    pinned: Option<&Time>,
    clock: &dyn crate::tls::Clock,
) -> Result<Time, Error> {
    pinned
        .cloned()
        .or_else(|| clock.unix_seconds().map(Time::from_unix))
        .ok_or(Error::NoVerificationTime)
}

/// Verifies the signature on `cert` under `issuer_key`, gating on `policy`.
///
/// Resolves the certificate's `signatureAlgorithm` OID to the registry entry
/// the issuer key dispatches to ([`AnyPublicKey::signature_algorithm`] - the
/// entry a PSS-restricted key routes to depends on its restriction, not the
/// OID alone). Policy refusal and a failed signature have distinct verdicts.
pub(super) fn verify_cert_against_issuer(
    cert: &Certificate,
    issuer_key: &AnyPublicKey,
    policy: &SignaturePolicy,
) -> Result<(), PathError> {
    let sig_alg = cert.signature_algorithm()?;
    policy
        .check_chain_signature(issuer_key, &sig_alg)
        .map_err(PathError::Signature)?;
    cert.verify_signature_with(issuer_key)
        .map_err(|_| PathError::InvalidSignature)
}

/// Whether `cert` names itself as its issuer and its own key signed it.
pub(crate) fn is_self_signed(cert: &Certificate, policy: &SignaturePolicy) -> bool {
    cert.is_self_issued() == Ok(true)
        && cert_key(cert, policy)
            .is_ok_and(|key| verify_cert_against_issuer(cert, &key, policy).is_ok())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LeafKind {
    EndEntity,
    /// A CA may authenticate only as the exact locally configured certificate.
    ExactAnchor,
}

pub(super) fn check_leaf_profile(
    cert: &Certificate,
    purpose: ChainPurpose,
) -> Result<LeafKind, PathError> {
    let ca = cert.ca_status()?;
    let usage = cert.key_usage()?;
    if cert.name_constraints()?.is_some()
        || cert.policy_mappings()?.is_some()
        || cert.inhibit_any_policy()?.is_some()
    {
        return Err(PathError::CaExtensionOnLeaf);
    }
    if !ca.permits(usage, CaRole::Leaf) {
        return Err(PathError::KeyUsage(KeyUsageBit::KeyCertSign));
    }
    if !usage.permits(KeyUsageBit::DigitalSignature) {
        return Err(PathError::KeyUsage(KeyUsageBit::DigitalSignature));
    }
    if !cert
        .extended_key_usages()?
        .permits(purpose.required_eku(), ExtendedKeyUsageRole::TlsLeaf)
    {
        return Err(PathError::Purpose);
    }
    Ok(match ca {
        CaStatus::Ca { .. } => LeafKind::ExactAnchor,
        _ => LeafKind::EndEntity,
    })
}

pub(crate) fn platform_leaf(der: &[u8], name: &str) -> Result<(), Error> {
    let cert = Certificate::parse_der(der).map_err(|_| Error::BadCertificate)?;
    crate::x509::CertProfile::TlsPath
        .check_critical_extensions(&cert)
        .map_err(|_| Error::BadCertificate)?;
    // The platform preflight has no proof of an exact local anchor.
    if check_leaf_profile(&cert, ChainPurpose::Server)? == LeafKind::ExactAnchor {
        return Err(Error::BadCertificate);
    }
    verify_hostname(&cert, name)
}

impl crate::tls::Config {
    /// Validate a server path without a service identity. This alone does
    /// not authenticate any hostname. Use verify_server_chain for TLS.
    pub fn verify_server_path(&self, chain: &[Vec<u8>]) -> Result<(), Error> {
        let now = verification_time(self.verification_time.as_ref(), &*self.clock)?;
        Verifier::new(
            &self.roots,
            &self.crls,
            CheckTime::At(&now),
            &self.signature_policy,
            ChainPurpose::Server,
        )
        .verify(chain)
        .map(|_| ())
    }
    /// Check a server chain using this configuration's built-in roots, CRLs,
    /// clock and algorithm policy. No application callbacks or network I/O.
    pub fn verify_server_chain(&self, chain: &[Vec<u8>], name: &str) -> Result<(), Error> {
        self.verify_server_path(chain)?;
        verify_hostname(
            &Certificate::from_der(chain[0].clone()).map_err(|_| Error::BadCertificate)?,
            name,
        )
    }
    /// Check the TLS client purpose against the client-auth roots, or the
    /// configured roots when there is no separate client-auth store.
    /// Applications still need to authorize the certified client identity.
    pub fn verify_client_chain(&self, chain: &[Vec<u8>]) -> Result<(), Error> {
        let now = verification_time(self.verification_time.as_ref(), &*self.clock)?;
        Verifier::new(
            self.client_auth.as_ref().map_or(&self.roots, |a| &a.roots),
            &self.crls,
            CheckTime::At(&now),
            &self.signature_policy,
            ChainPurpose::Client,
        )
        .verify(chain)
        .map(|_| ())
    }
}

impl RootCertStore {
    /// Check a leaf-first TLS server chain and its service identity at a supplied UTC time.
    /// Uses [`SignaturePolicy::modern`] and an empty CRL store.
    pub fn verify_server(&self, chain: &[Vec<u8>], name: &str, time: &Time) -> Result<(), Error> {
        Verifier::new(
            self,
            &CrlStore::new(),
            CheckTime::At(time),
            &SignaturePolicy::modern(),
            ChainPurpose::Server,
        )
        .verify(chain)?;
        verify_hostname(
            &Certificate::from_der(chain[0].clone()).map_err(|_| Error::BadCertificate)?,
            name,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{from_hex_vec, rsa_test_key_a, rsa_test_key_b};
    use crate::tls::pki::test_support::*;
    use crate::x509::Validity;
    use crate::x509::{Certificate, DistinguishedName, Time};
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
            &leaf_key.public_key(),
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
        let boxed = key.to_boxed();
        let signer = CertSigner::Rsa(&boxed);
        let issuer = DistinguishedName::common_name("profile issuer");
        let subject = DistinguishedName::common_name("leaf.example");
        let root = Certificate::self_signed(&key, &issuer, &validity(), 1, true).unwrap();
        let mut roots = RootCertStore::new();
        roots.add_der(root.to_der().to_vec()).unwrap();

        for (extension, accepted) in [
            (basic_constraints(false, None), true),
            (basic_constraints(true, None), false),
            (
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_CERT_SIGN),
                false,
            ),
            (
                name_constraints(&[GeneralName::Dns(".example".into())], &[]),
                false,
            ),
            (policy_mappings(&[(&[1, 2, 3], &[1, 2, 4])]), false),
            (inhibit_any_policy(1), false),
        ] {
            let leaf = Certificate::issue_with_extensions(
                &signer,
                &issuer,
                &subject,
                &AnyPublicKey::Rsa(boxed.public_key()),
                &validity(),
                2,
                &[
                    subject_alt_name(&[GeneralName::Dns("leaf.example".into())]),
                    extension,
                ],
            )
            .unwrap();
            let der = leaf.to_der();
            assert_eq!(platform_leaf(der, "leaf.example").is_ok(), accepted);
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

        let key = rsa_test_key_a().to_boxed();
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
                        basic_constraints(ca, None),
                        subject_alt_name(&[GeneralName::Dns("leaf.example".into())]),
                    ],
                )
                .unwrap()
                .to_der()
                .to_vec()
            };
            let pinned = issue(1);
            let mut roots = RootCertStore::new();
            roots.add_der(pinned.clone()).unwrap();
            assert_eq!(platform_leaf(&pinned, "leaf.example").is_ok(), !ca);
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
        assert!(matches!(
            Verifier::new(
                &empty,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy,
                ChainPurpose::Server
            )
            .verify(&[root.to_der().to_vec()]),
            Err(Error::SelfSignedCertificate)
        ));

        // Empty chain.
        assert!(matches!(
            Verifier::new(
                &empty,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy,
                ChainPurpose::Server
            )
            .verify(&[]),
            Err(Error::BadCertificate)
        ));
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
            &leaf_key.public_key(),
            &validity(),
            3,
            false,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        assert!(matches!(
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[bogus.to_der().to_vec()]),
            Err(Error::BadCertificate)
        ));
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
            &leaf_key.public_key(),
            &validity(),
            2,
            false,
        )
        .unwrap();
        let leaf = Certificate::issue(
            &leaf_key,
            &DistinguishedName::common_name("fake-intermediate"),
            &leaf_name,
            &leaf_key.public_key(),
            &validity(),
            3,
            false,
        )
        .unwrap();

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let chain = alloc::vec![leaf.to_der().to_vec(), bad_int.to_der().to_vec()];
        assert!(matches!(
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain),
            Err(Error::BadCertificate)
        ));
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
            &other_key.public_key(),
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
            &other_key.public_key(),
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
            &root_key.public_key(),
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
        // discarded. Before the fix this returned BadCertificate because only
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
            &int_key.public_key(),
            &validity(),
            2,
            true,
        )
        .unwrap();
        let leaf = Certificate::issue(
            &int_key,
            &int_name,
            &leaf_name,
            &int_key.public_key(),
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
            &int_key.public_key(),
            &validity(),
            2,
            true,
        )
        .unwrap();
        let leaf = Certificate::issue(
            &int_key,
            &int_name,
            &leaf_name,
            &int_key.public_key(),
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
        assert!(matches!(
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy,
                ChainPurpose::Server
            )
            .verify(&[cert.to_der().to_vec()]),
            Err(Error::CertificateExpired)
        ));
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
    fn excluded_curves_rejected_even_with_relaxed_policy() {
        use crate::der::{encode_bit_string, encode_sequence, oid_tlv};
        use crate::x509::oid;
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
            let alg = encode_sequence(&[oid_tlv(oid::EC_PUBLIC_KEY), oid_tlv(curve)].concat());
            let spki = encode_sequence(&[alg, encode_bit_string(&[4; 65])].concat());
            // Reject the algorithm identifier before attempting point decoding.
            for p in [policy(), policy().with_min_ec_bits(224)] {
                assert!(matches!(
                    super::spki_key(&spki, &p),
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
        use crate::der::{encode_bit_string, encode_sequence};
        use crate::hash::Sha1;
        use crate::rsa::Pkcs1Digest;
        use crate::test_util::rsa_test_key_a;
        use crate::x509::cert::build_tbs_raw;
        use crate::x509::{AnyPublicKey, Certificate, algorithm_identifier};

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
        let boxed_pub = crate::rsa::BoxedRsaPublicKey::try_new(
            crate::bignum::BoxedUint::from_be_bytes(&n_bytes),
            crate::bignum::BoxedUint::from_be_bytes(&e_bytes),
        )
        .unwrap();
        let spki = AnyPublicKey::Rsa(boxed_pub).to_spki_der();
        let algid = algorithm_identifier(oid::SHA1_WITH_RSA, true);
        let exts = crate::x509::cert::legacy_extensions(true, &[]);
        let tbs = build_tbs_raw(1, &subj, &subj, &validity(), &spki, &algid, &exts);
        let sig = key.sign_pkcs1v15::<Sha1>(&tbs).unwrap();
        let der = encode_sequence(&[tbs.clone(), algid.clone(), encode_bit_string(&sig)].concat());
        let legacy = Certificate::from_der(der).unwrap();

        let mut store = RootCertStore::new();
        store.add_der(legacy.to_der().to_vec()).unwrap();

        // Default policy refuses.
        assert!(matches!(
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[legacy.to_der().to_vec()]),
            Err(Error::BadCertificate)
        ));
        // Opt-in permits.
        let with_sha1 = SignaturePolicy::modern().permit("rsa-pkcs1-sha1");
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
        use crate::der::{encode_bit_string, encode_sequence};
        use crate::hash::Sha1;
        use crate::rsa::Pkcs1Digest;
        use crate::test_util::rsa_test_key_a;
        use crate::x509::cert::build_tbs_raw;
        use crate::x509::{AnyPublicKey, Certificate, algorithm_identifier};
        assert_eq!(Sha1::DIGEST_INFO_PREFIX.len(), 15);
        let key = rsa_test_key_a();
        let subj = DistinguishedName::common_name("mismatch.example");
        // Wrap the const-generic public key into a BoxedRsaPublicKey so we
        // can use the AnyPublicKey SPKI encoder.
        let mut n_bytes = alloc::vec![0u8; 256];
        key.public_key().modulus().write_be_bytes(&mut n_bytes);
        let mut e_bytes = alloc::vec![0u8; 256];
        key.public_key().exponent().write_be_bytes(&mut e_bytes);
        let boxed_pub = crate::rsa::BoxedRsaPublicKey::try_new(
            crate::bignum::BoxedUint::from_be_bytes(&n_bytes),
            crate::bignum::BoxedUint::from_be_bytes(&e_bytes),
        )
        .unwrap();
        let spki = AnyPublicKey::Rsa(boxed_pub).to_spki_der();
        // Inner = SHA-256, outer = SHA-1 - historically common in attempted
        // algorithm-substitution attacks.
        let inner = algorithm_identifier(oid::SHA256_WITH_RSA, true);
        let outer = algorithm_identifier(oid::SHA1_WITH_RSA, true);
        let exts = crate::x509::cert::legacy_extensions(true, &[]);
        let tbs = build_tbs_raw(1, &subj, &subj, &validity(), &spki, &inner, &exts);
        let sig = key.sign_pkcs1v15::<Sha1>(&tbs).unwrap();
        let der = encode_sequence(&[tbs, outer, encode_bit_string(&sig)].concat());
        let mismatched = Certificate::from_der(der).unwrap();

        let mut store = RootCertStore::new();
        assert!(store.add_der(mismatched.to_der().to_vec()).is_err());

        let with_sha1 = SignaturePolicy::modern().permit("rsa-pkcs1-sha1");
        assert!(matches!(
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::Skip,
                &with_sha1,
                ChainPurpose::Server
            )
            .verify(&[mismatched.to_der().to_vec()]),
            Err(Error::BadCertificate)
        ));
    }

    /// A chain whose signature algorithm is in the registry but not on the
    /// whitelist is rejected (with `BadCertificate`), even when the signature
    /// itself would verify.
    #[test]
    fn rejects_unpermitted_algorithm() {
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
        // ed25519 must reject it; the default policy must accept it.
        let ed_only = SignaturePolicy::empty().permit("ed25519");
        assert!(matches!(
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::Skip,
                &ed_only,
                ChainPurpose::Server
            )
            .verify(&[cert.to_der().to_vec()]),
            Err(Error::BadCertificate)
        ));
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
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::x509::{
            CertSigner, DistinguishedName, Extension, GeneralName, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
        };

        // `root_exts` varies per case; everything below the root is fixed:
        // root -> intermediate -> leaf, plus a leaf issued directly by the root.
        let build = |root_exts: &[Extension]| {
            let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"anchor-constraints", b"n", &[]);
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
                &crate::x509::AnyPublicKey::Ecdsa(int_key.public_key()),
                &validity(),
                2,
                &[
                    basic_constraints(true, None),
                    key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
                ],
            )
            .unwrap();
            let leaf_exts = [
                basic_constraints(false, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
                subject_alt_name(&[GeneralName::Dns("leaf.example".into())]),
            ];
            let leaf_pub = crate::x509::AnyPublicKey::Ecdsa(leaf_key.public_key());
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

        let ku = key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN);
        // Baseline: no pathLen, no EKU on the root → both chains validate.
        let (root, int, deep, direct) = build(&[basic_constraints(true, None), ku.clone()]);
        assert_eq!(
            check(
                &root,
                alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
            ),
            Ok(())
        );
        assert_eq!(check(&root, alloc::vec![direct.to_der().to_vec()]), Ok(()));

        // pathlen:0 on the root → no intermediate may sit below it.
        let (root, int, deep, direct) = build(&[basic_constraints(true, Some(0)), ku.clone()]);
        assert_eq!(
            check(
                &root,
                alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
            ),
            Err(Error::BadCertificate)
        );
        assert_eq!(check(&root, alloc::vec![direct.to_der().to_vec()]), Ok(()));

        // pathlen:1 leaves room for exactly that one intermediate.
        let (root, int, deep, _direct) = build(&[basic_constraints(true, Some(1)), ku.clone()]);
        assert_eq!(
            check(
                &root,
                alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
            ),
            Ok(())
        );

        // An EKU-scoped root must permit the purpose being validated for.
        let (root, int, deep, _direct) = build(&[
            basic_constraints(true, None),
            ku.clone(),
            extended_key_usage(&[oid::ID_KP_CLIENT_AUTH]),
        ]);
        assert_eq!(
            check(
                &root,
                alloc::vec![deep.to_der().to_vec(), int.to_der().to_vec()]
            ),
            Err(Error::BadCertificate),
            "clientAuth-only root must not anchor a serverAuth chain"
        );
        let (root, int, deep, _direct) = build(&[
            basic_constraints(true, None),
            ku,
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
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
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::x509::{
            CertSigner, DistinguishedName, Extension, GeneralName, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
        };

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"non-ca-anchor", b"n", &[]);
        let pinned_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let other_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let pinned_signer = CertSigner::Ecdsa(&pinned_key);
        let pinned_name = DistinguishedName::common_name("pinned.example");
        let pinned_pub = crate::x509::AnyPublicKey::Ecdsa(pinned_key.public_key());
        let other_pub = crate::x509::AnyPublicKey::Ecdsa(other_key.public_key());
        let leaf_exts = |host: &str| {
            [
                basic_constraints(false, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
                subject_alt_name(&[GeneralName::Dns(host.into())]),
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
        let issue = |subject: &str, key: &crate::x509::AnyPublicKey, exts: &[Extension]| {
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
                basic_constraints(true, None),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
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
            check(&pinned, alloc::vec![renewed.to_der().to_vec()]),
            Err(Error::BadCertificate)
        );
        assert_eq!(
            check(&pinned, alloc::vec![victim.to_der().to_vec()]),
            Err(Error::BadCertificate),
            "a CA:FALSE anchor must not vouch for another name"
        );
        // Supplying the anchor's own certificate below the leaf changes
        // nothing: the path closes at the leaf.
        assert_eq!(
            check(
                &pinned,
                alloc::vec![victim.to_der().to_vec(), pinned.to_der().to_vec()]
            ),
            Err(Error::BadCertificate)
        );
        assert_eq!(
            check(&pinned, alloc::vec![rekeyed.to_der().to_vec()]),
            Err(Error::BadCertificate),
            "a CA:FALSE anchor must not vouch for another key under its own name"
        );
        assert_eq!(
            check(
                &pinned,
                alloc::vec![deep.to_der().to_vec(), sub_ca.to_der().to_vec()]
            ),
            Err(Error::BadCertificate),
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
            check(&pinned, alloc::vec![san_swap.to_der().to_vec()]),
            Err(Error::BadCertificate),
            "a re-minted pin must not carry a SAN the anchor lacks"
        );
        // Adding a SAN on top of the pinned one is equally refused.
        let san_extra = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            11,
            &[
                basic_constraints(false, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
                subject_alt_name(&[
                    GeneralName::Dns("pinned.example".into()),
                    GeneralName::Dns("victim.example".into()),
                ]),
            ],
        )
        .unwrap();
        assert_eq!(
            check(&pinned, alloc::vec![san_extra.to_der().to_vec()]),
            Err(Error::BadCertificate)
        );
        // Widening the EKU beyond the anchor's is refused.
        let eku_wide = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            12,
            &[
                basic_constraints(false, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH, oid::ID_KP_CLIENT_AUTH]),
                subject_alt_name(&[GeneralName::Dns("pinned.example".into())]),
            ],
        )
        .unwrap();
        assert_eq!(
            check(&pinned, alloc::vec![eku_wide.to_der().to_vec()]),
            Err(Error::BadCertificate),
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
            check(&pinned, alloc::vec![renewed_later.to_der().to_vec()]),
            Err(Error::BadCertificate)
        );
        // A SAN-less anchor also rejects re-issues.
        let pinned_nosan = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            13,
            &[
                basic_constraints(false, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
            ],
        )
        .unwrap();
        let renewed_nosan = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            14,
            &[
                basic_constraints(false, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
            ],
        )
        .unwrap();
        assert_eq!(
            check(&pinned_nosan, alloc::vec![renewed_nosan.to_der().to_vec()]),
            Err(Error::BadCertificate)
        );
        assert_eq!(
            check(&pinned_nosan, alloc::vec![renewed.to_der().to_vec()]),
            Err(Error::BadCertificate),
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
                basic_constraints(false, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
            ],
        )
        .unwrap();
        // This is what makes the re-mint dangerous if it were accepted.
        assert!(verify_hostname(&san_dropped, "other.example").is_err());
        assert_eq!(
            check(&pinned_cn_other, alloc::vec![san_dropped.to_der().to_vec()]),
            Err(Error::BadCertificate),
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
            check(
                &pinned_cn_other,
                alloc::vec![renewed_cn_other.to_der().to_vec()]
            ),
            Err(Error::BadCertificate)
        );

        // Case 2: CA:TRUE but keyUsage without keyCertSign - may not issue.
        let ca_no_certsign = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            2,
            &[
                basic_constraints(true, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::CRL_SIGN),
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
            check(&ca_no_certsign, alloc::vec![victim.to_der().to_vec()]),
            Err(Error::BadCertificate),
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
            check(&bare, alloc::vec![victim.to_der().to_vec()]),
            Err(Error::BadCertificate),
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
            let tbs = crate::der::encode_sequence(&body[5..]);
            let sig = pinned_signer.sign(&tbs).unwrap();
            let der = crate::der::encode_sequence(
                &[
                    tbs,
                    pinned_signer.algorithm_identifier(),
                    crate::der::encode_bit_string(&sig),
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
                basic_constraints(true, None),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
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
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::x509::{
            CertSigner, DistinguishedName, GeneralName, KeyUsageBits,
            extension::{key_usage, subject_alt_name},
        };

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"v3-no-bc-anchor", b"n", &[]);
        let pinned_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let other_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let pinned_signer = CertSigner::Ecdsa(&pinned_key);
        let pinned_name = DistinguishedName::common_name("pinned.example");
        let other_pub = crate::x509::AnyPublicKey::Ecdsa(other_key.public_key());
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
            &[subject_alt_name(&[GeneralName::Dns(
                "victim.example".into(),
            )])],
        )
        .unwrap();

        // SAN-only v3 anchor: anchors itself, issues nothing.
        let san_only = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            1,
            &[subject_alt_name(&[GeneralName::Dns(
                "pinned.example".into(),
            )])],
        )
        .unwrap();
        assert_eq!(check(&san_only, &san_only), Ok(()));
        assert_eq!(
            check(&san_only, &victim),
            Err(Error::BadCertificate),
            "a v3 anchor without basicConstraints or keyCertSign must not issue"
        );

        // A v3 CA must assert basicConstraints even with keyCertSign.
        let ku_ca = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            2,
            &[key_usage(
                KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN,
            )],
        )
        .unwrap();
        assert_eq!(check(&ku_ca, &victim), Err(Error::BadCertificate));
        let ca = Certificate::self_signed_with_extensions(
            &pinned_signer,
            &pinned_name,
            &validity(),
            3,
            &[
                crate::x509::extension::basic_constraints(true, None),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
            ],
        )
        .unwrap();
        assert_eq!(check(&ca, &victim), Ok(()));
    }

    /// Builds a `[leaf, intermediate]` chain + anchored store where the
    /// intermediate carries the given EKU OIDs (none ⇒ no EKU extension). The
    /// leaf always has serverAuth. Returns `(store, chain_der)`.
    fn build_chain_with_int_eku(
        int_ekus: &[&[u64]],
    ) -> (RootCertStore, alloc::vec::Vec<alloc::vec::Vec<u8>>) {
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::rng::HmacDrbg;
        use crate::x509::GeneralName;
        use crate::x509::{
            CertSigner, DistinguishedName, Extension, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
        };

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"eku-chain", b"n", &[]);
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
                basic_constraints(true, None),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
            ],
        )
        .unwrap();

        let mut int_exts: alloc::vec::Vec<Extension> = alloc::vec![
            basic_constraints(true, Some(0)),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
        ];
        if !int_ekus.is_empty() {
            int_exts.push(extended_key_usage(int_ekus));
        }
        let int_pub = crate::x509::AnyPublicKey::Ecdsa(int_key.public_key());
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
            &crate::x509::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            3,
            &[
                basic_constraints(false, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
                subject_alt_name(&[GeneralName::Dns("eku-leaf".into())]),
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
        use crate::hash::sha256;
        let (store, chain) = build_chain_with_int_eku(&[]);
        verify_chain_now(&store, &chain).unwrap();
        let leaf = Certificate::from_der(chain[0].clone()).unwrap();
        let int = Certificate::from_der(chain[1].clone()).unwrap();
        let (_, root_spki) = store.anchor_identities().next().unwrap();
        let root_spki_hash = sha256(root_spki);

        let with = |f: &dyn Fn(&mut RootCertStore)| {
            let mut s = store.clone();
            f(&mut s);
            s
        };
        for (what, s) in [
            (
                "intermediate key",
                with(&|s| s.distrust_spki_sha256(sha256(int.spki_der().unwrap()))),
            ),
            (
                "intermediate cert",
                with(&|s| s.distrust_cert_sha256(sha256(&chain[1]))),
            ),
            (
                "leaf key",
                with(&|s| s.distrust_spki_sha256(sha256(leaf.spki_der().unwrap()))),
            ),
            (
                "root key",
                with(&|s| s.distrust_spki_sha256(root_spki_hash)),
            ),
        ] {
            assert!(
                matches!(verify_chain_now(&s, &chain), Err(Error::BadCertificate)),
                "{what} not refused"
            );
        }

        // Unrelated entries change nothing; the original store is untouched
        // by the clones above (copy-on-write).
        let s = with(&|s| {
            s.distrust_spki_sha256([0x11; 32]);
            s.distrust_cert_sha256([0x22; 32]);
        });
        verify_chain_now(&s, &chain).unwrap();
        verify_chain_now(&store, &chain).unwrap();

        // `is_distrusted` reports the same thing for a single certificate.
        let s = with(&|s| s.distrust_cert_sha256(sha256(&chain[1])));
        assert!(s.is_distrusted(&chain[1]));
        assert!(!s.is_distrusted(&chain[0]));
        assert!(!store.is_distrusted(&chain[1]));
    }

    /// A fingerprint-only distrust entry for a root that is *in the store*
    /// must take that root out of service. The root certificate is never
    /// part of the validated path (the path closes at the first anchored
    /// certificate), so it has to be honoured at anchor selection.
    #[test]
    fn distrust_cert_fingerprint_applies_to_a_root_in_the_store() {
        use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
        use crate::hash::sha256;
        use crate::rng::HmacDrbg;
        use crate::x509::{
            CertSigner, DistinguishedName, KeyUsageBits,
            extension::{basic_constraints, key_usage},
        };

        let mut rng = HmacDrbg::<crate::hash::Sha256>::new(b"distrust-root", b"n", &[]);
        let root_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let int_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_signer = CertSigner::Ecdsa(&root_key);
        let int_signer = CertSigner::Ecdsa(&int_key);
        let root_name = DistinguishedName::common_name("distrust-root");
        let int_name = DistinguishedName::common_name("distrust-int");
        let ca_exts = [
            basic_constraints(true, None),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN),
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
            &crate::x509::AnyPublicKey::Ecdsa(int_key.public_key()),
            &validity(),
            2,
            &ca_exts,
        )
        .unwrap();
        let leaf = Certificate::issue_with_extensions(
            &int_signer,
            &int_name,
            &DistinguishedName::common_name("distrust-leaf"),
            &crate::x509::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            3,
            &[
                basic_constraints(false, None),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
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
        s.distrust_cert_sha256(sha256(&root_der));
        assert!(s.is_distrusted(&root_der));
        assert!(matches!(
            verify_chain_now(&s, &chain),
            Err(Error::BadCertificate)
        ));
        assert!(matches!(
            verify_chain_now(&s, &with_root),
            Err(Error::BadCertificate)
        ));
        // A certificate issued directly by the distrusted root has no
        // issuer to resolve either.
        assert!(leaf_issuer(&s, &chain[1..], &policy()).is_err());
        assert!(leaf_issuer(&store, &chain[1..], &policy()).is_err()); // CA cannot be a TLS leaf
        leaf_issuer(&store, &chain, &policy()).unwrap();

        // Distrusted before it was added: the order does not matter.
        let mut s = RootCertStore::new();
        s.distrust_cert_sha256(sha256(&root_der));
        s.add_der(root_der.clone()).unwrap();
        assert!(matches!(
            verify_chain_now(&s, &chain),
            Err(Error::BadCertificate)
        ));

        // A fingerprint names one certificate, not its key: a re-issued
        // root for the same key that is also in the store still anchors
        // the chain, whichever of the two was added first.
        for first_is_distrusted in [true, false] {
            let mut s = RootCertStore::new();
            s.distrust_cert_sha256(sha256(&root_der));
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
        assert!(matches!(
            verify_chain_now(&store, &chain),
            Err(Error::BadCertificate)
        ));
    }

    /// A CA certified as plain `rsaEncryption` issues an intermediate and a
    /// leaf with `id-RSASSA-PSS` signatures over SHA-384 and SHA-512: the
    /// signature's own `RSASSA-PSS-params` select the registry entry, so
    /// the chain validates under `modern()` (it used to be verified as
    /// SHA-256 and fail), and a policy without those entries refuses it.
    #[test]
    fn rsa_encryption_ca_issuing_pss_sha384_chain_validates() {
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::x509::{AnyPublicKey, CertSigner, PssHash};

        let ca_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let int_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_b().to_pkcs1_der()).unwrap();
        let mut rng =
            crate::rng::HmacDrbg::<crate::hash::Sha256>::new(b"pss-rsae-chain", b"n", &[]);
        let leaf_key =
            crate::ec::BoxedEcdsaPrivateKey::try_generate(crate::ec::CurveId::P256, &mut rng)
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
            &CertSigner::RsaPss(&ca_key, PssHash::Sha384),
            &ca_name,
            &int_name,
            &AnyPublicKey::Rsa(int_key.public_key()),
            &validity(),
            2,
            true,
            &[],
        )
        .unwrap();
        let leaf = Certificate::issue_general(
            &CertSigner::RsaPss(&int_key, PssHash::Sha512),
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
        // Gated as `rsa-pss-pss-sha384` / `-sha512`: a policy with only the
        // SHA-256 entry refuses the chain.
        let sha256_only = SignaturePolicy::empty()
            .permit("ecdsa-with-sha256")
            .permit("rsa-pkcs1-sha256")
            .permit("rsa-pss-pss-sha256");
        assert!(matches!(
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &sha256_only,
                ChainPurpose::Server
            )
            .verify(&chain),
            Err(Error::BadCertificate)
        ));
        let with_both = sha256_only
            .permit("rsa-pss-pss-sha384")
            .permit("rsa-pss-pss-sha512");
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
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::x509::{AnyPublicKey, CertSigner, PssHash, PssRestriction};

        let ca_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_a().to_pkcs1_der()).unwrap();
        let int_key = BoxedRsaPrivateKey::from_pkcs1_der(&rsa_test_key_b().to_pkcs1_der()).unwrap();
        let mut rng = crate::rng::HmacDrbg::<crate::hash::Sha256>::new(b"pss-ca-chain", b"n", &[]);
        let leaf_key =
            crate::ec::BoxedEcdsaPrivateKey::try_generate(crate::ec::CurveId::P256, &mut rng)
                .unwrap();
        let ca_signer = CertSigner::RsaPss(&ca_key, PssHash::Sha256);
        let int_signer = CertSigner::RsaPss(&int_key, PssHash::Sha256);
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
            AnyPublicKey::RsaPss(_, r) if r == PssRestriction::for_hash(PssHash::Sha256)
        ));
        assert_eq!(
            root.signature_algorithm_oid().unwrap().as_slice(),
            oid::ID_RSASSA_PSS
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
        // policy without it refuses.
        let no_pss = SignaturePolicy::empty()
            .permit("ecdsa-with-sha256")
            .permit("rsa-pkcs1-sha256")
            .permit("rsa-pss-rsae-sha256");
        assert!(matches!(
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &no_pss,
                ChainPurpose::Server
            )
            .verify(&chain),
            Err(Error::BadCertificate)
        ));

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
        assert!(matches!(
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf_v15.to_der().to_vec()]),
            Err(Error::BadCertificate)
        ));
        // ... whereas the same certificate under the CA's `rsaEncryption`
        // form would verify - the refusal is the restriction, not the math.
        leaf_v15
            .verify_signature_with(&AnyPublicKey::Rsa(ca_key.public_key()))
            .unwrap();

        // Mismatched restriction: a trust anchor certifying the same CA key
        // pinned to SHA-384 refuses the SHA-256 PSS signature on the leaf.
        let ca_sha384 = AnyPublicKey::RsaPss(
            ca_key.public_key(),
            PssRestriction::for_hash(PssHash::Sha384),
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
        assert!(matches!(
            Verifier::new(
                &store_384,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf_direct.to_der().to_vec()]),
            Err(Error::BadCertificate)
        ));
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
