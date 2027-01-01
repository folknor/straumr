use super::*;
use crate::CertificateRejection;
use crate::pki::{
    error::SignatureFault,
    limits::{Exhausted, SignatureBudget},
};
use crate::signature_registry::SignatureRefusal;
use crate::signature_registry::Use;
use crate::x509::Certificate;
use crate::{
    pki::test_support::{now, validity},
    x509::{DistinguishedName, KeyUsageBit},
};
use straumr_crypto::keys::AnyPublicKey;
use straumr_test_crypto::{rsa_test_key_a, rsa_test_key_b};

#[test]
fn critical_extension_is_local_to_the_refusal() {
    use crate::x509::{CertSigner, Extension};
    let key = rsa_test_key_a();
    let cert = Certificate::fixture_self(
        &CertSigner::Rsa(&key),
        &DistinguishedName::common_name("unsupported"),
        &validity(),
        1,
        &[Extension {
            oid: straumr_crypto::oid!(1, 2, 3, 4).into(),
            critical: true,
            value: alloc::vec![5, 0],
        }],
    )
    .unwrap();
    let refusal = Verifier::new(
        &RootCertStore::new(),
        &CrlStore::new(),
        &now(),
        &SignaturePolicy::modern(),
        ChainPurpose::Client,
    )
    .build_path(&[cert.to_der().to_vec()])
    .unwrap_err();
    assert!(
        matches!(&refusal.reason, CertificateReason::UnsupportedCritical(oid) if oid.oid() == straumr_crypto::oid!(1,2,3,4))
    );
    assert_eq!(
        refusal.reason.diagnostic(),
        CertificateRejection::UnsupportedCritical
    );
    assert_eq!(refusal.position, Some(crate::ChainIndex(0)));
}

#[test]
fn verified_hostname_uses_the_selected_leaf() {
    let cert = Certificate::rsa_server_cert(
        &rsa_test_key_a(),
        &DistinguishedName::common_name("ignored.example"),
        &validity(),
        "leaf.example",
    );
    let mut roots = RootCertStore::new();
    roots.add_der(cert.to_der()).unwrap();
    let chain = [cert.to_der().to_vec()];
    let path = Verifier::new(
        &roots,
        &CrlStore::new(),
        &now(),
        &SignaturePolicy::modern(),
        ChainPurpose::Server,
    )
    .verify(&chain)
    .unwrap();
    assert!(core::ptr::eq(path.leaf.der, chain[0].as_slice()));
    path.verify_hostname(&crate::ReferenceName::parse("leaf.example").unwrap())
        .unwrap();
    assert_eq!(
        path.verify_hostname(&crate::ReferenceName::parse("ignored.example").unwrap()),
        Err(Fault::at(
            CertificateReason::NameMismatch,
            crate::ChainIndex(0)
        ))
    );
}

#[test]
fn spent_signature_budget_preserves_unknown_issuer() {
    let cert = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&rsa_test_key_a()),
        &DistinguishedName::common_name("leaf"),
        &validity(),
        1,
        crate::x509::DeclaredRole::EndEntity,
        &[],
    )
    .unwrap();
    let roots = RootCertStore::new();
    let crls = CrlStore::new();
    let policy = SignaturePolicy::modern();
    let now = now();
    let verifier = Verifier::new(&roots, &crls, &now, &policy, ChainPurpose::Client);
    let leaf = JudgedLeaf::new(
        cert.to_der(),
        ChainPurpose::Client,
        &policy,
        ValidityCheck::At(&now),
    )
    .unwrap();
    let (leaf, kind) = verifier.target(leaf).unwrap();
    let mut work = Work::new(Judgement::begin());
    work.signatures.budget.0 = 0;
    assert_eq!(
        verifier.search_anchors(&[leaf], &[], kind, &mut work),
        Err(Fault::at(
            CertificateReason::UnknownIssuer,
            crate::ChainIndex(0)
        ))
    );
}

#[test]
fn mismatched_issuers_leave_the_signature_allowance_for_the_real_one() {
    use crate::x509::{CertSigner, DeclaredRole};
    let mut roots = RootCertStore::new();
    let name = DistinguishedName::common_name("same name");
    let ca = DeclaredRole::Ca { path_len: None };
    for i in 0..=VERIFY_LIMITS.signatures {
        let key = straumr_test_crypto::p384_key(&i.to_be_bytes());
        let cert = Certificate::fixture_self_hosts(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity(),
            1,
            ca,
            &[],
        )
        .unwrap();
        roots.add_der(cert.to_der()).unwrap();
    }
    let signer = rsa_test_key_a();
    let root =
        Certificate::fixture_self_hosts(&CertSigner::Rsa(&signer), &name, &validity(), 2, ca, &[])
            .unwrap();
    roots.add_der(root.to_der()).unwrap();
    assert_eq!(roots.len(), VERIFY_LIMITS.signatures + 2);
    let leaf = Certificate::fixture(
        &CertSigner::Rsa(&signer),
        &name,
        crate::issue::Profile::new(
            &DistinguishedName::common_name("leaf"),
            &CertSigner::Rsa(&rsa_test_key_b()).public_key(),
            &validity(),
            3,
            DeclaredRole::EndEntity,
        )
        .fixture_names(&["test.example"]),
    )
    .unwrap();
    let sent = [leaf.to_der().to_vec()];
    let path = Verifier::new(
        &roots,
        &CrlStore::new(),
        &now(),
        &SignaturePolicy::modern(),
        ChainPurpose::Server,
    )
    .verify(&sent)
    .unwrap();
    assert_eq!(path.path.anchor(), crate::CertSha256::of_der(root.to_der()));
}

#[test]
fn signature_cache_preserves_refusal_and_budget() {
    let cert = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&rsa_test_key_a()),
        &DistinguishedName::common_name("leaf"),
        &validity(),
        1,
        crate::x509::DeclaredRole::EndEntity,
        &[],
    )
    .unwrap();
    let key = IssuerKey::new(
        SignaturePolicy::modern()
            .key_from_spki(Use::Chain, cert.spki_der().as_bytes())
            .unwrap(),
    );
    let roots = RootCertStore::new();
    let crls = CrlStore::new();
    let policy = SignaturePolicy::modern();
    let now = now();
    let verifier = Verifier::new(&roots, &crls, &now, &policy, ChainPurpose::Client);
    let leaf = JudgedLeaf::new(
        cert.to_der(),
        ChainPurpose::Client,
        &policy,
        ValidityCheck::At(&now),
    )
    .unwrap();
    let (cert, _) = verifier.target(leaf).unwrap();
    let mut spent = Work::new(Judgement::begin());
    spent.signatures.budget.0 = 0;
    assert_eq!(
        spent.signature(&cert, &key, &SignaturePolicy::empty()),
        Ok(Err(SignatureFault::Refused(
            SignatureRefusal::DisallowedAlgorithm
        )))
    );
    assert_eq!(
        spent.signature(&cert, &key, &policy),
        Err(CertificateReason::Limit(PathLimit::Signatures))
    );
    let stranger = IssuerKey::new(AnyPublicKey::Rsa(rsa_test_key_b().public_key().clone()));
    let wrong = crate::x509::Error::Rsa(straumr_crypto::rsa::VerifyError::Verification);
    for (key, policy, fault) in [
        (
            &key,
            SignaturePolicy::empty(),
            SignatureFault::Refused(SignatureRefusal::DisallowedAlgorithm),
        ),
        (
            &stranger,
            SignaturePolicy::modern(),
            SignatureFault::Invalid(wrong),
        ),
    ] {
        let mut work = Work::new(Judgement::begin());
        for _ in 0..2 {
            assert_eq!(work.signature(&cert, key, &policy), Ok(Err(fault.clone())));
            assert_eq!(
                work.signatures.spent(),
                usize::from(matches!(fault, SignatureFault::Invalid(_)))
            );
        }
    }
}

#[test]
fn untrusted_self_signature_cannot_override_anchor_distrust() {
    let name = DistinguishedName::common_name("namesake");
    let leaf = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&rsa_test_key_a()),
        &name,
        &validity(),
        1,
        crate::x509::DeclaredRole::EndEntity,
        &[],
    )
    .unwrap();
    let ca = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&rsa_test_key_b()),
        &name,
        &validity(),
        2,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(ca.to_der()).unwrap();
    let mut list = DistrustList::new();
    list.add_cert_sha256(ca.fingerprint());
    let crls = CrlStore::new();
    let policy = SignaturePolicy::modern();
    let now = now();
    let verifier =
        Verifier::new(&roots, &crls, &now, &policy, ChainPurpose::Server).distrusting(&list);
    let chain = [leaf.to_der().to_vec()];
    let refusal = verifier.build_path(&chain).unwrap_err();
    assert_eq!(refusal, CertificateReason::Distrusted.into());
    assert_eq!(
        refusal.reason.diagnostic(),
        CertificateRejection::Distrusted
    );
    assert_eq!(verifier.verify(&chain).unwrap_err(), refusal);
}

/// A CA of these tests, or a leaf that signs nothing.
struct Party {
    der: Vec<u8>,
    key: straumr_crypto::ec::EcdsaPrivateKey,
    name: DistinguishedName,
}

impl Party {
    /// Issued by `issuer`, or by itself. The name gives the key.
    fn new(
        name: &str,
        curve: straumr_crypto::ec::CurveId,
        issuer: Option<&Self>,
        ca: bool,
        usage: Option<crate::x509::KeyUsageBits>,
    ) -> Self {
        use crate::x509::{CertSigner, extension::*};
        let mut rng = straumr_test_crypto::drbg(name.as_bytes(), b"n");
        let key = straumr_crypto::ec::EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
        let name = DistinguishedName::common_name(name);
        let mut extensions = alloc::vec![basic_constraints(if ca {
            crate::x509::DeclaredRole::Ca { path_len: None }
        } else {
            crate::x509::DeclaredRole::EndEntity
        })];
        extensions.extend(usage.map(|bits| key_usage(bits).unwrap()));
        let der = Certificate::fixture(
            &CertSigner::Ecdsa(issuer.map_or(&key, |i| &i.key)),
            issuer.map_or(&name, |i| &i.name),
            Ok(crate::issue::Profile::from_extensions(
                &name,
                &AnyPublicKey::Ecdsa(key.public_key()),
                &validity(),
                2,
                &extensions,
            )),
        )
        .unwrap()
        .to_der()
        .to_vec();
        Self { der, key, name }
    }
}

fn fault(roots: &[&Party], crls: &CrlStore, policy: &SignaturePolicy, sent: &[&Party]) -> Fault {
    let mut store = RootCertStore::new();
    for root in roots {
        store.add_der(root.der.clone()).unwrap();
    }
    let chain: Vec<_> = sent.iter().map(|party| party.der.clone()).collect();
    let now = Time::fixture();
    Verifier::new(&store, crls, &now, policy, ChainPurpose::Server)
        .build_path(&chain)
        .unwrap_err()
}

/// The fault is laid to the certificate the failed check was about, and to
/// none where that is not one the peer sent or cannot be told.
#[test]
fn a_fault_is_laid_to_the_certificate_it_is_about() {
    use crate::x509::KeyUsageBits as Bits;
    use CertificateReason as Reason;
    use straumr_crypto::ec::CurveId::*;
    let modern = SignaturePolicy::modern();
    let none = CrlStore::new();
    let root = Party::new("root", P256, None, true, None);
    let middle = Party::new("middle", P256, Some(&root), true, None);
    let leaf = Party::new("leaf", P256, Some(&middle), false, None);

    // With nobody of the issuer's name about, the leaf is what lacks one.
    // Where the peer did send a certificate of that name it can be that one,
    // or the leaf again, if it is only a namesake.
    let unknown = |sent: &[&Party]| fault(&[], &none, &modern, sent);
    assert_eq!(
        unknown(&[&leaf]),
        Fault::at(Reason::UnknownIssuer, crate::ChainIndex(0))
    );
    assert_eq!(
        unknown(&[&leaf, &root]),
        Fault::at(Reason::UnknownIssuer, crate::ChainIndex(0))
    );
    assert_eq!(unknown(&[&leaf, &middle]), Reason::UnknownIssuer.into());
    let namesake = Party::new("middle", P384, Some(&root), true, None);
    assert_eq!(unknown(&[&leaf, &namesake]), Reason::UnknownIssuer.into());

    // The key of an anchor is held to the policy when it is used, one the
    // peer sent before that.
    use crate::signature_registry::AlgorithmId as Id;
    let strict = SignaturePolicy::empty()
        .permit(Id::EcdsaP384Sha256)
        .permit(Id::EcdsaP384Sha384);
    let strong = Party::new("strong", P384, Some(&root), false, None);
    assert_eq!(
        fault(&[&root], &none, &strict, &[&strong]),
        Reason::DisallowedKey.into()
    );
    // The algorithm comes first, and it is the child's.
    let sha384 = SignaturePolicy::empty().permit(Id::EcdsaP384Sha384);
    assert_eq!(
        fault(&[&root], &none, &sha384, &[&strong]),
        Fault::at(Reason::DisallowedAlgorithm, crate::ChainIndex(0))
    );
    let below = Party::new("below", P384, Some(&middle), false, None);
    assert_eq!(
        fault(&[&root], &none, &strict, &[&below, &middle]),
        Fault::at(
            Reason::RejectedIssuerCandidate(Reason::DisallowedKey.into()),
            crate::ChainIndex(1)
        )
    );

    // A CA in the place of the leaf, whichever certificate led to an anchor.
    let ca = Party::new("ca", P256, Some(&middle), true, None);
    assert_eq!(
        fault(&[&root], &none, &modern, &[&ca, &middle]),
        Fault::at(Reason::ExactAnchorRequired, crate::ChainIndex(0))
    );

    // An issuer that may not sign the CRL that names it: an anchor, and a
    // certificate of the peer.
    let usage = Some(Bits::KEY_CERT_SIGN);
    let mute = Party::new("mute", P256, None, true, usage);
    let mute_middle = Party::new("mute middle", P256, Some(&root), true, usage);
    for (anchor, issuer, position) in [(&mute, &mute, None), (&root, &mute_middle, Some(2))] {
        let crl = crate::issue::fixtures::CrlFixture::new(
            &issuer.name,
            1.into(),
            Time::utc(2025, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap()
        .sign(&crate::x509::CertSigner::Ecdsa(&issuer.key))
        .unwrap();
        let mut crls = CrlStore::new();
        crls.add(crl).unwrap();
        let leaf = Party::new("mute leaf", P256, Some(issuer), false, None);
        let mut sent = alloc::vec![&leaf];
        // Behind a stranger, and twice: where it came first counts.
        if position.is_some() {
            sent.extend([&middle, issuer, issuer]);
        }
        assert_eq!(
            fault(&[anchor], &crls, &modern, &sent),
            Fault::at(
                Reason::MissingKeyUsage(KeyUsageBit::CrlSign),
                position.map(crate::ChainIndex)
            )
        );
    }
}

#[test]
fn signature_budget_stays_exhausted() {
    let mut budget = SignatureBudget::new();
    for _ in 0..VERIFY_LIMITS.signatures {
        budget.charge().unwrap();
    }
    assert_eq!(budget.charge(), Err(Exhausted));
    assert_eq!(budget.charge(), Err(Exhausted));
}

#[cfg(feature = "system-trust")]
#[test]
fn platform_positions_do_not_identify_peer_entries() {
    assert_ne!(
        CandidateId::Platform(PathHeight(1)),
        CandidateId::Presented(crate::ChainIndex(1))
    );
    assert_eq!(CandidateId::Platform(PathHeight(1)).position(), None);
    assert_eq!(
        CandidateId::Presented(crate::model::ChainIndex(1)).position(),
        Some(crate::ChainIndex(1))
    );
    assert_eq!(CandidateId::Leaf.position(), Some(crate::ChainIndex(0)));
}
