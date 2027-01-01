use super::*;
use crate::issue::fixtures::CrlFixture;
use crate::test_dates::validity;
use crate::x509::fault::{ExtensionsRule, TimeRule};
use crate::x509::{CertSigner, DistinguishedName, SignatureAlgorithm, ToName};
use straumr_base::time::UnixSecond;
use straumr_crypto::algorithm_oid;
use straumr_crypto::der::algorithm_identifier;
use straumr_crypto::der::{
    encode_bit_string, encode_integer, encode_octet_string, encode_oid, encode_sequence, encode_tlv,
};
use straumr_test_crypto::{rsa_test_key_a, rsa_test_key_b};
use to_sign::crl_reason_extension;

fn signing_rng() -> impl straumr_crypto::rng::CryptoRng {
    straumr_test_crypto::drbg(b"crl", b"sign")
}

fn signer_ski(signer: &CertSigner<'_>) -> crate::x509::KeyIdentifier {
    crate::x509::KeyIdentifier::of(&signer.public_key()).unwrap()
}

fn issuer_dn() -> DistinguishedName {
    DistinguishedName::common_name("straumr CRL test")
}

/// `from_pem` must apply the same trailing-bytes check as `from_der`:
/// a PEM body carrying junk after the CertificateList SEQUENCE is
/// rejected, so `to_der()` of a parsed CRL is always exactly one DER
/// object regardless of which constructor produced it.
#[test]
fn from_pem_rejects_trailing_bytes() {
    let key = rsa_test_key_a();
    let crl = CrlFixture::new(
        &issuer_dn(),
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap()
    .sign_with_rng(&CertSigner::Rsa(&key), &mut signing_rng())
    .unwrap();
    let mut der = crl.to_der().to_vec();
    der.push(0x00);
    assert!(CertificateRevocationList::from_der(der.clone()).is_err());
    assert!(CertificateRevocationList::from_pem(&pem_encode(PEM_LABEL, &der)).is_err());
    // The clean encoding still parses through PEM.
    CertificateRevocationList::from_pem(&crl.to_pem()).unwrap();
}

#[test]
fn roundtrip_two_entries_and_verify() {
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let dn = issuer_dn();
    let mut b = CrlFixture::new(
        &dn,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2026, 12, 31, 0, 0, 0),
    )
    .unwrap();
    b.revoke(
        SerialNumber::from_magnitude(&[0x01]),
        Time::utc(2026, 2, 1, 0, 0, 0),
        Some(RevocationReason::KeyCompromise),
    );
    b.revoke(
        SerialNumber::from_magnitude(&[0x02, 0x03]),
        Time::utc(2026, 2, 2, 0, 0, 0),
        Some(RevocationReason::Superseded),
    );
    let crl = b.sign_with_rng(&signer, &mut signing_rng()).unwrap();

    // Round-trip through DER and PEM.
    let from_der = CertificateRevocationList::from_der(crl.to_der().to_vec()).unwrap();
    assert_eq!(from_der, crl);
    let pem = crl.to_pem();
    assert!(pem.contains("BEGIN X509 CRL"));
    let from_pem = CertificateRevocationList::from_pem(&pem).unwrap();
    assert_eq!(from_pem, crl);

    // Issuer / dates.
    assert_eq!(*crl.issuer(), dn.to_name().unwrap());
    assert_eq!(crl.this_update(), Time::utc(2026, 1, 1, 0, 0, 0));
    assert_eq!(crl.next_update().unwrap(), Time::utc(2026, 12, 31, 0, 0, 0));

    // Entries decode the way we encoded.
    let entries = crl.entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].serial.magnitude(), &[0x01]);
    assert_eq!(entries[0].reason, Some(RevocationReason::KeyCompromise));
    assert_eq!(entries[1].serial.magnitude(), &[0x02, 0x03]);
    assert_eq!(entries[1].reason, Some(RevocationReason::Superseded));

    // Signature verifies against the issuer.
    let issuer_pub = signer.public_key();
    crl.verify_signature_with(&issuer_pub).unwrap();

    // Lookup matches on the magnitude.
    assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[0x01])));
    assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[0x02, 0x03])));
    // Fixed-width magnitudes can have multiple leading zeros.
    assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[0x00, 0x01])));
    assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[0x00, 0x00, 0x01])));
    // A different serial: not revoked.
    assert!(!crl.contains_serial(&SerialNumber::from_magnitude(&[0x07])));
    assert!(!crl.contains_serial(&SerialNumber::from_magnitude(&[0x02])));
    assert!(!crl.contains_serial(&SerialNumber::from_magnitude(&[0x02, 0x03, 0x00])));
    assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[0, 0, 2, 3])));
    assert!(!crl.contains_serial(&SerialNumber::from_magnitude(&[3])));
}

/// An `id-RSASSA-PSS` CRL signature carries its `RSASSA-PSS-params`
/// (RFC 4055 §3.1) in both `TBSCertList.signature` and the outer
/// `signatureAlgorithm`; verification honours the digest they name
/// under either form of the issuer key, and the two-phase path writes
/// the same identifier.
#[test]
fn pss_signed_crl_verifies_under_its_parameters() {
    use crate::x509::SignatureAlgorithmIdentifier;
    use straumr_crypto::keys::PssRestriction;
    use straumr_crypto::rsa::PssParams;
    let key = rsa_test_key_a();
    let dn = issuer_dn();
    let build = || {
        let mut b = CrlFixture::new(
            &dn,
            1.into(),
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2026, 12, 31, 0, 0, 0),
        )
        .unwrap();
        b.revoke(
            SerialNumber::from_magnitude(&[0x01]),
            Time::utc(2026, 2, 1, 0, 0, 0),
            None,
        );
        b
    };
    let rsa_form = AnyPublicKey::Rsa(key.public_key().clone());
    for (hash, alg_id) in [
        (
            straumr_crypto::hash::HashId::Sha256,
            SignatureAlgorithm::rsa_pss(straumr_crypto::hash::HashId::Sha256),
        ),
        (
            straumr_crypto::hash::HashId::Sha384,
            SignatureAlgorithm::rsa_pss(straumr_crypto::hash::HashId::Sha384),
        ),
        (
            straumr_crypto::hash::HashId::Sha512,
            SignatureAlgorithm::rsa_pss(straumr_crypto::hash::HashId::Sha512),
        ),
    ] {
        let signer = CertSigner::RsaPss(&key, hash);
        let crl = build().sign_with_rng(&signer, &mut signing_rng()).unwrap();
        let want = SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(hash));
        assert_eq!(crl.signature_algorithm(), want);
        assert_eq!(crl.signature_algorithm_oid(), algorithm_oid::ID_RSASSA_PSS);
        // The PSS-restricted issuer key the signer certifies, and the
        // plain `rsaEncryption` form of the same key.
        crl.verify_signature_with(&signer.public_key()).unwrap();
        crl.verify_signature_with(&rsa_form).unwrap();
        crl.verify_signature_with(&AnyPublicKey::RsaPss(
            key.public_key().clone(),
            PssRestriction::Unrestricted,
        ))
        .unwrap();
        // A key restricted to another digest refuses it.
        let other = if hash == straumr_crypto::hash::HashId::Sha512 {
            straumr_crypto::hash::HashId::Sha256
        } else {
            straumr_crypto::hash::HashId::Sha512
        };
        assert_eq!(
            crl.verify_signature_with(&AnyPublicKey::RsaPss(
                key.public_key().clone(),
                PssRestriction::for_hash(other),
            ))
            .err(),
            Some(Error::KeyMismatch)
        );
        assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[0x01])));
        // Two-phase: the same identifier, an external PSS signature.
        let prepared = build().prepare(alg_id, &signer_ski(&signer)).unwrap();
        let sig = signer
            .sign_with_rng(prepared.tbs(), &mut signing_rng())
            .unwrap();
        let two_phase = prepared.finish(&sig).unwrap();
        assert_eq!(two_phase.to_der(), crl.to_der());
        two_phase.verify_signature_with(&rsa_form).unwrap();
        let mut der = crl.to_der().to_vec();
        let i = der.len() / 2;
        der[i] ^= 0x01;
        if let Ok(bad) = CertificateRevocationList::from_der(der) {
            assert!(bad.verify_signature_with(&rsa_form).is_err());
        }
    }
}

#[test]
fn signing_includes_the_issuer_key_identifier() {
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let at = Time::utc(2026, 1, 1, 0, 0, 0);
    let build = || CrlFixture::new(&issuer_dn(), 1.into(), at, at).unwrap();
    let check = |crl: CertificateRevocationList, ski: &[u8]| {
        crl.verify_signature_with(&signer.public_key()).unwrap();
        let signed = Envelope::from_der(crl.to_der()).unwrap().signed().unwrap();
        let mut fields = Reader::only_sequence(signed.tbs()).unwrap();
        // Version, algorithm, name, thisUpdate and nextUpdate. No entries.
        for _ in 0..5 {
            fields.read_element().unwrap();
        }
        let extensions = Extensions::read_last_field::<0>(ExtensionsField::Crl, fields).unwrap();
        let mut aki = extensions
            .iter()
            .filter(|e| e.id == oid::AUTHORITY_KEY_IDENTIFIER);
        let extension = aki.next().unwrap();
        assert!(aki.next().is_none());
        assert!(!extension.critical);
        assert_eq!(
            extension.value,
            encode_sequence(&encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<0x80>(),
                ski
            ))
        );
    };
    let local = build().sign_with_rng(&signer, &mut signing_rng()).unwrap();
    check(local, signer_ski(&signer).as_bytes());
    let custom = [0, 1, 2, 3];
    let prepared = build()
        .prepare(
            signer.algorithm(),
            &crate::x509::KeyIdentifier::from_bytes(&custom).unwrap(),
        )
        .unwrap();
    let signature = signer
        .sign_with_rng(prepared.tbs(), &mut signing_rng())
        .unwrap();
    check(prepared.finish(&signature).unwrap(), &custom);
    assert!(crate::x509::KeyIdentifier::from_bytes(&[]).is_err());
}

/// Cross the standard entry limit with the smallest serials that do so.
/// The signature has already been produced when finish reads the list back.
#[test]
fn local_issuance_is_independent_of_the_input_budget() {
    use crate::x509::ParseBudget;
    let at = Time::utc(2026, 1, 1, 0, 0, 0);
    let mut list = CrlFixture::new(&issuer_dn(), 1.into(), at, at).unwrap();
    let last = u64::try_from(ParseBudget::STANDARD.records).unwrap() + 1;
    for serial in 1..=last {
        list.revoke(serial.into(), at, None);
    }
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let crl = list.sign_with_rng(&signer, &mut signing_rng()).unwrap();
    crl.verify_signature_with(&signer.public_key()).unwrap();
    assert!(crl.contains_serial(&last.into()));
    assert!(crl.to_der().len() <= ParseBudget::STANDARD.bytes);
    assert!(matches!(
        CertificateRevocationList::from_der(crl.to_der().to_vec()),
        Err(CrlError::Invalid(Error::DocumentLimit(
            crate::x509::DocumentLimit::Records(_)
        )))
    ));
}

#[test]
fn two_phase_external_signing_matches_one_shot() {
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let dn = issuer_dn();
    let build = || {
        let mut b = CrlFixture::new(
            &dn,
            1.into(),
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2026, 12, 31, 0, 0, 0),
        )
        .unwrap();
        b.revoke(
            SerialNumber::from_magnitude(&[0x01]),
            Time::utc(2026, 2, 1, 0, 0, 0),
            Some(RevocationReason::KeyCompromise),
        );
        b
    };

    // One-shot, in-process signing.
    let one_shot = build().sign_with_rng(&signer, &mut signing_rng()).unwrap();

    // Two-phase: the "HSM" is the same in-process key, but invoked only on
    // the prepared TBS bytes - no key was handed to the builder.
    let prepared = build()
        .prepare(signer.algorithm(), &signer_ski(&signer))
        .unwrap();
    let sig = signer
        .sign_with_rng(prepared.tbs(), &mut signing_rng())
        .unwrap();
    let two_phase = prepared.finish(&sig).unwrap();

    // RSA PKCS#1 v1.5 is deterministic, so the two paths are byte-identical.
    assert_eq!(one_shot.to_der(), two_phase.to_der());
    // And the externally assembled CRL verifies against the issuer key.
    two_phase
        .verify_signature_with(&signer.public_key())
        .unwrap();
}

#[test]
fn verify_signature_rejects_wrong_key() {
    let key_a = rsa_test_key_a();
    let key_b = rsa_test_key_b();
    let signer = CertSigner::Rsa(&key_a);
    let dn = issuer_dn();
    let b = CrlFixture::new(
        &dn,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    let crl = b.sign_with_rng(&signer, &mut signing_rng()).unwrap();

    // Signed by A; verifies under A, rejects under B.
    crl.verify_signature_with(&CertSigner::Rsa(&key_a).public_key())
        .unwrap();
    assert!(
        crl.verify_signature_with(&CertSigner::Rsa(&key_b).public_key())
            .is_err()
    );
}

/// What the policy does not permit is not checked, and says so. Whoever signed is another
/// question.
#[test]
fn a_policy_refuses_before_the_signature_is_checked() {
    use crate::signature_registry::AlgorithmId;
    let (key_a, key_b) = (rsa_test_key_a(), rsa_test_key_b());
    let keys = [&key_a, &key_b].map(|key| CertSigner::Rsa(key).public_key());
    let from = Time::utc(2026, 1, 1, 0, 0, 0);
    let crl = CrlFixture::new(&issuer_dn(), 1.into(), from, Time::utc(2099, 1, 1, 0, 0, 0))
        .unwrap()
        .sign_with_rng(&CertSigner::Rsa(&key_a), &mut signing_rng())
        .unwrap();
    let modern = SignaturePolicy::modern();
    crl.verify_signature_with_policy(&keys[0], &modern).unwrap();
    let not_by_it = crl.verify_signature_with_policy(&keys[1], &modern);
    assert!(
        matches!(
            not_by_it,
            Err(crate::x509::Unverified::Failed(Error::Rsa(_)))
        ),
        "{not_by_it:?}"
    );
    for (policy, refusal) in [
        (
            SignaturePolicy::empty().permit(AlgorithmId::EcdsaP384Sha384),
            crate::x509::Unverified::DisallowedAlgorithm,
        ),
        (
            modern.with_min_rsa_bits(4096),
            crate::x509::Unverified::DisallowedKey,
        ),
    ] {
        for key in &keys {
            let error = crl.verify_signature_with_policy(key, &policy).unwrap_err();
            assert_eq!(error, refusal);
            let source = core::error::Error::source(&error).unwrap();
            let expected = if refusal == crate::x509::Unverified::DisallowedAlgorithm {
                Error::DisallowedAlgorithm
            } else {
                Error::DisallowedKey
            };
            assert_eq!(source.downcast_ref::<Error>(), Some(&expected));
        }
    }
}

#[test]
fn verify_signature_rejects_tampered_byte() {
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let dn = issuer_dn();
    let mut b = CrlFixture::new(
        &dn,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    b.revoke(
        SerialNumber::from_magnitude(&[0x05]),
        Time::utc(2026, 1, 2, 0, 0, 0),
        None,
    );
    let crl = b.sign_with_rng(&signer, &mut signing_rng()).unwrap();

    let mut der = crl.to_der().to_vec();
    // Flip a byte of the issuer name's text inside the TBS.
    let name = dn.to_der();
    let start = der
        .windows(name.len())
        .position(|w| w == name.as_slice())
        .unwrap();
    der[start + name.len() - 1] ^= 1;
    let bad = CertificateRevocationList::from_der(der).unwrap();
    assert!(bad.verify_signature_with(&signer.public_key()).is_err());

    // The unmodified CRL still verifies.
    crl.verify_signature_with(&signer.public_key()).unwrap();
    let _ = validity(); // keep the helper used.
}

#[test]
fn rejects_inner_outer_algid_mismatch() {
    // Construct a CRL whose outer signatureAlgorithm differs from the
    // inner one (RFC 5280 §5.1.1.2 forbids this). The signature itself
    // is over the TBS bytes (with the inner algid), so the *signature*
    // would technically verify - but there never is such a CRL.
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let dn = issuer_dn();

    let (mut tbs, algorithm) = encode_tbs_cert_list(
        crate::x509::NameRef::from_der(&dn.to_der()).unwrap(),
        &Time::utc(2026, 1, 1, 0, 0, 0),
        None,
        &[],
        &[],
        signer.algorithm(),
    )
    .unwrap()
    .parts();
    let correct = algorithm.algorithm_identifier();
    let wrong = algorithm_identifier(
        algorithm_oid::SHA1_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let start = tbs
        .windows(correct.len())
        .position(|w| w == correct)
        .unwrap();
    for outer in [wrong.clone(), correct.clone()] {
        let sig = signer.sign_with_rng(&tbs, &mut signing_rng()).unwrap();
        let der = encode_sequence(&[tbs.clone(), outer, encode_bit_string(&sig)].concat());
        assert_eq!(
            CertificateRevocationList::from_der(der),
            Err(CrlError::AlgorithmMismatch)
        );
        // Also sign a wrong inner identifier with the correct outer one.
        tbs[start..start + correct.len()].copy_from_slice(&wrong);
    }
}

/// The builder cannot make the CRL the parser refuses: a serial listed
/// twice, also when only its magnitude repeats, fails before signing.
#[test]
fn builder_refuses_a_serial_listed_twice() {
    let key = rsa_test_key_a();
    let at = Time::utc(2026, 1, 2, 0, 0, 0);
    for second in [&[0x05][..], &[0x00, 0x05]] {
        let mut b = CrlFixture::new(
            &issuer_dn(),
            1.into(),
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        b.revoke(SerialNumber::from_magnitude(&[0x05]), at, None)
            .revoke(SerialNumber::from_magnitude(second), at, None);
        assert!(matches!(
            b.sign_with_rng(&CertSigner::Rsa(&key), &mut signing_rng()),
            Err(CrlError::Invalid(Error::Malformed(
                Fault::CrlDuplicateSerial
            )))
        ));
    }
    let mut b = CrlFixture::new(
        &issuer_dn(),
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    b.revoke(SerialNumber::from_magnitude(&[0x05]), at, None)
        .revoke(SerialNumber::from_magnitude(&[0x00, 0x05]), at, None);
    assert!(matches!(
        b.prepare(
            SignatureAlgorithm::RsaPkcs1(straumr_crypto::hash::HashId::Sha256),
            &crate::x509::KeyIdentifier::from_bytes(&[1]).unwrap()
        )
        .map(drop),
        Err(Error::Malformed(Fault::CrlDuplicateSerial))
    ));
}

/// A CRL as a peer may send it, unsigned (nothing here verifies), with
/// these INTEGER bodies as its serials, in this order.
fn wire_crl(serials: &[&[u8]]) -> Vec<u8> {
    let algid = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let rdate = Time::utc(2026, 1, 2, 0, 0, 0)
        .to_der_choice(TimeField::Time)
        .unwrap();
    let mut list = Vec::new();
    for body in serials {
        let entry = [
            encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x02>(), body),
            rdate.clone(),
        ]
        .concat();
        list.extend_from_slice(&encode_sequence(&entry));
    }
    let mut tbs = Vec::new();
    tbs.extend_from_slice(&encode_integer(&[1]));
    tbs.extend_from_slice(&algid);
    tbs.extend_from_slice(&issuer_dn().to_der());
    tbs.extend_from_slice(
        &Time::utc(2026, 1, 1, 0, 0, 0)
            .to_der_choice(TimeField::Time)
            .unwrap(),
    );
    tbs.extend_from_slice(&encode_sequence(&list));
    let tbs = encode_sequence(&tbs);
    encode_sequence(&[tbs, algid, encode_bit_string(&[0])].concat())
}

/// Lookups against a list of mixed widths in no particular order, zero
/// and a sign-padded serial among them: magnitude normalization, and the wire order `entries` keeps.
#[test]
fn lookups_over_an_unsorted_list() {
    let wire: [&[u8]; 6] = [
        &[0x00, 0x80],
        &[0x05],
        &[0x00],
        &[0x01, 0x00],
        &[0x7f],
        &[0x04, 0xff],
    ];
    let crl = CertificateRevocationList::from_der(wire_crl(&wire)).unwrap();
    let order: Vec<_> = crl
        .entries()
        .iter()
        .map(|e| e.serial.magnitude().to_vec())
        .collect();
    let magnitudes: [&[u8]; 6] = [
        &[0x80],
        &[0x05],
        &[0x00],
        &[0x01, 0x00],
        &[0x7f],
        &[0x04, 0xff],
    ];
    assert_eq!(order, magnitudes.map(<[u8]>::to_vec));
    for (query, listed) in [
        (&[][..], true),
        (&[0x00], true),
        (&[0x00, 0x00], true),
        (&[0x00, 0x00, 0x00], true),
        (&[0x80], true),
        (&[0x00, 0x80], true),
        (&[0x00, 0x00, 0x80], true),
        (&[0x7f], true),
        (&[0x00, 0x7f], true),
        (&[0x01], false),
        (&[0x01, 0x00], true),
        (&[0x01, 0x00, 0x00], false),
        (&[0x04], false),
        (&[0x04, 0xff], true),
        (&[0x06], false),
        (&[0xff], false),
    ] {
        assert_eq!(
            crl.contains_serial(&SerialNumber::from_magnitude(query)),
            listed,
            "{query:02x?}"
        );
    }
    for magnitude in magnitudes {
        assert!(crl.contains_serial(&SerialNumber::from_magnitude(magnitude)));
    }
    for absent in [&[0x01][..], &[0x81], &[0x01, 0x01], &[0x04, 0xfe]] {
        assert!(!crl.contains_serial(&SerialNumber::from_magnitude(absent)));
    }
    assert!(crl.contains_serial(&SerialNumber::from_magnitude(&[])));
}

/// A serial number is the shortest INTEGER for it and not negative, however wide.
#[test]
fn a_received_serial_is_minimal_and_unsigned() {
    let read = |body: &[u8]| CertificateRevocationList::from_der(wire_crl(&[body]));
    use straumr_crypto::der::Fault::{EmptyInteger, NegativeInteger, NonMinimalInteger};
    for (body, fault) in [
        (&[][..], EmptyInteger),
        (&[0x80], NegativeInteger),
        (&[0xff, 0x7f], NegativeInteger),
        (&[0, 0x7f], NonMinimalInteger),
        (&[0, 0], NonMinimalInteger),
    ] {
        let malformed = Error::Der(straumr_crypto::der::Error::At {
            position: 2,
            expected: Some(straumr_crypto::der::tag::INTEGER),
            fault,
        });
        assert_eq!(
            read(body),
            Err(CrlError::Entry(0, malformed.clone())),
            "{body:02x?}"
        );
    }
    for body in [&[0][..], &[0x7f], &[0, 0x80], &[0x7f; 40]] {
        let serial = SerialNumber::from_magnitude(body);
        assert!(read(body).unwrap().contains_serial(&serial), "{body:02x?}");
    }
}

/// The same serial in two rows apart, as received: refused when made.
#[test]
fn a_received_serial_listed_twice_is_refused() {
    let wire: [&[u8]; 4] = [&[0x05], &[0x01], &[0x00, 0x90], &[0x05]];
    assert!(matches!(
        CertificateRevocationList::from_der(wire_crl(&wire)),
        Err(CrlError::Invalid(Error::Malformed(
            Fault::CrlDuplicateSerial
        )))
    ));
    let unique: [&[u8]; 3] = [&[0x05], &[0x01], &[0x00, 0x90]];
    assert!(CertificateRevocationList::from_der(wire_crl(&unique)).is_ok());
}

/// Magnitudes that agree in their first eight octets, zeros behind a shorter one included,
/// or differ just before or after them, in no particular order.
fn serials_alike_in_their_first_octets() -> Vec<Vec<u8>> {
    let mut serials = alloc::vec![
        alloc::vec![0],
        alloc::vec![2],
        alloc::vec![1, 0xff],
        alloc::vec![0x7f],
        alloc::vec![0x80],
        alloc::vec![0xff],
        alloc::vec![0xff; 8],
        alloc::vec![0xff; 9],
    ];
    // Each of these begins with the one after it.
    for len in (1..=20).rev() {
        let mut serial = alloc::vec![0; len];
        serial[0] = 1;
        serials.push(serial);
    }
    for len in [7, 8, 9, 16, 20, 300] {
        for last in [9, 3, 0xff, 4] {
            let mut serial = alloc::vec![0x5a; len];
            serial[len - 1] = last;
            serials.push(serial);
        }
    }
    serials
}

#[test]
fn the_sort_key_keeps_the_order_of_the_bytes() {
    // Without the head the order is the same, and slower to find.
    for (magnitude, head) in [
        (&[][..], 0),
        (&[1, 2, 3], 0x0102_0300_0000_0000),
        (&[1, 2, 3, 4, 5, 6, 7, 8], 0x0102_0304_0506_0708),
        (&[1, 2, 3, 4, 5, 6, 7, 8, 9], 0x0102_0304_0506_0708),
    ] {
        assert_eq!(SortedSerial::new(magnitude).head, head, "{magnitude:02x?}");
    }
    let mut serials = serials_alike_in_their_first_octets();
    serials.push(Vec::new());
    for a in &serials {
        for b in &serials {
            let (key_a, key_b) = (SortedSerial::new(a), SortedSerial::new(b));
            assert_eq!(key_a.cmp(&key_b), a.cmp(b), "{a:02x?} {b:02x?}");
            assert_eq!(key_a == key_b, a == b, "{a:02x?} {b:02x?}");
        }
    }
}

/// Every one is found, none that is only like them is, and each is refused if it is there
/// twice, in a list that is read as in one that is made.
#[test]
fn serials_alike_in_their_first_octets_are_told_apart() {
    let serials = serials_alike_in_their_first_octets();
    // With a sign pad where DER has one.
    let bodies: Vec<Vec<u8>> = serials
        .iter()
        .map(|serial| [&[0][..usize::from(serial[0] >= 0x80)], serial].concat())
        .collect();
    let mut wire: Vec<&[u8]> = bodies.iter().map(Vec::as_slice).collect();
    let at = Time::utc(2026, 1, 2, 0, 0, 0);
    let prepare = |serials: &[&[u8]]| {
        let mut list = CrlFixture::new(&issuer_dn(), 1.into(), at, at).unwrap();
        for serial in serials {
            list.revoke(SerialNumber::from_magnitude(serial), at, None);
        }
        list.prepare(
            SignatureAlgorithm::RsaPkcs1(straumr_crypto::hash::HashId::Sha256),
            &crate::x509::KeyIdentifier::from_bytes(&[1]).unwrap(),
        )
    };

    let read = CertificateRevocationList::from_der(wire_crl(&wire)).unwrap();
    let made = prepare(&wire).unwrap().finish(&[0]).unwrap();
    for crl in [read, made] {
        let entries = crl.entries();
        let listed = entries.iter().map(|entry| entry.serial.magnitude());
        assert!(listed.eq(serials.iter().map(Vec::as_slice)));
        for serial in &serials {
            assert!(crl.contains_serial(&SerialNumber::from_magnitude(serial)));
            let longer = [&serial[..], &[0]].concat();
            let mut other = serial.clone();
            *other.last_mut().unwrap() ^= 0x20;
            for near in [&longer[..], &other, &serial[..serial.len() - 1]] {
                let near = SerialNumber::from_magnitude(near);
                assert_eq!(
                    crl.contains_serial(&near),
                    serials.iter().any(|serial| serial == near.magnitude()),
                    "{near:?}"
                );
            }
        }
    }

    for body in &bodies {
        wire.push(body);
        let twice = Error::Malformed(Fault::CrlDuplicateSerial);
        assert_eq!(
            CertificateRevocationList::from_der(wire_crl(&wire)),
            Err(CrlError::Invalid(twice.clone())),
            "{body:02x?}"
        );
        assert_eq!(prepare(&wire).err(), Some(twice), "{body:02x?}");
        wire.pop();
    }
}

/// In a list that is read, an extension that is not supported is refused before a number
/// that is there twice. The builder refuses an over-wide number before
/// taking any entries, then rejects duplicate serials during preparation.
#[test]
fn what_is_refused_before_a_serial_listed_twice() {
    let at = Time::utc(2026, 1, 1, 0, 0, 0);
    let date = at.to_der_choice(TimeField::Time).unwrap();
    let entry = encode_sequence(&[encode_integer(&[5]), date].concat());
    let id = straumr_crypto::oid!(2, 5, 29, 99);
    let read = |critical| {
        let list = encode_sequence(&[entry.clone(), entry.clone()].concat());
        let extension = ext(id, critical, &[0x05, 0x00]);
        CertificateRevocationList::from_der(crl_der_with_splices(&list, &extension, &[]))
    };
    let twice = Error::Malformed(Fault::CrlDuplicateSerial);
    assert_eq!(read(false), Err(CrlError::Invalid(twice.clone())));
    assert_eq!(read(true), Err(CrlError::UnsupportedExtension(id.into())));

    assert!(matches!(
        CrlFixture::new(&issuer_dn(), CrlNumber::from_magnitude(&[0x80; 20]), at, at),
        Err(Error::Malformed(Fault::CrlNumberTooWide))
    ));
    let mut list = CrlFixture::new(&issuer_dn(), 1.into(), at, at).unwrap();
    list.revoke(SerialNumber::from_magnitude(&[5]), at, None)
        .revoke(SerialNumber::from_magnitude(&[5]), at, None);
    let algorithm = SignatureAlgorithm::RsaPkcs1(straumr_crypto::hash::HashId::Sha256);
    assert_eq!(
        list.prepare(
            algorithm,
            &crate::x509::KeyIdentifier::from_bytes(&[1]).unwrap()
        )
        .err(),
        Some(twice)
    );
}

#[test]
fn rejects_unknown_version() {
    // Forge a TBSCertList carrying version=99. RFC 5280 §5.1 only
    // defines v1 (absent) and v2 (1); anything else is malformed.
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let dn = issuer_dn();
    let algid = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );

    let mut body = Vec::new();
    body.extend_from_slice(&encode_integer(&[99])); // bogus version
    body.extend_from_slice(&algid);
    body.extend_from_slice(&dn.to_der());
    body.extend_from_slice(
        &Time::utc(2026, 1, 1, 0, 0, 0)
            .to_der_choice(TimeField::Time)
            .unwrap(),
    );
    let tbs = encode_sequence(&body);
    let sig = signer.sign_with_rng(&tbs, &mut signing_rng()).unwrap();
    let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());

    // Fail closed at the boundary.
    assert!(matches!(
        CertificateRevocationList::from_der(der),
        Err(CrlError::Invalid(Error::Malformed(Fault::CrlVersion)))
    ));
}

#[test]
fn rejects_unknown_revocation_reason() {
    // Forge a CRL entry with reason ENUMERATED = 255 - outside the
    // {0..=6, 8..=10} set defined by RFC 5280 §5.3.1.
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let dn = issuer_dn();
    let algid = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );

    // Build a revoked-cert entry by hand.
    let serial = encode_integer(&[0x07]);
    let rdate = Time::utc(2026, 1, 2, 0, 0, 0)
        .to_der_choice(TimeField::Time)
        .unwrap();
    let enumerated = encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x0a>(), &[0xff]);
    let mut ext_body = encode_oid(oid::CRL_REASON_CODE);
    ext_body.extend_from_slice(&encode_octet_string(&enumerated));
    let ext = encode_sequence(&ext_body);
    let exts = encode_sequence(&ext);
    let mut entry = Vec::new();
    entry.extend_from_slice(&serial);
    entry.extend_from_slice(&rdate);
    entry.extend_from_slice(&exts);
    let revoked = encode_sequence(&entry);
    let revoked_seq = encode_sequence(&revoked);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&encode_integer(&[1]));
    tbs_body.extend_from_slice(&algid);
    tbs_body.extend_from_slice(&dn.to_der());
    tbs_body.extend_from_slice(
        &Time::utc(2026, 1, 1, 0, 0, 0)
            .to_der_choice(TimeField::Time)
            .unwrap(),
    );
    tbs_body.extend_from_slice(&revoked_seq);
    let tbs = encode_sequence(&tbs_body);
    let sig = signer.sign_with_rng(&tbs, &mut signing_rng()).unwrap();
    let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());

    // Refused when the CRL is made: the entries are checked there.
    assert!(matches!(
        CertificateRevocationList::from_der(der),
        Err(CrlError::Entry(
            0,
            Error::Malformed(Fault::RevocationReason)
        ))
    ));
}

/// `entries()` used to be last-write-wins on a repeated `cRLReason`
/// and never called `finish()` on the entry or extension SEQUENCEs - a
/// parser differential on a *signed* object, and inconsistent with the
/// strict duplicate rejection in the top-level block. Two implementations
/// must not disagree on the revocation reason carried by the same DER.
#[test]
fn rejects_duplicate_crl_entry_extension() {
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let dn = issuer_dn();
    let algid = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );

    // One entry carrying cRLReason TWICE: keyCompromise then unspecified.
    let reason_ext = |code: u8| {
        let mut body = encode_oid(oid::CRL_REASON_CODE);
        body.extend_from_slice(&encode_octet_string(&encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0x0a>(),
            &[code],
        )));
        encode_sequence(&body)
    };
    let exts = encode_sequence(&[reason_ext(1), reason_ext(0)].concat());
    let mut entry = encode_integer(&[0x07]);
    entry.extend_from_slice(
        &Time::utc(2026, 1, 2, 0, 0, 0)
            .to_der_choice(TimeField::Time)
            .unwrap(),
    );
    let first = encode_sequence(&entry);
    entry.extend_from_slice(&exts);
    let revoked_seq = encode_sequence(&[first, encode_sequence(&entry)].concat());

    let mut tbs_body = encode_integer(&[1]);
    tbs_body.extend_from_slice(&algid);
    tbs_body.extend_from_slice(&dn.to_der());
    tbs_body.extend_from_slice(
        &Time::utc(2026, 1, 1, 0, 0, 0)
            .to_der_choice(TimeField::Time)
            .unwrap(),
    );
    tbs_body.extend_from_slice(&revoked_seq);
    let tbs = encode_sequence(&tbs_body);
    let sig = signer.sign_with_rng(&tbs, &mut signing_rng()).unwrap();
    let der = encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat());

    // Refused when the CRL is made: the entries are checked there.
    assert!(matches!(
        CertificateRevocationList::from_der(der),
        Err(CrlError::Entry(
            1,
            Error::Malformed(Fault::Extensions(
                ExtensionsField::CrlEntry,
                ExtensionsRule::Duplicate
            ))
        ))
    ));
}

/// Encodes one `Extension ::= SEQUENCE { OID, critical?, OCTET STRING }`.
fn ext(oid_arcs: Oid<'_>, critical: bool, value: &[u8]) -> Vec<u8> {
    let mut body = encode_oid(oid_arcs);
    if critical {
        body.extend_from_slice(&encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0x01>(),
            &[0xff],
        )); // BOOLEAN TRUE
    }
    body.extend_from_slice(&encode_octet_string(value));
    encode_sequence(&body)
}

/// Signs a `TBSCertList` carrying a top-level `crlExtensions [0]` built from
/// the concatenated `exts`, returning the full CRL DER (unparsed).
fn crl_der_with_extensions(exts: &[u8]) -> Vec<u8> {
    crl_der_with_splices(&[], exts, &[])
}

/// [`crl_der_with_extensions`] with `before` spliced in after
/// `thisUpdate` (ahead of `crlExtensions`) and `after` appended at the
/// end of the `TBSCertList`. An empty `exts` omits `crlExtensions`.
fn crl_der_with_splices(before: &[u8], exts: &[u8], after: &[u8]) -> Vec<u8> {
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let dn = issuer_dn();
    let algid = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&encode_integer(&[1]));
    tbs_body.extend_from_slice(&algid);
    tbs_body.extend_from_slice(&dn.to_der());
    tbs_body.extend_from_slice(
        &Time::utc(2026, 1, 1, 0, 0, 0)
            .to_der_choice(TimeField::Time)
            .unwrap(),
    );
    tbs_body.extend_from_slice(before);
    if !exts.is_empty() {
        // crlExtensions [0] EXPLICIT Extensions.
        let extensions = encode_sequence(exts);
        tbs_body.extend_from_slice(&encode_tlv(tag::Tag::context::<0>(), &extensions));
    }
    tbs_body.extend_from_slice(after);
    let tbs = encode_sequence(&tbs_body);
    let sig = signer.sign_with_rng(&tbs, &mut signing_rng()).unwrap();
    encode_sequence(&[tbs, algid, encode_bit_string(&sig)].concat())
}

/// Regression: the reader treated any tag other than `[0]`
/// after the revoked list as "no extensions" and never checked that
/// TBSCertList ended. A `[4] NULL` spliced in before `[0]` hid every CRL
/// extension - here an unrecognized *critical* one, which must fail
/// closed - and junk after `[0]` was accepted. Both must be rejected.
#[test]
fn tbs_cert_list_is_parsed_to_the_end() {
    let critical_unknown = ext(straumr_crypto::oid!(2, 5, 29, 99), true, &[0x05, 0x00]);
    let benign = ext(straumr_crypto::oid!(2, 5, 29, 98), false, &[0x05, 0x00]);
    let stray = [0xA4u8, 0x02, 0x05, 0x00];
    let junk = [0x05u8, 0x00];

    // Baselines: the splice helper itself produces acceptable CRLs.
    CertificateRevocationList::from_der(crl_der_with_splices(&[], &benign, &[])).unwrap();
    CertificateRevocationList::from_der(crl_der_with_splices(&[], &[], &[])).unwrap();
    assert_eq!(
        CertificateRevocationList::from_der(crl_der_with_splices(&[], &critical_unknown, &[])),
        Err(CrlError::UnsupportedExtension(
            straumr_crypto::oid!(2, 5, 29, 99).into()
        ))
    );

    for (before, exts, after, what) in [
        (
            &stray[..],
            &critical_unknown[..],
            &[][..],
            "[4] hiding a critical ext",
        ),
        (&stray[..], &benign[..], &[][..], "[4] before [0]"),
        (&[][..], &benign[..], &junk[..], "junk after [0]"),
        (&[][..], &benign[..], &stray[..], "[4] after [0]"),
        (&stray[..], &[][..], &[][..], "[4] with no [0]"),
        (&junk[..], &[][..], &[][..], "junk with no [0]"),
    ] {
        // `Malformed` for an unexpected element where `[0]` belongs, the
        // DER layer's `TrailingData` for bytes after it.
        assert!(
            matches!(
                CertificateRevocationList::from_der(crl_der_with_splices(before, exts, after)),
                Err(CrlError::Invalid(
                    Error::Malformed(Fault::Extensions(
                        ExtensionsField::Crl,
                        ExtensionsRule::Unexpected
                    )) | Error::Der(straumr_crypto::der::Error::TrailingData)
                ))
            ),
            "{what}"
        );
    }
}

#[test]
fn rejects_unknown_critical_crl_extension() {
    // A bogus critical top-level extension (OID 2.5.29.99) must cause the
    // CRL to be rejected at parse time (RFC 5280 §5.2 fail-closed).
    let der = crl_der_with_extensions(&ext(
        straumr_crypto::oid!(2, 5, 29, 99),
        true,
        &[0x05, 0x00],
    ));
    assert_eq!(
        CertificateRevocationList::from_der(der),
        Err(CrlError::UnsupportedExtension(
            straumr_crypto::oid!(2, 5, 29, 99).into()
        ))
    );
}

#[test]
fn rejects_delta_crl_indicator() {
    // deltaCRLIndicator (2.5.29.27) marks an unsupported delta CRL.
    let base_crl_number = encode_integer(&[0x01]);
    let der = crl_der_with_extensions(&ext(
        straumr_crypto::oid!(2, 5, 29, 27),
        true,
        &base_crl_number,
    ));
    assert_eq!(
        CertificateRevocationList::from_der(der),
        Err(CrlError::UnsupportedExtension(
            oid::DELTA_CRL_INDICATOR.into()
        ))
    );
}

#[test]
fn rejects_critical_issuing_distribution_point() {
    // A critical IDP narrows scope in ways we don't evaluate → fail closed.
    let idp = encode_sequence(&[]); // empty IssuingDistributionPoint SEQUENCE
    let der = crl_der_with_extensions(&ext(straumr_crypto::oid!(2, 5, 29, 28), true, &idp));
    assert_eq!(
        CertificateRevocationList::from_der(der),
        Err(CrlError::UnsupportedExtension(
            oid::ISSUING_DISTRIBUTION_POINT.into()
        ))
    );
}

/// A **non-critical** IDP is just as scope-narrowing as a critical
/// one. A CRL scoped `onlyContainsCACerts` legitimately omits revoked
/// end-entity serials; treating it as authoritative for everything its
/// issuer signed turns that absence into "not revoked" - an
/// under-revocation the operator believed they had covered.
#[test]
fn rejects_noncritical_issuing_distribution_point() {
    // IssuingDistributionPoint { onlyContainsCACerts [2] BOOLEAN TRUE }.
    let idp = encode_sequence(&encode_tlv(tag::Tag::context::<2>(), &[0xff]));
    let der = crl_der_with_extensions(&ext(straumr_crypto::oid!(2, 5, 29, 28), false, &idp));
    assert_eq!(
        CertificateRevocationList::from_der(der),
        Err(CrlError::UnsupportedExtension(
            oid::ISSUING_DISTRIBUTION_POINT.into()
        ))
    );
}

fn with_entry_extension(ext: &[u8]) -> Result<CertificateRevocationList, CrlError> {
    let algid = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let date = |month| {
        Time::utc(2026, month, 1, 0, 0, 0)
            .to_der_choice(TimeField::Time)
            .unwrap()
    };
    let entry = [encode_integer(&[7]), date(2), encode_sequence(ext)].concat();
    let tbs = [
        encode_integer(&[1]),
        algid.clone(),
        issuer_dn().to_der(),
        date(1),
        encode_sequence(&encode_sequence(&entry)),
    ]
    .concat();
    let crl = [encode_sequence(&tbs), algid, encode_bit_string(&[0])].concat();
    CertificateRevocationList::from_der(encode_sequence(&crl))
}

/// Each date and the issuer by its own name, in what is read and in what is written.
#[test]
fn a_broken_field_of_a_crl_is_named() {
    use TimeField::{NextUpdate, RevocationDate, ThisUpdate};
    let algid = algorithm_identifier(
        algorithm_oid::SHA256_WITH_RSA,
        straumr_crypto::der::Parameters::Null,
    );
    let good = Time::utc(2026, 1, 1, 0, 0, 0)
        .to_der_choice(TimeField::Time)
        .unwrap();
    let bad = encode_tlv(tag::Tag::UTC_TIME, b"261301000000Z");
    let read = |issuer: &DistinguishedName, broken: Option<TimeField>| {
        let date = |field| if broken == Some(field) { &bad } else { &good };
        let entry = [encode_integer(&[7]), date(RevocationDate).clone()].concat();
        let tbs = [
            encode_integer(&[1]),
            algid.clone(),
            issuer.to_der(),
            date(ThisUpdate).clone(),
            date(NextUpdate).clone(),
            encode_sequence(&encode_sequence(&entry)),
        ];
        let tbs = encode_sequence(&tbs.concat());
        let crl = [tbs, algid.clone(), encode_bit_string(&[0])].concat();
        CertificateRevocationList::from_der(encode_sequence(&crl)).map(drop)
    };
    assert_eq!(read(&issuer_dn(), None), Ok(()));
    for (issuer, rule) in [
        (DistinguishedName::new(), NameRule::Empty),
        (DistinguishedName::common_name("\n"), NameRule::Control),
    ] {
        let refused = CrlError::Issuer(NameField::Issuer.breaks(rule));
        assert_eq!(read(&issuer, None), Err(refused));
    }

    let from = Time::from_unix(UnixSecond::new(0));
    let late = Time::from_unix(Time::LAST_UTC_SECOND.checked_add(1).unwrap());
    let write = |this_update, next_update, date| {
        let mut list = CrlFixture::new(&issuer_dn(), 1.into(), this_update, next_update).unwrap();
        list.revoke(SerialNumber::from_magnitude(&[7]), date, None);
        list.prepare(
            SignatureAlgorithm::RsaPkcs1(straumr_crypto::hash::HashId::Sha256),
            &crate::x509::KeyIdentifier::from_bytes(&[1]).unwrap(),
        )
        .err()
    };
    assert_eq!(write(from, from, from), None);
    for (field, written) in [
        (ThisUpdate, write(late, late, from)),
        (NextUpdate, write(from, late, from)),
        (RevocationDate, write(from, from, late)),
    ] {
        let month = field.breaks(TimeRule::Month);
        assert_eq!(
            read(&issuer_dn(), Some(field)),
            Err(if field == RevocationDate {
                CrlError::Entry(0, month)
            } else {
                CrlError::Invalid(month)
            })
        );
        assert_eq!(written, Some(field.breaks(TimeRule::Year)));
    }
}

#[test]
fn only_concrete_revocation_reasons_round_trip() {
    use RevocationReason::*;
    for (code, reason) in [
        (1, KeyCompromise),
        (2, CACompromise),
        (3, AffiliationChanged),
        (4, Superseded),
        (5, CessationOfOperation),
        (6, CertificateHold),
        (9, PrivilegeWithdrawn),
        (10, AaCompromise),
    ] {
        let der = [0x0a, 1, code];
        assert_eq!(reason.to_der(), der);
        assert_eq!(RevocationReason::from_der(&der), Ok(Some(reason)));
    }
    assert!(matches!(
        RevocationReason::from_der(&[0x0a, 1, 0, 5, 0]),
        Err(Error::Der(_))
    ));
}

#[test]
fn removal_belongs_only_in_a_delta_crl() {
    let hold = RevocationReason::CertificateHold;
    let mut extension = crl_reason_extension(hold);
    let crl = with_entry_extension(&extension.to_der()).unwrap();
    assert_eq!(crl.entries()[0].reason, Some(hold));

    // Neither wire code can be supplied to the builder.
    extension.value = alloc::vec![0x0a, 1, 8];
    assert_eq!(
        with_entry_extension(&extension.to_der()),
        Err(CrlError::Entry(0, Error::Malformed(Fault::RemoveFromCrl)))
    );
    extension.value = alloc::vec![0x0a, 1, 0];
    let crl = with_entry_extension(&extension.to_der()).unwrap();
    assert_eq!(crl.entries()[0].reason, None);
}

/// An entry's extension is refused as an entry's, with its identifier,
/// and the reason never speaks of an algorithm.
#[test]
fn unsupported_entry_extensions_say_where_and_which() {
    for (id, critical) in [
        (straumr_crypto::oid!(2, 5, 29, 99), true),
        (oid::CERTIFICATE_ISSUER, true),
        (oid::CERTIFICATE_ISSUER, false),
    ] {
        let error = with_entry_extension(&ext(id, critical, &[0x05, 0x00])).unwrap_err();
        let CrlError::UnsupportedEntryExtension(0, extension) = &error else {
            panic!("{error:?}");
        };
        assert_eq!(extension.oid(), id);
        assert_eq!(
            alloc::format!("{error}"),
            "unsupported extension in CRL entry 0"
        );
    }
    for ignored in [straumr_crypto::oid!(2, 5, 29, 99), oid::INVALIDITY_DATE] {
        with_entry_extension(&ext(ignored, false, &[0x05, 0x00])).unwrap();
    }
}

/// RFC 5280 §§5.3.1 and 5.3.2 have both as non-critical, as §5.2 has the number of the
/// list and the identifier of its key.
#[test]
fn what_is_known_and_never_critical_is_refused_as_critical() {
    let reason = crl_reason_extension(RevocationReason::KeyCompromise).value;
    let date = Time::utc(2026, 1, 1, 0, 0, 0)
        .to_generalized_time(TimeField::Time)
        .unwrap();
    for (id, value, fault) in [
        (oid::CRL_REASON_CODE, reason, Fault::CriticalReason),
        (oid::INVALIDITY_DATE, date, Fault::CriticalInvalidityDate),
    ] {
        with_entry_extension(&ext(id, false, &value)).unwrap();
        assert_eq!(
            with_entry_extension(&ext(id, true, &value)),
            Err(CrlError::Entry(0, Error::Malformed(fault)))
        );
    }
    let key = encode_sequence(&[]);
    let of = |critical| {
        let extension = ext(oid::AUTHORITY_KEY_IDENTIFIER, critical, &key);
        CertificateRevocationList::from_der(crl_der_with_extensions(&extension))
    };
    of(false).unwrap();
    assert_eq!(
        of(true),
        Err(CrlError::Invalid(Error::Malformed(
            Fault::CriticalAuthorityKeyIdentifier
        )))
    );
}

#[test]
fn extensions_with_identifiers_of_any_size() {
    for id in oid::of_any_size() {
        let of = |critical| ext(id.as_oid(), critical, &[0x05, 0x00]);
        CertificateRevocationList::from_der(crl_der_with_extensions(&of(false))).unwrap();
        with_entry_extension(&of(false)).unwrap();
        let refused = UnsupportedExtension::from(id.as_oid());
        assert_eq!(
            CertificateRevocationList::from_der(crl_der_with_extensions(&of(true))),
            Err(CrlError::UnsupportedExtension(refused.clone()))
        );
        assert_eq!(
            with_entry_extension(&of(true)),
            Err(CrlError::UnsupportedEntryExtension(0, refused))
        );
        let twice = [of(false), of(false)].concat();
        assert!(CertificateRevocationList::from_der(crl_der_with_extensions(&twice)).is_err());
    }
}

#[test]
fn accepts_known_noncritical_crl_extensions() {
    // cRLNumber (2.5.29.20) + authorityKeyIdentifier (2.5.29.35), both
    // non-critical, are recognized and accepted.
    let crl_number = ext(
        straumr_crypto::oid!(2, 5, 29, 20),
        false,
        &encode_integer(&[0x2a]),
    );
    let aki = ext(
        straumr_crypto::oid!(2, 5, 29, 35),
        false,
        &encode_sequence(&[]),
    );
    let der = crl_der_with_extensions(&[crl_number, aki].concat());
    let crl = CertificateRevocationList::from_der(der).expect("known exts accepted");
    // And the parsed CRL still behaves normally.
    assert!(crl.entries().is_empty());
    assert_eq!(crl.crl_number(), Some(&CrlNumber::from(0x2a)));
}

#[test]
fn wide_numbers_and_external_serials() {
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let make = |number| {
        CrlFixture::new(
            &issuer_dn(),
            number,
            Time::from_unix(UnixSecond::new(1)),
            Time::from_unix(UnixSecond::new(100)),
        )
    };
    let number = CrlNumber::from_magnitude(&[0xff; 19]);
    let next = number.successor();
    assert!(next > number);
    assert_eq!(next.magnitude(), &[&[1][..], &[0; 19]].concat());
    let serial = SerialNumber::from_magnitude(&[0xff; 21]);
    let mut builder = make(next.clone()).unwrap();
    builder.revoke(serial.clone(), Time::from_unix(UnixSecond::new(1)), None);
    let list = builder.sign_with_rng(&signer, &mut signing_rng()).unwrap();
    assert_eq!(list.crl_number(), Some(&next));
    assert!(list.contains_serial(&serial));
    assert_eq!(list.entries()[0].serial, serial);
    let wide = CrlNumber::from_magnitude(&[0xff; 20]).successor();
    assert_eq!(wide.magnitude(), &[&[1][..], &[0; 20]].concat());
    assert_eq!(
        read_number(&encode_integer(wide.magnitude())),
        Ok(wide.clone())
    );
    for n in [CrlNumber::from_magnitude(&[0x80; 20]), wide] {
        assert!(matches!(
            make(n),
            Err(Error::Malformed(Fault::CrlNumberTooWide))
        ));
    }
}

/// `CrlFixture` emits a non-critical `cRLNumber`
/// (RFC 5280 §5.2.3) that survives sign → parse → verify, alongside the
/// revoked entries.
#[test]
fn builder_emits_crl_number() {
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let dn = issuer_dn();
    for (number, magnitude) in [
        (0u64, alloc::vec![0x00u8]),
        (0x2a, alloc::vec![0x2a]),
        (0x80, alloc::vec![0x80]),
        (0x1_0000, alloc::vec![0x01, 0x00, 0x00]),
        (u64::MAX, alloc::vec![0xff; 8]),
    ] {
        let mut b = CrlFixture::new(
            &dn,
            number.into(),
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2026, 12, 31, 0, 0, 0),
        )
        .unwrap();
        b.revoke(
            SerialNumber::from_magnitude(&[0x07]),
            Time::utc(2026, 2, 1, 0, 0, 0),
            None,
        );
        let crl = b.sign_with_rng(&signer, &mut signing_rng()).unwrap();
        // Re-parse from DER and verify.
        let parsed = CertificateRevocationList::from_der(crl.to_der().to_vec()).unwrap();
        parsed.verify_signature_with(&signer.public_key()).unwrap();
        assert_eq!(parsed.crl_number().unwrap().magnitude(), magnitude);
        assert!(parsed.contains_serial(&SerialNumber::from_magnitude(&[0x07])));
        assert_eq!(parsed.entries().len(), 1);
    }

    // The two-phase path carries it too.
    let b = CrlFixture::new(
        &dn,
        5.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    let prepared = b
        .prepare(
            SignatureAlgorithm::RsaPkcs1(straumr_crypto::hash::HashId::Sha256),
            &crate::x509::KeyIdentifier::from_bytes(&[1]).unwrap(),
        )
        .unwrap();
    let sig = signer
        .sign_with_rng(prepared.tbs(), &mut signing_rng())
        .unwrap();
    let crl = prepared.finish(&sig).unwrap();
    let parsed = CertificateRevocationList::from_der(crl.to_der().to_vec()).unwrap();
    assert_eq!(parsed.crl_number(), Some(&CrlNumber::from(0x05)));

    // An explicitly supplied first number survives local signing.
    let crl = CrlFixture::new(
        &dn,
        1.into(),
        Time::utc(2026, 1, 1, 0, 0, 0),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap()
    .sign_with_rng(&signer, &mut signing_rng())
    .unwrap();
    assert_eq!(crl.crl_number(), Some(&CrlNumber::from(0x01)));
}

#[test]
fn rejects_critical_crl_number() {
    // cRLNumber MUST be non-critical (RFC 5280 §5.2.3): a critical instance
    // is malformed.
    let der = crl_der_with_extensions(&ext(
        straumr_crypto::oid!(2, 5, 29, 20),
        true,
        &encode_integer(&[0x01]),
    ));
    assert!(matches!(
        CertificateRevocationList::from_der(der),
        Err(CrlError::Invalid(Error::Malformed(
            Fault::CriticalCrlNumber
        )))
    ));
}

#[test]
fn empty_crl_has_no_entries() {
    let key = rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let dn = issuer_dn();
    let until = Time::utc(2099, 1, 1, 0, 0, 0);
    let b = || CrlFixture::new(&dn, 1.into(), Time::utc(2026, 1, 1, 0, 0, 0), until).unwrap();
    for (b, next) in [(b(), Some(until)), (b().undated(), None)] {
        let crl = b.sign_with_rng(&signer, &mut signing_rng()).unwrap();
        assert!(crl.entries().is_empty());
        assert!(!crl.contains_serial(&SerialNumber::from_magnitude(&[0x42])));
        assert_eq!(crl.next_update(), next);
    }
}

/// A list that ends before it begins is never current, so it says nothing. One that
/// ends as it begins is, once.
#[test]
fn a_crl_does_not_end_before_it_begins() {
    let begins = Time::utc(2026, 1, 1, 0, 0, 0);
    for (ends, expected) in [
        (
            Time::utc(2025, 12, 31, 23, 59, 59),
            Err(Error::Malformed(Fault::CrlWindow)),
        ),
        (begins, Ok(())),
    ] {
        let built = CrlFixture::new(&issuer_dn(), 1.into(), begins, ends);
        assert_eq!(built.map(drop), expected);
        let next = ends.to_der_choice(TimeField::Time).unwrap();
        let read = CertificateRevocationList::from_der(crl_der_with_splices(&next, &[], &[]));
        assert_eq!(read.map(drop), expected.map_err(CrlError::Invalid));
    }
}

#[test]
fn a_crl_is_signed() {
    let from = Time::utc(2026, 1, 1, 0, 0, 0);
    let prepared = CrlFixture::new(&issuer_dn(), 1.into(), from, from)
        .unwrap()
        .prepare(
            SignatureAlgorithm::RsaPkcs1(straumr_crypto::hash::HashId::Sha256),
            &crate::x509::KeyIdentifier::from_bytes(&[1]).unwrap(),
        )
        .unwrap();
    let (tbs, algorithm) = (
        prepared.tbs.clone(),
        prepared.algorithm.algorithm_identifier(),
    );
    assert!(prepared.finish(&[]).is_err());
    let unsigned = encode_sequence(&[tbs, algorithm, encode_bit_string(&[])].concat());
    assert_eq!(
        CertificateRevocationList::from_der(unsigned),
        Err(CrlError::Invalid(Error::Malformed(Fault::EmptySignature)))
    );
}

/// A list that nobody could read, or that is nobody's, is not begun.
#[test]
fn a_crl_has_an_issuer_that_can_be_read() {
    let new = |issuer: &dyn ToName| {
        CrlFixture::new(
            issuer,
            1.into(),
            Time::utc(2026, 1, 1, 0, 0, 0),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .map(drop)
    };
    assert_eq!(new(&issuer_dn()), Ok(()));
    assert_eq!(new(&issuer_dn().to_name().unwrap()), Ok(()));
    assert_eq!(
        new(&DistinguishedName::new()),
        Err(Error::Malformed(Fault::Name(
            NameField::Issuer,
            NameRule::Empty
        )))
    );
    assert_eq!(
        new(&DistinguishedName::common_name("two\nlines")),
        Err(Error::Malformed(Fault::Name(
            NameField::Issuer,
            NameRule::Control
        )))
    );
    let blank = DistinguishedName::common_name(" ").to_der();
    let blank = Name::from_der(&blank).unwrap();
    assert_eq!(
        new(&blank),
        Err(Error::Malformed(Fault::Name(
            NameField::Issuer,
            NameRule::Blank
        )))
    );
}
