//! The checks here use the public grant and preparation paths. Peer fixtures
//! in the reader tests can deliberately violate every one of these rules.
use super::*;
use crate::OcspSigner;
use crate::test_dates::validity;
use crate::x509::extension::{basic_constraints, extended_key_usage, key_usage, name_constraints};
use straumr_base::time::UnixSecond;
use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

fn key(seed: u8) -> EcdsaPrivateKey {
    EcdsaPrivateKey::try_generate(
        CurveId::P256,
        &mut straumr_test_crypto::drbg(b"issuance", &[seed]),
    )
    .unwrap()
}
const CA: DeclaredRole = DeclaredRole::Ca { path_len: None };
fn root(key: &EcdsaPrivateKey) -> Issuer<'_> {
    let signer = CertSigner::Ecdsa(key);
    let name = DistinguishedName::common_name("root");
    let cert = Issuer::self_signed(
        signer,
        Profile::new(&name, &signer.public_key(), &validity(), 1, CA),
    )
    .unwrap();
    Issuer::from_certificate(&cert, signer).unwrap()
}

#[test]
fn grants_bind_names_keys_identifiers_and_signatures() {
    let (a, b) = (key(1), key(2));
    let ca = root(&a);
    let other = CertSigner::Ecdsa(&b);
    let issuer = ca.certificate();
    assert!(matches!(
        Issuer::from_certificate(issuer, other),
        Err(IssueError::Invalid(Error::KeyMismatch))
    ));
    let id = issuer.subject_key_identifier().unwrap().unwrap();
    assert_eq!(id, KeyIdentifier::of(issuer.decoded_key()).unwrap());
    for bit in [KeyUsageBit::KeyCertSign, KeyUsageBit::CrlSign] {
        assert!(issuer.key_usage().is_set(bit));
    }
    let dates = validity();
    let (start, end) = (dates.not_before(), dates.not_after());
    let subject = DistinguishedName::common_name("leaf");
    let public = other.public_key();
    let profile = || Profile::new(&subject, &public, &dates, 2, DeclaredRole::EndEntity);
    assert!(Issuer::prepare_self_signed(ca.signer(), profile()).is_err());
    let wrong = |bytes: &[u8]| other.sign(bytes).unwrap();
    let bad = ca.prepare(profile()).unwrap();
    let sig = wrong(bad.tbs());
    assert!(bad.finish(&sig).is_err());
    let leaf = ca.issue(profile()).unwrap();
    assert_eq!(leaf.issuer_der(), issuer.subject_der());
    assert!(
        leaf.extensions()
            .contains(&extension::authority_key_identifier(&id))
    );
    leaf.verify_signature_with(issuer.decoded_key()).unwrap();
    let end_entity = Issuer::from_certificate(&leaf, other).unwrap();
    assert!(matches!(
        end_entity.prepare(profile()),
        Err(IssueError::NotCa)
    ));
    assert!(end_entity.crl(1.into(), start, end).is_err());
    let list = ca.crl(1.into(), start, end).unwrap().prepare().unwrap();
    let sig = wrong(list.tbs());
    assert!(list.finish(&sig).is_err());
    let list = ca.crl(1.into(), start, end).unwrap().sign().unwrap();
    list.verify_signature_with(issuer.decoded_key()).unwrap();
    assert_eq!(list.issuer(), &issuer.subject());
    let response = || {
        ca.ocsp(&leaf, OcspCertStatus::Good, start, Some(end))
            .unwrap()
    };
    let data = response().prepare().unwrap();
    let sig = wrong(data.tbs());
    assert!(data.finish(&sig).is_err());
    assert!(response().delegated(&end_entity).prepare().is_err());
    assert!(
        root(&b)
            .ocsp(&leaf, OcspCertStatus::Good, start, None)
            .is_err()
    );
    let good = |resp: OcspResponse| {
        resp.check_for_cert(&leaf, issuer, &start)
            .unwrap()
            .require_good()
            .unwrap()
    };
    assert_eq!(good(response().sign().unwrap()), OcspSigner::Issuer);
    let delegate = ca
        .issue(Profile::from_extensions(
            &subject,
            &public,
            &dates,
            3,
            &[extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap()],
        ))
        .unwrap();
    let signer = Issuer::from_certificate(&delegate, other).unwrap();
    assert_eq!(
        good(response().delegated(&signer).sign().unwrap()),
        OcspSigner::Delegated(delegate)
    );
}

#[test]
fn grants_check_authority_before_releasing_bytes() {
    let (a, b) = (key(3), key(4));
    let signer = CertSigner::Ecdsa(&a);
    let name = DistinguishedName::common_name("ca");
    let dates = validity();
    let root = Issuer::self_signed(
        signer,
        Profile::from_extensions(
            &name,
            &signer.public_key(),
            &dates,
            1,
            &[
                basic_constraints(DeclaredRole::Ca {
                    path_len: Some(crate::x509::CertificateCount(1)),
                }),
                key_usage(KeyUsageBits::KEY_CERT_SIGN).unwrap(),
                name_constraints(ConstraintSet {
                    permitted: &[Subtree::Dns("example.org".into())],
                    excluded: &[],
                })
                .unwrap(),
            ],
        ),
    )
    .unwrap();
    let ca = Issuer::from_certificate(&root, signer).unwrap();
    assert!(matches!(
        ca.crl(1.into(), dates.not_before(), dates.not_after()),
        Err(IssueError::Usage)
    ));
    let child = CertSigner::Ecdsa(&b);
    let key = child.public_key();
    let subject = DistinguishedName::common_name("sub");
    let profile = |role| Profile::new(&subject, &key, &dates, 2, role);
    assert!(matches!(
        ca.prepare(profile(DeclaredRole::Ca {
            path_len: Some(crate::x509::CertificateCount(1))
        })),
        Err(IssueError::PathLength)
    ));
    let sub = ca.issue(profile(CA)).unwrap();
    assert_eq!(
        sub.ca_status(),
        CaStatus::Ca {
            path_len: Some(crate::x509::CertificateCount(0))
        }
    );
    assert!(matches!(
        Issuer::from_certificate(&sub, child)
            .unwrap()
            .prepare(profile(CA)),
        Err(IssueError::PathLength)
    ));
    let leaf = || profile(DeclaredRole::EndEntity);
    let outside = GeneralName::dns("other.org").unwrap();
    assert!(matches!(
        ca.prepare(leaf().with_names(&[outside]).unwrap()),
        Err(IssueError::Constraints)
    ));
    let grant = ca
        .issue(
            leaf()
                .with_names(&[GeneralName::dns("www.example.org").unwrap()])
                .unwrap(),
        )
        .unwrap();
    assert!(
        ca.ocsp(&grant, OcspCertStatus::Good, dates.not_before(), None)
            .unwrap()
            .prepare()
            .is_err()
    );
    let invalid = Validity::new(Time::from_unix(UnixSecond::new(0)), dates.not_after()).unwrap();
    assert!(matches!(
        ca.prepare(Profile::new(&subject, &key, &invalid, 2, CA)),
        Err(IssueError::Validity)
    ));
    for extension in [
        key_usage(KeyUsageBits::KEY_CERT_SIGN).unwrap(),
        extension::authority_key_identifier(&KeyIdentifier::of(&key).unwrap()),
    ] {
        assert!(
            ca.prepare(Profile::from_extensions(
                &subject,
                &key,
                &dates,
                3,
                &[extension]
            ))
            .is_err()
        );
    }
}

/// A CA for servers of one domain needs no purpose of its own to delegate its OCSP
/// responses, and the responder needs no host name.
#[test]
fn a_constrained_ca_can_delegate_its_status_responses() {
    let (a, b) = (key(6), key(7));
    let signer = CertSigner::Ecdsa(&a);
    let dates = validity();
    let root = Issuer::self_signed(
        signer,
        Profile::from_extensions(
            &DistinguishedName::common_name("servers"),
            &signer.public_key(),
            &dates,
            1,
            &[
                basic_constraints(CA),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                name_constraints(ConstraintSet {
                    permitted: &[Subtree::Dns(DnsBase::parse("example.org").unwrap())],
                    excluded: &[],
                })
                .unwrap(),
            ],
        ),
    )
    .unwrap();
    let ca = Issuer::from_certificate(&root, signer).unwrap();
    let other = CertSigner::Ecdsa(&b);
    let public = other.public_key();
    let subject = DistinguishedName::common_name("status service");
    let grant = |role, purpose| {
        ca.issue(Profile::from_extensions(
            &subject,
            &public,
            &dates,
            2,
            &[
                basic_constraints(role),
                extended_key_usage(&[purpose]).unwrap(),
            ],
        ))
    };
    let responder = grant(DeclaredRole::EndEntity, oid::ID_KP_OCSP_SIGNING).unwrap();
    for (role, purpose) in [
        (CA, oid::ID_KP_OCSP_SIGNING),
        (DeclaredRole::EndEntity, oid::ID_KP_CLIENT_AUTH),
    ] {
        assert!(matches!(grant(role, purpose), Err(IssueError::Usage)));
    }
    // A server without a host is refused as before.
    assert!(matches!(
        grant(DeclaredRole::EndEntity, oid::ID_KP_SERVER_AUTH),
        Err(IssueError::Constraints)
    ));
    let leaf = ca
        .issue(
            Profile::new(&subject, &public, &dates, 3, DeclaredRole::EndEntity)
                .with_names(&[GeneralName::dns("www.example.org").unwrap()])
                .unwrap(),
        )
        .unwrap();
    let from = dates.not_before();
    let delegate = Issuer::from_certificate(&responder, other).unwrap();
    let response = ca
        .ocsp(&leaf, OcspCertStatus::Good, from, None)
        .unwrap()
        .delegated(&delegate)
        .sign()
        .unwrap();
    let checked = response.check_for_cert(&leaf, &root, &from).unwrap();
    assert_eq!(
        checked.require_good().unwrap(),
        OcspSigner::Delegated(responder)
    );
}

/// Nobody can say that a name with an attribute that is not read here is inside of a
/// constraint on such names. Where there is none, others may read it.
#[test]
fn an_unread_directory_name_is_not_granted_under_a_constraint_on_those() {
    use straumr_crypto::der::{encode_integer, encode_oid, encode_sequence, encode_tlv, tag};
    let a = key(11);
    let signer = CertSigner::Ecdsa(&a);
    let dates = validity();
    let subject = DistinguishedName::common_name("inside");
    let public = signer.public_key();
    let unread = [
        encode_oid(straumr_crypto::oid!(1, 2, 3, 4)),
        encode_integer(&[1]),
    ];
    let unread = encode_sequence(&encode_tlv(
        tag::Tag::SET,
        &encode_sequence(&unread.concat()),
    ));
    assert_eq!(Name::from_der(&unread).err(), Some(Error::UnsupportedName));
    let names = Extension {
        oid: oid::SUBJECT_ALT_NAME.into(),
        critical: false,
        value: encode_sequence(&encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<{ GeneralNameForm::Directory as u8 }>(),
            &unread,
        )),
    };
    let elsewhere = DistinguishedName::common_name("elsewhere").to_name();
    let elsewhere = [Subtree::Directory(elsewhere.unwrap())];
    let hosts = [Subtree::Dns(DnsBase::parse("example.org").unwrap())];
    for (excluded, granted) in [(&hosts, true), (&elsewhere, false)] {
        let root = Issuer::self_signed(
            signer,
            Profile::from_extensions(
                &DistinguishedName::common_name("root"),
                &public,
                &dates,
                1,
                &[
                    basic_constraints(CA),
                    name_constraints(ConstraintSet {
                        permitted: &[],
                        excluded,
                    })
                    .unwrap(),
                ],
            ),
        )
        .unwrap();
        let ca = Issuer::from_certificate(&root, signer).unwrap();
        let grant = |extensions: &[Extension]| {
            ca.prepare(Profile::from_extensions(
                &subject, &public, &dates, 2, extensions,
            ))
            .map(drop)
        };
        grant(&[]).unwrap();
        let said = grant(core::slice::from_ref(&names));
        if granted {
            said.unwrap();
        } else {
            assert!(matches!(said, Err(IssueError::Constraints)), "{said:?}");
        }
    }
}

#[test]
fn encoded_names_cannot_bypass_the_issuance_profile() {
    use straumr_crypto::der::{encode_sequence, encode_tlv};
    let a = key(5);
    let ca = root(&a);
    let name = DistinguishedName::common_name("holder");
    let signer = CertSigner::Ecdsa(&a);
    for bad in [
        "two words.example",
        "bad*.example",
        "-a.example",
        "*.127.0.0.1",
    ] {
        assert!(GeneralName::dns(bad).is_err());
    }
    for bad in [
        "nobody",
        "a b@host",
        "a..b@host",
        "a@bad host",
        "a@127.0.0.1",
    ] {
        assert!(GeneralName::email(bad).is_err());
    }
    for (form, bad) in [
        (GeneralNameForm::Dns, "two words.example"),
        (GeneralNameForm::Email, "a b@example.org"),
    ] {
        let ext = Extension {
            oid: oid::SUBJECT_ALT_NAME.into(),
            critical: false,
            value: encode_sequence(&encode_tlv(
                straumr_crypto::der::tag::Tag::new(form as u8).unwrap(),
                bad.as_bytes(),
            )),
        };
        assert!(
            CertificationRequest::prepare(
                signer.algorithm(),
                &name,
                &signer.public_key(),
                core::slice::from_ref(&ext)
            )
            .is_err()
        );
        assert!(
            ca.prepare(Profile::from_extensions(
                &name,
                &signer.public_key(),
                &validity(),
                2,
                &[ext]
            ))
            .is_err()
        );
    }
}

#[test]
fn imported_identifier_is_authoritative_for_certificates_and_lists() {
    let key = key(8);
    let signer = CertSigner::Ecdsa(&key);
    let id = KeyIdentifier::from_bytes(b"assigned by another CA").unwrap();
    let dates = validity();
    let root = Certificate::fixture_self(
        &signer,
        &DistinguishedName::common_name("imported"),
        &dates,
        1,
        &[
            basic_constraints(CA),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            extension::subject_key_identifier(&id),
        ],
    )
    .unwrap();
    let issuer = Issuer::from_certificate(&root, signer).unwrap();
    let subject = DistinguishedName::common_name("child");
    let public = signer.public_key();
    let profile = || Profile::new(&subject, &public, &dates, 2, DeclaredRole::EndEntity);
    let prepared = issuer.prepare(profile()).unwrap();
    let signature = signer.sign(prepared.tbs()).unwrap();
    let child = prepared.finish(&signature).unwrap();
    assert_eq!(child, issuer.issue(profile()).unwrap());
    let aki = extension::authority_key_identifier(&id);
    assert!(child.extensions().contains(&aki));
    let list = issuer
        .crl(1.into(), dates.not_before(), dates.not_after())
        .unwrap()
        .sign()
        .unwrap();
    let encoded = aki.to_der();
    assert!(list.to_der().windows(encoded.len()).any(|w| w == encoded));
}

#[test]
fn approved_request_uses_the_same_grant_and_name_checks() {
    let (a, b) = (key(9), key(10));
    let ca = root(&a);
    let signer = CertSigner::Ecdsa(&b);
    let name = DistinguishedName::common_name("holder")
        .with_email_address(Mailbox::parse("a@host.test").unwrap());
    let names = GeneralName::hosts(["BÜCHER.test", "::1", "*.host.test"]).unwrap();
    let request = CertificationRequest::create(&signer, &name, &names).unwrap();
    let verified = request.verify_self_signed().unwrap();
    let grant = verified
        .review(DeclaredRole::EndEntity)
        .unwrap()
        .authorize(|review| {
            review.alt_names() == names && review.public_key() == &signer.public_key()
        })
        .unwrap();
    let dates = validity();
    let cert = ca
        .issue(Profile::from_request(grant, &dates, 4).unwrap())
        .unwrap();
    assert_eq!(&cert.subject(), request.subject());
    assert!(cert.subject_public_key_matches(verified.public_key()));
    assert!(
        cert.extensions()
            .contains(&extension::subject_alt_name(&names).unwrap())
    );
    assert!(DnsBase::parse("bad label.example").is_err());
    assert!(UriBase::parse("https://host.test").is_err());
    assert!(EmailBase::parse("a b@host.test").is_err());
    let mut constraints = name_constraints(ConstraintSet {
        permitted: &[Subtree::Dns(DnsBase::parse("valid.test").unwrap())],
        excluded: &[],
    })
    .unwrap();
    let pos = constraints
        .value
        .windows(5)
        .position(|v| v == b"valid")
        .unwrap();
    constraints.value[pos + 1] = b' ';
    assert!(
        ca.prepare(Profile::from_extensions(
            &name,
            &signer.public_key(),
            &dates,
            5,
            &[basic_constraints(CA), constraints]
        ))
        .is_err()
    );
    assert!(matches!(
        ca.prepare(Profile::from_extensions(
            &name,
            &signer.public_key(),
            &dates,
            6,
            &[key_usage(KeyUsageBits::KEY_ENCIPHERMENT).unwrap()]
        )),
        Err(IssueError::Usage)
    ));
}
