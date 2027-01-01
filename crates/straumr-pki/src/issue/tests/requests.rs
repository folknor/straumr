//! Certificates from requests.
use super::*;
use crate::x509::csr::attributes;
use crate::x509::csr::tests::{dns, ec_signer_key, sign};
use crate::x509::fault::{NameField, NameRule, TextName};
use alloc::vec::Vec;
use straumr_crypto::der::{
    Oid, encode_bit_string, encode_integer, encode_oid, encode_sequence, encode_tlv, tag,
};

fn issue(signer: &CertSigner, csr: &CertificationRequest) -> Result<Certificate, Error> {
    let validity = crate::test_dates::validity();
    let issuer = DistinguishedName::common_name("Issuing CA");
    Certificate::fixture(
        signer,
        &issuer,
        crate::issue::Profile::from_request(
            csr.verify_self_signed()?
                .review(crate::x509::DeclaredRole::EndEntity)?
                .authorize(|_| true)
                .unwrap(),
            &validity,
            7,
        ),
    )
}

/// What the CA is shown is what it certifies, down to the bytes: names of
/// every form, in their order, twice if they are there twice.
#[test]
fn a_certificate_has_the_names_of_the_request() {
    let key = ec_signer_key();
    let signer = CertSigner::Ecdsa(&key);
    let atv = |id: Oid<'_>, text: &str| {
        encode_sequence(
            &[
                encode_oid(id),
                encode_tlv(tag::Tag::UTF8_STRING, text.as_bytes()),
            ]
            .concat(),
        )
    };
    let rdn = [atv(oid::COMMON_NAME, "x"), atv(oid::ORGANIZATION, "Corp")].concat();
    let directory = Name::from_der(&encode_sequence(&encode_tlv(tag::Tag::SET, &rdn))).unwrap();
    let names = [
        dns("Host.Example."),
        GeneralName::Ip(core::net::Ipv6Addr::LOCALHOST.into()),
        GeneralName::Email("a@host.example".into()),
        dns("host.example"),
        GeneralName::DirectoryName(directory),
        GeneralName::Uri("https://host.example/".into()),
        GeneralName::Ip([10, 0, 0, 1].into()),
        dns("host.example"),
    ];
    let mut san = extension::subject_alt_name(&names).unwrap();
    for (subject, critical) in [
        (DistinguishedName::new(), true),
        (DistinguishedName::common_name("host"), false),
    ] {
        // Whether it is critical is decided by the certificate.
        san.critical = !critical;
        let exts = core::slice::from_ref(&san);
        let csr = CertificationRequest::create_with_extensions(&signer, &subject, exts).unwrap();
        assert_eq!(csr.requested_alt_names().unwrap(), names);
        let extensions = issue(&signer, &csr).unwrap().extensions();
        let issued = extensions.iter().find(|e| e.oid == san.oid).unwrap();
        assert_eq!(issued.value, san.value);
        assert_eq!(issued.critical, critical);
    }
    let hosts = ["10.0.0.1", "host.example"];
    let csr =
        CertificationRequest::request_hosts(&signer, &DistinguishedName::new(), &hosts).unwrap();
    assert_eq!(
        csr.requested_alt_names().unwrap(),
        [GeneralName::Ip([10, 0, 0, 1].into()), dns("host.example")]
    );
    issue(&signer, &csr).unwrap();
}

/// Nobody signs a request with names that a CA has to refuse. If somebody else
/// did, they are not left out without a word.
#[test]
fn a_name_that_no_ca_takes_is_not_requested() {
    let key = ec_signer_key();
    let signer = CertSigner::Ecdsa(&key);
    let subject = DistinguishedName::common_name("x").to_name().unwrap();
    for bad in ["", " ", "a..b", "a.*.example", "10.1", "010.0.0.1"] {
        let refused = CertificationRequest::request_hosts(&signer, &subject, &["a.example", bad]);
        assert_eq!(refused, Err(Error::Malformed(Fault::HostName)), "{bad:?}");
    }
    let san = |entries: &[Vec<u8>]| Extension {
        oid: oid::SUBJECT_ALT_NAME.into(),
        critical: false,
        value: encode_sequence(&entries.concat()),
    };
    let blank = encode_sequence(&encode_tlv(
        tag::Tag::SET,
        &encode_sequence(
            &[
                encode_oid(oid::COMMON_NAME),
                encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x0c>(), &[]),
            ]
            .concat(),
        ),
    ));
    let foreign = encode_tlv(
        straumr_crypto::der::tag::Tag::fixed::<0x88>(),
        &[0x2b, 6, 1],
    );
    for (ext, signed, read) in [
        (
            san(&[]),
            false,
            Some(Error::Malformed(Fault::EmptyAltNames)),
        ),
        // Others can read it.
        (
            san(&[dns("a.example").to_der(), foreign.clone()]),
            true,
            Some(Error::UnsupportedName),
        ),
        (
            san(&[foreign, dns("").to_der()]),
            false,
            Some(Error::Malformed(Fault::AltNameBlank(TextName::Dns))),
        ),
        // This one can be read, and is not signed.
        (
            san(&[encode_tlv(
                straumr_crypto::der::tag::Tag::fixed::<0xa4>(),
                &blank,
            )]),
            false,
            None,
        ),
    ] {
        let exts = core::slice::from_ref(&ext);
        let created = CertificationRequest::create_with_extensions(&signer, &subject, exts);
        assert_eq!(created.is_ok(), signed, "{ext:02x?}");
        let der = sign(
            &signer,
            &subject,
            exts,
            &mut straumr_test_crypto::drbg(b"csr", b"sign"),
        )
        .unwrap();
        let csr = CertificationRequest::from_der(der);
        if let Some(expected) = read.clone().filter(|e| *e != Error::UnsupportedName) {
            assert_eq!(csr.unwrap_err(), expected, "{ext:02x?}");
            continue;
        }
        let csr = csr.unwrap();
        assert_eq!(
            csr.requested_alt_names().is_none(),
            read.is_some(),
            "{ext:02x?}"
        );
        assert_eq!(
            issue(&signer, &csr).err(),
            Some(read.unwrap_or(Error::Malformed(Fault::Name(
                NameField::AltName,
                NameRule::Blank
            ))))
        );
    }

    // A subject that is there and names nobody, beside a host.
    let blank = Name::from_der(&blank).unwrap();
    let hosts = ["a.example"];
    assert_eq!(
        CertificationRequest::request_hosts(&signer, &blank, &hosts),
        Err(NameField::Subject.breaks(NameRule::Blank))
    );
    let names = GeneralName::hosts(hosts).unwrap();
    let exts = [extension::subject_alt_name(&names).unwrap()];
    let csr = CertificationRequest::from_der(
        sign(
            &signer,
            &blank,
            &exts,
            &mut straumr_test_crypto::drbg(b"csr", b"sign"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(*csr.subject(), blank);
    assert_eq!(
        issue(&signer, &csr).err(),
        Some(Error::Malformed(Fault::Name(
            NameField::Subject,
            NameRule::Blank
        )))
    );
}

/// A CSR self-signed with `id-RSASSA-PSS` carries its `RSASSA-PSS-params`
/// in `signatureAlgorithm`; the self-signature verifies under the
/// digest they name (the subject key is the PSS-restricted form the
/// signer certifies), and a CA issues from it.
#[test]
fn pss_signed_csr_verifies_under_its_parameters() {
    use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
    use straumr_crypto::rsa::PssParams;
    let key = straumr_test_crypto::rsa_test_key_a();
    for hash in [
        straumr_crypto::hash::HashId::Sha256,
        straumr_crypto::hash::HashId::Sha384,
        straumr_crypto::hash::HashId::Sha512,
    ] {
        let signer = CertSigner::RsaPss(&key, hash);
        let csr = CertificationRequest::request_hosts(
            &signer,
            &DistinguishedName::common_name("pss.example"),
            &["pss.example"],
        )
        .unwrap();
        assert_eq!(
            csr.signature_algorithm_oid(),
            straumr_crypto::algorithm_oid::ID_RSASSA_PSS
        );
        assert_eq!(
            csr.signature_algorithm().pss_params(),
            Some(&PssParams::for_hash(hash))
        );
        assert!(matches!(
            csr.public_key().unwrap(),
            AnyPublicKey::RsaPss(_, r) if *r == PssRestriction::for_hash(hash)
        ));
        csr.verify_self_signed().unwrap();
        let mut der = csr.to_der().to_vec();
        let i = der.len() / 2;
        der[i] ^= 0x01;
        if let Ok(bad) = CertificationRequest::from_der(der) {
            assert!(bad.verify_self_signed().is_err());
        }
        let ca_key = ec_signer_key();
        let ca_signer = CertSigner::Ecdsa(&ca_key);
        let ca_name = DistinguishedName::common_name("Issuing CA");
        let validity = crate::test_dates::validity();
        let cert = Certificate::fixture(
            &ca_signer,
            &ca_name,
            crate::issue::Profile::from_request(
                csr.verify_self_signed()
                    .unwrap()
                    .review(crate::x509::DeclaredRole::EndEntity)
                    .unwrap()
                    .authorize(|_| true)
                    .unwrap(),
                &validity,
                7,
            ),
        )
        .unwrap();
        cert.verify_signature_with(&ca_signer.public_key()).unwrap();
        assert!(matches!(
            cert.decoded_key().clone(),
            AnyPublicKey::RsaPss(_, r) if r == PssRestriction::for_hash(hash)
        ));
    }
}

#[test]
fn issuance_keeps_the_signed_rdn_sequence() {
    let key = ec_signer_key();
    let signer = CertSigner::Ecdsa(&key);
    let rdn = |oid: Oid<'_>, text: &str| {
        let atv = encode_sequence(
            &[
                encode_oid(oid),
                encode_tlv(tag::Tag::UTF8_STRING, text.as_bytes()),
            ]
            .concat(),
        );
        encode_tlv(tag::Tag::SET, &atv)
    };
    let subject = encode_sequence(
        &[
            rdn(oid::ORGANIZATIONAL_UNIT, "North"),
            rdn(straumr_crypto::oid!(2, 5, 4, 7), "Oslo"),
            rdn(oid::ORGANIZATIONAL_UNIT, "Operations"),
        ]
        .concat(),
    );
    let cri = encode_sequence(
        &[
            encode_integer(&[0]),
            subject.clone(),
            signer.public_key().to_spki_der(),
            attributes(&[]),
        ]
        .concat(),
    );
    let signature = signer.sign(&cri).unwrap();
    let request = CertificationRequest::from_der(encode_sequence(
        &[
            cri,
            signer.algorithm_identifier(),
            encode_bit_string(&signature),
        ]
        .concat(),
    ))
    .unwrap();
    let validity = crate::test_dates::validity();
    let issuer = DistinguishedName::common_name("Issuing CA");
    let cert = Certificate::fixture(
        &signer,
        &issuer,
        crate::issue::Profile::from_request(
            request
                .verify_self_signed()
                .unwrap()
                .review(crate::x509::DeclaredRole::EndEntity)
                .unwrap()
                .authorize(|_| true)
                .unwrap(),
            &validity,
            7,
        ),
    )
    .unwrap();
    assert_eq!(cert.subject_der().as_bytes(), subject);
    // Whoever authorizes the request sees all three.
    let requested = request.subject();
    let listed: Vec<_> = requested.attributes().map(|a| a.value()).collect();
    let text = |s: &str| crate::x509::NameValue::Text(s.into());
    assert_eq!(listed, [text("North"), text("Oslo"), text("Operations")]);
    cert.verify_signature_with(&signer.public_key()).unwrap();
}

#[test]
fn ca_issues_from_csr() {
    // EC subject requests; RSA CA would also work, but keep it all-EC here.
    let subj_key = ec_signer_key();
    let csr = CertificationRequest::request_hosts(
        &CertSigner::Ecdsa(&subj_key),
        &DistinguishedName::common_name("leaf.example"),
        &["leaf.example"],
    )
    .unwrap();

    let mut rng = straumr_test_crypto::drbg(b"ca-key", b"nonce");
    let ca_key = straumr_crypto::ec::EcdsaPrivateKey::try_generate(
        straumr_crypto::ec::CurveId::P384,
        &mut rng,
    )
    .unwrap();
    let ca_signer = CertSigner::Ecdsa(&ca_key);
    let ca_name = DistinguishedName::common_name("Issuing CA");
    let validity = crate::test_dates::validity();

    let proof = csr.verify_self_signed().unwrap();
    let approves = |grant: &RequestReview<'_>| {
        grant.subject() == csr.subject()
            && grant.public_key() == proof.public_key()
            && grant.alt_names() == [dns("leaf.example")]
            && grant.role() == crate::x509::DeclaredRole::EndEntity
    };
    assert!(
        proof
            .review(crate::x509::DeclaredRole::Ca {
                path_len: Some(crate::x509::CertificateCount(0))
            })
            .unwrap()
            .authorize(approves)
            .is_none()
    );
    let cert = Certificate::fixture(
        &ca_signer,
        &ca_name,
        crate::issue::Profile::from_request(
            csr.verify_self_signed()
                .unwrap()
                .review(crate::x509::DeclaredRole::EndEntity)
                .unwrap()
                .authorize(approves)
                .unwrap(),
            &validity,
            7,
        ),
    )
    .unwrap();

    assert_eq!(
        cert.subject(),
        DistinguishedName::common_name("leaf.example")
            .to_name()
            .unwrap()
    );
    assert_eq!(cert.issuer(), ca_name.to_name().unwrap());
    assert_eq!(cert.subject_alt_names(), ["leaf.example"]);
    // The cert verifies under the CA's public key.
    cert.verify_signature_with(&ca_signer.public_key()).unwrap();
}
