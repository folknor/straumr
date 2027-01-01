use super::*;
use crate::x509::DistinguishedName;
use crate::x509::fault::ExtensionsRule;
use straumr_crypto::der::{OidBuf, encode_bit_string};
use straumr_crypto::ec::EcdsaPrivateKey;

pub(crate) fn sign(
    signer: &CertSigner,
    subject: &Name,
    extensions: &[Extension],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, Error> {
    let info = request_info(subject, &signer.public_key(), extensions);
    let signature = signer.sign_with_rng(&info, rng)?;
    Ok(encode_sequence(&crate::x509::signed::signed_fields(
        info,
        &signer.algorithm_identifier(),
        &signature,
    )))
}

impl CertificationRequest {
    pub(crate) fn request_hosts(
        signer: &CertSigner,
        subject: &dyn ToName,
        names: &[&str],
    ) -> Result<Self, Error> {
        Self::create(signer, subject, &GeneralName::hosts(names)?)
    }
}

pub(crate) fn dns(name: &str) -> GeneralName {
    GeneralName::Dns(name.into())
}

pub(crate) fn ec_signer_key() -> EcdsaPrivateKey {
    let mut rng = straumr_test_crypto::drbg(b"csr-test", b"nonce");
    EcdsaPrivateKey::try_generate(straumr_crypto::ec::CurveId::P256, &mut rng).unwrap()
}

#[test]
fn csr_external_signature_is_checked() {
    let key = ec_signer_key();
    let signer = CertSigner::Ecdsa(&key);
    let prepare = |name| {
        CertificationRequest::prepare(
            signer.algorithm(),
            &DistinguishedName::common_name(name),
            &signer.public_key(),
            &[],
        )
    };
    let request = prepare("example.org").unwrap();
    let signature = signer.sign(request.tbs()).unwrap();
    request.finish(&signature).unwrap();
    assert!(
        prepare("other.example")
            .unwrap()
            .finish(&signature)
            .is_err()
    );
    assert!(prepare(" ").is_err());
}

#[test]
fn csr_roundtrip_and_verify() {
    let key = ec_signer_key();
    let signer = CertSigner::Ecdsa(&key);
    let subject = DistinguishedName::common_name("csr.example").with_organization("PC");
    let csr =
        CertificationRequest::request_hosts(&signer, &subject, &["csr.example", "www.csr.example"])
            .unwrap();

    // PEM round-trip.
    let pem = csr.to_pem();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
    let parsed = CertificationRequest::from_pem(&pem).unwrap();
    assert_eq!(parsed, csr);

    // Fields parse back, signature verifies.
    assert_eq!(*csr.subject(), subject.to_name().unwrap());
    assert_eq!(
        csr.requested_alt_names().unwrap(),
        [dns("csr.example"), dns("www.csr.example")]
    );
    assert!(matches!(csr.public_key().unwrap(), AnyPublicKey::Ecdsa(_)));
    csr.verify_self_signed().unwrap();
}

/// `from_pem` must apply the same trailing-bytes check as `from_der`.
#[test]
fn from_pem_rejects_trailing_bytes() {
    let key = ec_signer_key();
    let csr = CertificationRequest::request_hosts(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("x"),
        &[],
    )
    .unwrap();
    let mut der = csr.to_der().to_vec();
    der.push(0x00);
    assert!(CertificationRequest::from_der(der.clone()).is_err());
    assert!(CertificationRequest::from_pem(&pem_encode(PEM_LABEL, &der)).is_err());
    CertificationRequest::from_pem(&csr.to_pem()).unwrap();
}

/// RFC 2986 §4.1: `version` is `v1(0)` and nothing else. A request whose
/// version octet is anything but 0 is Malformed.
#[test]
fn csr_version_must_be_zero() {
    let key = ec_signer_key();
    let csr = CertificationRequest::request_hosts(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("v"),
        &[],
    )
    .unwrap();
    // Locate the version INTEGER: it is the first element inside the
    // CertificationRequestInfo SEQUENCE, i.e. `02 01 00` right after the
    // two nested SEQUENCE headers.
    let der = csr.to_der().to_vec();
    let outer_hdr = hdr_len(&der);
    let off = outer_hdr + hdr_len(&der[outer_hdr..]);
    assert_eq!(&der[off..off + 3], &[0x02, 0x01, 0x00]);
    let mut bad = der.clone();
    bad[off + 2] = 0x01;
    assert_eq!(
        CertificationRequest::from_der(bad),
        Err(Error::Malformed(Fault::RequestVersion))
    );
    // The untouched request still parses.
    CertificationRequest::from_der(der).unwrap();
}

/// Length of a DER element's tag + length header, for a short- or
/// long-form length (the CRI is well over 127 bytes here).
fn hdr_len(tlv: &[u8]) -> usize {
    if tlv[1] < 0x80 {
        2
    } else {
        2 + (tlv[1] & 0x7f) as usize
    }
}

#[test]
fn tampered_csr_fails() {
    let key = ec_signer_key();
    let csr = CertificationRequest::request_hosts(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("x"),
        &[],
    )
    .unwrap();
    let mut der = csr.to_der().to_vec();
    // The last letter before the key is the common name, which can be any.
    let spki = csr.public_key().unwrap().to_spki_der();
    let start = der.windows(spki.len()).position(|w| w == spki).unwrap();
    let common_name = der[..start].iter().rposition(|&byte| byte == b'x').unwrap();
    der[common_name] = b'y';
    let bad = CertificationRequest::from_der(der).unwrap();
    assert!(bad.verify_self_signed().is_err());
}

#[test]
fn csr_create_with_extensions_round_trip() {
    use crate::x509::extension::{
        self as ext, KeyUsageBits, basic_constraints, extended_key_usage, key_usage,
        subject_alt_name,
    };

    let key = ec_signer_key();
    let signer = CertSigner::Ecdsa(&key);
    let subject = DistinguishedName::common_name("ext-csr.example");
    let exts = [
        basic_constraints(crate::x509::DeclaredRole::EndEntity),
        key_usage(KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_ENCIPHERMENT).unwrap(),
        extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
        subject_alt_name(&[
            GeneralName::Dns("ext-csr.example".into()),
            GeneralName::Dns("alt.example".into()),
        ])
        .unwrap(),
    ];
    let csr = CertificationRequest::create_with_extensions(&signer, &subject, &exts).unwrap();
    csr.verify_self_signed().unwrap();

    assert_eq!(
        csr.requested_alt_names().unwrap(),
        [dns("ext-csr.example"), dns("alt.example")]
    );
    // The full extension list comes back, byte-for-byte, in order.
    let got = csr.extension_requests();
    assert_eq!(got.len(), 4);
    assert_eq!(got[0].oid, oid::BASIC_CONSTRAINTS);
    assert_eq!(got[1].oid, oid::KEY_USAGE);
    assert_eq!(got[2].oid, oid::EXT_KEY_USAGE);
    assert_eq!(got[3].oid, oid::SUBJECT_ALT_NAME);
    // The expected bytes match the builder output.
    assert_eq!(
        got[0],
        ext::basic_constraints(crate::x509::DeclaredRole::EndEntity)
    );
}

/// The bound is ours, a duplicate is a defect, wherever it stands.
#[test]
fn csr_requested_extensions_are_capped() {
    let key = ec_signer_key();
    let request = |ids: &[u128]| {
        let exts: Vec<Extension> = ids
            .iter()
            .map(|&id| Extension {
                oid: OidBuf::from_arcs(&[1, 3, 6, 1, 4, 1, 99_999, id]).unwrap(),
                critical: false,
                value: alloc::vec![5, 0],
            })
            .collect();
        let name = DistinguishedName::common_name("many").to_name().unwrap();
        let signer = CertSigner::Ecdsa(&key);
        let csr = CertificationRequest::from_der(
            sign(
                &signer,
                &name,
                &exts,
                &mut straumr_test_crypto::drbg(b"csr", b"sign"),
            )
            .unwrap(),
        );
        let count = csr.map(|csr| csr.extension_requests().len());
        // Nobody signs what is refused, and for the same reason.
        let created = CertificationRequest::create_with_extensions(&signer, &name, &exts);
        assert_eq!(created.err(), count.clone().err());
        count
    };
    let cap = crate::x509::ParseLimit::Extensions.max();
    let ids: Vec<u128> = (0..=cap as u128).collect();
    assert_eq!(request(&ids[..cap]), Ok(cap));
    assert_eq!(
        request(&ids),
        Err(Error::ExtensionLimit(ExtensionsField::Request, cap))
    );
    let repeated = [&ids[..cap], &[0]].concat();
    assert_eq!(
        request(&repeated),
        Err(Error::Malformed(Fault::Extensions(
            ExtensionsField::Request,
            ExtensionsRule::Duplicate
        )))
    );
}

#[test]
fn requested_identifiers_can_be_of_any_size() {
    let key = ec_signer_key();
    let signer = CertSigner::Ecdsa(&key);
    let name = DistinguishedName::common_name("x").to_name().unwrap();
    let mut exts = oid::of_any_size().map(|oid| Extension {
        oid,
        critical: true,
        value: alloc::vec![5, 0],
    });
    let csr = CertificationRequest::create_with_extensions(&signer, &name, &exts).unwrap();
    assert_eq!(csr.extension_requests(), exts);
    exts[0] = exts[3].clone();
    assert_eq!(
        CertificationRequest::create_with_extensions(&signer, &name, &exts),
        Err(Error::Malformed(Fault::Extensions(
            ExtensionsField::Request,
            ExtensionsRule::Duplicate
        )))
    );
}

/// A CSR requesting the same extension twice is rejected, as a
/// certificate carrying a duplicate would be - a CA honouring the first
/// `subjectAltName` and a reviewer reading the last would otherwise
/// disagree on the names requested.
#[test]
fn csr_rejects_duplicate_requested_extension() {
    use crate::x509::extension::subject_alt_name;
    let key = ec_signer_key();
    let signer = CertSigner::Ecdsa(&key);
    let name = DistinguishedName::common_name("dup").to_name().unwrap();
    let second = subject_alt_name(&[dns("b.example")]).unwrap();
    // One that cannot be read does not hide that there is another.
    let foreign = Extension {
        value: encode_sequence(&encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0x88>(),
            &[0x2b, 6, 1],
        )),
        ..second.clone()
    };
    for first in [subject_alt_name(&[dns("a.example")]).unwrap(), foreign] {
        let exts = [first, second.clone()];
        // The signature is good, and no reason to go on.
        let der = sign(
            &signer,
            &name,
            &exts,
            &mut straumr_test_crypto::drbg(b"csr", b"sign"),
        )
        .unwrap();
        assert_eq!(
            CertificationRequest::from_der(der),
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Request,
                ExtensionsRule::Duplicate
            )))
        );
        assert_eq!(
            CertificationRequest::create_with_extensions(&signer, &name, &exts),
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Request,
                ExtensionsRule::Duplicate
            )))
        );
    }
}

/// The `extensionRequest` attribute is read as strictly as a
/// certificate's extensions - no bytes after `extnValue` inside an
/// `Extension`, exactly one `Extensions` SEQUENCE in the values SET,
/// nothing after the last Extension, and no explicit `critical FALSE`.
#[test]
fn csr_extension_request_rejects_loose_structure() {
    use crate::x509::extension::subject_alt_name;
    use straumr_crypto::der::{encode_boolean, encode_null, encode_octet_string};

    let key = ec_signer_key();
    let signer = CertSigner::Ecdsa(&key);
    let san = subject_alt_name(&[GeneralName::Dns("strict.example".into())]).unwrap();
    // Builds an unsigned CSR around a hand-made `Extension` (`critical`
    // slot and bytes after extnValue), `Extensions` tail and values-SET
    // tail. No reader verifies the signature, so any will do.
    let build = |critical: &[u8], ext_tail: &[u8], exts_tail: &[u8], set_tail: &[u8]| {
        let mut ext_body = encode_oid(san.oid.as_oid());
        ext_body.extend_from_slice(critical);
        ext_body.extend_from_slice(&encode_octet_string(&san.value));
        ext_body.extend_from_slice(ext_tail);
        let ext = encode_sequence(&ext_body);
        let exts = encode_sequence(&[ext, exts_tail.to_vec()].concat());
        let values = encode_tlv(tag::Tag::SET, &[exts, set_tail.to_vec()].concat());
        let attr = encode_sequence(&[encode_oid(oid::EXTENSION_REQUEST), values].concat());
        let cri = encode_sequence(
            &[
                encode_integer(&[0]),
                DistinguishedName::common_name("strict").to_der(),
                signer.public_key().to_spki_der(),
                encode_context::<0>(&attr),
            ]
            .concat(),
        );
        let der = encode_sequence(
            &[cri, signer.algorithm_identifier(), encode_bit_string(&[1])].concat(),
        );
        CertificationRequest::from_der(der)
    };
    let clean = build(&[], &[], &[], &[]).unwrap();
    assert_eq!(
        clean.requested_alt_names().unwrap(),
        [dns("strict.example")]
    );
    assert_eq!(clean.extension_requests(), core::slice::from_ref(&san));
    // Explicit `critical TRUE` is fine; an explicit FALSE encodes the
    // DEFAULT and is not DER.
    assert!(
        build(&encode_boolean(true), &[], &[], &[])
            .unwrap()
            .extension_requests()[0]
            .critical
    );
    assert_eq!(
        build(&encode_boolean(false), &[], &[], &[]),
        Err(Error::Malformed(Fault::Extensions(
            ExtensionsField::Request,
            ExtensionsRule::CriticalFalse
        )))
    );
    // A NULL after extnValue inside the Extension SEQUENCE.
    assert!(build(&[], &encode_null(), &[], &[]).is_err());
    // Junk after the last Extension inside the Extensions SEQUENCE.
    assert!(build(&[], &[], &encode_null(), &[]).is_err());
    // A second value in the SET: the attribute must hold exactly one
    // Extensions SEQUENCE.
    assert!(build(&[], &[], &[], &encode_sequence(&[])).is_err());
}

#[test]
fn csr_attribute_sets_have_der_order_and_exact_framing() {
    let key = ec_signer_key();
    let signer = CertSigner::Ecdsa(&key);
    let read = |tail: &[u8]| {
        let cri = encode_sequence(
            &[
                encode_integer(&[0]),
                DistinguishedName::common_name("example").to_der(),
                signer.public_key().to_spki_der(),
                tail.to_vec(),
            ]
            .concat(),
        );
        CertificationRequest::from_der(encode_sequence(
            &[cri, signer.algorithm_identifier(), encode_bit_string(&[1])].concat(),
        ))
        .map(|csr| csr.extension_requests().to_vec())
    };
    let attr = |id, values: &[u8]| {
        let id = OidBuf::from_arcs(&[1, 2, id]).unwrap();
        encode_sequence(&[encode_oid(id.as_oid()), encode_tlv(tag::Tag::SET, values)].concat())
    };
    for id in oid::of_any_size() {
        let values = encode_tlv(tag::Tag::SET, &encode_integer(&[1]));
        let unknown = encode_sequence(&[encode_oid(id.as_oid()), values].concat());
        assert!(read(&encode_context::<0>(&unknown)).unwrap().is_empty());
    }
    let a = attr(1, &encode_integer(&[1]));
    let b = attr(2, &encode_integer(&[2]));
    let ordered = encode_context::<0>(&[&a[..], &b[..]].concat());
    assert!(read(&ordered).unwrap().is_empty());
    assert!(read(&[]).is_err());
    assert!(read(&[ordered, straumr_crypto::der::encode_null()].concat()).is_err());
    assert!(read(&encode_context::<0>(&[b, a].concat())).is_err());
    assert_eq!(
        read(&encode_context::<0>(&attr(1, &[]))),
        Err(Error::Malformed(Fault::EmptyAttribute))
    );
    // The tag number of a value that nobody here knows can be one that nothing here uses.
    let high = attr(1, &[0x9f, 0x1f, 1, 0]);
    assert!(read(&encode_context::<0>(&high)).unwrap().is_empty());
    assert!(read(&encode_context::<0>(&[0x9f, 0x1f, 1, 0])).is_err());
    let unordered = [encode_integer(&[2]), encode_integer(&[1])].concat();
    assert!(read(&encode_context::<0>(&attr(1, &unordered))).is_err());

    let request = |extensions: &[u8]| {
        encode_sequence(
            &[
                encode_oid(oid::EXTENSION_REQUEST),
                encode_tlv(tag::Tag::SET, &encode_sequence(extensions)),
            ]
            .concat(),
        )
    };
    assert_eq!(
        read(&encode_context::<0>(&request(&[]))),
        Err(ExtensionsField::Request.breaks(ExtensionsRule::Empty))
    );
    let mut repeated = [
        request(&extension::basic_constraints(crate::x509::DeclaredRole::EndEntity).to_der()),
        request(
            &extension::subject_alt_name(&[GeneralName::Dns("example".into())])
                .unwrap()
                .to_der(),
        ),
    ];
    repeated.sort();
    assert_eq!(
        read(&encode_context::<0>(&repeated.concat())),
        Err(Error::Malformed(Fault::DuplicateExtensionRequest))
    );
}

/// What is signed can be read, by the reader here as well.
#[test]
fn a_subject_that_no_reader_takes_is_not_signed() {
    let key = ec_signer_key();
    let create = |subject: &DistinguishedName| {
        CertificationRequest::request_hosts(&CertSigner::Ecdsa(&key), subject, &[])
    };
    let name = DistinguishedName::common_name;
    for subject in [
        name("two\nlines"),
        name("x").with_country("Ø"),
        name("x").with_email_address("a@bücher.example".into()),
    ] {
        assert!(create(&subject).is_err(), "{subject:?}");
    }
    let unusual = name("Ø").with_organization("Þórsmörk");
    assert_eq!(
        *create(&unusual).unwrap().subject(),
        unusual.to_name().unwrap()
    );
}

/// A key or an algorithm that nobody here knows is a matter for whoever needs it.
#[test]
fn a_request_with_an_unknown_key_can_be_looked_at() {
    let unknown = straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99_999, 1);
    let algorithm = encode_sequence(&encode_oid(unknown));
    let key = encode_sequence(&[algorithm.clone(), encode_bit_string(&[4, 5])].concat());
    let name = DistinguishedName::common_name("x").to_name().unwrap();
    let info = [
        encode_integer(&[0]),
        name.to_der().to_vec(),
        key,
        attributes(&[]),
    ];
    let der = [
        encode_sequence(&info.concat()),
        algorithm,
        encode_bit_string(&[1]),
    ];
    let csr = CertificationRequest::from_der(encode_sequence(&der.concat())).unwrap();
    assert_eq!(*csr.subject(), name);
    assert_eq!(csr.signature_algorithm_oid(), unknown);
    assert!(csr.public_key().is_none());
    assert!(
        matches!(csr.verify_self_signed(),Err(Error::UnknownKeyAlgorithm(id)) if id.oid()==unknown)
    );
}

#[test]
fn a_request_with_unsupported_pss_defaults_preserves_the_cause() {
    let algorithm = encode_sequence(
        &[
            encode_oid(straumr_crypto::algorithm_oid::ID_RSASSA_PSS),
            encode_sequence(&[]),
        ]
        .concat(),
    );
    let rsa = straumr_test_crypto::rsa_test_key_a();
    let key = encode_sequence(
        &[
            algorithm,
            encode_bit_string(&rsa.public_key().to_pkcs1_der()),
        ]
        .concat(),
    );
    let name = DistinguishedName::common_name("request");
    let info = [encode_integer(&[0]), name.to_der(), key, attributes(&[])];
    let der = [
        encode_sequence(&info.concat()),
        CertSigner::Rsa(&rsa).algorithm_identifier(),
        encode_bit_string(&[1]),
    ];
    let csr = CertificationRequest::from_der(encode_sequence(&der.concat())).unwrap();
    assert!(csr.public_key().is_none());
    assert_eq!(
        csr.verify_self_signed().unwrap_err(),
        Error::UnsupportedPssParameters
    );
}

#[test]
fn csr_empty_extension_requests() {
    let key = ec_signer_key();
    let csr = CertificationRequest::request_hosts(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("x"),
        &[],
    )
    .unwrap();
    assert!(csr.extension_requests().is_empty());
}

// CertificationRequest::from_der rejects trailing bytes after the
// outer SEQUENCE - matches the strict-DER behavior of
// Certificate::from_der and CertificateRevocationList::from_der.
#[test]
fn csr_rejects_trailing_data_after_sequence() {
    let key = ec_signer_key();
    let signer = CertSigner::Ecdsa(&key);
    let subject = DistinguishedName::common_name("trail.example");
    let csr = CertificationRequest::request_hosts(&signer, &subject, &["trail.example"]).unwrap();

    let mut der = csr.to_der().to_vec();
    // Append a stray byte; self-signature still verifies if the
    // body is taken to be the original SEQUENCE - so this is exactly
    // the covert-channel / parser-mismatch case the check defends.
    der.push(0x00);
    assert!(CertificationRequest::from_der(der).is_err());
}
