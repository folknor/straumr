//! Certificates, requests, revocation lists, OCSP responses and lists of SCTs.
//!
//! Nearly any change to one of them breaks its signature, and then nobody sees what comes
//! behind that. So what is generated mostly gets a new one, by the keys of [`fixtures`],
//! which are trusted here and nowhere else. The targets only read what they are given.

use straumr_crypto::{
    der::{Reader, encode_bit_string, encode_context, encode_octet_string, encode_sequence, tag},
    ec::EcdsaPrivateKey,
    rsa::RsaPolicy,
};
use straumr_fuzz_engine::{MAX_INPUT, Marks, Rng, Seed, Target, edit};
use straumr_tls::{
    signature_registry::SignaturePolicy,
    tls::{Admission, CrlStore, RootCertStore},
    tls::{OcspCheckOptions, OcspSigner, VerifiedStaple},
    x509::{
        CertSigner, Certificate, CertificateRevocationList, CertificationRequest, Extension,
        ListedSct, Name, OcspCertStatus, OcspError, OcspResponse, SctVerification, SerialNumber,
        extension, oid,
        sct::{
            parse_sct_list, reconstruct_precert_tbs, sct_list_from_extension, serialize_sct_list,
            verify_embedded_scts, verify_standalone_scts,
        },
    },
};

use crate::{
    der::WORDS as DER_WORDS,
    fixtures::{self, CERTIFICATES, KEYS, LOG, framed},
    tree,
};

pub const TARGETS: &[Target] = &[
    Target {
        name: "x509",
        run: certificate,
        words: DER_WORDS,
        seeds: certificates,
        mutate: Some(|input, other, rng| {
            tree::mutate(input, other, DER_WORDS, rng);
            sign_again(input, rng, |_| &KEYS.ca);
        }),
    },
    Target {
        name: "csr",
        run: request,
        words: DER_WORDS,
        seeds: requests,
        mutate: Some(|input, other, rng| {
            tree::mutate(input, other, DER_WORDS, rng);
            sign_again(input, rng, |_| &KEYS.leaf);
        }),
    },
    Target {
        name: "crl",
        run: crl,
        words: DER_WORDS,
        seeds: crls,
        mutate: Some(|input, other, rng| {
            tree::mutate(input, other, DER_WORDS, rng);
            sign_again(input, rng, |_| &KEYS.ca);
        }),
    },
    Target {
        name: "ocsp",
        run: ocsp,
        words: DER_WORDS,
        seeds: staples,
        mutate: Some(|input, other, rng| {
            tree::mutate(input, other, DER_WORDS, rng);
            let signed = inside(input, |basic| {
                // Whoever brings a certificate along is not the issuer.
                sign_again(basic, rng, |after| {
                    if after.is_empty() {
                        &KEYS.ca
                    } else {
                        &KEYS.responder
                    }
                });
            });
            if let Some(signed) = signed {
                *input = signed;
            }
        }),
    },
    Target {
        name: "sct",
        run: scts,
        words: SCT_WORDS,
        seeds: sct_lists,
        mutate: Some(mutate_scts),
    },
];

/// Three times in four, [`sign`].
fn sign_again(der: &mut Vec<u8>, rng: &mut Rng, key: impl Fn(&[u8]) -> &'static EcdsaPrivateKey) {
    if rng.below(4) != 0 {
        sign(der, key);
    }
}

/// Replaces the signature in `der`: data, algorithm, signature, and what may come after it, by
/// which `key` chooses. What the data and the algorithm are is no matter here.
pub fn sign(der: &mut Vec<u8>, key: impl Fn(&[u8]) -> &'static EcdsaPrivateKey) {
    let parts = || {
        let mut fields = Reader::only_sequence(der).ok()?;
        let (data, algorithm) = (
            fields
                .read_element()
                .map(straumr_crypto::der::DerElement::encoded)
                .ok()?,
            fields
                .read_element()
                .map(straumr_crypto::der::DerElement::encoded)
                .ok()?,
        );
        let _old = fields
            .read_element()
            .map(straumr_crypto::der::DerElement::encoded)
            .ok()?;
        let after = fields.remaining();
        let signature = key(after).sign_natural(data).ok()?.to_der();
        Some([data, algorithm, &encode_bit_string(&signature), after].concat())
    };
    if let Some(parts) = parts() {
        *der = encode_sequence(&parts);
    }
}

/// The OCSP response `der` with what `change` makes of the BasicOCSPResponse in it.
fn inside(der: &[u8], change: impl FnOnce(&mut Vec<u8>)) -> Option<Vec<u8>> {
    let mut fields = Reader::only_sequence(der).ok()?;
    let status = fields
        .read_element()
        .map(straumr_crypto::der::DerElement::encoded)
        .ok()?;
    let mut bytes = Reader::only_sequence(fields.read_tlv(tag::context::<0>()).ok()?).ok()?;
    let kind = bytes
        .read_element()
        .map(straumr_crypto::der::DerElement::encoded)
        .ok()?;
    let mut basic = bytes.read_octet_string().ok()?.to_vec();
    change(&mut basic);
    let bytes = encode_sequence(&[kind, &encode_octet_string(&basic)].concat());
    Some(encode_sequence(
        &[status, &encode_context::<0>(&bytes)].concat(),
    ))
}

fn certificates() -> Vec<Seed> {
    let all = &*CERTIFICATES;
    vec![
        Seed::new(
            "server",
            all.leaf.to_der(),
            &["read", "verified", "rebuilt", "scts", "vouched", "anchor"],
        ),
        Seed::new("authority", all.authority.to_der(), &["read", "verified"]),
        Seed::new(
            "precertificate",
            all.precertificate.to_der(),
            &["read", "verified", "rebuilt"],
        ),
        Seed::new(
            "nameless",
            all.nameless.to_der(),
            &["read", "verified", "anchor"],
        ),
        Seed::new("small key", all.small.to_der(), &["read", "anchor"]),
        // It can be read, and nobody may rely on it.
        Seed::new(
            "critical names of forms that are not read",
            all.unread.to_der(),
            &["read", "verified"],
        ),
    ]
}

/// Compare independent inspection with complete decoding, including refusals.
pub fn certificate(data: &[u8], marks: &mut Marks) {
    use straumr_tls::x509::CertificateInspection;
    let all = Certificate::from_der(data.to_vec());
    let Ok(view) = CertificateInspection::from_der(data.to_vec()) else {
        assert!(all.is_err());
        return;
    };
    assert_eq!(
        CertificateInspection::from_pem(&view.to_pem()).as_ref(),
        Ok(&view)
    );
    let inspected = accessors(&view);
    let mut roots = RootCertStore::new();
    let added = roots.add_der(data);
    let again = roots.add_pem(&view.to_pem());
    match &added {
        Ok(admission) => {
            assert_eq!(*admission, Admission::Inserted);
            assert_eq!(again, Ok(Admission::AlreadyGranted));
        }
        Err(_) => assert_eq!(again, added),
    }
    assert_eq!(added.is_ok(), roots.add_all_pem(&view.to_pem()).is_ok());
    assert_eq!(roots.len(), usize::from(added.is_ok()));
    if added.is_ok() {
        assert!(all.is_ok());
        marks.reached("anchor");
    }
    let Ok(cert) = all else { return };
    assert_eq!(inspected, Ok(()));
    assert_eq!(Certificate::from_pem(&cert.to_pem()).as_ref(), Ok(&cert));
    assert_eq!(view.to_der(), cert.to_der());
    macro_rules! agree {
        ($($field:ident)*) => { $(assert_eq!(view.$field(), Ok(cert.$field()));)* };
    }
    agree!(
        serial_number issuer subject spki_der signature_algorithm signature_algorithm_oid
        has_subject_alt_name subject_alt_names subject_alt_ips subject_alt_emails subject_alt_uris
        subject_alt_directory_names ca_status key_usage extended_key_usages name_constraints
        certificate_policies policy_mappings policy_constraints inhibit_any_policy extensions
    );
    assert_eq!(view.embedded_scts(), cert.embedded_scts());
    assert_eq!(view.subject_key_identifier(), cert.subject_key_identifier());
    assert_eq!(
        view.subject_public_key_with_rsa_policy(&RsaPolicy::LEGACY)
            .unwrap()
            .to_spki_der(),
        cert.decoded_key().to_spki_der()
    );
    read_all(&cert);
    marks.reached("read");
    let issuer = &CERTIFICATES.ca;
    if cert
        .verify_signature_with(&fixtures::public(&KEYS.ca))
        .is_ok()
    {
        assert_eq!(
            cert.signature_algorithm().oid(),
            cert.signature_algorithm_oid()
        );
        marks.reached("verified");
    }
    let rebuilt = reconstruct_precert_tbs(&cert);
    without_transparency(&cert, rebuilt.as_bytes(), marks);
    let checked =
        verify_embedded_scts(&cert, issuer, std::slice::from_ref(&*LOG), &fixtures::now());
    match cert.embedded_scts() {
        Ok(list) => {
            let checked = checked.unwrap();
            assert_eq!(
                checked.results().len(),
                list.as_ref().map_or(0, |list| list.len())
            );
            if list.is_some() {
                marks.reached("scts");
            }
            if checked.logs() == [*LOG.log_id()] {
                marks.reached("vouched");
            }
        }
        Err(error) => assert_eq!(checked, Err(error)),
    }
}

/// Asks for everything that [`Certificate::from_der`] has looked at.
fn accessors(
    cert: &straumr_tls::x509::CertificateInspection,
) -> Result<(), straumr_tls::x509::Error> {
    let mut first = Ok(());
    let mut keep = |result: Result<(), _>| {
        if first.is_ok() {
            first = result;
        }
    };
    macro_rules! ask {
        ($($name:ident)*) => { $(keep(cert.$name().map(drop));)* };
    }
    ask!(
        check_well_formed serial_number validity issuer subject spki_der signature_algorithm
        signature_algorithm_oid has_subject_alt_name subject_alt_names subject_alt_ips
        subject_alt_emails subject_alt_uris subject_alt_directory_names ca_status key_usage
        extended_key_usages name_constraints certificate_policies policy_mappings
        policy_constraints inhibit_any_policy extensions
    );
    keep(
        cert.subject_public_key_with_rsa_policy(&RsaPolicy::LEGACY)
            .map(drop),
    );
    first
}

/// What reads as a certificate gives out all that was read, with names that can be listed
/// and read again.
fn read_all(cert: &Certificate) {
    let spki = cert.spki_der();
    assert_eq!(
        straumr_tls::x509::SpkiRef::from_der(spki.as_bytes()),
        Ok(spki)
    );
    for name in [cert.issuer(), cert.subject()] {
        for attribute in name.attributes() {
            drop((attribute.value(), attribute.oid().to_string()));
        }
        assert_eq!(
            straumr_tls::x509::NameRef::from_der(name.to_der()),
            Ok(name.encoded())
        );
        assert_eq!(Name::from_der(name.to_der()), Ok(name));
    }
}

/// What a log signed is the certificate's data without the two extensions of certificate
/// transparency, and otherwise byte for byte the same.
fn without_transparency(cert: &Certificate, rebuilt: &[u8], marks: &mut Marks) {
    let (data, rest) = data_of(cert.to_der());
    let (before, extensions) = fields(data);
    let (kept, others) = fields(rebuilt);
    assert_eq!(kept, before);
    let transparency = |extension: &&[u8]| {
        let mut fields = Reader::only_sequence(extension).expect("it was read");
        [oid::SCT_LIST, oid::CT_POISON].contains(&fields.read_oid().expect("it was read"))
    };
    let left: Vec<_> = extensions
        .iter()
        .copied()
        .filter(|extension| !transparency(extension))
        .collect();
    assert_eq!(others, left);
    if left.len() == extensions.len() {
        assert_eq!(rebuilt, data);
        return;
    }
    let again = Certificate::from_der(encode_sequence(&[rebuilt, rest].concat())).unwrap();
    assert_eq!(reconstruct_precert_tbs(&again).as_bytes(), rebuilt);
    marks.reached("rebuilt");
}

/// What is signed in a certificate, and what comes behind it.
fn data_of(der: &[u8]) -> (&[u8], &[u8]) {
    let mut fields = Reader::only_sequence(der).expect("it was read");
    (
        fields.read_element().expect("it was read").encoded(),
        fields.remaining(),
    )
}

/// The fields of a TBSCertificate before the extensions, and each of those.
fn fields(data: &[u8]) -> (&[u8], Vec<&[u8]>) {
    let mut rest = Reader::only_sequence(data).expect("it was read");
    let whole = rest.remaining();
    let mut extensions = Vec::new();
    // Serial number, algorithm, issuer, validity, subject and key, whatever tag those have.
    let fixed = 6 + usize::from(rest.peek_tag() == Some(tag::context::<0>()));
    for _ in 0..fixed {
        let _field = rest.read_element().expect("it was read").encoded();
    }
    loop {
        straumr_fuzz_engine::turn();
        let before = &whole[..whole.len() - rest.remaining().len()];
        if rest.is_empty() {
            return (before, extensions);
        }
        if rest.peek_tag() == Some(tag::context::<3>()) {
            let field = rest.read_tlv(tag::context::<3>()).expect("it was read");
            assert!(rest.is_empty());
            let mut list = Reader::only_sequence(field).expect("it was read");
            // Without any the field is not there.
            assert!(!list.is_empty());
            while !list.is_empty() {
                straumr_fuzz_engine::turn();
                extensions.push(list.read_element().expect("it was read").encoded());
            }
            return (before, extensions);
        }
        let _field = rest.read_element().expect("it was read").encoded();
    }
}

fn requests() -> Vec<Seed> {
    let [plain, several, nameless] = fixtures::requests();
    vec![
        Seed::new(
            "plain",
            plain.to_der(),
            &["read", "key", "verified", "issued"],
        ),
        Seed::new(
            "several names",
            several.to_der(),
            &["read", "key", "names", "verified", "issued"],
        ),
        Seed::new(
            "nameless",
            nameless.to_der(),
            &["read", "key", "names", "verified", "issued"],
        ),
    ]
}

/// A request for a certificate. One that was made can be read, and only its key, its names and
/// its algorithm may still turn out to be of no use.
fn request(data: &[u8], marks: &mut Marks) {
    let Ok(request) = CertificationRequest::from_der(data.to_vec()) else {
        return;
    };
    assert_eq!(
        CertificationRequest::from_pem(&request.to_pem()).as_ref(),
        Ok(&request)
    );
    marks.reached("read");
    let subject = request.subject();
    assert_eq!(Name::from_der(subject.to_der()).as_ref(), Ok(subject));
    let (key, names) = (request.public_key(), request.requested_alt_names());
    let verified = request.verify_self_signed();
    let issued = verified
        .as_ref()
        .map_err(|e| straumr_tls::x509::IssueError::Invalid(*e))
        .and_then(|proof| {
            straumr_tls::x509::Issuer::from_certificate(
                &CERTIFICATES.ca,
                CertSigner::Ecdsa(&KEYS.ca),
            )?
            .issue(straumr_tls::x509::Profile::from_request(
                proof
                    .review(straumr_tls::x509::DeclaredRole::EndEntity)?
                    .authorize(|_| true)
                    .unwrap(),
                &fixtures::validity(),
                6,
            )?)
        });
    if verified.is_ok() {
        assert!(
            key.is_some()
                && request.signature_algorithm().oid() == request.signature_algorithm_oid()
        );
        marks.reached("verified");
    }
    if names.as_ref().is_some_and(|names| !names.is_empty()) {
        marks.reached("names");
    }
    let Some(key) = key else {
        assert!(issued.is_err());
        return;
    };
    marks.reached("key");

    let Ok(issued) = issued else { return };
    assert!(verified.is_ok() && names.is_some());
    // The subject, the key and the names are the requester's, and nothing else is.
    assert!(Certificate::from_der((issued.to_der()).to_vec()).is_ok());
    let ca = fixtures::public(&KEYS.ca);
    assert_eq!(issued.verify_signature_with(&ca), Ok(()));
    assert_eq!(issued.spki_der().as_bytes(), &key.to_spki_der()[..]);
    let mut expected = vec![extension::basic_constraints(
        straumr_tls::x509::DeclaredRole::EndEntity,
    )];
    expected.extend(
        request
            .extension_requests()
            .iter()
            .filter(|extension| extension.oid == oid::SUBJECT_ALT_NAME)
            .map(|names| Extension {
                critical: subject.is_empty(),
                ..names.clone()
            }),
    );
    expected.push(extension::subject_key_identifier(
        &straumr_tls::x509::KeyIdentifier::of(key).unwrap(),
    ));
    expected.push(extension::authority_key_identifier(
        &CERTIFICATES.ca.subject_key_identifier().unwrap().unwrap(),
    ));
    assert_eq!(issued.extensions(), expected);
    assert_eq!(&issued.subject(), subject);
    marks.reached("issued");
}

fn crls() -> Vec<Seed> {
    let [empty, several] = fixtures::crls();
    // The extension with the number becomes one that nobody knows and nobody has to.
    let mut numberless = empty.to_der().to_vec();
    let number = numberless
        .windows(5)
        .position(|window| window == [6, 3, 0x55, 0x1d, 20])
        .unwrap();
    numberless[number + 4] = 99;
    vec![
        Seed::new(
            "empty",
            empty.to_der(),
            &["read", "number", "verified", "stored"],
        ),
        Seed::new(
            "several",
            several.to_der(),
            &["read", "entries", "number", "verified", "stored"],
        ),
        Seed::new("no number", numberless, &["read", "not admitted"]),
    ]
}

/// A CRL that was made has entries that can be read, and the lookup answers for exactly them.
/// A store takes those of them that could decide something, however they are handed to it.
fn crl(data: &[u8], marks: &mut Marks) {
    let mut store = CrlStore::new();
    let stored = store.add_der(data.to_vec());
    let Ok(list) = CertificateRevocationList::from_der(data.to_vec()) else {
        assert!(stored.is_err());
        return;
    };
    let pem = list.to_pem();
    assert_eq!(
        CertificateRevocationList::from_pem(&pem).as_ref(),
        Ok(&list)
    );
    assert_eq!(stored, list.check_admission());
    assert_eq!(store.add_pem(&pem), stored);
    assert_eq!(store.add(list.clone()), stored);
    let bundle = store.add_all_pem(&pem);
    if stored.is_ok() {
        // The same list counts once.
        let bundle = bundle.unwrap();
        assert_eq!((bundle.accepted, bundle.loaded), (1, 0));
        assert!(bundle.skipped.is_empty());
        assert_eq!(store.len(), 1);
        marks.reached("stored");
    } else {
        assert_eq!(bundle.unwrap_err().skipped.len(), 1);
        assert!(store.is_empty());
        marks.reached("not admitted");
    }

    assert_eq!(
        Name::from_der(list.issuer().to_der()).as_ref(),
        Ok(list.issuer())
    );
    let _ = (list.this_update(), list.next_update());
    marks.reached("read");
    let entries = list.entries();
    for entry in entries {
        assert!(list.contains_serial(&entry.serial));
        marks.reached("entries");
    }
    let one = SerialNumber::from_magnitude(&[1]);
    assert_eq!(
        list.contains_serial(&one),
        entries.iter().any(|entry| entry.serial == one)
    );
    if list.crl_number().is_some() {
        marks.reached("number");
    }
    let verified = list.verify_signature_with(&fixtures::public(&KEYS.ca));
    if verified.is_ok() {
        assert_eq!(
            list.signature_algorithm().oid(),
            list.signature_algorithm_oid()
        );
        marks.reached("verified");
    }
}

fn staples() -> Vec<Seed> {
    let mut seeds: Vec<_> = fixtures::staples()
        .into_iter()
        .map(|(name, der)| {
            let reaches: &[&str] = match name {
                "good" => &["read", "good"],
                "revoked" => &["read", "revoked"],
                "nonce" => &["read", "good", "nonce"],
                _ => &["read", "good", "delegated"],
            };
            Seed::new(name, der, reaches)
        })
        .collect();
    // OCSPResponse { tryLater }
    seeds.push(Seed::new(
        "try later",
        [0x30, 3, 0x0a, 1, 3],
        &["unsuccessful"],
    ));
    seeds
}

/// An OCSP response, which is judged as one about the server certificate.
fn ocsp(data: &[u8], marks: &mut Marks) {
    let response = match OcspResponse::from_der(data.to_vec()) {
        Ok(response) => response,
        Err(OcspError::Unsuccessful(_)) => return marks.reached("unsuccessful"),
        Err(_) => return,
    };
    marks.reached("read");
    assert_eq!(
        OcspResponse::from_pem(&response.to_pem()).as_ref(),
        Ok(&response)
    );
    let _ = (
        response.delegated_responder_cert(),
        response.responder_certificate_error(),
    );

    let (leaf, ca) = (&CERTIFICATES.leaf, &CERTIFICATES.ca);
    let (policy, now) = (SignaturePolicy::modern(), fixtures::now());
    let options = OcspCheckOptions::new(&policy, &now);
    let name = ca.subject();
    let issuer = (name.encoded(), ca.spki_der());
    let checked = response.check_for_cert_with_issuer_info(
        leaf,
        issuer.0,
        issuer.1,
        ca.key_usage(),
        &options,
    );
    assert_eq!(
        checked.as_ref().map(VerifiedStaple::status),
        response
            .check_for_cert(leaf, ca, &now)
            .as_ref()
            .map(VerifiedStaple::status)
    );
    let bound = response.check_for_cert_with_nonce(leaf, ca, &now, fixtures::NONCE);
    if bound.is_ok() {
        assert_eq!(
            bound.as_ref().map(VerifiedStaple::status),
            checked.as_ref().map(VerifiedStaple::status)
        );
        assert_eq!(response.nonce(), Ok(Some(fixtures::NONCE)));
        marks.reached("nonce");
    }
    let Ok(staple) = checked else { return };
    // What cannot be read beside the status excuses nothing but a revocation.
    let revoked = matches!(staple.status(), OcspCertStatus::Revoked { .. });
    assert!(revoked || response.check_extensions().is_ok());
    // Somebody in charge has signed a row about it.
    assert!(response.responses_for(leaf, ca).next().is_some());
    let key = match staple.signer() {
        OcspSigner::Issuer => ca.decoded_key(),
        OcspSigner::Delegated(cert) => {
            let key = cert.decoded_key();
            let issuer = ca.decoded_key().clone();
            assert_eq!(cert.verify_signature_with(&issuer), Ok(()));
            marks.reached("delegated");
            key
        }
    };
    assert_eq!(response.verify_signature_with(key), Ok(()));
    match staple.status() {
        OcspCertStatus::Good => marks.reached("good"),
        OcspCertStatus::Revoked { .. } => marks.reached("revoked"),
        OcspCertStatus::Unknown => {}
    }
}

/// What entries of a list are made of: lengths, the hash and the signature by which logs sign,
/// and an entry of a version to come.
const SCT_WORDS: &[&[u8]] = &[
    b"\x00\x00",
    b"\x04\x03",
    b"\x04\x01",
    b"\x00\x04\x01abc",
    b"\x00\x00\x04\x03",
];

fn sct_lists() -> Vec<Seed> {
    let sct = fixtures::standalone_sct();
    let list = |entries: &[&[u8]]| {
        let entries: Vec<u8> = entries.iter().flat_map(|entry| framed(entry)).collect();
        framed(&entries)
    };
    vec![
        Seed::new("one", list(&[&sct]), &["known", "valid"]),
        Seed::new(
            "twice",
            list(&[&sct, &sct]),
            &["known", "valid", "duplicate"],
        ),
        // Its version says nothing about the others.
        Seed::new(
            "a later version",
            list(&[b"\x01later", &sct]),
            &["unsupported", "valid"],
        ),
    ]
}

/// A list of SCTs, checked as one that came beside the server certificate.
fn scts(data: &[u8], marks: &mut Marks) {
    let wrapped = sct_list_from_extension(&encode_octet_string(data));
    let Ok(list) = parse_sct_list(data) else {
        assert!(wrapped.is_err());
        return;
    };
    assert_eq!(format!("{list:?}"), format!("{:?}", wrapped.unwrap()));
    let known: Vec<_> = list
        .iter()
        .filter_map(|entry| match entry {
            ListedSct::V1(sct) => Some(sct.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(serialize_sct_list(&list).as_deref(), Ok(data));
    if known.len() == list.len() {
        marks.reached("known");
    }

    let leaf = CERTIFICATES.leaf.to_der();
    let logs = std::slice::from_ref(&*LOG);
    let checked = verify_standalone_scts(&list, leaf, logs, &fixtures::now());
    assert_eq!(checked.results().len(), list.len());
    let mut vouching = Vec::new();
    for (entry, result) in list.iter().zip(checked.results()) {
        let ListedSct::V1(sct) = entry else {
            assert_eq!(*result, SctVerification::UnsupportedVersion);
            marks.reached("unsupported");
            continue;
        };
        match result {
            SctVerification::Valid => {
                vouching.push(sct.log_id);
                marks.reached("valid");
            }
            SctVerification::DuplicateLog => {
                assert!(vouching.contains(&sct.log_id));
                marks.reached("duplicate");
            }
            _ => {}
        }
    }
    // Each log counts once, and only the one that is trusted.
    assert_eq!(checked.logs(), vouching);
    assert!(vouching.is_empty() || vouching == [*LOG.log_id()]);
}

/// Changes the entries of a list and leaves the lengths right. An entry of the log mostly
/// gets a new signature.
fn mutate_scts(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    let entries = |list: &[u8]| {
        let mut entries = Vec::new();
        let mut rest = list.get(2..).unwrap_or_default();
        while let Some((len, after)) = rest.split_first_chunk() {
            straumr_fuzz_engine::turn();
            let len = usize::from(u16::from_be_bytes(*len));
            let (entry, after) = after.split_at(len.min(after.len()));
            entries.push(entry.to_vec());
            rest = after;
        }
        entries
    };
    let (mut list, others) = (entries(input), entries(other));
    for _ in 0..1 + rng.below(3) {
        let at = rng.below(list.len());
        let guest = others.get(rng.below(others.len())).cloned();
        match (rng.below(6), list.get(at).cloned()) {
            (0, Some(_)) => drop(list.remove(at)),
            (1, Some(entry)) => list.insert(at, entry),
            (2, Some(_)) => {
                let to = rng.below(list.len());
                list.swap(at, to);
            }
            (3, _) | (_, None) => list.extend(guest),
            (_, Some(mut entry)) => {
                edit(&mut entry, &[], SCT_WORDS, rng);
                let leaf = CERTIFICATES.leaf.to_der();
                let data = |sct: &straumr_tls::x509::Sct| {
                    sct.signed_data_for_x509(leaf).unwrap_or_default()
                };
                if rng.below(4) != 0
                    && let Some(signed) = fixtures::signed_sct(&entry, data)
                {
                    entry = signed;
                }
                list[at] = entry;
            }
        }
    }
    let list: Vec<u8> = list.iter().flat_map(|entry| framed(entry)).collect();
    replace_sct_list(input, &list);
}

fn replace_sct_list(input: &mut Vec<u8>, list: &[u8]) {
    if list.len() <= MAX_INPUT - size_of::<u16>() {
        *input = framed(list);
    }
}

#[test]
fn sct_list_budget_includes_its_length() {
    let mut input = Vec::new();
    replace_sct_list(&mut input, &[1; MAX_INPUT - 2]);
    assert_eq!(input.len(), MAX_INPUT);
    let full = input.clone();
    replace_sct_list(&mut input, &[2; MAX_INPUT - 1]);
    assert_eq!(input, full);
}
