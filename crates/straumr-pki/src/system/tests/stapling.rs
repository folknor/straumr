use super::*;

/// The veto on a platform's accept: a revocation counts on every certificate
/// of the path that has an issuer there, wherever and however often the server
/// sent that certificate, and nothing else does.
#[test]
fn system_staples_veto_a_revoked_path() {
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let der = |c: &Certificate| c.to_der().to_vec();
    let path = [der(&leaf), der(&pki.middle), der(&pki.root)];
    let now = wall();
    let of_leaf = |good| Some(response(&now, &leaf, &pki.middle, &pki.issuer, good));
    let of_middle = |good| Some(response(&now, &pki.middle, &pki.root, &pki.ca, good));
    let name = crate::ReferenceName::parse("server.example").unwrap();
    let revoked = |sent: &[Vec<u8>], ocsp: &[Option<Vec<u8>>], path: &[Vec<u8>]| {
        let sent = crate::CertChain::new(sent.to_vec()).unwrap();
        let policy = crate::signature_registry::SignaturePolicy::modern();
        let with_status = sent.with_responses(ocsp);
        let peer = peer(&with_status, &name, false, &now);
        let server = server(&peer);
        let paths = crate::pki::bounded::Paths::check(vec![path.to_vec()], &server.sent).unwrap();
        let path = super::super::path::MachinePath::new(&server, &paths).unwrap();
        let refusal = super::super::staples::refusal(&server, path, &policy)?;
        assert_eq!(refusal.reason(), &Reason::Revoked);
        Some((
            refusal.position().map(|i| i.0).unwrap(),
            refusal.ocsp_position().map(|i| i.0).unwrap(),
        ))
    };
    let sent = &path[..2];
    assert_eq!(revoked(sent, &[], &path), None);
    assert_eq!(
        revoked(sent, &[of_leaf(true), of_middle(true)], &path),
        None
    );
    assert_eq!(
        revoked(sent, &[of_leaf(false), of_middle(true)], &path),
        Some((0, 0))
    );
    assert_eq!(
        revoked(sent, &[of_leaf(true), of_middle(false)], &path),
        Some((1, 1))
    );
    // Where a certificate of the path was sent first, if it was.
    let shuffled = [
        der(&leaf),
        vec![0x30, 0],
        der(&pki.middle),
        der(&pki.middle),
    ];
    let sent_at = |cert: &Certificate| {
        crate::pki::Presentation::fixture(&shuffled, &[])
            .unwrap()
            .first_sent(cert.to_der())
    };
    assert_eq!(
        (sent_at(&pki.middle), sent_at(&pki.root)),
        (Some(crate::ChainIndex(2)), None)
    );
    // Sent twice, or behind something else.
    let twice = [der(&leaf), der(&pki.middle), der(&pki.middle)];
    assert_eq!(
        revoked(&twice, &[None, None, of_middle(false)], &path),
        Some((1, 2))
    );
    assert_eq!(
        revoked(&twice, &[None, of_middle(true), of_middle(false)], &path),
        Some((1, 2))
    );
    // On another certificate, off the path or without an issuer on it.
    assert_eq!(revoked(sent, &[of_middle(false), None], &path), None);
    assert_eq!(revoked(sent, &[None, of_middle(false)], &path[..2]), None);
    assert_eq!(
        revoked(
            sent,
            &[None, of_middle(false)],
            &[der(&leaf), der(&pki.root)]
        ),
        None
    );
    // Without a nextUpdate it counts for a day, since a hold can be lifted.
    let endless = |from: Time| {
        crate::issue::fixtures::ResponseData::revoked(&leaf, &pki.middle, from, None, from, None)
            .unwrap()
            .sign(&CertSigner::Ecdsa(&pki.issuer))
            .unwrap()
            .to_der()
            .to_vec()
    };
    let long_ago = Time::utc(2026, 1, 1, 0, 0, 0);
    assert_eq!(revoked(sent, &[Some(endless(now))], &path), Some((0, 0)));
    assert_eq!(revoked(sent, &[Some(endless(long_ago))], &path), None);
    // By somebody else, or unreadable.
    let forged = Some(response(&now, &pki.middle, &pki.root, &pki.issuer, false));
    assert_eq!(revoked(sent, &[None, forged], &path), None);
    assert_eq!(
        revoked(sent, &[Some(vec![0x30, 0]), Some(vec![0])], &path),
        None
    );
}

/// What is made of the responses `ocsp` to a server that sent `sent` and was accepted on `path`:
/// the refusal, the causes for which responses were passed over, by their entry, and how many
/// signatures were checked.
type Vetted = (
    Result<(), Fault>,
    Vec<(usize, crate::model::StapleRejection)>,
    usize,
);

fn vet_under(
    policy: &crate::signature_registry::SignaturePolicy,
    sent: &[Vec<u8>],
    ocsp: &[Option<Vec<u8>>],
    path: &[&[Vec<u8>]],
) -> Vetted {
    let chain = crate::CertChain::new(sent.to_vec()).unwrap();
    let name = crate::ReferenceName::parse("server.example").unwrap();
    let path: Vec<_> = path.iter().map(|chain| chain.to_vec()).collect();
    let now = wall();
    let ((verdict, spent), events) = observed_as::<crate::telemetry::Event, _>(|| {
        let with_status = chain.with_responses(ocsp);
        let peer = peer(&with_status, &name, false, &now);
        let server = server(&peer);
        let mut checks = crate::pki::StapleChecks::of(
            &server.sent,
            server.time().instant(),
            server.judgement(),
            policy,
        )
        .unwrap();
        let paths = crate::pki::bounded::Paths::check(path, &server.sent).unwrap();
        let path = super::super::path::MachinePath::new(&server, &paths).unwrap();
        let verdict = super::super::staples::judge(&mut checks, &server.sent, path, policy);
        (verdict, checks.spent())
    });
    let skipped = events.into_iter().map(|event| match event {
        Event::PkiStapleSkipped { index, cause, .. } => (index.0, cause),
        other => panic!("{other:?}"),
    });
    (verdict, skipped.collect(), spent)
}

fn vet(sent: &[Vec<u8>], ocsp: &[Option<Vec<u8>>], path: &[&[Vec<u8>]]) -> Vetted {
    let policy = crate::signature_registry::SignaturePolicy::modern();
    vet_under(&policy, sent, ocsp, path)
}

fn revoked_by(position: crate::ChainIndex, entry: crate::OcspIndex) -> Result<(), Fault> {
    Err(Fault {
        ocsp_position: Some(entry),
        ..Fault::at(Reason::Revoked, position)
    })
}

/// A responder of the CA that signs leaves.
fn responder(pki: &Pki, key: &EcdsaPrivateKey, valid: &Validity) -> Vec<u8> {
    Certificate::fixture(
        &CertSigner::Ecdsa(&pki.issuer),
        &pki.middle.subject(),
        Ok(crate::issue::Profile::from_extensions(
            &Name::common_name("responder"),
            &CertSigner::Ecdsa(key).public_key(),
            valid,
            9,
            &[
                basic_constraints(crate::x509::DeclaredRole::EndEntity),
                extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
            ],
        )),
    )
    .unwrap()
    .to_der()
    .to_vec()
}

/// All responses on all chains of the path share one allowance. With too much to verify nobody
/// knows what the rest would say, so a revocation cannot be hidden behind it.
#[test]
fn the_staples_of_a_path_share_one_allowance() {
    use crate::issue::fixtures::ResponseData;
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let der = |c: &Certificate| c.to_der().to_vec();
    let (first, second) = (
        [der(&leaf), der(&pki.middle)],
        [der(&pki.middle), der(&pki.root)],
    );
    let now = wall();
    let theirs = key();
    let good = || ResponseData::good(&leaf, &pki.middle, now, None).unwrap();
    let signed = |builder: ResponseData| {
        let signed = builder.sign(&CertSigner::Ecdsa(&theirs)).unwrap();
        signed.to_der().to_vec()
    };
    let named = responder(&pki, &theirs, &current());
    let delegated = signed(good().delegated_responder_cert(named.clone()));
    let direct = response(&now, &leaf, &pki.middle, &pki.issuer, true);
    // The leaf so often, by a responder and by its issuer, and then the intermediate.
    let ask = |twos: usize, ones: usize, last: &[u8]| {
        let mut sent = vec![der(&leaf); twos + ones];
        let mut ocsp = vec![Some(delegated.clone()); twos];
        ocsp.extend(vec![Some(direct.clone()); ones]);
        sent.push(der(&pki.middle));
        ocsp.push(Some(last.to_vec()));
        vet(&sent, &ocsp, &[&first, &second])
    };
    let of_middle = |good| response(&now, &pki.middle, &pki.root, &pki.ca, good);
    let limit = || Err(Reason::Limit(crate::PathLimit::Signatures).into());
    assert_eq!(ask(1, 1, &of_middle(true)), (Ok(()), vec![], 4));
    assert_eq!(ask(31, 1, &of_middle(true)), (Ok(()), vec![], 64));
    assert_eq!(
        ask(31, 1, &of_middle(false)),
        (
            revoked_by(crate::ChainIndex(32), crate::OcspIndex(32)),
            vec![],
            64
        )
    );
    for last in [of_middle(true), of_middle(false)] {
        assert_eq!(ask(32, 0, &last), (limit(), vec![], 64));
    }
    // What needs no signature is told as what it is.
    let skipped = vec![(32, crate::model::StapleRejection::Unsuccessful)];
    assert_eq!(ask(32, 0, &[0x30, 3, 0x0a, 1, 3]), (Ok(()), skipped, 64));

    // One signature is left when the response has two certificates for its signer. The second
    // is no use, and that takes nothing from the limit.
    let old = responder(&pki, &theirs, &long_past());
    let two = signed(good().delegated_responder_cert(old).embed(named));
    let sent = vec![der(&leaf); 33];
    let mut ocsp = vec![Some(delegated.clone()); 31];
    ocsp.extend([Some(direct), Some(two)]);
    assert_eq!(vet(&sent, &ocsp, &[&first]), (limit(), vec![], 64));

    // The whole judgement refuses by it.
    let sent = crate::CertChain::new(vec![der(&leaf); 33]).unwrap();
    let ocsp = vec![Some(delegated); 33];
    let name = crate::ReferenceName::parse("server.example").unwrap();
    let said = super::judge(
        &server(&peer(&sent.with_responses(&ocsp), &name, false, &now)),
        &machine_path(&sent, vec![first.to_vec(), second.to_vec()]).unwrap(),
        &crate::pki::ChainRules::new(
            crate::signature_registry::SignaturePolicy::modern(),
            Some(IssuerPolicy::accept_p256()),
        )
        .unwrap(),
    );
    let limit = Reason::Limit(crate::PathLimit::Signatures);
    assert_eq!(said, refused_at(limit, None));
}

/// `der` with the one place that has `old` changed.
#[track_caller]
pub(super) fn patched(der: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let places: Vec<_> = (0..der.len())
        .filter(|&at| der[at..].starts_with(old))
        .collect();
    let [at] = places[..] else {
        panic!("{places:?}");
    };
    let mut der = der.to_vec();
    der.splice(at..at + old.len(), new.iter().copied());
    der
}

/// The platform accepted the certificates, so one in which this crate minds something else does
/// not switch off the check.
#[test]
fn a_revocation_counts_below_an_issuer_that_only_the_platform_reads() {
    use crate::model::StapleRejection as Cause;
    use crate::{issue::fixtures::ResponseData, signature_registry::AlgorithmId};
    use straumr_crypto::mldsa;
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let now = wall();
    let odd_time = |cert: &Certificate| {
        let der = patched(cert.to_der(), b"240101000000Z", b"24010100000xZ");
        assert!(Certificate::from_der(der.clone()).is_err());
        let read = crate::x509::CertificateInspection::from_der(der.clone()).unwrap();
        assert!(read.validity().is_err());
        assert_eq!(read.spki_der().unwrap(), cert.spki_der());
        der
    };
    let (leaf_der, root) = (leaf.to_der().to_vec(), pki.root.to_der().to_vec());
    let of_leaf = Some(response(&now, &leaf, &pki.middle, &pki.issuer, false));
    let odd = odd_time(&pki.middle);
    let path = [leaf_der.clone(), odd, root.clone()];
    let vetted = vet(&path[..1], std::slice::from_ref(&of_leaf), &[&path]);
    assert_eq!(
        vetted,
        (
            revoked_by(crate::ChainIndex(0), crate::OcspIndex(0)),
            vec![],
            1
        )
    );

    // Its serial number is negative, which only matters to a response about itself.
    let serial = [0xa0, 3, 2, 1, 2, 2, 1];
    let odd = patched(
        pki.middle.to_der(),
        &[&serial[..], &[2]].concat(),
        &[&serial[..], &[0x82]].concat(),
    );
    let path = [leaf_der, odd, root];
    let of_middle = Some(response(&now, &pki.middle, &pki.root, &pki.ca, false));
    let vetted = vet(&path[..2], &[None, of_middle.clone()], &[&path]);
    assert_eq!(vetted, (Ok(()), vec![(1, Cause::Certificate)], 0));
    let vetted = vet(&path[..2], &[of_leaf, of_middle], &[&path]);
    assert_eq!(
        vetted,
        (
            revoked_by(crate::ChainIndex(0), crate::OcspIndex(0)),
            vec![],
            1
        )
    );

    // An ML-DSA key may sign a response only if its certificate says so.
    let policy = crate::signature_registry::SignaturePolicy::modern().permit(AlgorithmId::MlDsa44);
    let key = mldsa::MlDsaPrivateKey::from_seed(mldsa::ParameterSet::MlDsa44, &[7; 32]);
    let signer = CertSigner::MlDsa(&key);
    let name = Name::common_name("ml-dsa");
    let vet_below = |usage: Ku, change: &dyn Fn(&Certificate) -> Vec<u8>| {
        let valid = validity();
        let extensions = [
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(usage).unwrap(),
        ];
        let ca = Certificate::fixture_self(&signer, &name, &valid, 1, &extensions).unwrap();
        let leaf = Certificate::fixture(
            &signer,
            &name,
            Ok(crate::issue::Profile::from_extensions(
                &Name::common_name("leaf"),
                &CertSigner::Ecdsa(&pki.issuer).public_key(),
                &valid,
                2,
                &[],
            )),
        )
        .unwrap();
        let response = ResponseData::revoked(&leaf, &ca, now, None, now, None)
            .unwrap()
            .sign(&signer)
            .unwrap();
        let path = [leaf.to_der().to_vec(), change(&ca)];
        vet_under(
            &policy,
            &path[..1],
            &[Some(response.to_der().to_vec())],
            &[&path],
        )
    };
    let both = Ku::KEY_CERT_SIGN | Ku::DIGITAL_SIGNATURE;
    let same = |cert: &Certificate| cert.to_der().to_vec();
    assert_eq!(
        vet_below(both, &same),
        (
            revoked_by(crate::ChainIndex(0), crate::OcspIndex(0)),
            vec![],
            1
        )
    );
    assert_eq!(
        vet_below(both, &odd_time),
        (
            revoked_by(crate::ChainIndex(0), crate::OcspIndex(0)),
            vec![],
            1
        )
    );
    let issues = vet_below(Ku::KEY_CERT_SIGN, &same);
    assert_eq!(issues, (Ok(()), vec![(0, Cause::Signer)], 0));
    // Not to be read is not the same as absent, which would permit it.
    let odd_usage = |cert: &Certificate| {
        let id = [6, 3, 0x55, 0x1d, 0x0f, 1, 1, 0xff, 4, 4, 3, 2];
        patched(
            cert.to_der(),
            &[&id[..], &[2, 0x84]].concat(),
            &[&id[..], &[9, 0x84]].concat(),
        )
    };
    let unreadable = vet_below(both, &odd_usage);
    assert_eq!(unreadable, (Ok(()), vec![(0, Cause::Certificate)], 0));
}

/// A response that cannot say whether the certificate is revoked is left to the platform, and
/// somebody who listens learns of it, also about a server that is accepted.
#[test]
fn a_staple_that_is_passed_over_is_told() {
    use crate::issue::fixtures::ResponseData;
    use crate::model::StapleRejection as Cause;
    use crate::x509::OcspCertStatus;
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let other = pki.numbered_leaf(4, &current(), oid::ID_KP_SERVER_AUTH);
    let der = |c: &Certificate| c.to_der().to_vec();
    let path = [der(&leaf), der(&pki.middle), der(&pki.root)];
    let now = wall();
    let revoked = |cert: &Certificate, from: Time, until: Option<Time>| {
        ResponseData::revoked(cert, &pki.middle, from, until, from, None).unwrap()
    };
    let sign = |builder: ResponseData, key: &EcdsaPrivateKey| {
        let signed = builder.sign(&CertSigner::Ecdsa(key)).unwrap();
        signed.to_der().to_vec()
    };
    let current = || revoked(&leaf, now, None);
    let expired = responder(&pki, &pki.ca, &long_past());
    let month = |month| Time::utc(2026, month, 1, 0, 0, 0);
    let unknown = OcspCertStatus::Unknown;
    let unknown = ResponseData::with_status(&leaf, &pki.middle, now, None, unknown).unwrap();
    let cases = [
        (vec![0x30, 0], Cause::Unreadable),
        (vec![0x30, 3, 0x0a, 1, 3], Cause::Unsuccessful),
        (
            sign(current().delegated_responder_cert(expired), &pki.ca),
            Cause::Signer,
        ),
        (sign(current(), &pki.ca), Cause::Signature),
        (
            sign(revoked(&other, now, None), &pki.issuer),
            Cause::NoMatchingEntry,
        ),
        (
            sign(revoked(&leaf, month(1), Some(month(2))), &pki.issuer),
            Cause::NotCurrent,
        ),
        (sign(unknown, &pki.issuer), Cause::StatusUnknown),
    ];
    let (responses, causes): (Vec<_>, Vec<_>) = cases.into_iter().unzip();
    let ocsp: Vec<_> = responses.into_iter().map(Some).collect();
    let sent = crate::CertChain::new(vec![der(&leaf); ocsp.len()]).unwrap();
    let name = crate::ReferenceName::parse("server.example").unwrap();
    let (said, events) = observed_as::<crate::telemetry::Event, _>(|| {
        super::judge(
            &server(&peer(&sent.with_responses(&ocsp), &name, false, &now)),
            // The second time around there is nothing new to tell.
            &machine_path(&sent, vec![path.to_vec(), path.to_vec()]).unwrap(),
            &crate::pki::ChainRules::new(
                crate::signature_registry::SignaturePolicy::modern(),
                Some(IssuerPolicy::accept_p256()),
            )
            .unwrap(),
        )
    });
    assert_eq!(said, Ok(()));
    let Some(Event::PkiStapleSkipped {
        judgement, search, ..
    }) = events.first().copied()
    else {
        panic!("{events:?}");
    };
    let expected = causes.into_iter().enumerate();
    let expected = expected.map(|(index, cause)| Event::PkiStapleSkipped {
        judgement,
        search,
        index: crate::model::OcspIndex(index),
        child_index: crate::model::ChainIndex(0),
        issuer: Some(crate::model::IssuerOrdinal(0)),
        cause,
    });
    assert_eq!(events, expected.collect::<Vec<_>>());
    // The last one that speaks of the certificate counts, whatever came before it.
    let mut ocsp = ocsp;
    ocsp.push(Some(sign(current(), &pki.issuer)));
    let last = ocsp.len() - 1;
    let (verdict, skipped, _) = vet(&vec![der(&leaf); ocsp.len()], &ocsp, &[&path]);
    assert_eq!(
        (verdict, skipped.len()),
        (
            revoked_by(crate::ChainIndex(0), crate::OcspIndex(last)),
            last
        )
    );
}

/// A fault in something that has no part in the status, of the response or of the certificate
/// that signed it, does not hide a revocation. Whoever may sign is another matter.
#[test]
fn a_revocation_counts_beside_what_has_no_part_in_it() {
    use crate::issue::fixtures::ResponseData;
    use crate::model::StapleRejection as Cause;
    use crate::x509::Extension;
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let path = [leaf.to_der().to_vec(), pki.middle.to_der().to_vec()];
    let now = wall();
    let theirs = key();
    let odd = |id: straumr_crypto::der::Oid<'_>, critical| Extension {
        oid: id.into(),
        critical,
        value: straumr_crypto::der::encode_octet_string(&[]),
    };
    let serial = core::cell::Cell::new(9);
    let ask =
        |revoked: bool, delegate: Option<Extension>, row: &[Extension], whole: &[Extension]| {
            let builder = if revoked {
                ResponseData::revoked(&leaf, &pki.middle, now, None, now, None)
            } else {
                ResponseData::good(&leaf, &pki.middle, now, None)
            }
            .unwrap();
            let response = match delegate {
                None => builder.sign_with_extensions(&CertSigner::Ecdsa(&pki.issuer), row, whole),
                Some(extension) => {
                    let mut extensions = vec![
                        basic_constraints(crate::x509::DeclaredRole::EndEntity),
                        extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
                    ];
                    extensions.retain(|other| other.oid != extension.oid);
                    extensions.push(extension);
                    let responder = Certificate::fixture_with_extensions(
                        &CertSigner::Ecdsa(&pki.issuer),
                        &pki.middle.subject(),
                        &Name::common_name("responder"),
                        &CertSigner::Ecdsa(&theirs).public_key(),
                        &current(),
                        serial.get(),
                        &extensions,
                    );
                    builder
                        .delegated_responder_cert(responder.to_der().to_vec())
                        .sign_with_extensions(&CertSigner::Ecdsa(&theirs), row, whole)
                }
            };
            vet(&path[..1], &[Some(response)], &[&path])
        };
    let counts = |signatures| {
        let revoked = revoked_by(crate::ChainIndex(0), crate::OcspIndex(0));
        (revoked, vec![], signatures)
    };
    let nonce = |critical| [odd(oid::ID_PKIX_OCSP_NONCE, critical)];
    let scts = |critical| [odd(oid::OCSP_SCT_LIST, critical)];
    assert_eq!(ask(true, None, &[], &nonce(false)), counts(1));
    assert_eq!(ask(true, None, &scts(false), &[]), counts(1));
    let unreadable = |signatures| (Ok(()), vec![(0, Cause::Unreadable)], signatures);
    assert_eq!(ask(false, None, &[], &nonce(false)), unreadable(1));
    assert_eq!(ask(false, None, &scts(false), &[]), unreadable(1));
    assert_eq!(ask(true, None, &[], &nonce(true)), unreadable(0));
    assert_eq!(ask(true, None, &scts(true), &[]), unreadable(0));

    let signer = |signatures| (Ok(()), vec![(0, Cause::Signer)], signatures);
    // Whoever asks for the first two hears of the fault, and nobody does here.
    for (id, good) in [
        (oid::SUBJECT_KEY_IDENTIFIER, (Ok(()), vec![], 2)),
        (oid::SCT_LIST, (Ok(()), vec![], 2)),
        (oid::SUBJECT_ALT_NAME, signer(2)),
        (oid::CERTIFICATE_POLICIES, signer(2)),
    ] {
        assert_eq!(
            ask(true, Some(odd(id, false)), &[], &[]),
            counts(2),
            "{id:?}"
        );
        assert_eq!(ask(false, Some(odd(id, false)), &[], &[]), good, "{id:?}");
        assert_eq!(
            ask(true, Some(odd(id, true)), &[], &[]),
            signer(0),
            "{id:?}"
        );
    }
    for id in [oid::BASIC_CONSTRAINTS, oid::KEY_USAGE, oid::EXT_KEY_USAGE] {
        assert_eq!(
            ask(true, Some(odd(id, false)), &[], &[]),
            signer(0),
            "{id:?}"
        );
    }

    // Nor does its serial number say what it may do.
    serial.set(0);
    let unknown = || {
        Some(Extension {
            oid: straumr_crypto::oid!(1, 2, 3, 4).into(),
            critical: false,
            value: Vec::new(),
        })
    };
    assert_eq!(ask(true, unknown(), &[], &[]), counts(2));
    assert_eq!(ask(false, unknown(), &[], &[]), signer(2));
}

/// Nobody can tell what a malformed response says, though it is signed and says "revoked". A
/// certificate in it that cannot be read is another matter if somebody else signed.
#[test]
fn a_malformed_revocation_does_not_count_and_junk_beside_the_signer_does_no_harm() {
    use crate::issue::fixtures::ResponseData;
    use crate::model::StapleRejection as Cause;
    use straumr_crypto::der::{
        encode_bit_string, encode_context, encode_octet_string, encode_oid, encode_sequence,
    };
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let der = |c: &Certificate| c.to_der().to_vec();
    let path = [der(&leaf), der(&pki.middle)];
    let now = wall();
    let revoked = || {
        let (from, at) = (now, now);
        ResponseData::revoked(&leaf, &pki.middle, from, None, at, None).unwrap()
    };
    let ask = |response: Vec<u8>| vet(&path[..1], &[Some(response)], &[&path]);

    let signer = CertSigner::Ecdsa(&pki.issuer);
    let extension = [48, 6, 6, 2, 42, 3, 4, 0];
    let with_extensions = |count: usize| {
        let prepared = revoked()
            .prepare(crate::x509::SignatureAlgorithm::Ecdsa(
                straumr_crypto::hash::HashId::Sha256,
            ))
            .unwrap();
        let mut fields = straumr_crypto::der::Reader::new(prepared.tbs())
            .read_sequence()
            .unwrap()
            .remaining()
            .to_vec();
        fields.extend(encode_context::<1>(&encode_sequence(
            &extension.repeat(count),
        )));
        let tbs = encode_sequence(&fields);
        let signature = signer.sign(&tbs).unwrap();
        let algorithm = signer.algorithm_identifier();
        let basic = [tbs, algorithm, encode_bit_string(&signature)].concat();
        let bytes = [
            encode_oid(oid::ID_PKIX_OCSP_BASIC),
            encode_octet_string(&encode_sequence(&basic)),
        ];
        let bytes = encode_context::<0>(&encode_sequence(&bytes.concat()));
        encode_sequence(&[&[0x0a, 1, 0][..], &bytes].concat())
    };
    assert_eq!(
        ask(with_extensions(1)),
        (
            revoked_by(crate::ChainIndex(0), crate::OcspIndex(0)),
            vec![],
            1
        )
    );
    let twice = ask(with_extensions(2));
    assert_eq!(twice, (Ok(()), vec![(0, Cause::Unreadable)], 0));

    let junk = vec![0x30, 0];
    let direct = revoked().embed(junk.clone()).sign(&signer).unwrap();
    assert_eq!(
        ask(direct.to_der().to_vec()),
        (
            revoked_by(crate::ChainIndex(0), crate::OcspIndex(0)),
            vec![],
            1
        )
    );
    let theirs = key();
    let delegated = revoked()
        .delegated_responder_cert(responder(&pki, &theirs, &current()))
        .embed(junk)
        .sign(&CertSigner::Ecdsa(&theirs))
        .unwrap();
    assert_eq!(
        ask(delegated.to_der().to_vec()),
        (
            revoked_by(crate::ChainIndex(0), crate::OcspIndex(0)),
            vec![],
            2
        )
    );
}
