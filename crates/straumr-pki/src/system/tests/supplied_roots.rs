use super::*;
use crate::pki::bounded::Chain;

/// What this crate says to a server that sent `sent` and that a platform accepted on
/// `path`, for the root it was given and for one of its own.
struct Judged {
    supplied: Result<(), VerifierError>,
    machine: Result<(), VerifierError>,
}

fn judge_both(
    sent: &[&Certificate],
    ocsp: &[Option<Vec<u8>>],
    path: &[&Certificate],
    issuers: &IssuerPolicy,
) -> Judged {
    let ders = |certs: &[&Certificate]| -> Vec<Vec<u8>> {
        certs.iter().map(|c| c.to_der().to_vec()).collect()
    };
    let sent = crate::CertChain::new(ders(sent)).unwrap();
    let name = crate::ReferenceName::parse("server.example").unwrap();
    let now = wall();
    // The name is not checked here, exempt or not.
    let with_status = sent.with_responses(ocsp);
    let peer = peer(&with_status, &name, true, &now);
    let policy = crate::signature_registry::SignaturePolicy::modern();
    let rules = crate::pki::ChainRules::new(policy, Some(issuers.clone())).unwrap();
    let judge = |accepted| super::judge(&server(&peer), &accepted, &rules);
    let extra = Extra::parse(ders(&path[path.len() - 1..]).remove(0)).unwrap();
    Judged {
        supplied: Chain::check(ders(path), &server(&peer).sent)
            .map_err(VerifierError::from)
            .and_then(|path| {
                judge(PlatformPath::Supplied {
                    path,
                    anchor: &extra.anchor,
                })
            }),
        machine: machine_path(&sent, vec![ders(path)]).and_then(judge),
    }
}

#[test]
fn platform_pins_and_self_signed_refusals_read_the_leaf_once() {
    use crate::ChainRules;
    use crate::x509::cert::STRICT_READS;
    struct Pin;
    impl PathVerifier for Pin {
        fn accepted_path<'a>(
            &self,
            server: &Server<'_>,
            extras: &'a crate::system::Extras,
        ) -> Result<PlatformPath<'a>, VerifierError> {
            let extra = extras.roots.first().ok_or(Reason::UnknownIssuer)?;
            Ok(PlatformPath::Supplied {
                path: Chain::check(server.chain().as_slice().to_vec(), &server.sent)?,
                anchor: &extra.anchor,
            })
        }
    }
    let pin = root("pin", &key(), false, Ku::DIGITAL_SIGNATURE);
    let chain = crate::CertChain::new(vec![pin.to_der().to_vec()]).unwrap();
    let name = crate::ReferenceName::parse("server.example").unwrap();
    let now = wall();
    let rules = ChainRules::implicit(crate::signature_registry::SignaturePolicy::modern());
    for supplied in [true, false] {
        let extras = if supplied {
            vec![Extra::parse(pin.to_der().to_vec()).unwrap()]
        } else {
            vec![]
        };
        let verifier = Machine::new(Pin, crate::system::Extras::new(extras));
        let before = STRICT_READS.get();
        let result = verifier
            .prepare(peer(&chain, &name, true, &now), &rules)
            .unwrap()
            .verify();
        assert_eq!(STRICT_READS.get() - before, 1);
        if supplied {
            result.unwrap();
        } else {
            assert_eq!(
                match result.unwrap_err() {
                    VerifierError::Refused(e) => e.reason().clone(),
                    other => panic!("{other:?}"),
                },
                Reason::SelfSigned
            );
        }
    }
}

/// Below a root of the machine an intermediate is read no further than the rules here need,
/// whether the server sent it or the platform had it. Below a supplied root all of it counts.
#[test]
fn a_peer_intermediate_is_read_in_full_below_a_supplied_root_alone() {
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let any = crate::pki::ChainRules::new(
        crate::signature_registry::SignaturePolicy::modern(),
        Some(IssuerPolicy::accept_p256()),
    )
    .unwrap();
    let name = crate::ReferenceName::parse("server.example").unwrap();
    let now = wall();
    let anchor = Extra::parse(pki.root.to_der().to_vec()).unwrap().anchor;
    let revoked = response(&now, &leaf, &pki.middle, &pki.issuer, false);
    let judge = |middle: &[u8]| {
        let path = [leaf.to_der(), middle, pki.root.to_der()].map(<[u8]>::to_vec);
        let judge = |sent: usize, ocsp: &[Option<Vec<u8>>], supplied: bool| {
            let sent = crate::CertChain::new(path[..sent].to_vec()).unwrap();
            let sent = sent.with_responses(ocsp);
            let path = path.to_vec();
            let accepted = if supplied {
                PlatformPath::Supplied {
                    path: Chain::check(path, &server(&peer(&sent, &name, true, &now)).sent)?,
                    anchor: &anchor,
                }
            } else {
                machine_path(&sent, vec![path])?
            };
            super::judge(&server(&peer(&sent, &name, true, &now)), &accepted, &any)
        };
        let machine = judge(2, &[], false);
        // A revocation is found whatever else is wrong with the issuer.
        let staple = [Some(revoked.clone())];
        for sent in [1, 2] {
            let Err(VerifierError::Refused(said)) = judge(sent, &staple, false) else {
                panic!("a revocation passed");
            };
            assert_eq!(said.reason(), &Reason::Revoked);
        }
        (machine, judge(1, &[], false), judge(2, &[], true))
    };
    let middle = |serial, extensions: &[Extension]| {
        Certificate::fixture_with_extensions(
            &CertSigner::Ecdsa(&pki.ca),
            &pki.root.subject(),
            &pki.middle.subject(),
            &CertSigner::Ecdsa(&pki.issuer).public_key(),
            &validity(),
            serial,
            extensions,
        )
        .to_der()
        .to_vec()
    };
    let ca = || basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None });
    let sign = || key_usage(Ku::KEY_CERT_SIGN).unwrap();
    let odd = |id: Oid<'_>, critical| Extension {
        oid: id.into(),
        critical,
        value: vec![5, 0],
    };
    let at = |reason| refused_at(reason, crate::ChainIndex(1));
    let fine = [
        middle(2, &[ca(), sign()]),
        middle(2, &[ca(), sign(), odd(oid::SUBJECT_KEY_IDENTIFIER, false)]),
        middle(2, &[ca(), sign(), odd(oid::SCT_LIST, false)]),
    ];
    for middle in fine {
        assert_eq!(judge(&middle), (Ok(()), Ok(()), Ok(())));
    }
    assert_eq!(
        judge(&middle(0, &[ca(), sign()])),
        (Ok(()), Ok(()), at(Reason::InvalidSerial))
    );
    let private = straumr_crypto::oid!(1, 2, 3, 4);
    let unusual = [
        middle(2, &[ca(), sign(), odd(private, true)]),
        middle(2, &[ca(), sign(), odd(oid::SUBJECT_KEY_IDENTIFIER, true)]),
        middle(2, &[ca(), sign(), odd(oid::SCT_LIST, true)]),
        middle(2, &[odd(oid::BASIC_CONSTRAINTS, true)]),
        // Only an ML-DSA key is asked what it is for.
        middle(2, &[ca(), odd(oid::KEY_USAGE, true)]),
        middle(2, &[]),
        stapling::patched(pki.middle.to_der(), b"240101000000Z", b"24010100000xZ"),
    ];
    for middle in unusual {
        let (sent, had, supplied) = judge(&middle);
        assert_eq!((sent, had), (Ok(()), Ok(())));
        assert!(
            matches!(supplied, Err(VerifierError::Refused(_))),
            "{supplied:?}"
        );
    }
}

/// The key of an issuer has to be one that is read here, whoever had the certificate.
#[test]
fn an_intermediate_has_a_key_that_can_be_read() {
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let mut kind = straumr_crypto::der::encode_oid(straumr_crypto::algorithm_oid::EC_PUBLIC_KEY);
    let known = kind.clone();
    *kind.last_mut().unwrap() ^= 0x40;
    let middle = stapling::patched(pki.middle.to_der(), &known, &kind);
    let path = [leaf.to_der().to_vec(), middle, pki.root.to_der().to_vec()];
    let name = crate::ReferenceName::parse("server.example").unwrap();
    let now = wall();
    for (sent, position) in [(2, Some(crate::ChainIndex(1))), (1, None)] {
        let sent = crate::CertChain::new(path[..sent].to_vec()).unwrap();
        let said = super::judge(
            &server(&peer(&sent, &name, true, &now)),
            &machine_path(&sent, vec![path.to_vec()]).unwrap(),
            &crate::pki::ChainRules::implicit(crate::signature_registry::SignaturePolicy::modern()),
        );
        assert_eq!(said, refused_at(Reason::DisallowedKey, position));
    }
}

/// What our own check of a signature by another key says.
fn not_by_the_issuer() -> Reason {
    Reason::InvalidSignature(Some(crate::x509::Error::Ec(
        straumr_crypto::ec::VerificationFailed,
    )))
}

/// The platform is told to take a supplied root, so what it grants is ours to say, and the
/// platform need not have read its limits. One that the machine trusts is the machine's.
#[test]
fn a_supplied_root_is_held_to_its_own_limits() {
    let any = IssuerPolicy::accept_p256();
    let within = name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[San::Dns("server.example".into())]),
        excluded: &[],
    })
    .unwrap();
    let mut limits = limits();
    limits.push((None, Some(within), None));
    limits.push((
        None,
        Some(inhibit_any_policy(crate::x509::CertificateCount(0))),
        None,
    ));
    for (path_len, limit, refusal) in limits {
        let pki = Pki::limited(path_len, limit);
        let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
        let path = [&leaf, &pki.middle, &pki.root];
        let judged = judge_both(&path[..2], &[], &path, &any);
        assert_eq!(judged.machine, Ok(()));
        match (judged.supplied, refusal) {
            (Ok(()), None) => {}
            (Err(VerifierError::Refused(said)), Some(reason)) => {
                assert_eq!(said.reason(), &reason);
            }
            other => panic!("{other:?}"),
        }
    }
}

/// The path that the platform chose is the one that has to hold, with every certificate on
/// it. A search among the same certificates finds a shorter one here.
#[test]
fn a_supplied_root_vouches_for_the_whole_path() {
    let any = IssuerPolicy::accept_p256();
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let issuer = pki.middle.subject();
    // The intermediate once more, by its own key.
    let detour = |serial, more: Extension| {
        Certificate::fixture_self(
            &CertSigner::Ecdsa(&pki.issuer),
            &issuer,
            &validity(),
            serial,
            &[
                basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
                key_usage(Ku::KEY_CERT_SIGN).unwrap(),
                more,
            ],
        )
        .unwrap()
    };
    let purpose = |id| extended_key_usage(&[id]).unwrap();
    let fine = detour(4, purpose(oid::ID_KP_SERVER_AUTH));
    let path = [&leaf, &fine, &pki.middle, &pki.root];
    assert_eq!(judge_both(&path[..3], &[], &path, &any).supplied, Ok(()));

    let narrow = detour(4, purpose(oid::ID_KP_CLIENT_AUTH));
    let path = [&leaf, &narrow, &pki.middle, &pki.root];
    let ders: Vec<_> = path[..3].iter().map(|c| c.to_der().to_vec()).collect();
    let mut roots = crate::RootCertStore::new();
    roots.add_der(pki.root.to_der()).unwrap();
    let search = crate::CertificatePolicy::new(roots);
    assert_eq!(search.verify_server_path(&ders, &wall()).map(drop), Ok(()));
    let judged = judge_both(&path[..3], &[], &path, &any);
    assert_eq!(
        judged.supplied,
        refused_at(Reason::Purpose, crate::ChainIndex(1))
    );
    assert_eq!(judged.machine, Ok(()));

    // Those that the server did not send count as well, and have no place to name.
    let judged = judge_both(&[&leaf], &[], &path, &any);
    assert_eq!(judged.supplied, refused_at(Reason::Purpose, None));
    let path = [&leaf, &pki.middle, &pki.root];
    assert_eq!(judge_both(&[&leaf], &[], &path, &any).supplied, Ok(()));
    let mut forged = leaf.to_der().to_vec();
    *forged.last_mut().unwrap() ^= 1;
    let forged = Certificate::from_der(forged).unwrap();
    let judged = judge_both(&[&forged], &[], &[&forged, &pki.middle, &pki.root], &any);
    assert_eq!(
        judged.supplied,
        refused_at(not_by_the_issuer(), crate::ChainIndex(0))
    );
    // One that is not the issuer by its name.
    let judged = judge_both(&[&leaf], &[], &[&leaf, &pki.root], &any);
    assert_eq!(
        judged.supplied,
        refused_at(Reason::UnknownIssuer, crate::ChainIndex(0))
    );

    // The bounds of the search hold too for what the server did not send. What it did send is
    // held to them before the platform is asked.
    let bulk = Extension {
        oid: straumr_crypto::oid!(1, 2, 3, 4).into(),
        critical: false,
        value: vec![0; 128 * 1024],
    };
    let bulky = detour(4, bulk);
    let long = [&leaf, &bulky, &pki.middle, &pki.root];
    let too_big = Reason::Limit(crate::PathLimit::CertificateBytes);
    let judged = judge_both(&long[..1], &[], &long, &any);
    let expected = refused_at(too_big, None);
    assert_eq!(judged.machine, expected);
    assert_eq!(judged.supplied, expected);
    // The same issuer as the anchor itself.
    let judged = judge_both(&long[..1], &[], &long[..2], &any);
    assert_eq!(judged.machine, expected);
    assert_eq!(judged.supplied, expected);
    let more: Vec<_> = (10..19)
        .map(|serial| detour(serial, purpose(oid::ID_KP_SERVER_AUTH)))
        .collect();
    for (count, expected) in [(8, Ok(())), (9, refused_at(Reason::PathDepth, None))] {
        let mut deep = vec![&leaf];
        deep.extend(&more[..count]);
        deep.extend([&pki.middle, &pki.root]);
        assert_eq!(judge_both(&[&leaf], &[], &deep, &any).supplied, expected);
    }

    // The rule for issuers is part of it.
    let strict = IssuerPolicy::refuse_p256();
    for (sent, position) in [(&path[..2], Some(crate::ChainIndex(1))), (&path[..1], None)] {
        let judged = judge_both(sent, &[], &path, &strict);
        assert_eq!(judged.supplied, refused_at(Reason::P256Issuer, position));
    }
}

/// Something that is no path from the server to the root is a fault of the platform.
#[test]
fn a_supplied_root_needs_a_path() {
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let sent = crate::CertChain::new(pki.chain(&leaf)).unwrap();
    let name = crate::ReferenceName::parse("server.example").unwrap();
    let extra = Extra::parse(pki.root.to_der().to_vec()).unwrap();
    let now = wall();
    let (leaf, middle, root) = (&leaf, &pki.middle, &pki.root);
    let judge = |path: &[&Certificate]| {
        super::judge(
            &server(&peer(&sent, &name, false, &now)),
            &PlatformPath::Supplied {
                path: Chain::check(
                    path.iter().map(|c| c.to_der().to_vec()).collect(),
                    &server(&peer(&sent, &name, false, &now)).sent,
                )?,
                anchor: &extra.anchor,
            },
            &crate::pki::ChainRules::new(
                crate::signature_registry::SignaturePolicy::modern(),
                Some(IssuerPolicy::accept_p256()),
            )
            .unwrap(),
        )
    };
    let good = [leaf, middle, root];
    assert_eq!(judge(&good), Ok(()));
    for path in [
        &[][..],
        &[leaf],
        &[root],
        &[leaf, middle],
        &[middle, root],
        &[leaf, middle, middle, root],
        &[leaf, middle, leaf, root],
        &[leaf, middle, root, root],
    ] {
        let said = judge(path);
        assert!(
            matches!(said, Err(VerifierError::Unavailable(_))),
            "{said:?}"
        );
    }
}

/// Every response that the server stapled to a certificate of the path has to vouch for it,
/// as in a handshake that the built-in verifier decides. The machine's own trust leaves
/// what cannot be verified to the platform.
#[test]
fn a_supplied_root_asks_for_good_staples() {
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let now = wall();
    let path = [&leaf, &pki.middle, &pki.root];
    let judge = |sent: &[&Certificate], ocsp: &[_]| {
        judge_both(sent, ocsp, &path, &IssuerPolicy::accept_p256())
    };
    let of_middle = |good| Some(response(&now, &pki.middle, &pki.root, &pki.ca, good));
    let of_leaf = Some(response(&now, &leaf, &pki.middle, &pki.issuer, true));
    let judged = judge(&path[..2], &[of_leaf, of_middle(true)]);
    assert_eq!((judged.supplied, judged.machine), (Ok(()), Ok(())));

    // By somebody else, out of date, and unreadable.
    let forged = response(&now, &leaf, &pki.middle, &pki.ca, true);
    let month = |month| Time::utc(2026, month, 1, 0, 0, 0);
    let stale =
        crate::issue::fixtures::ResponseData::good(&leaf, &pki.middle, month(1), Some(month(2)))
            .unwrap()
            .sign(&CertSigner::Ecdsa(&pki.issuer))
            .unwrap();
    for (response, is_stale) in [
        (forged, false),
        (stale.to_der().to_vec(), true),
        (vec![0x30, 0], false),
    ] {
        let judged = judge(&path[..2], &[Some(response)]);
        assert_eq!(judged.machine, Ok(()));
        let Err(VerifierError::Refused(refusal)) = judged.supplied else {
            panic!("{:?}", judged.supplied);
        };
        let Reason::OcspResponse(cause) = refusal.reason() else {
            panic!("{refusal:?}");
        };
        let stale = crate::OcspRefusal::Check(crate::OcspCheckError::Stale);
        assert_eq!(*cause == stale, is_stale);
        assert_eq!(
            (
                refusal.position().map(|i| i.0),
                refusal.ocsp_position().map(|i| i.0)
            ),
            (Some(0), Some(0))
        );
    }

    // The intermediate sent twice: all responses count, each by its own place.
    let twice = [&leaf, &pki.middle, &pki.middle];
    let judged = judge(&twice, &[None, of_middle(true), of_middle(false)]);
    for said in [judged.supplied, judged.machine] {
        let Err(VerifierError::Refused(refusal)) = said else {
            panic!("{said:?}");
        };
        assert_eq!(refusal.reason(), &Reason::Revoked);
        assert_eq!(
            (
                refusal.position().map(|i| i.0),
                refusal.ocsp_position().map(|i| i.0)
            ),
            (Some(1), Some(2))
        );
    }
}

/// A pinned server is its own issuer, and its responses are judged by its own key.
#[test]
fn a_supplied_pin_asks_for_good_staples() {
    let (now, key) = (wall(), key());
    let pin = root("pin", &key, false, Ku::DIGITAL_SIGNATURE);
    let stranger = self::key();
    for (staple, reason) in [
        (None, None),
        (Some(response(&now, &pin, &pin, &key, true)), None),
        (
            Some(response(&now, &pin, &pin, &key, false)),
            Some("revoked"),
        ),
        (
            Some(response(&now, &pin, &pin, &stranger, true)),
            Some("forged"),
        ),
    ] {
        let any = IssuerPolicy::accept_p256();
        let said = match judge_both(&[&pin], &[staple], &[&pin], &any).supplied {
            Ok(()) => None,
            Err(VerifierError::Refused(refusal)) => Some(match refusal.reason() {
                Reason::Revoked => "revoked",
                Reason::OcspResponse(_) => "forged",
                other => panic!("{other:?}"),
            }),
            Err(other) => panic!("{other:?}"),
        };
        assert_eq!(said, reason);
    }
}

/// A root whose name is that of its issuer, but which another key signed. As an issuer it is
/// trusted for its key. Shown by a server it does not hold, as in a `RootCertStore`.
#[test]
fn a_supplied_root_that_did_not_sign_itself() {
    let any = IssuerPolicy::accept_p256();
    let pki = Pki::new();
    let name = pki.root.subject();
    let by_another_key = |more: &[Extension]| {
        let usage = Ku::KEY_CERT_SIGN | Ku::DIGITAL_SIGNATURE;
        let mut extensions = vec![
            basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(usage).unwrap(),
        ];
        extensions.extend_from_slice(more);
        Certificate::fixture(
            &CertSigner::Ecdsa(&key()),
            &name,
            Ok(crate::issue::Profile::from_extensions(
                &name,
                &CertSigner::Ecdsa(&pki.ca).public_key(),
                &current(),
                5,
                &extensions,
            )),
        )
        .unwrap()
    };
    let root = by_another_key(&[]);
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let path = [&leaf, &pki.middle, &root];
    assert_eq!(judge_both(&path[..2], &[], &path, &any).supplied, Ok(()));

    let server = by_another_key(&[subject_alt_name(&[San::Dns("server.example".into())]).unwrap()]);
    let judged = judge_both(&[&server], &[], &[&server], &any);
    assert_eq!(
        judged.supplied,
        refused_at(not_by_the_issuer(), crate::ChainIndex(0))
    );
    let server = own_ca(&key());
    assert_eq!(
        judge_both(&[&server], &[], &[&server], &any).supplied,
        Ok(())
    );
}
