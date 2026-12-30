use super::NamedGroup::{Secp256r1, Secp384r1, Secp384r1MlKem1024, X25519, X25519MlKem768};
use super::ProtocolVersion::{TLSv1_2, TLSv1_3};
use super::SupportedCipherSuite as Suite;
use super::*;
use crate::signature_registry::{AlgorithmId, Use};
use alloc::collections::BTreeMap;
use alloc::vec;

const fn beyond(setting: PolicySetting) -> ConfigError {
    ConfigError::NotInProfile(setting)
}

fn numbers<T: Copy>(list: &[T], number: impl Fn(T) -> u16) -> Vec<u16> {
    list.iter().map(|&item| number(item)).collect()
}

fn sorted(mut list: Vec<u16>) -> Vec<u16> {
    list.sort_unstable();
    list
}

/// An offer in numbers of the wire: versions, groups, shares, suites, schemes and
/// schemes for certificates.
type Numbers = (
    Vec<u16>,
    Vec<u16>,
    Vec<u16>,
    Vec<u16>,
    Vec<u16>,
    Option<Vec<u16>>,
);

fn in_numbers(offer: &Offer) -> Numbers {
    (
        numbers(offer.versions(), ProtocolVersion::as_u16),
        numbers(&offer.groups, NamedGroup::codepoint),
        numbers(&offer.first_shares, NamedGroup::codepoint),
        numbers(&offer.cipher_suites, Suite::codepoint),
        numbers(&offer.signature_schemes, SignatureScheme::codepoint),
        offer
            .certificate_schemes()
            .map(|list| numbers(list, SignatureScheme::codepoint)),
    )
}

const PSS: [u16; 6] = [0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b];

/// The order of the suites is that of this CPU.
#[test]
fn the_exact_offer_of_each_profile() {
    let of = |policy: ClientPolicy| {
        let mut offer = in_numbers(&policy.offer().unwrap());
        offer.3 = sorted(offer.3);
        offer
    };
    let old = [0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9];
    assert_eq!(
        of(ClientPolicy::public()),
        (
            vec![0x0304, 0x0303],
            vec![0x11ec, 0x18, 0x1d, 0x17],
            vec![0x11ec, 0x18],
            [&[0x1301, 0x1302, 0x1303], &old[..]].concat(),
            [&[0x0403, 0x0503], &PSS[..], &[0x0401, 0x0501]].concat(),
            Some(
                [
                    &[0x0403, 0x0503, 0x0603],
                    &PSS[..],
                    &[0x0401, 0x0501, 0x0601]
                ]
                .concat()
            ),
        )
    );
    assert_eq!(
        of(ClientPolicy::private()),
        (
            vec![0x0304],
            vec![0x11ed],
            vec![0x11ed],
            vec![0x1301, 0x1302, 0x1303],
            vec![0x0503],
            Some(vec![0x0503]),
        )
    );
    let mut expected = of(ClientPolicy::private());
    expected.1 = vec![0x11ec];
    expected.2 = vec![0x11ec];
    assert_eq!(
        of(ClientPolicy::private_with(
            PrivateExchange::X25519MlKem768,
            PrivateAuthentication::P384
        )),
        expected
    );
    assert_eq!(ClientPolicy::default(), ClientPolicy::public());
}

/// The default offer did not change when it became a policy.
#[test]
fn the_public_profile_is_what_a_configuration_offers_by_default() {
    let config = crate::tls::ClientConfig::builder(
        ClientPolicy::default(),
        crate::tls::Trust::in_a_stranger(),
    );
    let config = config.build().unwrap();
    assert_eq!(*config.offer(), ClientPolicy::public().offer().unwrap());
    // The order of the suites goes by the CPU, TLS 1.3 first, and by nothing else.
    let suites = [TLSv1_3, TLSv1_2].into_iter();
    let suites = suites.flat_map(crate::tls::crypto::default_suites);
    let suites: Vec<_> = suites.map(|suite| suite.id).collect();
    assert_eq!(config.offer().cipher_suites, suites);
}

/// The hello that the engine of `plan` sends, read again.
fn sent(plan: Offer) -> Numbers {
    use crate::tls::HandshakeMessage;
    use crate::tls::codec::{ClientHello, ExtensionType as Ext, extension as ext};
    use crate::tls::conn::{ClientConfig, ClientConfig12, ClientConnection, ClientConnection12};
    let common = alloc::sync::Arc::new(crate::tls::opts::ClientCommon::default());
    let mut rng = crate::test_util::drbg(b"offer", b"n");
    let record = if plan.versions == Versions::Tls12 {
        let config = ClientConfig12::new(common, plan.into());
        ClientConnection12::new(config, None, &mut rng)
            .unwrap()
            .write_tls()
    } else {
        let config = ClientConfig::new(common, plan.into());
        ClientConnection::new(config, None, &mut rng)
            .unwrap()
            .write_tls()
    };
    let hello = ClientHello::decode(&record[9..]).unwrap();
    let find = |ty| ext::find(&hello.extensions, ty);
    let schemes = |ty| {
        let list = HandshakeMessage::ClientHello.extension(ty);
        find(ty).map(|body| {
            numbers(&ext::parse_signature_algorithms(body, list).unwrap(), |s| {
                s.codepoint()
            })
        })
    };
    let groups = find(Ext::SUPPORTED_GROUPS).unwrap();
    (
        // One byte for the length. TLS 1.2 alone has no such extension.
        find(Ext::SUPPORTED_VERSIONS).map_or_else(
            || vec![hello.legacy_version],
            |body| {
                let pairs = body[1..].chunks(2);
                pairs.map(|v| u16::from_be_bytes([v[0], v[1]])).collect()
            },
        ),
        numbers(
            &ext::parse_supported_groups(groups, HandshakeMessage::ClientHello).unwrap(),
            crate::tls::codec::NamedGroup::codepoint,
        ),
        find(Ext::KEY_SHARE).map_or_else(Vec::new, |body| {
            let shares = ext::parse_client_key_shares(body).unwrap();
            shares.iter().map(|(group, _)| group.codepoint()).collect()
        }),
        numbers(
            &hello.cipher_suites,
            crate::tls::codec::CipherSuite::codepoint,
        ),
        schemes(Ext::SIGNATURE_ALGORITHMS).unwrap(),
        schemes(Ext::SIGNATURE_ALGORITHMS_CERT),
    )
}

#[test]
fn an_offer_is_what_the_hello_says() {
    let public = ClientPolicy::public;
    for policy in [
        public(),
        public().versions(&[TLSv1_2]),
        public().tls13_only().first_shares(&[]),
        public().hybrid_only(),
        public().no_256_bit_authentication(),
        public()
            .no_256_bit_authentication()
            .no_256_bit_key_exchange(),
        public()
            .versions(&[TLSv1_2])
            .key_exchange_groups(&[Secp384r1])
            .cipher_suites(&[
                Suite::EcdheEcdsaAes256GcmSha384,
                Suite::EcdheEcdsaAes128GcmSha256,
            ]),
        public().tls13_only().issuers(IssuerPolicy::refuse_p256()),
        ClientPolicy::private(),
        ClientPolicy::private_with(PrivateExchange::X25519MlKem768, PrivateAuthentication::P384),
        ClientPolicy::private_with(
            PrivateExchange::X25519MlKem768,
            PrivateAuthentication::P384OrMlDsa,
        ),
        ClientPolicy::private_with(
            PrivateExchange::X25519MlKem768,
            PrivateAuthentication::MlDsa,
        ),
        ClientPolicy::private_with(
            PrivateExchange::Secp384r1MlKem1024,
            PrivateAuthentication::P384OrMlDsa,
        ),
        ClientPolicy::private_with(
            PrivateExchange::Secp384r1MlKem1024,
            PrivateAuthentication::MlDsa,
        ),
    ] {
        let offer = in_numbers(&policy.offer().unwrap());
        assert_eq!(
            sent(policy.resolve(None).unwrap().plan),
            offer,
            "{policy:?}"
        );
    }
}

/// What one call leaves, in numbers of the wire. `None` takes nothing away.
#[derive(Clone, Copy, Default)]
struct Leaves {
    versions: Option<&'static [u16]>,
    groups: Option<&'static [u16]>,
    shares: Option<&'static [u16]>,
    suites: Option<&'static [u16]>,
    /// A rule, which names nothing that the profile would have to have.
    rule: bool,
    no_p256: bool,
    rsa_bits: u32,
}

type Call = (fn(ClientPolicy) -> ClientPolicy, Leaves);

fn calls() -> Vec<Call> {
    const OLD: &[u16] = &[0x0303];
    const NEW: &[u16] = &[0x0304];
    let none = Leaves::default();
    let versions = |v| Leaves {
        versions: Some(v),
        ..none
    };
    let groups = |g, rule| Leaves {
        groups: Some(g),
        rule,
        ..none
    };
    let suites = |s| Leaves {
        suites: Some(s),
        ..none
    };
    vec![
        (|p| p.versions(&[TLSv1_2]), versions(OLD)),
        (|p| p.versions(&[TLSv1_3, TLSv1_3]), versions(NEW)),
        (
            |p| p.versions(&[TLSv1_2, TLSv1_3]),
            versions(&[0x0303, 0x0304]),
        ),
        (ClientPolicy::tls13_only, versions(NEW)),
        (
            |p| p.key_exchange_groups(&[Secp256r1, Secp384r1]),
            groups(&[0x17, 0x18], false),
        ),
        (
            |p| p.key_exchange_groups(&[X25519, X25519MlKem768]),
            groups(&[0x1d, 0x11ec], false),
        ),
        (|p| p.key_exchange_groups(&[X25519]), groups(&[0x1d], false)),
        (
            |p| p.key_exchange_groups(&[Secp384r1MlKem1024]),
            groups(&[0x11ed], false),
        ),
        (ClientPolicy::hybrid_only, groups(&[0x11ec, 0x11ed], true)),
        (
            ClientPolicy::no_256_bit_key_exchange,
            groups(&[0x11ec, 0x11ed, 0x18], true),
        ),
        (
            ClientPolicy::no_256_bit_authentication,
            Leaves {
                no_p256: true,
                ..none
            },
        ),
        (
            |p| {
                p.cipher_suites(&[
                    Suite::Aes256GcmSha384,
                    Suite::EcdheRsaAes128GcmSha256,
                    Suite::EcdheEcdsaAes128GcmSha256,
                ])
            },
            suites(&[0x1302, 0xc02f, 0xc02b]),
        ),
        (
            |p| {
                p.cipher_suites(&[
                    Suite::EcdheRsaAes128GcmSha256,
                    Suite::Aes128GcmSha256,
                    Suite::Aes256GcmSha384,
                    Suite::Aes128GcmSha256,
                ])
            },
            suites(&[0xc02f, 0x1301, 0x1302]),
        ),
        (
            |p| p.cipher_suites(&[Suite::Aes128GcmSha256]),
            suites(&[0x1301]),
        ),
        (
            |p| p.min_rsa_bits(3072),
            Leaves {
                rsa_bits: 3072,
                ..none
            },
        ),
        (
            |p| p.min_rsa_bits(8193),
            Leaves {
                rsa_bits: 8193,
                ..none
            },
        ),
        // Membership is judged immediately, eligibility to share at the end.
        (
            |p| p.first_shares(&[X25519MlKem768]),
            Leaves {
                shares: Some(&[0x11ec]),
                ..none
            },
        ),
        (
            |p| p.first_shares(&[Secp384r1MlKem1024]),
            Leaves {
                shares: Some(&[0x11ed]),
                ..none
            },
        ),
        (
            |p| p.first_shares(&[]),
            Leaves {
                shares: Some(&[]),
                ..none
            },
        ),
    ]
}

/// Every sequence of up to three calls, with repetitions: enough to exchange any two
/// calls after any other. What is permitted is what no call takes away, and neither that
/// nor the offer depends on the order, but for the order of the suites.
#[test]
fn narrowings_intersect_in_any_order() {
    const ALL: [u16; 9] = [
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02c, 0xc02f, 0xc030, 0xcca8, 0xcca9,
    ];
    let calls = calls();
    let mut usable = 0;
    for (start, versions, groups, suites) in [
        (
            ClientPolicy::public(),
            &[0x0304, 0x0303][..],
            &[0x11ec, 0x18, 0x1d, 0x17][..],
            &ALL[..],
        ),
        (ClientPolicy::private(), &[0x0304], &[0x11ed], &ALL[..3]),
        (
            ClientPolicy::private_with(
                PrivateExchange::X25519MlKem768,
                PrivateAuthentication::P384,
            ),
            &[0x0304],
            &[0x11ec],
            &ALL[..3],
        ),
    ] {
        let public = groups.len() > 1;
        let mut seen: BTreeMap<Vec<usize>, Result<Numbers, ()>> = BTreeMap::new();
        let mut next = vec![(Vec::new(), start.clone())];
        while let Some((path, policy)) = next.pop() {
            let made: Vec<Leaves> = path.iter().map(|&i: &usize| calls[i].1).collect();
            let left = |profile: &[u16], of: fn(&Leaves) -> Option<&'static [u16]>| {
                let stays = |n: &&u16| made.iter().filter_map(of).all(|l| l.contains(n));
                profile.iter().filter(stays).copied().collect::<Vec<_>>()
            };
            let outside = |profile: &[u16], list: Option<&[u16]>| {
                list.is_some_and(|l| l.iter().any(|n| !profile.contains(n)))
            };
            let foreign = made.iter().any(|call| {
                outside(versions, call.versions)
                    || !call.rule && outside(groups, call.groups)
                    || outside(groups, call.shares)
                    || outside(suites, call.suites)
            });
            let permitted = [
                left(versions, |l| l.versions),
                left(groups, |l| l.groups),
                left(suites, |l| l.suites),
            ];
            let requested = &policy.0;
            let hopeless = foreign || permitted.iter().any(Vec::is_empty);
            assert_eq!(requested.fault.is_some(), hopeless, "{path:?}");
            let mut offer = policy.offer().map(|offer| in_numbers(&offer));
            if hopeless {
                offer.clone().unwrap_err();
            } else {
                let own = requested.suites.as_ref().map_or_else(
                    || suites.to_vec(),
                    |list| sorted(numbers(list, Suite::codepoint)),
                );
                let holds = [
                    numbers(requested.versions.each(), ProtocolVersion::as_u16),
                    numbers(&requested.groups, NamedGroup::codepoint),
                    own,
                ];
                assert_eq!(holds, permitted, "{path:?}");
                let banned = made.iter().any(|call| call.no_p256);
                let bits = made.iter().map(|call| call.rsa_bits).max();
                let bits = if public {
                    bits.unwrap_or(0).max(2048)
                } else {
                    2048
                };
                assert_eq!(requested.signatures.min_rsa_bits, bits, "{path:?}");
                for id in AlgorithmId::ALL {
                    // ECDSA with any curve can be left with some of them.
                    let Some(operation) = id.kind().one() else {
                        continue;
                    };
                    let name = id.as_str();
                    for usage in [Use::Handshake, Use::Chain] {
                        let expected = start.0.signatures.has(usage, operation)
                            && !(banned && name.contains("secp256r1"))
                            && !(bits > 8192 && name.starts_with("rsa"));
                        assert_eq!(
                            requested.signatures.has(usage, operation),
                            expected,
                            "{path:?}"
                        );
                    }
                }
            }
            if let Ok(offer) = &mut offer {
                usable += 1;
                let within = |part: &[u16], whole: &[u16]| part.iter().all(|n| whole.contains(n));
                assert!(within(&offer.0, &permitted[0]), "{path:?}");
                assert!(within(&offer.1, &permitted[1]), "{path:?}");
                assert!(within(&offer.2, &offer.1), "{path:?}");
                if offer.0.contains(&0x0304) && made.iter().any(|call| call.shares.is_some()) {
                    assert_eq!(offer.2, left(groups, |l| l.shares), "{path:?}");
                }
                assert!(within(&offer.3, &permitted[2]), "{path:?}");
                offer.3 = sorted(core::mem::take(&mut offer.3));
            }
            let offer = offer.map_err(|_| ());
            let mut any_order = path.clone();
            any_order.sort_unstable();
            let before = seen.entry(any_order).or_insert_with(|| offer.clone());
            assert_eq!(*before, offer, "{path:?}");
            if path.len() < 3 {
                for (i, (call, _)) in calls.iter().enumerate() {
                    let mut longer = path.clone();
                    longer.push(i);
                    next.push((longer, call(policy.clone())));
                }
            }
        }
    }
    assert!(usable > 1000, "{usable}");
}

/// A policy that offers nothing can offer something once more is taken away, so
/// that is no fault to keep.
#[test]
fn a_failed_plan_is_not_the_end_of_a_policy() {
    let stuck = ClientPolicy::public()
        .versions(&[TLSv1_2])
        .no_256_bit_authentication()
        .min_rsa_bits(SignaturePolicy::MAX_RSA_BITS + 1);
    assert_eq!(stuck.offer(), Err(ConfigError::NoUsableSignatureSchemes));
    let offer = stuck.key_exchange_groups(&[Secp384r1]).offer().unwrap();
    assert_eq!(
        numbers(&offer.signature_schemes, SignatureScheme::codepoint),
        [0x0403, 0x0503]
    );
}

/// 0x0403 on a certificate can be P-384 in TLS 1.2 and not in TLS 1.3. So it is
/// advice for the versions that are offered in the end, whatever turned the other off.
#[test]
fn advice_on_certificates_is_for_the_versions_that_are_left() {
    let advised = |policy: ClientPolicy| {
        let offer = policy.no_256_bit_authentication().offer().unwrap();
        let schemes = offer.certificate_schemes().unwrap();
        let p256 = schemes.contains(&SignatureScheme::ECDSA_SECP256R1_SHA256);
        (offer.versions().len(), p256)
    };
    let public = ClientPolicy::public;
    assert_eq!(advised(public()), (2, true));
    assert_eq!(advised(public().tls13_only()), (1, false));
    assert_eq!(advised(public().hybrid_only()), (1, false));
    let suites = public().cipher_suites(&[Suite::Aes256GcmSha384]);
    assert_eq!(advised(suites), (1, false));
    assert_eq!(advised(public().min_rsa_bits(u32::MAX)), (1, false));
    assert_eq!(advised(public().versions(&[TLSv1_2])), (1, true));
}

#[test]
fn the_first_fault_is_told() {
    use PolicySetting::{CipherSuites, FirstShares, KeyExchangeGroups, Versions};
    let (public, private) = (ClientPolicy::public, ClientPolicy::private);
    let old = &[Suite::EcdheRsaAes128GcmSha256];
    for (policy, expected) in [
        (public().versions(&[]), ConfigError::NoUsableVersions),
        (
            public().versions(&[TLSv1_2]).tls13_only(),
            ConfigError::NoUsableVersions,
        ),
        // A genuinely unknown code cannot silently vanish from a mixed list.
        (
            public().versions(&[TLSv1_3, ProtocolVersion::from_u16(0xaaaa)]),
            beyond(Versions(ProtocolVersion::from_u16(0xaaaa))),
        ),
        (
            public().versions(&[ProtocolVersion::TLSv1_1]),
            beyond(Versions(ProtocolVersion::TLSv1_1)),
        ),
        (
            private().versions(&[TLSv1_3, TLSv1_2]),
            beyond(Versions(TLSv1_2)),
        ),
        (
            private().key_exchange_groups(&[Secp384r1MlKem1024, Secp384r1, X25519]),
            beyond(KeyExchangeGroups(Secp384r1)),
        ),
        (
            public()
                .hybrid_only()
                .key_exchange_groups(&[Secp384r1, X25519]),
            ConfigError::NoUsableGroups,
        ),
        (
            public().versions(&[TLSv1_2]).hybrid_only(),
            ConfigError::NoUsableGroups,
        ),
        (private().cipher_suites(old), beyond(CipherSuites(old[0]))),
        (
            public().tls13_only().cipher_suites(old),
            ConfigError::NoUsableCipherSuites,
        ),
        (
            public().cipher_suites(&[]),
            ConfigError::NoUsableCipherSuites,
        ),
        // The profile never shares it, whatever is taken away after.
        (
            private().first_shares(&[Secp384r1]).first_shares(&[]),
            beyond(FirstShares(Secp384r1)),
        ),
        (
            private().cipher_suites(old).versions(&[]),
            beyond(CipherSuites(old[0])),
        ),
        (
            private().versions(&[]).cipher_suites(old),
            ConfigError::NoUsableVersions,
        ),
    ] {
        assert_eq!(policy.offer(), Err(expected), "{policy:?}");
    }
}

/// The shares are judged once, by the groups that are left in the end.
#[test]
fn first_shares_are_some_of_those_by_default() {
    let refused = || Err(beyond(PolicySetting::FirstShares(X25519)));
    let public = || ClientPolicy::public().tls13_only();
    for (policy, expected) in [
        (
            public().first_shares(&[Secp384r1, X25519MlKem768]),
            Ok(vec![X25519MlKem768, Secp384r1]),
        ),
        (public().first_shares(&[Secp384r1]), Ok(vec![Secp384r1])),
        (public().first_shares(&[]), Ok(vec![])),
        (public().first_shares(&[X25519]), refused()),
        (
            public()
                .first_shares(&[X25519])
                .key_exchange_groups(&[X25519]),
            Ok(vec![X25519]),
        ),
        // The profile gives the order, so X25519 is the first of the two.
        (
            public()
                .first_shares(&[X25519])
                .key_exchange_groups(&[Secp256r1, X25519]),
            Ok(vec![X25519]),
        ),
        (
            public()
                .key_exchange_groups(&[X25519, Secp384r1])
                .first_shares(&[X25519]),
            refused(),
        ),
        (
            public().first_shares(&[Secp384r1]).hybrid_only(),
            Err(beyond(PolicySetting::FirstShares(Secp384r1))),
        ),
        (
            public()
                .first_shares(&[Secp384r1])
                .hybrid_only()
                .first_shares(&[]),
            Ok(vec![]),
        ),
        (
            public().first_shares(&[X25519]).first_shares(&[Secp384r1]),
            Ok(vec![]),
        ),
    ] {
        let shares = policy.offer().map(|offer| offer.first_shares);
        assert_eq!(shares, expected, "{policy:?}");
    }
    // The same if TLS 1.2 is offered besides, and one good share excuses no other.
    let shares = |only: &[NamedGroup]| {
        let policy = ClientPolicy::public().first_shares(only);
        policy.offer().map(|offer| offer.first_shares)
    };
    assert_eq!(shares(&[]), Ok(vec![]));
    assert_eq!(shares(&[Secp384r1]), Ok(vec![Secp384r1]));
    assert_eq!(shares(&[Secp384r1, X25519]), refused());
    // Whether TLS 1.3 is on makes no difference to that.
    let old = ClientPolicy::public().versions(&[TLSv1_2]);
    assert_eq!(
        old.clone().first_shares(&[X25519]).offer().err(),
        refused().err()
    );
    assert_eq!(
        old.first_shares(&[Secp384r1]).offer().unwrap().first_shares,
        []
    );
    // The order and repetitions are no part of a request.
    assert_eq!(
        public().first_shares(&[Secp384r1, X25519MlKem768, Secp384r1]),
        public().first_shares(&[X25519MlKem768, Secp384r1])
    );
}

/// The last rule counts, and is judged by what the policy permits on certificates in
/// the end.
#[test]
fn a_rule_for_issuers_replaces_another_and_never_widens() {
    let (accept, refuse) = (IssuerPolicy::accept_p256, IssuerPolicy::refuse_p256);
    let named = || IssuerPolicy::only_private_p256([crate::CertSha256([7; 32])]);
    let public = ClientPolicy::public;
    let rule = |policy: &ClientPolicy| policy.0.chain_rules().map(|rules| rules.issuers().clone());
    let refused = || Err(beyond(PolicySetting::Issuers));
    assert_eq!(rule(&public()), Ok(IssuerPolicy::default()));
    for issuers in [accept(), refuse(), named()] {
        assert_eq!(rule(&public().issuers(issuers.clone())), Ok(issuers));
    }
    assert_eq!(
        rule(&public().issuers(refuse()).issuers(accept())),
        Ok(accept())
    );

    for strict in [
        public().no_256_bit_authentication(),
        ClientPolicy::private(),
    ] {
        assert_eq!(rule(&strict), Ok(refuse()));
        for issuers in [accept(), named()] {
            assert_eq!(rule(&strict.clone().issuers(issuers.clone())), refused());
            let again = strict.clone().issuers(issuers).issuers(refuse());
            assert_eq!(rule(&again), Ok(refuse()));
            again.offer().unwrap();
        }
        // Nobody is named, so nobody is exempt.
        let nobody = strict.issuers(IssuerPolicy::only_private_p256([]));
        assert!(rule(&nobody).unwrap().refuses_p256_always());
    }
    for live in [
        public(),
        public().no_256_bit_authentication(),
        ClientPolicy::private(),
    ] {
        for rule in [
            accept(),
            refuse(),
            named(),
            IssuerPolicy::only_private_p256([]),
        ] {
            let offline = crate::tls::CertificatePolicy::new(crate::tls::RootCertStore::new());
            let signatures = live.0.signatures.clone();
            let expected = live
                .clone()
                .issuers(rule.clone())
                .0
                .chain_rules()
                .map(|rules| rules.issuers().clone())
                .err();
            assert_eq!(
                offline
                    .clone()
                    .with_signature_policy(signatures.clone())
                    .unwrap()
                    .with_issuer_policy(rule.clone())
                    .err(),
                expected
            );
            assert_eq!(
                offline
                    .with_issuer_policy(rule)
                    .unwrap()
                    .with_signature_policy(signatures)
                    .err(),
                expected
            );
        }
    }
    let late = public().issuers(accept()).no_256_bit_authentication();
    assert_eq!(late.offer(), Err(beyond(PolicySetting::Issuers)));
    // The advice to a server of TLS 1.3 follows the rule.
    let advice = |issuers| {
        let policy = public().tls13_only().issuers(issuers);
        policy
            .offer()
            .unwrap()
            .certificate_schemes()
            .unwrap()
            .to_vec()
    };
    let p256 = SignatureScheme::ECDSA_SECP256R1_SHA256;
    assert!(advice(accept()).contains(&p256) && advice(named()).contains(&p256));
    assert!(!advice(refuse()).contains(&p256));
}

#[test]
fn the_highest_floor_for_rsa_counts() {
    let bits = |policy: ClientPolicy| policy.0.signatures.min_rsa_bits;
    let of = |calls: &[u32]| {
        let start = ClientPolicy::public();
        bits(calls.iter().fold(start, |p, &n| p.min_rsa_bits(n)))
    };
    for (calls, expected) in [
        (&[][..], 2048),
        (&[0], 2048),
        (&[2049], 2049),
        (&[8192, 4096, 0], 8192),
        (&[3072, u32::MAX, 2048], u32::MAX),
    ] {
        assert_eq!(of(calls), expected);
    }
    let private = ClientPolicy::private();
    assert_eq!(private.clone().min_rsa_bits(9000), private);
}

#[test]
fn the_last_call_orders_the_suites() {
    let repeated = ClientPolicy::public().cipher_suites(&[Suite::Aes128GcmSha256; 4096]);
    let kept = repeated.0.suites.unwrap();
    assert_eq!(kept, [Suite::Aes128GcmSha256]);
    assert!(kept.capacity() <= Suite::ALL.len());
    let (small, large) = (Suite::Aes128GcmSha256, Suite::Aes256GcmSha384);
    let suites = |policy: ClientPolicy| policy.offer().unwrap().cipher_suites;
    let old = Suite::EcdheRsaAes128GcmSha256;
    let first = ClientPolicy::public().cipher_suites(&[old, small, large, small]);
    assert_eq!(suites(first.clone()), [old, small, large]);
    let again = first.cipher_suites(&[large, Suite::ChaCha20Poly1305Sha256, old]);
    assert_eq!(suites(again.clone()), [large, old]);
    assert_eq!(suites(again.tls13_only()), [large]);
}
