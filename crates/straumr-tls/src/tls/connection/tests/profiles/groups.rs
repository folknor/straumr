use super::*;

/// The groups that a client takes, best first.
fn client_groups(policy: Policy, version: ProtocolVersion) -> &'static [NamedGroup] {
    match (policy, version) {
        (Hybrid, _) => &[X25519MlKem768, Secp384r1MlKem1024],
        (PrivateX25519, _) => &[X25519MlKem768],
        (Private, _) => &[Secp384r1MlKem1024],
        (NoExchange | NoCurve256, TLSv1_3) => &[X25519MlKem768, Secp384r1MlKem1024, Secp384r1],
        (NoExchange | NoCurve256, _) => &[Secp384r1],
        (_, TLSv1_3) => &[
            X25519MlKem768,
            Secp384r1MlKem1024,
            Secp384r1,
            X25519,
            Secp256r1,
        ],
        _ => &[Secp384r1, X25519, Secp256r1],
    }
}

/// Peers that have one group each, for either role. The end with a P-384 certificate would
/// miss the curve first in TLS 1.2, so there it is an RSA one.
#[test]
fn a_key_exchange_has_a_group_of_the_profile() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    for policy in POLICIES.into_iter().chain([PrivateX25519]) {
        for &(version, versions) in policy.ways() {
            let kind = if version == TLSv1_2 { Rsa } else { P384 };
            let identity = Party::new("server", kind).under(&ca);
            for group in NamedGroup::ALL {
                if matches!(group, X25519MlKem768 | Secp384r1MlKem1024) && version == TLSv1_2 {
                    continue;
                }
                let what = format!("{policy:?} {version:?} of {versions:?}: {group:?}");
                let judge = |client: &crate::tls::ClientTarget,
                             server: &ServerConfig,
                             taken: bool,
                             retried| {
                    let mut client = Connection::client(client).unwrap();
                    let mut server = Connection::server(server);
                    let out = run(&mut client, &mut server);
                    if !taken {
                        let expected = Err(Error::NothingInCommon(Mismatch::Group));
                        assert_eq!(out.server, expected, "{what}");
                        return;
                    }
                    assert_eq!((out.client, out.server), (Ok(()), Ok(())), "{what}");
                    for end in [&client, &server] {
                        let info = end.handshake_info().unwrap();
                        assert_eq!(info.version(), version, "{what}");
                        assert_eq!((info.group(), info.retried()), (group, retried), "{what}");
                    }
                };

                let ours = client(policy.client(versions), &roots).build().unwrap();
                let one = ServerPolicy::public()
                    .versions(&[version])
                    .with_groups(&[group]);
                let one = server(one, identity.clone()).build().unwrap();
                let shared = matches!(group, X25519MlKem768 | Secp384r1) || policy == Private;
                let taken = client_groups(policy, version).contains(&group);
                judge(&ours, &one, taken, version == TLSv1_3 && !shared);

                let ours = server(policy.server(versions), identity.clone());
                let ours = ours.build().unwrap();
                let one = ClientPolicy::public()
                    .versions(&[version])
                    .with_groups(&[group]);
                let one = client(one, &roots).build().unwrap();
                // No server takes standalone 256-bit curves, on purpose: see `policy::groups::SERVER`.
                judge(
                    &one,
                    &ours,
                    taken && !matches!(group, Secp256r1 | X25519),
                    false,
                );
            }
        }
    }
}

/// A share of a server in TLS 1.2 for the group with this number, if it could have one.
fn share(group: u16) -> Vec<u8> {
    let mut rng = straumr_test_crypto::drbg(b"share", b"profiles");
    let mut on = |curve| {
        let key = straumr_crypto::ec::EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
        key.public_key().to_sec1()
    };
    match group {
        0x17 => on(CurveId::P256),
        0x18 => on(CurveId::P384),
        0x19 => on(CurveId::P521),
        0x1d => {
            let key = straumr_crypto::ec::X25519PrivateKey::try_generate(&mut rng).unwrap();
            key.public_key().as_bytes().to_vec()
        }
        // Nothing here has X448, and the hybrids are too long for the message.
        _ => vec![9; 56],
    }
}

/// A server that names a group which is not in the offer, in each message that names one.
/// The numbers are those of P-256, P-384, P-521, X25519, X448 and the hybrids.
#[test]
fn a_server_cannot_choose_another_group() {
    use crate::tls::codec::{CipherSuite, ExtensionType, HRR_RANDOM, ServerHello};
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    for policy in POLICIES.into_iter().chain([PrivateX25519]) {
        for &(version, versions) in policy.ways() {
            let ours = client(policy.client(versions), &roots).build().unwrap();
            let offered = client_groups(policy, version);
            for group in [0x17, 0x18, 0x19, 0x1d, 0x1e, 0x11ec, 0x11ed] {
                if offered.iter().any(|g| g.codepoint() == group) {
                    continue;
                }
                let what = format!("{policy:?} {version:?} of {versions:?}: {group:#06x}");
                if version == TLSv1_2 {
                    // The hello for both versions has the hybrid, and this version has none.
                    let hello = Connection::client(&ours).unwrap().pop();
                    let hello = codec::ClientHello::decode(&hello[9..]).unwrap();
                    let said =
                        codec::extension::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS);
                    let said = codec::extension::parse_supported_groups(
                        said.unwrap(),
                        Message::ClientHello,
                    )
                    .unwrap();
                    assert_eq!(
                        said.contains(&Wire::numbered(0x11ec)),
                        versions.len() > 1,
                        "{what}"
                    );
                    assert_eq!(
                        said.contains(&Wire::numbered(0x11ed)),
                        versions.len() > 1,
                        "{what}"
                    );
                    let kind = if policy == NoAuth { Rsa } else { P384 };
                    let party = Party::new("leaf", kind);
                    let public = ServerPolicy::public().versions(&[version]);
                    let honest = server(public, party.under(&ca)).build().unwrap();
                    // Signed again each time and with a share that would do, so that it is about
                    // the group alone.
                    for (group, expected) in [
                        (
                            Some((group, share(group))),
                            Err(ProtocolFault::UnofferedGroup12.into()),
                        ),
                        (None, Ok(Some(party.scheme()))),
                    ] {
                        let lie = Lie {
                            shows: None,
                            signs: Some((party.scheme(), party.key.as_ref())),
                            group,
                        };
                        let result = lying_server(&ours, &honest, &lie);
                        assert_eq!(result, expected, "{what}");
                    }
                    continue;
                }
                // To ask for it is refused for the group alone. To take it is also to take a
                // share that there was not.
                let mut share = group.to_be_bytes().to_vec();
                let ask = share.clone();
                codec::with_len_u16(&mut share, |key| key.extend_from_slice(&[4; 32]));
                for (random, body, fault) in [
                    (HRR_RANDOM, ask, ProtocolFault::RetryUnoffered),
                    (
                        crate::tls::codec::ServerRandom([7; 32]),
                        share,
                        ProtocolFault::UnsharedGroup,
                    ),
                ] {
                    let hello = ServerHello {
                        random,
                        session_id: Default::default(),
                        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
                        extensions: vec![
                            (ExtensionType::SUPPORTED_VERSIONS, vec![3, 4]),
                            (ExtensionType::KEY_SHARE, body),
                        ],
                    };
                    let mut client = Connection::client(&ours).unwrap();
                    client.pop();
                    let result = client.feed(&record(&hello.encode()));
                    assert_eq!(result.err(), Some(fault.into()), "{what}");
                }
            }
        }
    }
}

/// A server of any profile asks for its best group rather than take a worse one that it has
/// a key for.
#[test]
fn a_server_asks_for_the_best_group_of_its_profile() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    for policy in POLICIES.into_iter().chain([PrivateX25519]) {
        let own = Party::new("server", P384).under(&ca);
        let server = server(policy.server(&[TLSv1_3]), own).build().unwrap();
        for shares in [&[Secp384r1][..], &[]] {
            let best = client_groups(policy, TLSv1_3)[0];
            let sparing = ClientPolicy::public().first_shares(shares);
            let mut client = Connection::client(&client(sparing, &roots).build().unwrap()).unwrap();
            let out = run(&mut client, &mut Connection::server(&server));
            assert_eq!((out.client, out.server), (Ok(()), Ok(())));
            let info = client.handshake_info().unwrap();
            assert_eq!((info.group(), info.retried()), (best, true), "{policy:?}");
        }
    }
}

/// Where the first hybrid is missing at either end, the second one goes before P-384, although
/// a client has a share for that one alone. Both ends have both versions, as by default.
#[test]
fn public_ends_take_the_second_hybrid_before_a_curve_alone() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    let own = Party::new("server", P384).under(&ca);
    let (ours, theirs) = (ClientPolicy::public, ServerPolicy::public);
    let without_first =
        || ours().key_exchange_groups(&[Secp384r1MlKem1024, Secp384r1, X25519, Secp256r1]);
    let newer = || theirs().key_exchange_groups(&[Secp384r1MlKem1024, Secp384r1]);
    for (policy, permitted, expected) in [
        (ours(), theirs(), (X25519MlKem768, false)),
        (ours(), newer(), (Secp384r1MlKem1024, true)),
        (ours().hybrid_only(), newer(), (Secp384r1MlKem1024, true)),
        // Without the first one it has a share for the second.
        (without_first(), theirs(), (Secp384r1MlKem1024, false)),
        (
            without_first().first_shares(&[Secp384r1]),
            theirs(),
            (Secp384r1MlKem1024, true),
        ),
        (
            ClientPolicy::private(),
            theirs(),
            (Secp384r1MlKem1024, false),
        ),
        (
            ours(),
            theirs().key_exchange_groups(&[Secp384r1]),
            (Secp384r1, false),
        ),
    ] {
        let what = format!("{policy:?} {permitted:?}");
        let mut client = Connection::client(&client(policy, &roots).build().unwrap()).unwrap();
        let server = server(permitted, own.clone()).build().unwrap();
        let mut server = Connection::server(&server);
        let out = run(&mut client, &mut server);
        assert_eq!((out.client, out.server), (Ok(()), Ok(())), "{what}");
        for end in [&client, &server] {
            let info = end.handshake_info().unwrap();
            assert_eq!(info.version(), TLSv1_3, "{what}");
            assert_eq!((info.group(), info.retried()), expected, "{what}");
        }
    }
}

/// A client that has nothing but curves of 256 bits gets the same answer from a server with the
/// defaults in each version, and no way around it in the older one.
#[test]
fn a_public_server_has_nothing_for_curves_of_256_bits_alone() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    for kind in [Rsa, P256] {
        let own = Party::new("server", kind).under(&ca);
        let ours = server(ServerPolicy::public(), own).build().unwrap();
        for groups in [&[X25519][..], &[Secp256r1], &[X25519, Secp256r1]] {
            for versions in [&[TLSv1_3][..], &[TLSv1_2], &[TLSv1_3, TLSv1_2]] {
                let what = format!("{kind:?} {groups:?} {versions:?}");
                let policy = ClientPolicy::public()
                    .versions(versions)
                    .key_exchange_groups(groups);
                let theirs = client(policy, &roots).build().unwrap();
                let mut client = Connection::client(&theirs).unwrap();
                let out = run(&mut client, &mut Connection::server(&ours));
                let expected = Err(Error::NothingInCommon(Mismatch::Group));
                assert_eq!(out.server, expected, "{what}");
                let Err(Error::OfferRefused(refusal)) = out.client else {
                    panic!("{what}: {:?}", out.client);
                };
                assert_eq!(refusal.after_retry(), None, "{what}");
                assert!(!client.is_handshake_complete(), "{what}");
            }
        }
    }
}
