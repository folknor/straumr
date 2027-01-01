//! What a server makes of the hello of a client, in both versions. Most of the hellos are made
//! here, as no client of ours would send them.
use super::*;
use crate::tls::TlsLimit;
use crate::tls::codec::{ClientRandom, HRR_RANDOM, RawExtension};
use straumr_crypto::ec::{EcdhPrivateKey, X25519PrivateKey};
use straumr_test_support::from_hex_vec;

const AES: CipherSuite = CipherSuite::AES_128_GCM_SHA256;
const RSA12: CipherSuite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;

/// That the hello has no such extension.
fn missing(ty: ExtensionType) -> Error {
    ProtocolFault::Extension(Message::ClientHello, ty, ExtensionRule::Missing).into()
}

fn hello(suite: CipherSuite, extensions: Vec<RawExtension>) -> ClientHello {
    ClientHello {
        legacy_version: V12.into(),
        random: ClientRandom([0x22; 32]),
        session_id: Default::default(),
        cipher_suites: alloc::vec![suite],
        extensions,
    }
}

/// The server hears this hello.
fn hears(server: &mut Peer, hello: &ClientHello) -> Result<(), Error> {
    // More than one record holds, for some.
    let wire: Vec<_> = hello
        .encode()
        .chunks(crate::tls::limits::MAX_PLAINTEXT_FRAGMENT)
        .flat_map(said)
        .collect();
    server.feed(&wire)
}

/// What a server of TLS 1.3 that uses every group says to these extensions.
fn outcome(extensions: Vec<RawExtension>) -> Result<(), Error> {
    hears(
        &mut Peer::server(rsa_server(V13).0),
        &hello(AES, extensions),
    )
}

/// RFC 8448 §3: with the exact ClientHello, and the random and the ephemeral key of the server
/// from its source of randomness, the ServerHello and the traffic secret of the server for the
/// handshake match the trace byte for byte.
#[test]
fn rfc8448_server_hello_byte_exact() {
    use straumr_base::entropy::{EntropyError, entropy_source};
    let client = from_hex_vec(include_str!(
        "../../../../testdata/rfc8448_client_hello.hex"
    ));
    let expected = from_hex_vec(include_str!(
        "../../../../testdata/rfc8448_server_hello.hex"
    ));
    let random = "a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e26928";
    let key = "b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e";
    let mut script = from_hex_vec(random);
    script.extend_from_slice(&from_hex_vec(key));
    // Behind those come zeros, which the signature gets.
    let script = std::sync::Mutex::new(script.into_iter());
    let source = entropy_source(move |dest: &mut [u8]| {
        let mut script = script.lock().unwrap();
        dest.fill_with(|| script.next().unwrap_or(0));
        Ok::<_, EntropyError>(())
    });
    // The trace negotiates AES-128-GCM, whatever this CPU would prefer, and
    // X25519, though its client supports P-384 as well.
    let secrets = Arc::new(super::peer::Secrets::default());
    let config = rsa_server(V13)
        .0
        .policy(|p| {
            p.with_groups(&[NamedGroup::X25519])
                .cipher_suites(&[SupportedCipherSuite::Aes128GcmSha256])
        })
        .rng(source)
        .key_log(Arc::<super::peer::Secrets>::clone(&secrets))
        .build()
        .unwrap();
    let mut server = Connection::server(&config);
    server.feed(&said(&client)).unwrap();
    let flight = server.pop();
    let first = read_record(&flight).unwrap().unwrap();
    assert_eq!(first.content_type, ContentType::Handshake);
    assert_eq!(first.fragment, &expected[..]);
    assert_eq!(
        secrets.get("SERVER_HANDSHAKE_TRAFFIC_SECRET").1,
        from_hex_vec("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
    );
}

/// RFC 8446 §5: "If an implementation detects a change_cipher_spec
/// record received before the first ClientHello message ... it MUST be
/// treated as an unexpected record type." The server used to drop it as
/// middlebox noise.
#[test]
fn ccs_before_the_first_client_hello_is_unexpected() {
    for version in [V12, V13] {
        let mut server = Peer::server(rsa_server(version).0);
        assert_eq!(
            server.feed(&record(ContentType::ChangeCipherSpec, &[1])),
            Err(RecordRule::ChangeCipherSpecTurn.into())
        );
    }
}

/// RFC 8446 §4.2.11: pre_shared_key MUST be the last extension in the
/// ClientHello. That comes before what is in its body.
#[test]
fn server_rejects_psk_not_last_in_clienthello() {
    let extensions = alloc::vec![
        (ExtensionType::PRE_SHARED_KEY, alloc::vec![0; 4]),
        (ExtensionType::KEY_SHARE, alloc::vec![0; 2]),
    ];
    assert_eq!(outcome(extensions), Err(ProtocolFault::PskOrder.into()));
}

#[test]
fn hello_form_checks_keep_their_alert_precedence() {
    let malformed_versions = (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![3, 3, 4, 0]);
    let bad_psk = (ExtensionType::PRE_SHARED_KEY, Vec::new());
    // A misplaced PSK is refused before errors in its lists or the versions.
    assert_eq!(
        outcome(alloc::vec![bad_psk, malformed_versions.clone()]),
        Err(ProtocolFault::PskOrder.into())
    );
    // The versions are decoded before a missing key share is looked for.
    let cut = Message::ClientHello.extension(ExtensionType::SUPPORTED_VERSIONS);
    assert_eq!(
        outcome(alloc::vec![malformed_versions]),
        Err(cut.breaks(FormRule::CutEntry))
    );
    // The pair is mandatory before either member's body is interpreted.
    assert_eq!(
        outcome(alloc::vec![
            ext::client_supported_versions(),
            (ExtensionType::KEY_SHARE, Vec::new())
        ]),
        Err(missing(ExtensionType::SUPPORTED_GROUPS))
    );
}

/// The extensions of a well-formed hello for TLS 1.3: every mandatory one (RFC 8446 §9.2) and
/// `psk_key_exchange_modes`.
fn well_formed() -> Vec<RawExtension> {
    alloc::vec![
        ext::client_supported_versions(),
        ext::supported_groups_list(&[GroupCode::X25519]),
        ext::signature_algorithms(),
        ext::psk_key_exchange_modes(&[1]),
        ext::client_key_shares(&[(GroupCode::X25519, alloc::vec![0x42u8; 32])]),
    ]
}

/// The same but for these.
fn without(gone: &[ExtensionType]) -> Vec<RawExtension> {
    let mut all = well_formed();
    all.retain(|(ty, _)| !gone.contains(ty));
    all
}

fn is_missing_extension(extensions: Vec<RawExtension>, expected: &Error) {
    let error = outcome(extensions).unwrap_err();
    assert_eq!(&error, expected);
    assert_eq!(error.alert().as_u8(), 109);
}

/// The baseline is accepted, so the negative tests below prove something.
#[test]
fn well_formed_forged_ch_passes_mandatory_extension_checks() {
    assert_eq!(outcome(well_formed()), Ok(()));
}

/// RFC 8446 §9.2: a TLS 1.3 ClientHello without `key_share` (and not
/// offering PSK-only key exchange) MUST be refused with
/// `missing_extension`.
#[test]
fn server_missing_extension_when_key_share_absent() {
    let gone = [ExtensionType::KEY_SHARE, ExtensionType::SUPPORTED_GROUPS];
    is_missing_extension(without(&gone), &ProtocolFault::NoKeyExchange.into());
}

/// So MUST one that has `supported_groups` without it, or it without those, or a client that
/// wants a certificate (RFC 8446 §4.2.3) without `signature_algorithms`.
#[test]
fn server_missing_extension_when_one_of_a_pair_is_absent() {
    for ty in [
        ExtensionType::KEY_SHARE,
        ExtensionType::SUPPORTED_GROUPS,
        ExtensionType::SIGNATURE_ALGORITHMS,
    ] {
        is_missing_extension(without(&[ty]), &missing(ty));
    }
}

/// RFC 8446 §4.2.9: `pre_shared_key` without `psk_key_exchange_modes`
/// MUST abort with `missing_extension`.
#[test]
fn server_missing_extension_when_psk_offered_without_modes() {
    let modes = ExtensionType::PSK_KEY_EXCHANGE_MODES;
    let mut extensions = without(&[modes]);
    extensions.push(ext::client_pre_shared_key(&[(&[0x77; 16], 32)]));
    is_missing_extension(extensions, &missing(modes));
}

/// RFC 8446 §4.2.9: a client that only offers `psk_ke` may legally omit
/// `key_share` - that shape is well-formed, so the refusal (no PSK is ever
/// accepted) is `handshake_failure`, not `missing_extension`. Nor does it
/// need `signature_algorithms`, which only a certificate calls for.
#[test]
fn server_psk_ke_only_without_key_share_is_not_missing_extension() {
    let mut gone = alloc::vec![
        ExtensionType::KEY_SHARE,
        ExtensionType::SUPPORTED_GROUPS,
        ExtensionType::PSK_KEY_EXCHANGE_MODES,
    ];
    for _ in 0..2 {
        let mut extensions = without(&gone);
        extensions.push(ext::psk_key_exchange_modes(&[0]));
        extensions.push(ext::client_pre_shared_key(&[(&[0x77; 16], 32)]));
        let expected = Err(Error::NothingInCommon(Mismatch::PskOnly));
        assert_eq!(outcome(extensions), expected);
        gone.push(ExtensionType::SIGNATURE_ALGORITHMS);
    }
}

/// A server with the groups of its policy, behind a hello that has these groups and shares.
fn default_server_after_ch(
    groups: &[GroupCode],
    shares: &[(GroupCode, Vec<u8>)],
) -> (Peer, Result<(), Error>) {
    let config = rsa_server(V13).0;
    let config = config.policy(|p| p.with_groups(&crate::tls::policy::groups::SERVER));
    let mut server = Peer::server(config);
    let result = hears(&mut server, &sharing(groups, shares));
    (server, result)
}

fn sharing(groups: &[GroupCode], shares: &[(GroupCode, Vec<u8>)]) -> ClientHello {
    hello(
        AES,
        alloc::vec![
            ext::client_supported_versions(),
            ext::supported_groups_list(groups),
            ext::signature_algorithms(),
            ext::client_key_shares(shares),
        ],
    )
}

/// The group that it asked for with a HelloRetryRequest, if that is what it says.
fn asked(server: &mut Peer) -> Option<NamedGroup> {
    let first = server.sent().into_iter().next()?;
    let hello = server_hello(&said(&first.content));
    (hello.random == HRR_RANDOM).then(|| group_asked_for(&hello))
}

fn group_asked_for(retry: &ServerHello) -> NamedGroup {
    let share = ext::find(&retry.extensions, ExtensionType::KEY_SHARE).unwrap();
    ext::parse_hrr_key_share(share).unwrap()
}

/// RFC 8446 §4.1.1 / §4.2.8: with no group list configured, a client
/// that advertises an implemented group but sends no share for it (here
/// an empty `key_share`) MUST get a HelloRetryRequest, not
/// `handshake_failure`.
#[test]
fn default_server_retries_on_empty_key_share() {
    let (mut server, result) = default_server_after_ch(&[GroupCode::SECP384R1], &[]);
    result.unwrap();
    assert_eq!(asked(&mut server), Some(NamedGroup::Secp384r1));
}

#[test]
fn shares_are_an_ordered_subset_of_supported_groups() {
    let groups = [GroupCode::X25519, GroupCode::SECP256R1];
    let share = (groups[0], alloc::vec![42; 32]);
    let p256 = (groups[1], alloc::vec![4; 65]);
    let twice = [share.clone(), share.clone()];
    for (groups, shares, fault) in [
        (&groups[..], &twice[..], ProtocolFault::DuplicateShare),
        (&groups, &[p256, share.clone()], ProtocolFault::ShareOrder),
        (&groups[1..], &[share], ProtocolFault::ShareOrder),
    ] {
        let (_, result) = default_server_after_ch(groups, shares);
        assert_eq!(result, Err(fault.into()));
    }
}

/// A share for `group` that is a valid public key. The hybrid's ML-KEM half is
/// one of a client's own.
fn valid_share(group: GroupCode) -> (GroupCode, Vec<u8>) {
    let mut rng = crate::test_util::drbg(b"valid-share", b"nonce");
    let mut point = |curve| {
        EcdhPrivateKey::try_generate(curve, &mut rng)
            .unwrap()
            .public_key()
            .to_sec1()
    };
    let share = match group {
        GroupCode::SECP256R1 => point(CurveId::P256),
        GroupCode::SECP384R1 => point(CurveId::P384),
        GroupCode::X25519 => X25519PrivateKey::try_generate(&mut rng)
            .unwrap()
            .public_key()
            .as_bytes()
            .to_vec(),
        _ => {
            use straumr_crypto::mlkem::{KeySeeds, MlKem768DecapsKey, SeedMaterial};
            let seeds = KeySeeds::import(SeedMaterial {
                d: &[1; 32],
                z: &[2; 32],
            });
            let (_, key) = MlKem768DecapsKey::from_seeds(&seeds);
            let mut share = key.to_bytes().to_vec();
            share.extend_from_slice(&valid_share(GroupCode::X25519).1);
            share
        }
    };
    (group, share)
}

/// The server takes its best group of those the client supports, whatever the
/// client prefers, and asks for a share rather than take a worse one it has.
#[test]
fn the_best_common_group_wins_shared_or_not() {
    use GroupCode as G;
    const HYBRID: G = G::X25519MLKEM768;
    const LARGE: G = G::SECP384R1MLKEM1024;
    const GREASE: G = G::numbered(0x0a0a);
    const P384: G = G::SECP384R1;
    const X: G = G::X25519;
    for (supported, shared, expected, retry) in [
        // The best one is shared, and last on the client's list.
        (
            &[X, P384, HYBRID][..],
            &[X, P384, HYBRID][..],
            HYBRID,
            false,
        ),
        (&[X, P384], &[X, P384], P384, false),
        (&[GREASE, P384], &[P384], P384, false),
        // The best one is not shared, and others are.
        (&[HYBRID, X], &[X], HYBRID, true),
        (&[HYBRID, P384, X], &[P384, X], HYBRID, true),
        (&[X, G::SECP256R1, P384], &[X], P384, true),
        // A share for a group that this server does not use.
        (&[G::SECP256R1, P384], &[G::SECP256R1], P384, true),
        (&[LARGE, P384], &[P384], LARGE, true),
    ] {
        let shares: Vec<_> = shared.iter().map(|&g| valid_share(g)).collect();
        let (mut server, result) = default_server_after_ch(supported, &shares);
        let context = alloc::format!("{supported:?} {shared:?}");
        let expected = NamedGroup::from_wire(expected);
        assert_eq!(result, Ok(()), "{context}");
        let (wanted, chosen) = if retry {
            (expected, None)
        } else {
            (None, expected)
        };
        assert_eq!(server.hello_retry_request_used(), retry, "{context}");
        assert_eq!(server.negotiated_group(), chosen, "{context}");
        assert_eq!(asked(&mut server), wanted, "{context}");
    }
}

/// The second hello has exactly one share, for the group that was asked for,
/// and is otherwise the first one, with every extension in its place.
#[test]
fn the_second_hello_answers_what_was_asked() {
    const X: GroupCode = GroupCode::X25519;
    const P: GroupCode = GroupCode::SECP384R1;
    let answer = |change: &dyn Fn(&mut ClientHello), shares: &[GroupCode]| {
        let (mut server, first) = default_server_after_ch(&[X, P], &[valid_share(X)]);
        first.unwrap();
        assert_eq!(asked(&mut server), Some(NamedGroup::Secp384r1));
        let shares: Vec<_> = shares.iter().map(|&g| valid_share(g)).collect();
        let mut hello = sharing(&[X, P], &shares);
        change(&mut hello);
        hears(&mut server, &hello).map(|()| server.negotiated_group())
    };
    let same = |_: &mut ClientHello| ();
    assert_eq!(answer(&same, &[P]), Ok(Some(NamedGroup::Secp384r1)));
    for (shares, fault) in [
        (&[X][..], ProtocolFault::RetryShareGroup),
        // Neither has a share for another group alone, so it is the number that is told.
        (&[X, P], ProtocolFault::RetryShareCount),
        (&[], ProtocolFault::RetryShareCount),
    ] {
        assert_eq!(answer(&same, shares), Err(fault.into()));
    }
    let moved = |hello: &mut ClientHello| hello.extensions.rotate_right(1);
    let changed = ProtocolFault::RetryChanged(Field::Extensions);
    assert_eq!(answer(&moved, &[P]), Err(changed.into()));
    let removed = |hello: &mut ClientHello| {
        let share = ExtensionType::KEY_SHARE;
        hello.extensions.retain(|(ty, _)| *ty != share);
    };
    let gone = missing(ExtensionType::KEY_SHARE);
    assert_eq!(answer(&removed, &[P]), Err(gone));
}

/// A bad share for the best group is the client's fault. It is not asked for
/// again, and no other group takes its place.
#[test]
fn a_bad_share_for_the_best_group_ends_the_handshake() {
    let mut bad = valid_share(GroupCode::SECP384R1);
    bad.1[40] ^= 1;
    let (server, result) = default_server_after_ch(
        &[GroupCode::SECP384R1, GroupCode::X25519],
        &[bad, valid_share(GroupCode::X25519)],
    );
    let point = ProtocolFault::KeyShare(Message::ClientHello, KeyShareRule::Point);
    assert_eq!(result, Err(point.into()));
    assert!(!server.hello_retry_request_used());
    assert_eq!(server.negotiated_group(), None);
}

/// A client without a group of ours cannot be served (`handshake_failure`,
/// RFC 8446 §4.1.1), with or without a retry. By default that includes one
/// limited to standalone X25519 and P-256.
#[test]
fn default_server_refuses_clients_without_a_common_group() {
    let p256 = [valid_share(GroupCode::SECP256R1)];
    for (group, shares) in [
        (GroupCode::numbered(0x0a0a), &[][..]),
        (GroupCode::SECP256R1, &[]),
        (GroupCode::SECP256R1, &p256),
        (GroupCode::X25519, &[]),
        (GroupCode::X25519, &[valid_share(GroupCode::X25519)]),
    ] {
        let (server, result) = default_server_after_ch(&[group], shares);
        assert_eq!(result, Err(Error::NothingInCommon(Mismatch::Group)));
        assert!(!server.hello_retry_request_used());
    }
}

/// An offered PSK is checked and passed over: the certificate handshake
/// runs, and needs what one needs.
#[test]
fn an_offered_psk_is_checked_and_passed_over() {
    let offering = |psk: Vec<u8>, drop: Option<ExtensionType>, retry: bool| {
        let shares = if retry {
            Vec::new()
        } else {
            alloc::vec![valid_share(GroupCode::X25519)]
        };
        let mut extensions = alloc::vec![
            ext::client_supported_versions(),
            ext::supported_groups_list(&[GroupCode::X25519]),
            ext::signature_algorithms(),
            ext::psk_key_exchange_modes(&[99, 1]),
            ext::client_key_shares(&shares),
            (ExtensionType::PRE_SHARED_KEY, psk),
        ];
        extensions.retain(|(ty, _)| Some(*ty) != drop);
        let mut server = Peer::server(rsa_server(V13).0);
        hears(&mut server, &hello(AES, extensions))?;
        // All of it, with the certificate, or the retry.
        let flight = server.sent();
        let says = |kind| {
            flight
                .iter()
                .any(|s| s.kind == ContentType::Handshake && s.content[0] == kind)
        };
        assert_ne!(says(hs_type::CERTIFICATE), retry);
        assert_ne!(says(hs_type::FINISHED), retry);
        Ok::<_, Error>(server.hello_retry_request_used())
    };
    // Also with a binder no hash of ours has.
    let good = ext::client_pre_shared_key(&[(b"ticket", 32), (b"other", 64)]).1;
    assert_eq!(offering(good.clone(), None, false), Ok(false));
    assert_eq!(offering(good.clone(), None, true), Ok(true));
    let schemes = ExtensionType::SIGNATURE_ALGORITHMS;
    assert_eq!(offering(good, Some(schemes), false), Err(missing(schemes)));
    // What a client marks as early data has an empty body and a PSK.
    let early_data = Message::ClientHello.extension(ExtensionType::EARLY_DATA);
    for (early, psk, expected) in [
        (&[][..], true, Ok(())),
        (&[0], true, Err(early_data.breaks(FormRule::NotEmpty))),
        (&[], false, Err(ProtocolFault::EarlyDataWithoutPsk.into())),
    ] {
        let mut extensions = well_formed();
        extensions.push((ExtensionType::EARLY_DATA, early.to_vec()));
        if psk {
            extensions.push(ext::client_pre_shared_key(&[(b"ticket", 32)]));
        }
        assert_eq!(outcome(extensions), expected, "{early:?} {psk}");
    }
    let short = ext::client_pre_shared_key(&[(b"ticket", 31)]).1;
    for retry in [false, true] {
        let binder = Message::ClientHello.field(Field::PskBinder);
        assert_eq!(
            offering(short.clone(), None, retry),
            Err(binder.breaks(FormRule::TooShort))
        );
    }
}

/// RFC 8446 §4.2.8.2: P-256/P-384 key shares must be uncompressed
/// points. A compressed (`0x02`/`0x03`) share of an otherwise valid
/// point is `illegal_parameter`, for its length already.
#[test]
fn compressed_ec_key_share_is_rejected() {
    for group in [GroupCode::SECP256R1, GroupCode::SECP384R1] {
        let (_, full) = valid_share(group);
        let half = (full.len() - 1) / 2;
        let mut compressed = alloc::vec![0x02 | (full[full.len() - 1] & 1)];
        compressed.extend_from_slice(&full[1..1 + half]);
        let mut server = Peer::server(rsa_server(V13).0);
        let length = ProtocolFault::KeyShare(Message::ClientHello, KeyShareRule::Length);
        assert_eq!(
            hears(&mut server, &sharing(&[group], &[(group, compressed)])),
            Err(length.into())
        );
    }
}

/// A hello for TLS 1.2 with what it must have, and more.
fn hello12(extra: &[RawExtension]) -> ClientHello {
    let mut extensions = alloc::vec![
        ext::signature_algorithms(),
        ext::extended_master_secret_empty(),
    ];
    extensions.extend_from_slice(extra);
    hello(RSA12, extensions)
}

/// The TLS 1.2 server's `ServerKeyExchange` scheme for an RSA identity
/// against the client's offer: RSA-PSS when offered, else PKCS#1 v1.5
/// (RFC 5246 §7.4.1.4.1 - a client such as Mbed TLS's lists no RSA-PSS
/// for 1.2), else `handshake_failure`. A key certified as
/// `id-RSASSA-PSS` never falls back to PKCS#1 v1.5.
#[test]
fn server12_rsa_scheme_follows_the_client_offer() {
    let sha256 = Some(straumr_crypto::hash::HashId::Sha256);
    let none = Err(Error::NothingInCommon(Mismatch::SignatureScheme));
    for (restricted, offer, expected) in [
        (false, &[0x0403, 0x0401, 0x0501][..], Ok(0x0401)),
        (false, &[0x0401, 0x0804], Ok(0x0804)),
        (false, &[0x0403, 0x0807], none.clone()),
        (true, &[0x0401, 0x0804], none),
        (true, &[0x0401, 0x0809], Ok(0x0809)),
    ] {
        let (config, _) = if restricted {
            super::authentication::rsa_pss_server(V12, sha256)
        } else {
            rsa_server(V12)
        };
        let mut server = Peer::server(config);
        let schemes: Vec<_> = offer
            .iter()
            .copied()
            .map(SignatureScheme::numbered)
            .collect();
        let extensions = alloc::vec![
            ext::signature_algorithms_list(&schemes),
            ext::extended_master_secret_empty(),
        ];
        let result = hears(&mut server, &hello(RSA12, extensions)).map(|()| {
            let flight = server.pop();
            let (_, at, _) = find_signature(&flight, hs_type::SERVER_KEY_EXCHANGE).unwrap();
            u16::from_be_bytes([flight[at], flight[at + 1]])
        });
        assert_eq!(result, expected, "{restricted} {offer:x?}");
    }
}

/// A message that says it has 16 MiB is refused before any of it is kept.
#[test]
fn server12_refuses_a_giant_message_at_its_header() {
    let mut server = Peer::server(rsa_server(V12).0);
    assert_eq!(
        server.feed(&said(&[hs_type::CLIENT_HELLO, 0xff, 0xff, 0xff])),
        Err(Error::Limit(TlsLimit::ClientHello))
    );
    let (_, mut server, _) = greeted(V12);
    assert_eq!(
        server.feed(&said(&[hs_type::CERTIFICATE, 0xff, 0xff, 0xff])),
        Err(Error::Limit(TlsLimit::HandshakeMessage))
    );
}

/// A server with no offered cipher suites matching ours says so.
#[test]
fn server12_rejects_no_overlap_suite() {
    let mut hello = hello12(&[]);
    hello.cipher_suites = alloc::vec![CipherSuite::numbered(0)];
    assert_eq!(
        hears(&mut Peer::server(rsa_server(V12).0), &hello),
        Err(Error::NothingInCommon(Mismatch::CipherSuite))
    );
}

#[test]
fn tls12_optional_ec_extensions_and_explicit_versions() {
    let echoes = |extra: &[RawExtension]| {
        let mut server = Peer::server(rsa_server(V12).0);
        hears(&mut server, &hello12(extra))?;
        let answer = server_hello(&server.pop());
        let echo = ext::find(&answer.extensions, ExtensionType::EC_POINT_FORMATS);
        Ok::<_, Error>(echo.is_some())
    };
    let cut = Message::ClientHello.extension(ExtensionType::SUPPORTED_VERSIONS);
    for (extra, expected) in [
        (None, Ok(false)),
        (Some(ext::client_supported_versions_with_tls12()), Ok(false)),
        (
            Some((ExtensionType::SUPPORTED_VERSIONS, alloc::vec![3, 3, 3, 0])),
            Err(cut.breaks(FormRule::CutEntry)),
        ),
        // TLS 1.2 has no key_share and ignores its contents.
        (Some((ExtensionType::KEY_SHARE, Vec::new())), Ok(false)),
        (Some(ext::ec_point_formats()), Ok(true)),
        (
            Some((ExtensionType::EC_POINT_FORMATS, alloc::vec![1, 1])),
            Err(ProtocolFault::PointFormats(Message::ClientHello).into()),
        ),
        (
            Some(ext::client_supported_versions()),
            Err(VersionFault::NoTls12Offered.into()),
        ),
    ] {
        assert_eq!(echoes(extra.as_slice()), expected);
    }
}

/// A CH missing `signature_algorithms` has no scheme in common with us.
#[test]
fn server12_requires_signature_algorithms() {
    let hello = hello(RSA12, alloc::vec![ext::extended_master_secret_empty()]);
    assert_eq!(
        hears(&mut Peer::server(rsa_server(V12).0), &hello),
        Err(Error::NothingInCommon(Mismatch::SignatureScheme))
    );
}

/// The server rejects any hello that doesn't offer the extended master secret, unless it is
/// told not to insist. Without it the master secret is not bound to the handshake transcript,
/// opening the triple-handshake family of cross-protocol attacks (RFC 7627 §5.3).
#[test]
fn server12_rejects_client_without_extended_master_secret_by_default() {
    let hello = hello(RSA12, alloc::vec![ext::signature_algorithms()]);
    let (config, _) = rsa_server(V12);
    assert_eq!(
        hears(&mut Peer::server(config), &hello),
        Err(Error::ExtendedMasterSecretRequired)
    );
    let (config, _) = rsa_server(V12);
    let mut server = Peer::server(config.require_extended_master_secret(false));
    hears(&mut server, &hello).unwrap();
    assert_eq!(server.sent().len(), 4);
}

/// RFC 8446 §4.1.3 - the `DOWNGRD\x01` sentinel is set ONLY by a
/// server that could have negotiated TLS 1.3. One that is only for TLS 1.2 MUST NOT set it, or
/// clients of TLS 1.3 abort.
#[test]
fn server12_downgrade_sentinel_gated_on_tls13_support() {
    for versions in [&[V12][..], &[V13, V12]] {
        let (der, key) = rsa_identity();
        let identity = Identity::new(alloc::vec![der], key).unwrap();
        let policy = ServerPolicy::public().versions(versions);
        let config = ServerConfig::builder(policy, identity).dated(fixture_time());
        let mut server = Peer::server(config);
        hears(&mut server, &hello12(&[])).unwrap();
        let random = server_hello(&server.pop()).random.0;
        let marked = random[24..] == codec::DOWNGRADE_SENTINEL_TLS12;
        assert_eq!(marked, versions.len() == 2);
    }
}

/// A normal CH yields a complete server flight: SH || Certificate ||
/// ServerKeyExchange || ServerHelloDone.
#[test]
fn server12_emits_full_server_flight() {
    let mut server = Peer::server(rsa_server(V12).0);
    hears(&mut server, &hello12(&[])).unwrap();
    let suite = SupportedCipherSuite::EcdheRsaAes128GcmSha256;
    assert_eq!(server.negotiated_cipher_suite(), Some(suite));
    let flight = server.sent();
    assert!(flight.iter().all(|s| s.kind == ContentType::Handshake));
    let types: Vec<_> = flight.iter().map(|sent| sent.content[0]).collect();
    assert_eq!(
        types,
        [
            hs_type::SERVER_HELLO,
            hs_type::CERTIFICATE,
            hs_type::SERVER_KEY_EXCHANGE,
            hs_type::SERVER_HELLO_DONE,
        ]
    );
}

/// RFC 5246 §6.2.1: a zero-length plaintext Handshake fragment must be
/// rejected rather than absorbed into the reassembly buffer.
#[test]
fn server12_rejects_empty_handshake_fragment() {
    for mut server in [ends(V12).1, greeted(V12).1] {
        let refused = Err(RecordRule::EmptyHandshake.into());
        assert_eq!(server.feed(&said(&[])), refused);
    }
}

/// RFC 5246 §7.4.1.2: `SessionID<0..32>`. A longer one is `decode_error`.
#[test]
fn server12_rejects_oversized_session_id() {
    let mut hello = hello12(&[]);
    hello.session_id = crate::tls::codec::SessionId::of(alloc::vec![0x5a; 33]);
    let id = Message::ClientHello.field(Field::SessionId);
    assert_eq!(
        hears(&mut Peer::server(rsa_server(V12).0), &hello),
        Err(id.breaks(FormRule::TooLong))
    );
}

#[test]
fn server12_does_not_report_a_limit_without_a_server_hello() {
    let limit = crate::tls::RecordSizeLimit::new(256).unwrap();
    let other = SupportedCipherSuite::EcdheRsaAes256GcmSha384;
    let config = rsa_server(V12).0.record_size_limit(limit);
    let mut server = Peer::server(config.policy(|p| p.cipher_suites(&[other])));
    assert_eq!(
        hears(&mut server, &hello12(&[ext::test_record_limit(512)])),
        Err(Error::NothingInCommon(Mismatch::CipherSuite))
    );
    assert!(!server.record_size_limit_negotiated());
}

/// RFC 8449 §4: "A server MUST NOT enforce this restriction" - a client
/// advertising a `record_size_limit` above the protocol maximum is
/// clamped, not refused, while a value below 64 stays `illegal_parameter`.
#[test]
fn server12_clamps_record_size_limit_above_protocol_max() {
    for (limit, expected) in [
        (65535, Ok(())),
        (
            63,
            Err(ProtocolFault::RecordSizeLimit(Message::ClientHello).into()),
        ),
    ] {
        let own = crate::tls::RecordSizeLimit::new(16384).unwrap();
        let mut server = Peer::server(rsa_server(V12).0.record_size_limit(own));
        let result = hears(&mut server, &hello12(&[ext::test_record_limit(limit)]));
        assert_eq!(result, expected);
        assert_eq!(server.record_size_limit_negotiated(), expected.is_ok());
        // The flight is as it would be without.
        let sent = server.sent();
        let messages = sent.iter().filter(|s| s.kind == ContentType::Handshake);
        assert_eq!(messages.count(), if expected.is_ok() { 4 } else { 0 });
    }
}
