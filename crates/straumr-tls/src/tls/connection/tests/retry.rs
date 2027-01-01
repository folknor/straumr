use super::*;

/// `ClientPolicy::first_shares` narrows the first ClientHello's
/// `key_share` list without narrowing `supported_groups`, so a server
/// preferring another offered group gets it through a HelloRetryRequest.
#[test]
fn no_first_shares_cost_a_retry_and_nothing_else() {
    use crate::tls::NamedGroup;
    use crate::tls::codec::extension as ext;
    use crate::tls::codec::{ClientHello, ExtensionType};
    let client_cfg = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .policy(|p| p.versions(&[ProtocolVersion::TLSv1_3]))
    .server_name("tls.example")
    .policy(|p| p.first_shares(&[]))
    .build()
    .unwrap();
    let server_cfg = tls13_server_builder()
        .policy(|p| p.with_groups(&[NamedGroup::Secp256r1, NamedGroup::X25519]))
        .build()
        .unwrap();
    let mut client = Connection::client(&client_cfg).unwrap();
    let mut server = Connection::server(&server_cfg);

    let ch1 = client.pop();
    // One plaintext handshake record: 5-byte record header, then the
    // 4-byte handshake header, then the ClientHello structure.
    let hello = ClientHello::decode(&ch1[9..]).expect("ClientHello");
    let shares = ext::parse_client_key_shares(
        ext::find(&hello.extensions, ExtensionType::KEY_SHARE).expect("key_share"),
    )
    .expect("key shares");
    let groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
    assert_eq!(groups, []);
    let supported =
        ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS).expect("supported_groups");
    assert!(
        supported
            .windows(2)
            .any(|w| w == NamedGroup::Secp256r1.to_wire().codepoint().to_be_bytes())
    );

    server.feed(&ch1).unwrap();
    drive_pair(&mut client, &mut server);
    for side in [&client, &server] {
        let info = side.handshake_info().unwrap();
        assert_eq!(
            (info.group(), info.retried()),
            (NamedGroup::Secp256r1, true)
        );
        // The numbers are those of the wire.
        let told = info.negotiated;
        assert_eq!(
            (
                told.version().as_u16(),
                told.group.codepoint(),
                told.retried
            ),
            (0x0304, 23, true)
        );
        assert_eq!(
            told.cipher_suite.codepoint(),
            info.cipher_suite().codepoint()
        );
    }
}

const AES: CipherSuite = CipherSuite::AES_128_GCM_SHA256;

const X25519: GroupCode = GroupCode::X25519;

const P256: GroupCode = GroupCode::SECP256R1;

const P384: GroupCode = GroupCode::SECP384R1;

const HYBRID: GroupCode = GroupCode::X25519MLKEM768;

const LARGE: GroupCode = GroupCode::SECP384R1MLKEM1024;

/// A client that offers two groups and has a share for the first.
fn sharing_one(suites: &[CipherSuite]) -> Peer {
    let client = client_of(V13, RootCertStore::new()).offering(suites, &[X25519, P256]);
    let mut client = Peer::client(client);
    let shares = hello_shares(&client.pop());
    assert_eq!((shares.len(), shares[0].0), (1, X25519));
    client
}

/// Two ends that will need a retry: the client has a share for the hybrid alone, and the server
/// takes only P-384.
fn needing_a_retry() -> (Peer, Peer) {
    let hybrid = [NamedGroup::X25519MlKem768];
    ends_with(
        V13,
        |c| {
            c.offering(&[AES], &[HYBRID, P384])
                .policy(|p| p.first_shares(&hybrid))
        },
        |s| s.policy(|p| p.with_groups(&[NamedGroup::Secp384r1])),
    )
}

/// The client processes a HelloRetryRequest: it rewrites its transcript,
/// re-emits a ClientHello narrowed to the HRR-selected group, and is
/// willing to continue.
#[test]
fn accepts_hello_retry_request_and_resends() {
    let mut client = sharing_one(&[AES]);
    client.feed(&retry_for(AES, P256)).unwrap();
    // The second hello has exactly one share, for the group that the server asked for.
    let shares = hello_shares(&client.pop());
    assert_eq!((shares.len(), shares[0].0), (1, P256));
}

/// RFC 8446 §4.1.2: CH2 repeats CH1's `cipher_suites` exactly, order
/// included. The default mixed-version offer lists TLS 1.3 suites first.
#[test]
fn retry_repeats_the_default_suite_offer_in_order() {
    use crate::tls::crypto::default_suites;
    let config = client_offering(&[V13, V12], RootCertStore::new());
    let mut client = Peer::client(config);
    let first = client_hello(&client.pop()).cipher_suites;
    let defaults: Vec<_> = [V13, V12]
        .into_iter()
        .flat_map(default_suites)
        .map(|p| p.id.wire())
        .collect();
    assert_eq!(first, defaults);

    // X25519 is offered by default but gets no share, so this retry is legal.
    client.feed(&retry_for(AES, X25519)).unwrap();
    assert_eq!(client_hello(&client.pop()).cipher_suites, first);
}

/// A second HelloRetryRequest is rejected with `unexpected_message`
/// (RFC 8446 §4.1.4).
#[test]
fn rejects_second_hello_retry_request() {
    let mut client = sharing_one(&[AES]);
    client.feed(&retry_for(AES, P256)).unwrap();
    client.pop();
    assert_eq!(
        client.feed(&retry_for(AES, X25519)),
        Err(ProtocolFault::Repeated(Message::HelloRetryRequest).into())
    );
}

/// That nothing may follow it in its record comes before whether it may be there at all.
#[test]
fn a_second_retry_with_something_behind_it_is_told_that() {
    let (mut client, _) = ends(V13);
    client.pop();
    client.feed(&retry_with_cookie(b"c")).unwrap();
    client.pop();
    let mut second = retry_with_cookie(b"c");
    second.push(1);
    second[4] += 1; // the length of the record
    let error = client.feed(&second).unwrap_err();
    assert_eq!(
        error,
        RecordRule::BehindMessage(Message::HelloRetryRequest).into()
    );
    assert_eq!(error.alert().as_u8(), 10);
}

/// A HRR pointing at a group we did NOT offer is rejected with
/// `illegal_parameter`.
#[test]
fn rejects_hrr_unoffered_group() {
    let mut client = sharing_one(&[AES]);
    assert_eq!(
        client.feed(&retry_for(AES, P384)),
        Err(ProtocolFault::RetryUnoffered.into())
    );
}

/// A hello of a server that has neither the random of a retry nor the mark of a downgrade.
fn plain_hello(suite: CipherSuite) -> Vec<u8> {
    hello13(
        crate::tls::codec::ServerRandom([0xab; 32]),
        suite,
        Vec::new(),
    )
}

/// RFC 8446 §4.1.4: the ServerHello that follows a HelloRetryRequest
/// MUST carry the same cipher_suite the HRR selected. A server that
/// pins one suite's hash into the HRR transcript and then switches to
/// a different (even legitimately offered) suite in SH is rejected
/// with `illegal_parameter`.
#[test]
fn rejects_sh_suite_switch_after_hrr() {
    let other = CipherSuite::AES_256_GCM_SHA384;
    // With the suite of the retry the same flow fails later and for a different reason (the
    // hello has no key_share), proving that the rejection is for the suite.
    for (suite, expected) in [
        (other, ProtocolFault::SuiteAfterRetry.into()),
        (AES, no_share()),
    ] {
        let mut client = sharing_one(&[AES, other]);
        client.feed(&retry_for(AES, P256)).unwrap();
        client.pop();
        assert_eq!(client.feed(&plain_hello(suite)), Err(expected));
    }
}

fn no_share() -> Error {
    ProtocolFault::Extension(
        Message::ServerHello,
        ExtensionType::KEY_SHARE,
        ExtensionRule::Missing,
    )
    .into()
}

#[test]
fn empty_retry_cookie_is_not_a_valid_change() {
    let (mut client, _) = ends(V13);
    client.pop();
    let cookie = Message::HelloRetryRequest.extension(ExtensionType::COOKIE);
    assert_eq!(
        client.feed(&retry_with_cookie(&[])),
        Err(cookie.breaks(FormRule::Empty))
    );
}

/// RFC 8446 §4.1.2: after a cookie-only HelloRetryRequest the client may
/// only add the cookie; its `key_share` list must be the one CH1
/// carried, to the byte. That holds for a client without shares too, though
/// it leaves that server with no key exchange.
#[test]
fn cookie_only_hrr_keeps_ch1_key_shares() {
    for (groups, shares) in [
        (&[HYBRID, P384, X25519][..], &[HYBRID, P384][..]),
        (&[LARGE], &[LARGE]),
        (&[X25519], &[X25519]),
        (&[HYBRID, P384], &[]),
    ] {
        let mut config = client_of(V13, RootCertStore::new()).grouped(groups);
        if shares.is_empty() {
            config = config.policy(|p| p.first_shares(&[]));
        }
        let mut client = Peer::client(config);
        let first = client.pop();
        let sent: Vec<_> = hello_shares(&first).iter().map(|(g, _)| *g).collect();
        assert_eq!(sent, shares);

        client
            .feed(&retry_with_cookie(b"stateless-cookie"))
            .unwrap();
        // The same hello but for the cookie, which comes back as it was.
        let mut second = client_hello(&client.pop());
        let (ty, cookie) = second.extensions.pop().unwrap();
        assert_eq!(ty, ExtensionType::COOKIE);
        assert_eq!(cookie, b"\x00\x10stateless-cookie");
        assert!(second == client_hello(&first));
    }
}

/// The hybrid has an X25519 key of its own, so that a retry from one group to the
/// other never sends the same public key again. That a retry from X25519 to the hybrid does not
/// either is shown where the keys are made: no policy has a share for X25519 first and offers
/// the hybrid.
#[test]
fn a_retry_never_repeats_an_x25519_key() {
    independent_keys([HYBRID, X25519]);
}

#[test]
fn a_retry_never_repeats_a_p384_key() {
    independent_keys([LARGE, P384]);
    independent_keys([P384, LARGE]);
    // Nor are they the same within one hello.
    let client = client_of(V13, RootCertStore::new()).offering(&[AES], &[LARGE, P384]);
    let keys = classical_keys(&hello_shares(&Peer::client(client).pop()));
    assert_eq!(keys.len(), 2);
    assert_ne!(keys[0], keys[1]);
}

/// The part of each share that is not of ML-KEM.
fn classical_keys(shares: &[(GroupCode, Vec<u8>)]) -> Vec<Vec<u8>> {
    let key = |(group, share): &(GroupCode, Vec<u8>)| match *group {
        HYBRID => share[share.len() - 32..].to_vec(),
        LARGE => share[..97].to_vec(),
        _ => share.clone(),
    };
    shares.iter().map(key).collect()
}

fn independent_keys([first, second]: [GroupCode; 2]) {
    let name = |group| NamedGroup::from_wire(group).unwrap();
    let (mut client, mut server) = ends_with(
        V13,
        |c| {
            c.offering(&[AES], &[first, second])
                .policy(|p| p.first_shares(&[name(first)]))
        },
        |s| s.policy(|p| p.with_groups(&[name(second)])),
    );
    let hello = client.pop();
    server.feed(&hello).unwrap();
    client.feed(&server.pop()).unwrap();
    let retry = client.pop();
    let (hello, again) = (hello_shares(&hello), hello_shares(&retry));
    assert_eq!((hello.len(), hello[0].0), (1, first));
    assert_eq!((again.len(), again[0].0), (1, second));
    assert_ne!(classical_keys(&hello), classical_keys(&again));
    server.feed(&retry).unwrap();
    drive_pair(&mut client, &mut server);
    assert_eq!(client.negotiated_group(), Some(name(second)));
}

/// A group is only shared later if the server asks: the default client answers a
/// retry for either of those that it offers without a share.
#[test]
fn the_default_client_answers_a_retry_for_every_group_it_did_not_share() {
    for group in [NamedGroup::X25519, NamedGroup::Secp256r1] {
        let (client, server) =
            connected_with(V13, |c| c, |s| s.policy(|p| p.with_groups(&[group])));
        assert!(client.hello_retry_request_used() && server.hello_retry_request_used());
        assert_eq!(client.negotiated_group(), Some(group));
    }
}

/// RFC 8446 §4.1.4: a HelloRetryRequest commits the server to TLS 1.3;
/// a TLS 1.2 ServerHello after it is a version change the client MUST
/// reject even when the first hello offered both versions.
#[test]
fn rejects_tls12_server_hello_after_hello_retry_request() {
    let config = client_offering(&[V13, V12], RootCertStore::new());
    let mut client = Peer::client(config);
    client.pop();
    client.feed(&retry_with_cookie(b"c")).unwrap();
    client.pop();

    // A TLS 1.2 ServerHello: no `supported_versions`, a 1.2 suite.
    let hello = ServerHello {
        random: crate::tls::codec::ServerRandom([0x55; 32]),
        session_id: Default::default(),
        cipher_suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        extensions: Vec::new(),
    };
    assert_eq!(
        client.feed(&said(&hello.encode())),
        Err(ProtocolFault::VersionAfterRetry.into())
    );
    assert!(!client.is_handshake_complete());
}

/// End-to-end HelloRetryRequest: a client that supports P-384 but shares only
/// another group is asked for it, and the handshake completes with
/// application data flowing both ways.
#[test]
fn hello_retry_request_loopback() {
    let (mut client, mut server) = needing_a_retry();
    drive_pair(&mut client, &mut server);
    for end in [&client, &server] {
        assert!(end.hello_retry_request_used());
        assert_eq!(end.negotiated_group(), Some(NamedGroup::Secp384r1));
    }
    exchange(&mut client, &mut server);
}

/// Negative: a CH2 that flips its `signature_algorithms` is rejected
/// with `illegal_parameter` (RFC 8446 §4.1.4 immutability).
#[test]
fn hello_retry_request_immutability_violation() {
    let (mut client, mut server) = needing_a_retry();
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    // A list of one entry, where the first hello has the default, which is longer.
    let second = rewrite_hello(&client.pop(), |hello| {
        let schemes = extension(hello, ExtensionType::SIGNATURE_ALGORITHMS);
        assert!(schemes.len() > 4);
        *schemes = alloc::vec![0x00, 0x02, 0x05, 0x03];
    });
    let changed = Field::Extension(ExtensionType::SIGNATURE_ALGORITHMS);
    assert_eq!(
        server.feed(&second),
        Err(ProtocolFault::RetryChanged(changed).into())
    );
}

/// RFC 8446 §4.1.4: a HelloRetryRequest MUST NOT select
/// a group the ClientHello already carried a `key_share` for; the client
/// MUST abort with `illegal_parameter` instead of re-sending a share the
/// server already had.
#[test]
fn client_rejects_hrr_selecting_an_already_shared_group() {
    // Shares for both offered groups.
    let client = client_of(V13, RootCertStore::new()).offering(&[AES], &[HYBRID, P384]);
    let mut client = Peer::client(client);
    assert_eq!(hello_shares(&client.pop()).len(), 2);
    assert_eq!(
        client.feed(&retry_for(AES, P384)),
        Err(ProtocolFault::RetryShared.into())
    );
    // Only the fatal alert goes out - no CH2.
    let out = client.pop();
    assert_eq!(out.first(), Some(&ContentType::Alert.as_u8()));
    assert_eq!(out.len(), 5 + 2, "exactly one alert record, no CH2");
}

/// The echo of `legacy_session_id` is checked on a HelloRetryRequest as on a
/// ServerHello (RFC 8446 §4.1.3): this client sent an empty one.
#[test]
fn rejects_hrr_nonempty_session_id_echo() {
    let (mut client, _) = ends(V13);
    client.pop();
    let mut retry = server_hello(&retry_with_cookie(&[7]));
    retry.session_id = crate::tls::codec::SessionId::of(alloc::vec![0xAA; 32]);
    assert_eq!(
        client.feed(&said(&retry.encode())),
        Err(ProtocolFault::SessionIdEcho(Message::HelloRetryRequest).into())
    );
}

/// A ServerHello without a `key_share` leaves no key exchange, which is
/// `missing_extension` (RFC 8446 §9.2) without a retry as well.
#[test]
fn client_refuses_a_server_hello_without_a_key_share() {
    let (mut client, _) = ends(V13);
    client.pop();
    assert_eq!(client.feed(&plain_hello(AES)), Err(no_share()));
}

/// The compatibility `change_cipher_spec` follows the server's first handshake
/// message (RFC 8446 §D.4), so it comes behind a HelloRetryRequest and not
/// again behind the ServerHello, for a client that sent a session id.
#[test]
fn compatibility_ccs_follows_the_first_server_message() {
    for id in [Vec::new(), alloc::vec![0x5a; 32]] {
        let compatible = !id.is_empty();
        let (mut client, mut server) = needing_a_retry();
        // Our own client sends no session id, so both hellos get it here.
        let with_id = |record: &[u8]| {
            rewrite_hello(record, |h| {
                h.session_id = crate::tls::codec::SessionId::of(id.clone());
            })
        };
        let types =
            |server: &mut Peer| -> Vec<_> { server.sent().iter().map(|sent| sent.kind).collect() };
        server.feed(&with_id(&client.pop())).unwrap();
        let mut expected = alloc::vec![ContentType::Handshake];
        if compatible {
            expected.push(ContentType::ChangeCipherSpec);
        }
        assert_eq!(types(&mut server), expected);
        client.feed(&retry_for(AES, P384)).unwrap();
        let second = client.pop();
        server
            .feed(&with_id(super::peer::records(&second)[0]))
            .unwrap();
        let flight = types(&mut server);
        assert_eq!(flight[0], ContentType::Handshake);
        assert_eq!(flight.contains(&ContentType::ChangeCipherSpec), !compatible);
    }
}
