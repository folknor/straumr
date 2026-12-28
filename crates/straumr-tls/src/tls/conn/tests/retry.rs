use super::*;

/// The client processes a HelloRetryRequest: it rewrites its transcript,
/// re-emits a ClientHello narrowed to the HRR-selected group, and is
/// willing to continue.
#[test]
fn accepts_hello_retry_request_and_resends() {
    use crate::tls::codec::{ClientHello, ExtensionType, read_handshake};

    let (_server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"hrr-client", b"nonce");
    // Offer X25519 and SECP256R1 but ship a share only for X25519; the
    // server will "demand" SECP256R1.
    let mut client = ClientConnection::new_with_offer_partial_shares(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519, NamedGroup::SECP256R1],
        &[NamedGroup::X25519],
    );

    // Drop the initial ClientHello so we can inspect the retry independently.
    let _ch1 = client.write_tls();

    // Feed the synthetic HRR forcing SECP256R1.
    let hrr = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::SECP256R1);
    client.read_tls(&hrr);
    client.process_new_packets().unwrap();

    // The client must have emitted CH2. Pull it out and verify it carries
    // exactly one key_share entry for SECP256R1.
    let ch2_record = client.write_tls();
    assert!(!ch2_record.is_empty(), "client must emit CH2 after HRR");
    // The record is plaintext handshake; skip the 5-byte record header.
    let body = &ch2_record[5..];
    let (ty, hsbody) = read_handshake(body).unwrap();
    assert_eq!(ty, crate::tls::codec::hs_type::CLIENT_HELLO);
    let ch2 = ClientHello::decode(hsbody).unwrap();
    // Locate the key_share extension and confirm its single entry is SECP256R1.
    let ks_ext = ch2
        .extensions
        .iter()
        .find(|(t, _)| *t == ExtensionType::KEY_SHARE)
        .expect("CH2 has key_share");
    let shares = crate::tls::codec::extension::parse_client_key_shares(&ks_ext.1).unwrap();
    assert_eq!(shares.len(), 1, "exactly one share in CH2");
    assert_eq!(shares[0].0, NamedGroup::SECP256R1);
}

/// RFC 8446 §4.1.2: CH2 repeats CH1's `cipher_suites` exactly, order
/// included. The default mixed-version offer lists TLS 1.3 suites first.
#[test]
fn retry_repeats_the_default_suite_offer_in_order() {
    use crate::tls::ProtocolVersion;
    use crate::tls::crypto::default_suites;
    fn suites(record: &[u8]) -> Vec<CipherSuite> {
        let (_, body) = read_handshake(&record[5..]).unwrap();
        ClientHello::decode(body).unwrap().cipher_suites
    }

    let mut config = client_config(RootCertStore::new());
    config = config.spanning();
    let mut crng = crate::test_util::drbg(b"hrr-suite-order", b"nonce");
    let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
    let first = suites(&client.write_tls());
    let defaults: Vec<_> = [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2]
        .into_iter()
        .flat_map(default_suites)
        .map(|p| p.suite)
        .collect();
    assert_eq!(first, defaults);

    // X25519 is offered by default but gets no share, so this retry is legal.
    let hrr = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::X25519);
    client.read_tls(&hrr);
    client.process_new_packets().unwrap();
    assert_eq!(suites(&client.write_tls()), first);
}

/// A second HelloRetryRequest is rejected with `unexpected_message`
/// (RFC 8446 §4.1.4).
#[test]
fn rejects_second_hello_retry_request() {
    let (_server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"hrr2-client", b"nonce");
    let mut client = ClientConnection::new_with_offer_partial_shares(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519, NamedGroup::SECP256R1],
        &[NamedGroup::X25519],
    );
    let _ch1 = client.write_tls();

    // First HRR - accepted.
    let hrr1 = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::SECP256R1);
    client.read_tls(&hrr1);
    client.process_new_packets().unwrap();
    let _ch2 = client.write_tls();

    // Second HRR - must be rejected.
    let hrr2 = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::X25519);
    client.read_tls(&hrr2);
    let err = client.process_new_packets().unwrap_err();
    assert_eq!(
        err,
        ProtocolFault::Repeated(Message::HelloRetryRequest).into()
    );
}

/// That nothing may follow it in its record comes before whether it may be there at all.
#[test]
fn a_second_retry_with_something_behind_it_is_told_that() {
    let mut rng = crate::test_util::drbg(b"hrr2-behind", b"nonce");
    let mut client =
        ClientConnection::new(client_config(RootCertStore::new()), loopback(), &mut rng).unwrap();
    client.write_tls();
    client.read_tls(&synthetic_cookie_only_hrr_record(b"c"));
    client.process_new_packets().unwrap();
    client.write_tls();
    let mut second = synthetic_cookie_only_hrr_record(b"c");
    second.push(1);
    second[4] += 1; // the length of the record
    client.read_tls(&second);
    let error = client.process_new_packets().unwrap_err();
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
    let (_server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"hrr-bad-client", b"nonce");
    // Offer only X25519. The HRR will ask for SECP256R1.
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let _ch1 = client.write_tls();
    let hrr = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::SECP256R1);
    client.read_tls(&hrr);
    let err = client.process_new_packets().unwrap_err();
    assert_eq!(err, ProtocolFault::RetryUnoffered.into());
}

/// RFC 8446 §4.1.4: the ServerHello that follows a HelloRetryRequest
/// MUST carry the same cipher_suite the HRR selected. A server that
/// pins one suite's hash into the HRR transcript and then switches to
/// a different (even legitimately offered) suite in SH is rejected
/// with `illegal_parameter`.
#[test]
fn rejects_sh_suite_switch_after_hrr() {
    use crate::tls::codec::{ExtensionType, ServerHello};

    // Builds a plaintext record carrying a minimal (non-HRR)
    // ServerHello for `suite` with only `supported_versions`.
    fn synthetic_sh_record(suite: CipherSuite) -> Vec<u8> {
        let sh = ServerHello {
            random: [0xAB; 32], // not the HRR sentinel, no downgrade tail
            session_id: Vec::new(),
            cipher_suite: suite,
            extensions: alloc::vec![(ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),],
        };
        let body = sh.encode();
        let mut out = Vec::new();
        crate::tls::codec::write_record(
            &mut out,
            crate::tls::ContentType::Handshake,
            crate::tls::ProtocolVersion::TLSv1_2,
            &body,
        )
        .unwrap();
        out
    }

    let fresh_client = |seed: &'static [u8]| {
        let (_server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = crate::test_util::drbg(seed, b"nonce");
        ClientConnection::new_with_offer_partial_shares(
            client_config(roots),
            loopback(),
            &mut crng,
            &[
                CipherSuite::AES_128_GCM_SHA256,
                CipherSuite::AES_256_GCM_SHA384,
            ],
            &[NamedGroup::X25519, NamedGroup::SECP256R1],
            &[NamedGroup::X25519],
        )
    };

    // Suite switch after HRR: offered, but not the HRR-pinned suite.
    let mut client = fresh_client(b"hrr-suite-pin");
    let _ch1 = client.write_tls();
    let hrr = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::SECP256R1);
    client.read_tls(&hrr);
    client.process_new_packets().unwrap();
    let _ch2 = client.write_tls();
    client.read_tls(&synthetic_sh_record(CipherSuite::AES_256_GCM_SHA384));
    let err = client.process_new_packets().unwrap_err();
    assert_eq!(err, ProtocolFault::SuiteAfterRetry.into());

    // Control: the same flow with the HRR-pinned suite passes the pin
    // check and fails later for a different reason (the synthetic SH
    // has no key_share, `missing_extension`), proving the rejection above is the pin.
    let mut client = fresh_client(b"hrr-suite-pin-ok");
    let _ch1 = client.write_tls();
    let hrr = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, NamedGroup::SECP256R1);
    client.read_tls(&hrr);
    client.process_new_packets().unwrap();
    let _ch2 = client.write_tls();
    client.read_tls(&synthetic_sh_record(CipherSuite::AES_128_GCM_SHA256));
    let err = client.process_new_packets().unwrap_err();
    assert_eq!(err, no_share());
}

fn no_share() -> Error {
    ProtocolFault::Extension(
        Message::ServerHello,
        crate::tls::ExtensionType::KEY_SHARE,
        ExtensionRule::Missing,
    )
    .into()
}

#[test]
fn empty_retry_cookie_is_not_a_valid_change() {
    let mut rng = crate::test_util::drbg(b"empty-cookie", b"nonce");
    let mut client =
        ClientConnection::new(client_config(RootCertStore::new()), loopback(), &mut rng).unwrap();
    client.write_tls();
    client.read_tls(&synthetic_cookie_only_hrr_record(&[]));
    let cookie = Message::HelloRetryRequest.extension(crate::tls::ExtensionType::COOKIE);
    assert_eq!(
        client.process_new_packets(),
        Err(cookie.breaks(FormRule::Empty))
    );
}

/// RFC 8446 §4.1.2: after a cookie-only HelloRetryRequest the client may
/// only add the cookie; its `key_share` list must be the one CH1
/// carried, to the byte. That holds for a client without shares too, though
/// it leaves that server with no key exchange.
#[test]
fn cookie_only_hrr_keeps_ch1_key_shares() {
    for shares in [
        &[NamedGroup::X25519MLKEM768, NamedGroup::SECP384R1][..],
        &[NamedGroup::SECP384R1MLKEM1024],
        &[NamedGroup::X25519],
        &[],
    ] {
        let mut crng = crate::test_util::drbg(b"cookie-hrr-client", b"nonce");
        let mut config = client_config(RootCertStore::new());
        let known = |g: &NamedGroup| crate::tls::NamedGroup::from_wire(*g).unwrap();
        if shares.contains(&NamedGroup::SECP384R1MLKEM1024) {
            alloc::sync::Arc::make_mut(&mut config.plan).groups =
                alloc::vec![crate::tls::NamedGroup::Secp384r1MlKem1024];
        }
        alloc::sync::Arc::make_mut(&mut config.plan).shares = shares.iter().map(known).collect();
        let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
        let first = client.write_tls();
        let sent = client_hello_shares(&first);
        let groups: Vec<_> = sent.iter().map(|(g, _)| *g).collect();
        assert_eq!(groups, shares);

        client.read_tls(&synthetic_cookie_only_hrr_record(b"stateless-cookie"));
        client.process_new_packets().unwrap();
        // The same hello but for the cookie, which comes back as it was.
        let mut second = decode_ch_record(&client.write_tls());
        let (ty, cookie) = second.extensions.pop().unwrap();
        assert_eq!(ty, crate::tls::codec::ExtensionType::COOKIE);
        assert_eq!(cookie, b"\x00\x10stateless-cookie");
        assert!(second == decode_ch_record(&first));
    }
}

/// The hybrid has an X25519 key of its own, so that a retry from one group to the
/// other never sends the same public key again.
#[test]
fn a_retry_never_repeats_an_x25519_key() {
    independent_keys([NamedGroup::X25519MLKEM768, NamedGroup::X25519]);
}

#[test]
fn a_retry_never_repeats_a_p384_key() {
    independent_keys([NamedGroup::SECP384R1MLKEM1024, NamedGroup::SECP384R1]);
}

fn independent_keys(both: [NamedGroup; 2]) {
    use straumr_crypto::mlkem::MlKem768EncapsKey;
    let keys = |shares: &[(NamedGroup, Vec<u8>)]| {
        shares
            .iter()
            .map(|(g, share)| match *g {
                NamedGroup::X25519MLKEM768 => share[MlKem768EncapsKey::BYTES..].to_vec(),
                NamedGroup::SECP384R1MLKEM1024 => share[..97].to_vec(),
                _ => share.clone(),
            })
            .collect::<Vec<_>>()
    };
    for (first, second) in [(both[0], both[1]), (both[1], both[0])] {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = crate::test_util::drbg(b"x25519-twice", b"nonce");
        let srng = crate::test_util::drbg(b"x25519-twice-s", b"nonce");
        let mut client = ClientConnection::new_with_offer_partial_shares(
            client_config(roots),
            loopback(),
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &both,
            &[first],
        );
        let mut server =
            ServerConnection::new(server_config.with_groups(alloc::vec![second]), srng);
        let hello = client.write_tls();
        server.read_tls(&hello);
        server.process_new_packets().unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        let retry = client.write_tls();
        let (hello, retry_shares) = (client_hello_shares(&hello), client_hello_shares(&retry));
        assert_eq!((hello.len(), hello[0].0), (1, first));
        assert_eq!((retry_shares.len(), retry_shares[0].0), (1, second));
        assert_ne!(keys(&hello), keys(&retry_shares));
        server.read_tls(&retry);
        server.process_new_packets().unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(client.negotiated_group(), Some(second));
        assert!(!client.holds_ephemeral_keys());
    }
    // Nor are they the same within one hello.
    let mut crng = crate::test_util::drbg(b"x25519-both", b"nonce");
    let mut client = ClientConnection::new_with_offer(
        client_config(RootCertStore::new()),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &both,
    );
    let keys = keys(&client_hello_shares(&client.write_tls()));
    assert_ne!(keys[0], keys[1]);
}

/// A group is only shared later if the server asks: the default client answers a
/// retry for either of those that it offers without a share.
#[test]
fn the_default_client_answers_a_retry_for_every_group_it_did_not_share() {
    for group in [NamedGroup::X25519, NamedGroup::SECP256R1] {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = crate::test_util::drbg(b"unshared-c", b"nonce");
        let srng = crate::test_util::drbg(b"unshared-s", b"nonce");
        let mut client =
            ClientConnection::new(client_config(roots), loopback(), &mut crng).unwrap();
        let mut server = ServerConnection::new(server_config.with_groups(alloc::vec![group]), srng);
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert!(client.hello_retry_request_seen() && server.hello_retry_request_sent());
        assert_eq!(client.negotiated_group(), Some(group));
    }
}

/// RFC 8446 §4.1.4: a HelloRetryRequest commits the server to TLS 1.3;
/// a TLS 1.2 ServerHello after it is a version change the client MUST
/// reject. A version-spanning client (`offer_tls12`) used to hand such a
/// ServerHello to the TLS 1.2 engine as a legitimate downgrade.
#[test]
fn rejects_tls12_server_hello_after_hello_retry_request() {
    use crate::tls::codec::{ServerHello, write_record};

    let (_server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = crate::test_util::drbg(b"hrr-then-12-client", b"nonce");
    let mut config = client_config(roots);
    config = config.spanning();
    let mut client = ClientConnection::new(config, loopback(), &mut crng).unwrap();
    let _ch1 = client.write_tls();

    client.read_tls(&synthetic_cookie_only_hrr_record(b"c"));
    client.process_new_packets().unwrap();
    let _ch2 = client.write_tls();

    // A TLS 1.2 ServerHello: no `supported_versions`, a 1.2 suite.
    let sh = ServerHello {
        random: [0x55; 32],
        session_id: Vec::new(),
        cipher_suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        extensions: Vec::new(),
    };
    let mut out = Vec::new();
    write_record(
        &mut out,
        crate::tls::ContentType::Handshake,
        crate::tls::ProtocolVersion::TLSv1_2,
        &sh.encode(),
    )
    .unwrap();
    client.read_tls(&out);
    let err = client.process_new_packets().unwrap_err();
    assert_eq!(err, ProtocolFault::VersionAfterRetry.into());
    assert!(client.take_handoff().is_none());
}

/// End-to-end HelloRetryRequest: a client that supports P-384 but shares only
/// X25519 is asked for the better group, and the handshake completes with
/// application data flowing both ways.
#[test]
fn hello_retry_request_loopback() {
    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"hrr-loop-client", b"nonce");
    let srng = crate::test_util::drbg(b"hrr-loop-server", b"nonce");

    // Advertise X25519 and SECP384R1, ship a key_share only for X25519.
    let mut client = ClientConnection::new_with_offer_partial_shares(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519, NamedGroup::SECP384R1],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);

    // Drive the I/O loop. A successful HRR exchange adds an extra
    // CH/SH round-trip, so 24 iterations is the practical ceiling.
    drive_pair(&mut client, &mut server);

    assert!(!client.is_handshaking(), "client did not finish after HRR");
    assert!(!server.is_handshaking(), "server did not finish after HRR");
    assert!(client.hello_retry_request_seen() && server.hello_retry_request_sent());
    assert_eq!(client.negotiated_group(), Some(NamedGroup::SECP384R1));
    assert_eq!(server.negotiated_group(), Some(NamedGroup::SECP384R1));

    client.send_application_data(b"hrr ping").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"hrr ping");

    server.send_application_data(b"hrr pong").unwrap();
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"hrr pong");
}

/// Negative: a CH2 that flips its `signature_algorithms` is rejected
/// with `illegal_parameter` (RFC 8446 §4.1.4 immutability).
#[test]
fn hello_retry_request_immutability_violation() {
    use crate::tls::codec::extension as ext;
    use crate::tls::codec::{ClientHello, ExtensionType, read_handshake};

    let (server_config, _cert_der) = rsa_server();
    let srng = crate::test_util::drbg(b"hrr-imm-server", b"nonce");
    let mut server = ServerConnection::new(server_config, srng);

    // Build an honest client just to harvest a valid CH1.
    let mut crng = crate::test_util::drbg(b"hrr-imm-client", b"nonce");
    let mut roots = RootCertStore::new();
    roots.add_der(_cert_der).unwrap();
    let mut client = ClientConnection::new_with_offer_partial_shares(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519, NamedGroup::SECP384R1],
        &[NamedGroup::X25519],
    );

    // Hand CH1 to the server; pull HRR back.
    let ch1 = client.write_tls();
    server.read_tls(&ch1);
    server.process_new_packets().unwrap();
    let hrr = server.write_tls();
    assert!(!hrr.is_empty(), "server must emit HRR");

    // Deliver HRR to the client so it builds CH2 honestly.
    client.read_tls(&hrr);
    client.process_new_packets().unwrap();
    let ch2_record = client.write_tls();
    assert!(!ch2_record.is_empty(), "client must emit CH2");

    // Surgery on CH2: rewrite the `signature_algorithms` body to a
    // single ecdsa_secp384r1_sha384 entry so it differs from CH1 (which
    // advertises the default broader set). u16 list_len(2) ‖ u16 0x0503.
    let body = &ch2_record[5..];
    let (_ty, hsbody) = read_handshake(body).unwrap();
    let mut ch2 = ClientHello::decode(hsbody).unwrap();
    let _ = ext::find; // keep import live across cfg combos
    for (t, b) in &mut ch2.extensions {
        if *t == ExtensionType::SIGNATURE_ALGORITHMS {
            *b = alloc::vec![0x00, 0x02, 0x05, 0x03];
        }
    }
    let new_body = ch2.encode();
    let mut new_record = Vec::new();
    crate::tls::codec::write_record(
        &mut new_record,
        crate::tls::ContentType::Handshake,
        crate::tls::ProtocolVersion::TLSv1_2,
        &new_body,
    )
    .unwrap();

    server.read_tls(&new_record);
    let err = server.process_new_packets().unwrap_err();
    let changed = Field::Extension(ExtensionType::SIGNATURE_ALGORITHMS);
    assert_eq!(err, ProtocolFault::RetryChanged(changed).into());
}

/// RFC 8446 §4.1.4: a HelloRetryRequest MUST NOT select
/// a group the ClientHello already carried a `key_share` for; the client
/// MUST abort with `illegal_parameter` instead of re-sending a share the
/// server already had.
#[test]
fn client_rejects_hrr_selecting_an_already_shared_group() {
    let (_server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = crate::test_util::drbg(b"hrr-shared-c", b"nonce");
    // Shares for both offered groups.
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519, NamedGroup::SECP256R1],
    );
    let _ch1 = client.write_tls();
    let hrr = retry_record(NamedGroup::SECP256R1);
    client.read_tls(&hrr);
    assert_eq!(
        client.process_new_packets(),
        Err(ProtocolFault::RetryShared.into())
    );
    // Only the fatal alert goes out - no CH2.
    let out = client.write_tls();
    assert_eq!(out.first(), Some(&crate::tls::ContentType::Alert.as_u8()));
    assert_eq!(out.len(), 5 + 2, "exactly one alert record, no CH2");
}

/// Builds a synthetic HelloRetryRequest record (handshake content type,
/// plaintext): a `ServerHello` whose random is the HRR sentinel, carrying
/// the given `selected_group` and the standard `supported_versions(TLS1.3)`.
pub(super) fn synthetic_hrr_record(suite: CipherSuite, selected_group: NamedGroup) -> Vec<u8> {
    use crate::tls::codec::{ExtensionType, ServerHello, hs_type, put_u16};
    // HRR magic random from RFC 8446 §4.1.3.
    let hrr_random: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];

    // key_share extension body: selected_group u16.
    let mut ks_body = Vec::new();
    put_u16(&mut ks_body, selected_group.codepoint());

    // supported_versions extension body: 0x0304.
    let sv_body = alloc::vec![0x03, 0x04];

    let sh = ServerHello {
        random: hrr_random,
        session_id: Vec::new(),
        cipher_suite: suite,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, sv_body),
            (ExtensionType::KEY_SHARE, ks_body),
        ],
    };
    let body = sh.encode();
    assert_eq!(body[0], hs_type::SERVER_HELLO);

    // Wrap as a handshake-type plaintext record.
    let mut out = Vec::new();
    crate::tls::codec::write_record(
        &mut out,
        crate::tls::ContentType::Handshake,
        crate::tls::ProtocolVersion::TLSv1_2,
        &body,
    )
    .unwrap();
    out
}

/// A HelloRetryRequest carrying only a `cookie` (RFC 8446 §4.2.2).
pub(super) fn synthetic_cookie_only_hrr_record(cookie: &[u8]) -> Vec<u8> {
    use crate::tls::codec::{ExtensionType, ServerHello, write_record};
    let hrr_random: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    let mut cookie_body = Vec::new();
    crate::tls::codec::with_len_u16(&mut cookie_body, |b| b.extend_from_slice(cookie));
    let sh = ServerHello {
        random: hrr_random,
        session_id: Vec::new(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            (ExtensionType::numbered(0x002c), cookie_body),
        ],
    };
    let mut out = Vec::new();
    write_record(
        &mut out,
        crate::tls::ContentType::Handshake,
        crate::tls::ProtocolVersion::TLSv1_2,
        &sh.encode(),
    )
    .unwrap();
    out
}

/// The `key_share` entries of a plaintext ClientHello record.
fn client_hello_shares(record: &[u8]) -> Vec<(NamedGroup, Vec<u8>)> {
    use crate::tls::codec::extension as ext;
    use crate::tls::codec::{ClientHello, ExtensionType, read_handshake};
    let (ty, body) = read_handshake(&record[5..]).unwrap();
    assert_eq!(ty, crate::tls::codec::hs_type::CLIENT_HELLO);
    let ch = ClientHello::decode(body).unwrap();
    let ks = ext::find(&ch.extensions, ExtensionType::KEY_SHARE).unwrap();
    ext::parse_client_key_shares(ks).unwrap()
}

/// A plaintext HelloRetryRequest record (AES_128_GCM_SHA256, TLS 1.3) whose
/// `key_share` selects `selected_group`.
fn retry_record(selected_group: crate::tls::codec::NamedGroup) -> Vec<u8> {
    use crate::tls::codec::{CipherSuite, ExtensionType, ServerHello, put_u16, write_record};
    let mut ks_body = Vec::new();
    put_u16(&mut ks_body, selected_group.codepoint());
    let sh = ServerHello {
        random: crate::tls::codec::HRR_RANDOM,
        session_id: Vec::new(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            (ExtensionType::KEY_SHARE, ks_body),
        ],
    };
    let body = sh.encode();
    let mut out = Vec::new();
    write_record(
        &mut out,
        crate::tls::ContentType::Handshake,
        crate::tls::ProtocolVersion::TLSv1_2,
        &body,
    )
    .unwrap();
    out
}

/// The echo of `legacy_session_id` is checked on a HelloRetryRequest as on a
/// ServerHello (RFC 8446 §4.1.3): this client sent an empty one.
#[test]
fn rejects_hrr_nonempty_session_id_echo() {
    use crate::tls::codec::{ExtensionType, HRR_RANDOM, write_record};
    let mut client = x25519_client(b"hrr-sid-client");
    let _ch1 = client.write_tls();
    let hrr = ServerHello {
        random: HRR_RANDOM,
        session_id: alloc::vec![0xAA; 32],
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            (ExtensionType::COOKIE, alloc::vec![0, 1, 7]),
        ],
    };
    let mut record = Vec::new();
    write_record(
        &mut record,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &hrr.encode(),
    )
    .unwrap();
    client.read_tls(&record);
    assert_eq!(
        client.process_new_packets(),
        Err(ProtocolFault::SessionIdEcho(Message::HelloRetryRequest).into())
    );
}

/// A ServerHello without a `key_share` leaves no key exchange, which is
/// `missing_extension` (RFC 8446 §9.2) without a retry as well.
#[test]
fn client_refuses_a_server_hello_without_a_key_share() {
    use crate::tls::codec::{ExtensionType, write_record};
    let mut client = x25519_client(b"sh-no-share");
    let _ch1 = client.write_tls();
    let hello = ServerHello {
        random: [0xAB; 32],
        session_id: Vec::new(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![(ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04])],
    };
    let mut record = Vec::new();
    write_record(
        &mut record,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &hello.encode(),
    )
    .unwrap();
    client.read_tls(&record);
    assert_eq!(client.process_new_packets(), Err(no_share()));
}

/// The compatibility `change_cipher_spec` follows the server's first handshake
/// message (RFC 8446 §D.4), so it comes behind a HelloRetryRequest and not
/// again behind the ServerHello, for a client that sent a session id.
#[test]
fn compatibility_ccs_follows_the_first_server_message() {
    use crate::tls::codec::write_record;
    for id in [Vec::new(), alloc::vec![0x5a; 32]] {
        let compatible = !id.is_empty();
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = crate::test_util::drbg(b"ccs-order-c", b"nonce");
        let srng = crate::test_util::drbg(b"ccs-order-s", b"nonce");
        let mut client = ClientConnection::new_with_offer_partial_shares(
            client_config(roots),
            loopback(),
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519, NamedGroup::SECP384R1],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        // Our own client sends no session id, so both hellos get it here.
        let with_id = |record: &[u8]| {
            let mut hello = decode_ch_record(record);
            hello.session_id = id.clone();
            let mut out = Vec::new();
            write_record(
                &mut out,
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                &hello.encode(),
            )
            .unwrap();
            out
        };
        let types = |mut wire: &[u8]| {
            let mut types = Vec::new();
            while let Some(record) = read_record(wire).unwrap() {
                types.push(record.content_type);
                wire = &wire[record.len..];
            }
            types
        };
        server.read_tls(&with_id(&client.write_tls()));
        server.process_new_packets().unwrap();
        let retry = server.write_tls();
        let mut expected = alloc::vec![ContentType::Handshake];
        if compatible {
            expected.push(ContentType::ChangeCipherSpec);
        }
        assert_eq!(types(&retry), expected);
        client.read_tls(&retry_record(NamedGroup::SECP384R1));
        client.process_new_packets().unwrap();
        let second = client.write_tls();
        let hello = read_record(&second).unwrap().unwrap().len;
        server.read_tls(&with_id(&second[..hello]));
        server.process_new_packets().unwrap();
        let flight = types(&server.write_tls());
        assert_eq!(flight[0], ContentType::Handshake);
        assert_eq!(flight.contains(&ContentType::ChangeCipherSpec), !compatible);
    }
}
