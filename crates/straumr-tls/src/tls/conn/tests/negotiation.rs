use super::*;

#[test]
fn both_offered_negotiates() {
    run(
        &[
            CipherSuite::AES_128_GCM_SHA256,
            CipherSuite::AES_256_GCM_SHA384,
        ],
        &[NamedGroup::X25519, NamedGroup::SECP256R1],
    );
}

#[test]
fn alpn_negotiates_h2() {
    let (server_config, cert_der) = rsa_server();
    let server_config = server_config
        .configure(|opts| opts.alpn_protocols = alloc::vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"alpn-client", b"nonce");
    let srng = crate::test_util::drbg(b"alpn-server", b"nonce");
    let mut client = ClientConnection::new(
        client_config(roots).configure(|opts| {
            opts.alpn_protocols = alloc::vec![b"http/1.1".to_vec(), b"h2".to_vec()];
        }),
        loopback(),
        &mut crng,
    )
    .unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    assert_eq!(client.alpn_protocol(), Some(&b"h2"[..]));
    assert_eq!(server.alpn_protocol(), Some(&b"h2"[..]));
}

/// ALPN: no overlap → server aborts with `no_application_protocol`.
#[test]
fn alpn_no_overlap_rejected() {
    let (server_config, cert_der) = rsa_server();
    let server_config =
        server_config.configure(|opts| opts.alpn_protocols = alloc::vec![b"h3".to_vec()]);
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"alpn-bad-client", b"nonce");
    let srng = crate::test_util::drbg(b"alpn-bad-server", b"nonce");
    let mut client = ClientConnection::new(
        client_config(roots)
            .configure(|opts| opts.alpn_protocols = alloc::vec![b"http/1.1".to_vec()]),
        loopback(),
        &mut crng,
    )
    .unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    for _ in 0..16 {
        let c = client.write_tls();
        if !c.is_empty() {
            server.read_tls(&c);
            let r = server.process_new_packets();
            if let Err(e) = r {
                assert!(matches!(e, crate::tls::Error::NoApplicationProtocol));
                return;
            }
        }
        let s = server.write_tls();
        if !s.is_empty() {
            client.read_tls(&s);
            client.process_new_packets().unwrap();
        }
        if c.is_empty() && s.is_empty() {
            break;
        }
    }
    panic!("server should have rejected with NoApplicationProtocol");
}

/// Duplicate extensions in a ServerHello are rejected per RFC 8446 §4.2.
/// Inject a hand-crafted ServerHello with two `supported_versions` blocks
/// and verify the client rejects with `illegal_parameter`.
#[test]
fn rejects_duplicate_extensions_in_server_hello() {
    use crate::tls::codec::{ExtensionType, ServerHello, put_u16, write_record};

    let (_server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"dup-ext-client", b"nonce");
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let _ch1 = client.write_tls();

    // Build a ServerHello with two supported_versions extensions.
    let sv_body = alloc::vec![0x03, 0x04];
    let mut ks_body = Vec::new();
    put_u16(&mut ks_body, NamedGroup::X25519.codepoint());
    let key_body: Vec<u8> = alloc::vec![0u8; 32];
    crate::tls::codec::with_len_u16(&mut ks_body, |b| b.extend_from_slice(&key_body));
    let sh = ServerHello {
        random: [0x77; 32],
        session_id: Vec::new(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, sv_body.clone()),
            (ExtensionType::SUPPORTED_VERSIONS, sv_body),
            (ExtensionType::KEY_SHARE, ks_body),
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
    client.read_tls(&out);
    let err = client.process_new_packets().unwrap_err();
    let twice = ProtocolFault::Extension(
        Message::ServerHello,
        ExtensionType::SUPPORTED_VERSIONS,
        ExtensionRule::Twice,
    );
    assert_eq!(err, twice.into());
}

/// RFC 8446 §4.1.3: a ServerHello selecting a cipher_suite the client did
/// NOT offer MUST be aborted with `illegal_parameter`. Offer only
/// AES_128_GCM_SHA256 but have the server pick AES_256_GCM_SHA384. The
/// key_share names the offered group, so the cipher_suite is the only
/// un-offered parameter.
#[test]
fn rejects_unoffered_cipher_suite_in_server_hello() {
    use crate::tls::codec::{ExtensionType, ServerHello, put_u16, write_record};

    let (_server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"unoffered-suite-client", b"nonce");
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let _ch1 = client.write_tls();

    let sv_body = alloc::vec![0x03, 0x04];
    let mut ks_body = Vec::new();
    put_u16(&mut ks_body, NamedGroup::X25519.codepoint());
    let key_body: Vec<u8> = alloc::vec![0u8; 32];
    crate::tls::codec::with_len_u16(&mut ks_body, |b| b.extend_from_slice(&key_body));
    let sh = ServerHello {
        random: [0x22; 32],
        session_id: Vec::new(),
        // AES_256_GCM_SHA384 is supported by the library but was NOT offered.
        cipher_suite: CipherSuite::AES_256_GCM_SHA384,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, sv_body),
            (ExtensionType::KEY_SHARE, ks_body),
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
    client.read_tls(&out);
    let err = client.process_new_packets().unwrap_err();
    assert_eq!(
        err,
        ProtocolFault::UnofferedSuite(Message::ServerHello).into()
    );
}

/// RFC 8446 §4.1.3: a ServerHello whose key_share names a group the client
/// did NOT offer MUST be aborted with `illegal_parameter`. Offer only
/// X25519 but have the server's key_share name SECP256R1. The cipher_suite
/// is offered, so the key_share group is the only un-offered parameter.
#[test]
fn rejects_unoffered_key_share_group_in_server_hello() {
    use crate::tls::codec::{ExtensionType, ServerHello, put_u16, write_record};

    let (_server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"unoffered-group-client", b"nonce");
    let mut client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let _ch1 = client.write_tls();

    let sv_body = alloc::vec![0x03, 0x04];
    // key_share for SECP256R1 (un-offered). The group is rejected before
    // the public key is ever used, so a placeholder body suffices.
    let mut ks_body = Vec::new();
    put_u16(&mut ks_body, NamedGroup::SECP256R1.codepoint());
    let key_body: Vec<u8> = alloc::vec![0u8; 65];
    crate::tls::codec::with_len_u16(&mut ks_body, |b| b.extend_from_slice(&key_body));
    let sh = ServerHello {
        random: [0x33; 32],
        session_id: Vec::new(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, sv_body),
            (ExtensionType::KEY_SHARE, ks_body),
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
    client.read_tls(&out);
    let err = client.process_new_packets().unwrap_err();
    assert_eq!(err, ProtocolFault::UnsharedGroup.into());
}

/// RFC 8446 §4.2.8: without a HelloRetryRequest the server must select
/// one of the `KeyShareEntry` values the client actually sent. The
/// default client lists P-256 and X25519 in `supported_groups` but ships no
/// share for them; a ServerHello answering with either is
/// `illegal_parameter`, however good its key, and no key agreement runs.
/// (Reached through an HRR they are fine - see
/// `the_default_client_answers_a_retry_for_every_group_it_did_not_share`.)
#[test]
fn rejects_server_hello_key_share_for_a_group_without_a_client_share() {
    use straumr_crypto::ec::{EcdhPrivateKey, X25519PrivateKey};
    let mut rng = crate::test_util::drbg(b"no-share-group", b"nonce");
    let p256 = EcdhPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let x25519 = X25519PrivateKey::try_generate(&mut rng).unwrap();
    for (group, key) in [
        (NamedGroup::SECP256R1, p256.public_key().to_sec1()),
        (NamedGroup::X25519, x25519.public_key().as_bytes().to_vec()),
    ] {
        let config = client_config(RootCertStore::new());
        let mut client = ClientConnection::new(config, loopback(), &mut rng).unwrap();
        let _ch1 = client.write_tls();
        client.read_tls(&synthetic_tls13_server_hello(group, &key));
        assert_eq!(
            client.process_new_packets(),
            Err(ProtocolFault::UnsharedGroup.into())
        );
        assert_eq!(client.negotiated_group(), None);
    }
}

/// After a retry for one group only that one will do, though the first hello had a
/// share for another. After one with only a cookie, only the groups shared then.
#[test]
fn the_server_hello_after_a_retry_keeps_to_the_shares() {
    use super::retry::{synthetic_cookie_only_hrr_record, synthetic_hrr_record};
    use straumr_crypto::ec::{EcdhPrivateKey, X25519PrivateKey};
    const P: NamedGroup = NamedGroup::SECP384R1;
    const X: NamedGroup = NamedGroup::X25519;
    let mut rng = crate::test_util::drbg(b"after-retry", b"nonce");
    let p384 = EcdhPrivateKey::try_generate(CurveId::P384, &mut rng).unwrap();
    let p384 = p384.public_key().to_sec1();
    let x25519 = X25519PrivateKey::try_generate(&mut rng).unwrap();
    let x25519 = x25519.public_key().as_bytes().to_vec();
    let asked = synthetic_hrr_record(CipherSuite::AES_128_GCM_SHA256, X);
    let cookie = synthetic_cookie_only_hrr_record(b"cookie");
    // The default client shares P-384 and not X25519.
    for (retry, group, key, accepted) in [
        (&asked, X, &x25519, true),
        (&asked, P, &p384, false),
        (&cookie, P, &p384, true),
        (&cookie, X, &x25519, false),
    ] {
        let config = client_config(RootCertStore::new());
        let mut client = ClientConnection::new(config, loopback(), &mut rng).unwrap();
        client.write_tls();
        client.read_tls(retry);
        client.process_new_packets().unwrap();
        client.write_tls();
        client.read_tls(&synthetic_tls13_server_hello(group, key));
        let result = client.process_new_packets();
        if accepted {
            assert_eq!(result, Ok(()));
            assert_eq!(client.negotiated_group(), Some(group));
        } else {
            assert_eq!(result, Err(ProtocolFault::UnsharedGroup.into()));
            assert_eq!(client.negotiated_group(), None);
        }
    }
}

/// The vector is well framed but the selected group requires another length
/// (RFC 10024 §4.2). Neither role may report a framing error.
#[test]
fn hybrid_share_lengths_are_illegal_parameters() {
    let length = |message| Err(ProtocolFault::KeyShare(message, KeyShareRule::Length).into());
    for (group, client_len, server_len) in [
        (NamedGroup::X25519MLKEM768, 1216usize, 1120),
        (NamedGroup::SECP384R1MLKEM1024, 1665, 1665),
    ] {
        for delta in [-1, 1] {
            let mut rng = crate::test_util::drbg(b"hybrid-length", b"nonce");
            let mut client = ClientConnection::new_with_offer(
                client_config(RootCertStore::new()),
                loopback(),
                &mut rng,
                &[CipherSuite::AES_128_GCM_SHA256],
                &[group],
            );
            let hello = client.write_tls();
            let record = read_record(&hello).unwrap().unwrap();
            let mut ch = ClientHello::decode(&record.fragment[4..]).unwrap();
            let ks = ch
                .extensions
                .iter_mut()
                .find(|e| e.0 == crate::tls::codec::ExtensionType::KEY_SHARE)
                .unwrap();
            let mut shares = ext::parse_client_key_shares(&ks.1).unwrap();
            assert_eq!(shares[0].1.len(), client_len);
            shares[0]
                .1
                .resize(client_len.checked_add_signed(delta).unwrap(), 0);
            *ks = ext::client_key_shares(&shares);
            let mut wire = Vec::new();
            crate::tls::codec::write_record(
                &mut wire,
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                &ch.encode(),
            )
            .unwrap();
            let mut server = ServerConnection::new(rsa_server().0.with_groups(all_groups()), rng);
            server.read_tls(&wire);
            assert_eq!(server.process_new_packets(), length(Message::ClientHello));
            let key = alloc::vec![1; usize::checked_add_signed(server_len,delta).unwrap()];
            client.read_tls(&synthetic_tls13_server_hello(group, &key));
            assert_eq!(client.process_new_packets(), length(Message::ServerHello));
            assert!(!client.holds_ephemeral_keys());
        }
    }
}

/// RFC 8446 §4.2.8.2: a hostile `key_share` for a NIST curve aborts the
/// handshake with `illegal_parameter` on whichever side receives it - the
/// server on a tampered ClientHello share, the client on a tampered
/// ServerHello share - never with a panic or a `decode_error`. The tampering
/// flips one byte of the ECDH point (off the curve), truncates the
/// share, or zeroes it (no `0x04` tag).
#[test]
fn hostile_shares_for_the_nist_groups_are_illegal_parameters() {
    use crate::tls::codec::extension as ext;
    use crate::tls::codec::{
        ClientHello, ExtensionType, ServerHello, hs_type, put_u16, read_record, write_record,
    };
    use crate::tls::{ContentType, ProtocolVersion};

    type Tamper = fn(&mut Vec<u8>);
    let tamperings: [(Tamper, KeyShareRule); 4] = [
        (|share| share[40] ^= 1, KeyShareRule::Point),
        (
            |share| share.truncate(share.len() - 1),
            KeyShareRule::Length,
        ),
        (|share| share.fill(0), KeyShareRule::Form),
        // Neither the length nor the form. The length is told.
        (
            |share| {
                share.fill(0);
                share.push(0);
            },
            KeyShareRule::Length,
        ),
    ];
    for group in [NamedGroup::SECP256R1, NamedGroup::SECP384R1] {
        for (tamper, rule) in tamperings {
            let (server_config, cert_der) = rsa_server();
            let mut roots = RootCertStore::new();
            roots.add_der(cert_der).unwrap();
            let mut crng = crate::test_util::drbg(b"hostile-share-c", b"nonce");
            let srng = crate::test_util::drbg(b"hostile-share-s", b"nonce");
            let mut client = ClientConnection::new_with_offer(
                client_config(roots),
                loopback(),
                &mut crng,
                &[CipherSuite::AES_128_GCM_SHA256],
                &[group],
            );
            let mut server = ServerConnection::new(server_config.with_groups(all_groups()), srng);

            // Server side: rewrite the client's share in place.
            let ch_rec = client.write_tls();
            let rec = read_record(&ch_rec).unwrap().unwrap();
            assert_eq!(rec.fragment[0], hs_type::CLIENT_HELLO);
            let mut ch = ClientHello::decode(&rec.fragment[4..]).unwrap();
            let ks = ext::find(&ch.extensions, ExtensionType::KEY_SHARE).unwrap();
            let mut shares = ext::parse_client_key_shares(ks).unwrap();
            assert_eq!(shares.len(), 1);
            assert_eq!(shares[0].0, group);
            let original = shares[0].1.clone();
            tamper(&mut shares[0].1);
            let hostile = ext::client_key_shares(&shares);
            ch.extensions
                .retain(|(t, _)| *t != ExtensionType::KEY_SHARE);
            ch.extensions.push(hostile);
            let mut out = Vec::new();
            write_record(
                &mut out,
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                &ch.encode(),
            )
            .unwrap();
            server.read_tls(&out);
            let r = server.process_new_packets();
            let expected = ProtocolFault::KeyShare(Message::ClientHello, rule);
            assert_eq!(r, Err(expected.into()), "{group:?}: server");

            // Client side: a ServerHello whose share is a tampered copy
            // of the client's own (right group, wrong contents).
            let mut share = original;
            tamper(&mut share);
            let mut ks_body = Vec::new();
            put_u16(&mut ks_body, group.codepoint());
            crate::tls::codec::with_len_u16(&mut ks_body, |b| b.extend_from_slice(&share));
            let sh = ServerHello {
                random: [0x33; 32],
                session_id: Vec::new(),
                cipher_suite: CipherSuite::AES_128_GCM_SHA256,
                extensions: alloc::vec![
                    (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                    (ExtensionType::KEY_SHARE, ks_body),
                ],
            };
            let mut out = Vec::new();
            write_record(
                &mut out,
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                &sh.encode(),
            )
            .unwrap();
            client.read_tls(&out);
            let r = client.process_new_packets();
            let expected = ProtocolFault::KeyShare(Message::ServerHello, rule);
            assert_eq!(r, Err(expected.into()), "{group:?}: client");
        }
    }
}

/// The client offers the suites of its plan and no others, so the server
/// negotiates the one that is left instead of its top default.
#[test]
fn tls12_cipher_suite_restriction_is_honoured() {
    let (server_config, cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = crate::test_util::drbg(b"suite-restrict-c", b"nonce");
    let srng = crate::test_util::drbg(b"suite-restrict-s", b"nonce");

    // Restrict to AES-256-GCM only; the server's default top pick would be
    // AES-128-GCM, so seeing 0xC030 proves the restriction took effect.
    let only = crate::tls::SupportedCipherSuite::EcdheRsaAes256GcmSha384;
    let mut cfg = client_config12(roots);
    alloc::sync::Arc::make_mut(&mut cfg.plan)
        .suites
        .retain(|suite| *suite == only);
    let mut client = ClientConnection12::new(cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking());
    assert_eq!(client.negotiated_cipher_suite(), Some(only));
}

/// A client offering only an unknown cipher suite is rejected with
/// `NothingInCommon`.
#[test]
fn tls12_rejects_client_with_no_overlap_suite() {
    let (server_config, _cert_der) = rsa_server12();
    let mut crng = crate::test_util::drbg(b"loopback12-bad-c", b"nonce");
    let srng = crate::test_util::drbg(b"loopback12-bad-s", b"nonce");

    // The client offers TLS 1.2 suites, but they're all in the ECDSA half
    // (no RSA match for an RSA-keyed server). The server picks none →
    // NothingInCommon.
    let mut client = ClientConnection12::new_with_offer(
        client_config12(RootCertStore::new()),
        loopback(),
        &mut crng,
        &[
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);

    let c = client.write_tls();
    server.read_tls(&c);
    assert!(matches!(
        server.process_new_packets(),
        Err(crate::tls::Error::NothingInCommon(
            crate::tls::Negotiated::CipherSuite
        ))
    ));
}

/// RFC 8446 §4.1.2: a TLS 1.3 ClientHello's
/// `legacy_compression_methods` MUST be exactly `[0]`; the server MUST
/// abort with `illegal_parameter` otherwise. The list was decoded and
/// discarded.
#[test]
fn tls13_server_rejects_non_null_compression_methods() {
    use crate::tls::codec::{read_record, write_record};
    use crate::tls::{ContentType, ProtocolVersion};

    let (server_config, _cert_der) = rsa_server();
    let mut client = x25519_client(b"compress-c");
    let ch_rec = client.write_tls();
    let rec = read_record(&ch_rec).unwrap().unwrap();
    assert_eq!(
        rec.fragment[38], 0,
        "this client offers an empty session id"
    );
    let msg = ClientHello::replace_compression(rec.fragment, &[0, 1]);
    let mut wire = Vec::new();
    write_record(
        &mut wire,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &msg,
    )
    .unwrap();

    let srng = crate::test_util::drbg(b"compress-s", b"nonce");
    let mut server = ServerConnection::new(server_config, srng);
    server.read_tls(&wire);
    assert_eq!(
        server.process_new_packets(),
        Err(ProtocolFault::CompressionMethods.into())
    );
}

/// A plaintext ServerHello record selecting TLS 1.3 with a `key_share`
/// for `group`.
fn synthetic_tls13_server_hello(group: NamedGroup, key: &[u8]) -> Vec<u8> {
    use crate::tls::codec::{ExtensionType, ServerHello, put_u16, write_record};
    let mut ks_body = Vec::new();
    put_u16(&mut ks_body, group.codepoint());
    crate::tls::codec::with_len_u16(&mut ks_body, |b| {
        b.extend_from_slice(key);
    });
    let sh = ServerHello {
        random: [0x44; 32],
        session_id: Vec::new(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            (ExtensionType::KEY_SHARE, ks_body),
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
