use super::*;

/// RFC 8449 §4: the peer's `record_size_limit` bounds every protected
/// record we send, handshake records included - not only application
/// data. With the client at the minimum limit of 64, each protected
/// record of the server's flight (EncryptedExtensions through Finished,
/// then NewSessionTicket) carries at most 63 bytes of content.
#[test]
fn record_size_limit_bounds_handshake_records() {
    use crate::tls::codec::{ParsedRecord, read_record};

    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::fixed(b"rsl-hs-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"rsl-hs-server", b"nonce", &[]);
    let mut client = ClientConnection::new(
        client_config(roots).configure(|opts| {
            opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(64).unwrap());
        }),
        loopback(),
        &mut crng,
    )
    .unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    let mut protected_records = 0;
    for _ in 0..16 {
        let c = client.write_tls();
        if !c.is_empty() {
            server.read_tls(&c);
            server.process_new_packets().unwrap();
        }
        let s = server.write_tls();
        let mut off = 0;
        while off < s.len() {
            let ParsedRecord {
                content_type,
                fragment,
                len,
                ..
            } = read_record(&s[off..]).unwrap().expect("whole records");
            // Only protected records are subject to the limit: the
            // ServerHello and the middlebox CCS go out in the clear.
            if content_type == crate::tls::ContentType::ApplicationData {
                assert!(
                    fragment.len() <= 64 + 16,
                    "protected handshake record carries {} bytes",
                    fragment.len()
                );
                protected_records += 1;
            }
            off += len;
        }
        if !s.is_empty() {
            client.read_tls(&s);
            client.process_new_packets().unwrap();
        }
        if c.is_empty() && s.is_empty() {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    // An RSA certificate alone is several hundred bytes, so the flight
    // had to split many times over.
    assert!(
        protected_records > 10,
        "expected a fragmented server flight, saw {protected_records} records"
    );

    // The reassembled handshake authenticated: data flows both ways.
    client.send_application_data(b"ping").unwrap();
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), b"ping");
    server.send_application_data(b"pong").unwrap();
    let s = server.write_tls();
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"pong");
}

/// The client advertises `record_size_limit = 64`; the server's writes
/// of a 500-byte payload fragment into multiple records (each ciphertext
/// payload at most `64 + 16` bytes - content + tag).
#[test]
fn record_size_limit_fragments_writes() {
    use crate::tls::codec::{ParsedRecord, read_record};

    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::fixed(b"rsl-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"rsl-server", b"nonce", &[]);
    let mut client = ClientConnection::new(
        client_config(roots).configure(|opts| {
            opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(64).unwrap());
        }),
        loopback(),
        &mut crng,
    )
    .unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());

    // Server writes 500 bytes; the client's record_size_limit caps each
    // server record's plaintext fragment at 63 (64 minus one byte for the
    // inner content type), so we should see ⌈500/63⌉ = 8 records.
    let payload: alloc::vec::Vec<u8> = (0..500u16).map(|i| i.to_le_bytes()[0]).collect();
    server.send_application_data(&payload).unwrap();
    let s = server.write_tls();

    let mut consumed = 0;
    let mut records = 0;
    while consumed < s.len() {
        if let Some(ParsedRecord { fragment, len, .. }) = read_record(&s[consumed..]).unwrap() {
            // Ciphertext = content + 1 (type) + 16 (tag). Cap on content
            // is `limit - 1 = 63`, so fragment ≤ 80.
            assert!(
                fragment.len() <= 64 + 16,
                "fragment too large: {}",
                fragment.len()
            );
            consumed += len;
            records += 1;
        } else {
            break;
        }
    }
    assert_eq!(records, 8, "expected 8 fragmented records, got {records}");

    // The client should still reassemble and receive the full payload.
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), payload);
}

/// ALPN: both sides negotiate `h2` when the server's preference also
/// includes it.
/// RFC 8449 §4: a client may advertise a `record_size_limit` above the
/// TLS 1.3 maximum (a future extension could enable it) and "a server
/// MUST NOT enforce this restriction". The server used to abort with
/// `illegal_parameter`; it must clamp to 2^14 + 1 and carry on.
#[test]
fn server_clamps_record_size_limit_above_protocol_max() {
    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::fixed(b"rsl-clamp-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"rsl-clamp-server", b"nonce", &[]);
    let mut client = ClientConnection::new_with_offer(
        {
            let mut cfg = client_config(roots).configure(|opts| {
                opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(16385).unwrap());
            });
            cfg.test_wire_record_limit = Some(0xFFFF);
            cfg
        },
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);
    for _ in 0..16 {
        let c = client.write_tls();
        if !c.is_empty() {
            server.read_tls(&c);
            server
                .process_new_packets()
                .expect("an over-max record_size_limit must not abort the server");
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
    assert!(!client.is_handshaking() && !server.is_handshaking());

    // The clamped limit still bounds the server's records at the
    // protocol maximum: 40,000 bytes must go out as several records of
    // at most 2^14 plaintext each and arrive intact.
    let big = alloc::vec![0x42u8; 40_000];
    server.send_application_data(&big).unwrap();
    let s = server.write_tls();
    let mut records = 0;
    let mut off = 0;
    while let Some(rec) = crate::tls::codec::read_record(&s[off..]).unwrap() {
        assert!(rec.fragment.len() <= crate::tls::codec::MAX_FRAGMENT);
        records += 1;
        off += rec.len;
    }
    assert!(records >= 3, "40,000 bytes need at least three records");
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), big);
}

#[test]
fn both_roles_enforce_record_limits_under_handshake_keys() {
    use crate::tls::{ContentType, Error, codec::read_record, crypto::Secret};
    // EE echoing record_size_limit = 64, followed by an incomplete
    // Certificate. Check both a coalesced EE and a later record.
    let ee = [8, 0, 0, 8, 0, 6, 0, 28, 0, 2, 0, 64];
    for coalesced in [false, true] {
        let (cfg, _) = rsa_server();
        let mut crng = HmacDrbg::<Sha256>::fixed(b"limit-client", b"nonce", &[]);
        let srng = HmacDrbg::<Sha256>::fixed(b"limit-server", b"nonce", &[]);
        let mut client = ClientConnection::new(
            client_config(RootCertStore::new()).configure(|opts| {
                opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(64).unwrap());
            }),
            loopback(),
            &mut crng,
        )
        .unwrap();
        let mut server = ServerConnection::new(
            cfg.configure(|opts| {
                opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(64).unwrap());
            }),
            srng,
        );
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        let flight = server.write_tls();
        let hello = read_record(&flight).unwrap().unwrap();
        client.read_tls(&flight[..hello.len]);
        client.process_new_packets().unwrap();
        let suite = client.negotiated_cipher_suite().unwrap().params();
        let mut sw = suite.crypter(&Secret::new(
            &client.server_handshake_traffic_secret().unwrap(),
        ));
        let mut cw = suite.crypter(&Secret::new(
            &client.client_handshake_traffic_secret().unwrap(),
        ));
        let mut fragment = Vec::new();
        if coalesced {
            fragment.extend_from_slice(&ee);
        } else {
            client.read_tls(&sw.encrypt(ContentType::Handshake, &ee).unwrap());
            client.process_new_packets().unwrap();
            assert!(client.record_size_limit_negotiated());
        }
        fragment.extend_from_slice(&[11, 0, 1, 0]);
        fragment.resize(64, 0);
        client.read_tls(&sw.encrypt(ContentType::Handshake, &fragment).unwrap());
        assert_eq!(client.process_new_packets(), Err(Error::RecordOverflow));

        let mut partial_cert = [0; 64];
        partial_cert[..4].copy_from_slice(&[11, 0, 1, 0]);
        server.read_tls(&cw.encrypt(ContentType::Handshake, &partial_cert).unwrap());
        assert_eq!(server.process_new_packets(), Err(Error::RecordOverflow));
        assert!(!client.is_handshake_complete() && !server.is_handshake_complete());
    }
}

/// RFC 8449 §4: the client advertised `record_size_limit = 256`, so a
/// server record whose TLSInnerPlaintext (content + type byte) exceeds
/// 256 bytes MUST be rejected with `record_overflow`. 255 bytes of
/// content (+1 type byte = 256) is exactly at the limit and passes;
/// 300 bytes is refused.
#[test]
fn client_enforces_own_record_size_limit_on_receive() {
    let (mut client, mut server) = rsl_loopback(Some(256), Some(256), b"rsl-rx-client");

    let ok: alloc::vec::Vec<u8> = (0..255u16).map(|i| u8::try_from(i).unwrap()).collect();
    server.emit_unfragmented_application_data_for_test(&ok);
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), ok);

    let too_big = alloc::vec![0x5au8; 300];
    server.emit_unfragmented_application_data_for_test(&too_big);
    client.read_tls(&server.write_tls());
    let err = client.process_new_packets().unwrap_err();
    assert!(matches!(err, crate::tls::Error::RecordOverflow), "{err:?}");
    assert!(client.take_received_plaintext().is_empty());
    // The abort goes on the wire as a (protected) alert record.
    assert!(!client.write_tls().is_empty());
}

/// The mirror image: the server echoed `record_size_limit = 256`, so an
/// over-limit client record is a `record_overflow` at the server.
#[test]
fn server_enforces_own_record_size_limit_on_receive() {
    let (mut client, mut server) = rsl_loopback(Some(256), Some(256), b"rsl-rx-server");

    let ok = alloc::vec![0x11u8; 255];
    client.emit_unfragmented_application_data_for_test(&ok);
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    assert_eq!(server.take_received_plaintext(), ok);

    let too_big = alloc::vec![0x22u8; 256];
    client.emit_unfragmented_application_data_for_test(&too_big);
    server.read_tls(&client.write_tls());
    let err = server.process_new_packets().unwrap_err();
    assert!(matches!(err, crate::tls::Error::RecordOverflow), "{err:?}");
}

/// Without the extension negotiated (the server never sent its own
/// value) nothing below the protocol maximum is refused - the client's
/// advertisement alone imposes no limit on what it accepts.
#[test]
fn record_size_limit_not_enforced_unless_negotiated() {
    let (mut client, mut server) = rsl_loopback(Some(256), None, b"rsl-rx-unneg");
    assert!(!server.record_size_limit_negotiated() && !client.record_size_limit_negotiated());
    let big = alloc::vec![0x33u8; 4000];
    server.emit_unfragmented_application_data_for_test(&big);
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), big);
}

/// A `ChangeCipherSpec` record after the handshake completes is rejected
/// with `unexpected_message` per RFC 8446 §5.
#[test]
fn rejects_ccs_after_handshake() {
    let (server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::fixed(b"ccs-client", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"ccs-server", b"nonce", &[]);
    let mut client = ClientConnection::new(client_config(roots), loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking());

    // Inject a CCS record after the handshake.
    let mut bad = Vec::new();
    crate::tls::codec::write_record(
        &mut bad,
        crate::tls::ContentType::ChangeCipherSpec,
        crate::tls::ProtocolVersion::TLSv1_2,
        &[0x01],
    )
    .unwrap();
    client.read_tls(&bad);
    let err = client.process_new_packets().unwrap_err();
    assert!(matches!(err, crate::tls::Error::UnexpectedMessage));
}

/// A `ChangeCipherSpec` record carrying anything other than `[0x01]` is
/// rejected with `unexpected_message`.
#[test]
fn rejects_ccs_with_bad_body() {
    let (_server_config, cert_der) = rsa_server();
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::fixed(b"badccs-client", b"nonce", &[]);
    let mut client = ClientConnection::new(client_config(roots), loopback(), &mut crng).unwrap();
    let _ch1 = client.write_tls();

    let mut bad = Vec::new();
    crate::tls::codec::write_record(
        &mut bad,
        crate::tls::ContentType::ChangeCipherSpec,
        crate::tls::ProtocolVersion::TLSv1_2,
        &[0x01, 0x02],
    )
    .unwrap();
    client.read_tls(&bad);
    let err = client.process_new_packets().unwrap_err();
    assert!(matches!(err, crate::tls::Error::UnexpectedMessage));
}

/// Finding: the TLS 1.2 server framed each handshake message as one
/// plaintext record with the length cast to `u16`, so a `Certificate`
/// past 2^14 bytes was either refused by the peer as `record_overflow`
/// or, past 65535 bytes, framed with a truncated length. RFC 5246
/// §6.2.1 requires the sender to fragment; the client reassembles.
#[test]
fn certificate_past_one_record_spans_records_12() {
    run_with12(
        oversized_rsa_server12(),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
}

/// The companion of `tls12_cbc_records_may_exceed_the_aead_bound`: under
/// an AEAD suite the TLS 1.2 engines keep the `2^14 + 256` ceiling
/// (RFC 5288 expansion is 24 bytes, so anything larger is garbage), on
/// both sides.
#[test]
fn tls12_aead_records_keep_the_tight_bound() {
    use crate::tls::codec::MAX_FRAGMENT;

    fn aead_pair(seed: &[u8]) -> (ClientConnection12, ServerConnection12<HmacDrbg<Sha256>>) {
        let (server_config, cert_der) = rsa_server12();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::fixed(seed, b"aead-client", &[]);
        let srng = HmacDrbg::<Sha256>::fixed(seed, b"aead-server", &[]);
        let mut client = ClientConnection12::new_with_offer(
            client_config12(roots),
            loopback(),
            &mut crng,
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection12::new(server_config, srng);
        drive_pair(&mut client, &mut server);
        assert!(!client.is_handshaking() && !server.is_handshaking());
        (client, server)
    }

    let (mut client, mut server) = aead_pair(b"aead-bound");
    client.read_tls(&bare_record_header(MAX_FRAGMENT));
    client.process_new_packets().unwrap();
    server.read_tls(&bare_record_header(MAX_FRAGMENT));
    server.process_new_packets().unwrap();
    let (mut client, mut server) = aead_pair(b"aead-bound-2");
    client.read_tls(&bare_record_header(MAX_FRAGMENT + 1));
    assert!(matches!(
        client.process_new_packets(),
        Err(Error::RecordOverflow)
    ));
    server.read_tls(&bare_record_header(MAX_FRAGMENT + 1));
    assert!(matches!(
        server.process_new_packets(),
        Err(Error::RecordOverflow)
    ));
}

/// A non-03xx record is outside the ClientHello compatibility range.
#[test]
fn tls12_rejects_pre_tls12_record_version() {
    // ---- Server side ----
    let (server_config, _cert) = rsa_server12();
    let srng = HmacDrbg::<Sha256>::fixed(b"badver-s", b"nonce", &[]);
    let mut server = ServerConnection12::new(server_config, srng);
    // Feed a record with legacy_version = 0x0200.
    let body = [0u8; 8];
    let mut rec: Vec<u8> = Vec::new();
    rec.push(ContentType::Handshake.as_u8());
    rec.extend_from_slice(&[0x02, 0x00]); // SSL 2.0 (always rejected)
    rec.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    rec.extend_from_slice(&body);
    server.read_tls(&rec);
    assert!(matches!(
        server.process_new_packets(),
        Err(Error::UnsupportedVersion)
    ));

    // ---- Client side ----
    let mut roots = RootCertStore::new();
    let (_cfg, der) = rsa_server12();
    roots.add_der(der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::fixed(b"badver-c", b"nonce", &[]);
    let mut client =
        ClientConnection12::new(client_config12(roots), loopback(), &mut crng).unwrap();
    let _ = client.write_tls(); // drain CH
    let mut rec: Vec<u8> = Vec::new();
    rec.push(ContentType::Handshake.as_u8());
    rec.extend_from_slice(&[0x02, 0x00]); // SSL 2.0 (always rejected)
    rec.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    rec.extend_from_slice(&body);
    client.read_tls(&rec);
    assert!(matches!(
        client.process_new_packets(),
        Err(Error::UnsupportedVersion)
    ));
}

/// RFC 5246 §7.1: exactly one ChangeCipherSpec per direction. A second
/// one - even with the legal `[0x01]` body - must be rejected with
/// `UnexpectedMessage`.
#[test]
fn tls12_rejects_duplicate_ccs() {
    // Complete a handshake first.
    let (server_config, server_cert_der) = rsa_server12();
    let mut roots = RootCertStore::new();
    roots.add_der(server_cert_der).unwrap();
    let mut crng = HmacDrbg::<Sha256>::fixed(b"dupccs-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"dupccs-s", b"nonce", &[]);
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking());

    // Post-Connected, the CCS window is closed - any CCS arriving now
    // (legitimate or duplicate) is rejected. This covers the
    // "second CCS" case.
    let mut rec: Vec<u8> = Vec::new();
    crate::tls::codec::write_record(
        &mut rec,
        ContentType::ChangeCipherSpec,
        ProtocolVersion::TLSv1_2,
        &[0x01],
    )
    .unwrap();
    client.read_tls(&rec);
    assert!(matches!(
        client.process_new_packets(),
        Err(Error::UnexpectedMessage)
    ));
}

/// RFC 5246 §7.1: a ChangeCipherSpec arriving BEFORE
/// `ClientKeyExchange` (i.e. before the pending read crypter has been
/// built) is out-of-order and must be rejected with `UnexpectedMessage`.
#[test]
fn tls12_rejects_ccs_before_cke() {
    let (server_config, _cert_der) = rsa_server12();
    let srng = HmacDrbg::<Sha256>::fixed(b"earlyccs-s", b"nonce", &[]);
    let mut server = ServerConnection12::new(server_config, srng);

    // Drive a normal CH so the server emits the server flight and is
    // now in `WaitClientKeyExchange`.
    let mut crng = HmacDrbg::<Sha256>::fixed(b"earlyccs-c", b"nonce", &[]);
    let mut roots = RootCertStore::new();
    let (_cfg, der) = rsa_server12();
    roots.add_der(der).unwrap();
    let mut client = ClientConnection12::new_with_offer(
        client_config12(roots),
        loopback(),
        &mut crng,
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[NamedGroup::X25519],
    );
    let c = client.write_tls();
    server.read_tls(&c);
    server.process_new_packets().unwrap();
    // Drain the server's flight so the next inbound record is processed
    // afresh.
    let _ = server.write_tls();

    // Now inject a stray CCS - before the client's CKE arrives.
    let mut rec: Vec<u8> = Vec::new();
    crate::tls::codec::write_record(
        &mut rec,
        ContentType::ChangeCipherSpec,
        ProtocolVersion::TLSv1_2,
        &[0x01],
    )
    .unwrap();
    server.read_tls(&rec);
    assert!(matches!(
        server.process_new_packets(),
        Err(Error::UnexpectedMessage)
    ));
}

/// RFC 8449 §4 on TLS 1.2: the limit is the plaintext fragment length.
/// With `record_size_limit = 256` negotiated, a 256-byte server record
/// passes and a 300-byte one is refused with `record_overflow`; the
/// server's own writes are fragmented to the client's limit.
#[test]
fn tls12_record_size_limit_enforced_on_receive_and_honoured_on_send() {
    use crate::tls::codec::read_record;
    let (mut client, mut server) = rsl_loopback_12(Some(256), Some(256), b"rsl12-rx");
    assert!(client.record_size_limit_negotiated());
    assert!(server.record_size_limit_negotiated());

    let ok = alloc::vec![0x44u8; 256];
    server
        .emit_unfragmented_application_data_for_test(&ok)
        .unwrap();
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), ok);

    // A regular write of 700 bytes is split into ⌈700/256⌉ = 3 records.
    let payload = alloc::vec![0x55u8; 700];
    server.send_application_data(&payload).unwrap();
    let s = server.write_tls();
    let (mut off, mut records) = (0, 0);
    while let Some(rec) = read_record(&s[off..]).unwrap() {
        records += 1;
        off += rec.len;
    }
    assert_eq!(records, 3);
    client.read_tls(&s);
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), payload);

    let too_big = alloc::vec![0x66u8; 300];
    server
        .emit_unfragmented_application_data_for_test(&too_big)
        .unwrap();
    client.read_tls(&server.write_tls());
    let err = client.process_new_packets().unwrap_err();
    assert!(matches!(err, crate::tls::Error::RecordOverflow), "{err:?}");

    // And the server enforces the limit it echoed on the client's records.
    let (mut client, mut server) = rsl_loopback_12(Some(256), Some(256), b"rsl12-rx-s");
    client
        .emit_unfragmented_application_data_for_test(&too_big)
        .unwrap();
    server.read_tls(&client.write_tls());
    let err = server.process_new_packets().unwrap_err();
    assert!(matches!(err, crate::tls::Error::RecordOverflow), "{err:?}");
}

/// TLS 1.2: a server without a configured limit never echoes the
/// extension, so the client's advertisement imposes no receive-side
/// limit.
#[test]
fn tls12_record_size_limit_not_enforced_unless_negotiated() {
    let (mut client, mut server) = rsl_loopback_12(Some(256), None, b"rsl12-unneg");
    assert!(!client.record_size_limit_negotiated());
    assert!(!server.record_size_limit_negotiated());
    let big = alloc::vec![0x77u8; 4000];
    server
        .emit_unfragmented_application_data_for_test(&big)
        .unwrap();
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), big);
}

/// MEDIUM 2(b) - the transcript must stop growing once the handshake is
/// done. Post-handshake `KeyUpdate` / `NewSessionTicket` bytes are not an
/// input to any transcript hash, so buffering them let a peer grow our
/// heap five bytes at a time for the life of the connection, with no
/// ceiling and nothing ever reclaimed.
#[test]
fn post_handshake_messages_do_not_grow_the_transcript() {
    let (server_config, cert_der) = rsa_server();
    let (mut client, mut server) =
        connected_pair_with_identity(server_config, cert_der, b"ku-transcript");

    assert_eq!(
        server.transcript_len_for_test(),
        0,
        "the transcript buffer is released at the Connected transition"
    );
    assert_eq!(client.transcript_len_for_test(), 0);

    for _ in 0..8 {
        client.request_key_update().unwrap();
        let c = client.write_tls();
        server.read_tls(&c);
        server.process_new_packets().unwrap();
        let s = server.write_tls();
        client.read_tls(&s);
        client.process_new_packets().unwrap();
    }
    assert_eq!(server.transcript_len_for_test(), 0);
    assert_eq!(client.transcript_len_for_test(), 0);
}

/// TLS-CORE-2 - RFC 8446 §5.1: handshake messages MUST NOT span a key
/// change. The reassembly buffer was never checked when a read key was
/// installed, so plaintext bytes coalesced behind the ServerHello in
/// the same record were consumed as if they had been protected under
/// the freshly installed handshake key. Here a plaintext
/// EncryptedExtensions rides behind the SH and used to advance the
/// client to `WaitCertificate` without a single protected byte.
#[test]
fn client_rejects_plaintext_bytes_coalesced_behind_server_hello() {
    // Control: the same ServerHello alone is fine.
    let mut ok = x25519_client(b"sh-coalesce-ok");
    let _ = ok.write_tls();
    ok.read_tls(&synthetic_sh_record_with_trailing(&[]));
    ok.process_new_packets().unwrap();
    assert!(ok.is_handshaking());

    // [ServerHello ‖ EncryptedExtensions] in ONE plaintext record.
    let ee = [8u8, 0, 0, 2, 0, 0];
    let mut client = x25519_client(b"sh-coalesce-bad");
    let _ = client.write_tls();
    client.read_tls(&synthetic_sh_record_with_trailing(&ee));
    assert!(
        matches!(client.process_new_packets(), Err(Error::UnexpectedMessage)),
        "plaintext bytes after the key change must be refused"
    );
    assert!(!client.is_handshaking());
}

/// TLS-CORE-2 - server analogue: bytes coalesced behind the ClientHello
/// in the same plaintext record were carried across the install of the
/// client-handshake read key. A partial message is used so the old
/// behaviour (silently buffer it and wait for "more") is distinguishable
/// from the fix (`unexpected_message`).
#[test]
fn server_rejects_plaintext_bytes_coalesced_behind_client_hello() {
    use crate::tls::codec::{read_record, write_record};
    use crate::tls::{ContentType, ProtocolVersion};

    let (server_config, _cert_der) = rsa_server();
    let mut client = x25519_client(b"ch-coalesce-c");
    let ch_rec = client.write_tls();
    let rec = read_record(&ch_rec).unwrap().unwrap();
    assert_eq!(rec.len, ch_rec.len());
    let mut payload = rec.fragment.to_vec();
    payload.extend_from_slice(&[0x0b, 0x00]); // start of a Certificate
    let mut coalesced = Vec::new();
    write_record(
        &mut coalesced,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &payload,
    )
    .unwrap();

    let srng = HmacDrbg::<Sha256>::fixed(b"ch-coalesce-s", b"nonce", &[]);
    let mut server = ServerConnection::new(server_config, srng);
    server.read_tls(&coalesced);
    assert!(
        matches!(server.process_new_packets(), Err(Error::UnexpectedMessage)),
        "plaintext bytes after the key change must be refused"
    );
    assert!(!server.is_handshaking());
}

/// TLS-CORE-2 - bytes trailing the server's `Finished` inside the same
/// handshake-key record were carried across the switch to the
/// application read key and processed as post-handshake messages. A
/// NewSessionTicket riding behind Finished must be refused; the same
/// flight with Finished alone in its record still completes (control).
#[test]
fn client_rejects_handshake_bytes_trailing_finished_across_key_change() {
    use crate::tls::ContentType;
    use crate::tls::codec::NewSessionTicket;
    use crate::tls::crypto::{AeadAlg, HashAlg, RecordCrypter, Secret};

    let run = |tag: &[u8], trailing: &[u8]| -> (ClientConnection, Result<(), Error>) {
        let (server_config, cert_der) = rsa_server();
        let mut roots = RootCertStore::new();
        roots.add_der(cert_der).unwrap();
        let mut crng = HmacDrbg::<Sha256>::fixed(tag, b"c", &[]);
        let srng = HmacDrbg::<Sha256>::fixed(tag, b"s", &[]);
        let mut client = ClientConnection::new_with_offer(
            client_config(roots),
            loopback(),
            &mut crng,
            &[CipherSuite::AES_128_GCM_SHA256],
            &[NamedGroup::X25519],
        );
        let mut server = ServerConnection::new(server_config, srng);
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        let flight = server.write_tls();
        let shts = server.server_hs_secret_bytes();
        let (prefix, messages) = split_server_flight(&flight, &shts);

        // Regroup: EE, Cert, CV each in their own record; Finished
        // shares a record with `trailing`.
        let mut writer =
            RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &Secret::new(&shts));
        let mut wire = prefix;
        for m in &messages[..3] {
            wire.extend_from_slice(&writer.encrypt(ContentType::Handshake, m).unwrap());
        }
        let mut last = messages[3].clone();
        last.extend_from_slice(trailing);
        wire.extend_from_slice(&writer.encrypt(ContentType::Handshake, &last).unwrap());

        client.read_tls(&wire);
        let r = client.process_new_packets();
        (client, r)
    };

    // Control: the regrouped flight is a valid handshake.
    let (client, r) = run(b"fin-trail-ok", &[]);
    r.unwrap();
    assert!(!client.is_handshaking());

    let nst = NewSessionTicket {
        ticket_lifetime: 7200,
        ticket_age_add: 0,
        ticket_nonce: alloc::vec![0u8; 4],
        ticket: alloc::vec![0x41u8; 32],
        extensions: Vec::new(),
    }
    .encode();
    let (client, r) = run(b"fin-trail-bad", &nst);
    assert!(
        matches!(r, Err(Error::UnexpectedMessage)),
        "a NewSessionTicket riding behind Finished spans the key change"
    );
    assert!(!client.is_handshaking());
}

/// TLS-CORE-2 - TLS 1.2 twin (RFC 5246 §6.2.1: handshake messages
/// MUST NOT span a change of cipher spec). A partial plaintext message
/// sitting in the reassembly buffer when the server's CCS arrives used
/// to be completed with bytes decrypted under the new key.
#[test]
fn tls12_client_rejects_handshake_fragment_spanning_ccs() {
    use crate::tls::codec::write_record;
    use crate::tls::conn::{ClientConnection12, ServerConfig12, ServerConnection12};
    use crate::tls::{ContentType, ProtocolVersion};

    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::rsa_server_cert(&key, &name, &validity, "loopback.example");
    let der = cert.to_der().to_vec();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    let server_config = ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed);
    let mut roots = RootCertStore::new();
    roots.add_der(der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::fixed(b"ccs-span-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"ccs-span-s", b"nonce", &[]);
    let mut client =
        ClientConnection12::new(client_config12(roots), loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    let _client_flight = client.write_tls();

    // A partial NewSessionTicket header, then the server's CCS.
    let mut wire = Vec::new();
    write_record(
        &mut wire,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &[0x04, 0x00],
    )
    .unwrap();
    write_record(
        &mut wire,
        ContentType::ChangeCipherSpec,
        ProtocolVersion::TLSv1_2,
        &[0x01],
    )
    .unwrap();
    client.read_tls(&wire);
    assert!(matches!(
        client.process_new_packets(),
        Err(Error::UnexpectedMessage)
    ));
}

/// TLS-CORE-7(f) - the TLS 1.2 client buffered decrypted application
/// data into its receive buffer *before* checking the handshake had
/// completed, so bytes the unauthenticated server sent between its CCS
/// and its Finished were readable via `take_received_plaintext()` on
/// the error path. Mirrors `app_data_allowed` on the 1.3 core.
// Captures the master secret through a `Mutex`-backed `KeyLog`.
#[test]
fn tls12_client_drops_application_data_received_before_finished() {
    use crate::tls::codec::{read_record, write_record};
    use crate::tls::conn::{ClientConnection12, ServerConfig12, ServerConnection12};
    use crate::tls::crypto::aead12::RecordCrypter12;
    use crate::tls::keylog::KeyLog;
    use crate::tls::{ContentType, ProtocolVersion};
    use std::sync::Mutex;

    // Capture the master secret so the test can play the server's
    // record layer itself.
    struct Capture(Mutex<Option<[u8; 48]>>);
    impl KeyLog for Capture {
        fn log(&self, label: &str, _client_random: &[u8; 32], secret: &[u8]) {
            if label == "CLIENT_RANDOM" {
                let mut m = [0u8; 48];
                m.copy_from_slice(secret);
                *self.0.lock().unwrap() = Some(m);
            }
        }
    }
    let capture = alloc::sync::Arc::new(Capture(Mutex::new(None)));

    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::rsa_server_cert(&key, &name, &validity, "loopback.example");
    let der = cert.to_der().to_vec();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    let mut server_config = ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed);
    server_config.options().key_log = Some(std::sync::Arc::<Capture>::clone(&capture));
    let mut roots = RootCertStore::new();
    roots.add_der(der).unwrap();

    let mut crng = HmacDrbg::<Sha256>::fixed(b"appdata12-c", b"nonce", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(b"appdata12-s", b"nonce", &[]);
    let mut client =
        ClientConnection12::new(client_config12(roots), loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);

    let ch = client.write_tls();
    server.read_tls(&ch);
    server.process_new_packets().unwrap();
    let flight = server.write_tls();
    client.read_tls(&flight);
    client.process_new_packets().unwrap();
    assert!(
        client.is_handshaking(),
        "client waits for the server Finished"
    );
    // Let the server derive (and log) the master secret from the
    // client's ClientKeyExchange; its own flight is discarded - the
    // test plays the server's record layer from here on.
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    let _server_flight = server.write_tls();

    // Randoms + negotiated suite from the wire; master from the key log.
    let ch_body = &read_record(&ch).unwrap().unwrap().fragment[4..];
    let sh_body = &read_record(&flight).unwrap().unwrap().fragment[4..];
    let mut cr = [0u8; 32];
    cr.copy_from_slice(&ch_body[2..34]);
    let mut sr = [0u8; 32];
    sr.copy_from_slice(&sh_body[2..34]);
    let sid_len = sh_body[34] as usize;
    let suite = CipherSuite(u16::from_be_bytes([
        sh_body[35 + sid_len],
        sh_body[36 + sid_len],
    ]));
    let suite = crate::tls::crypto::lookup_any_suite(suite).expect("negotiated suite");
    let master = capture.0.lock().unwrap().expect("master secret logged");

    // Server write crypter, then an application record at seq 0 - the
    // position the server's Finished would normally occupy.
    let (_client_writer, mut server_writer) =
        RecordCrypter12::derive_pair(suite.hash, suite.aead, &master, &sr, &cr);
    // `encrypt` yields the fragment; the record header is framed here,
    // as the engine would.
    let app = server_writer
        .encrypt(ContentType::ApplicationData, b"unauthenticated bytes")
        .unwrap();

    let mut wire = Vec::new();
    write_record(
        &mut wire,
        ContentType::ChangeCipherSpec,
        ProtocolVersion::TLSv1_2,
        &[0x01],
    )
    .unwrap();
    write_record(
        &mut wire,
        ContentType::ApplicationData,
        ProtocolVersion::TLSv1_2,
        &app,
    )
    .unwrap();
    client.read_tls(&wire);
    let r = client.process_new_packets();
    assert!(matches!(r, Err(Error::UnexpectedMessage)), "got {r:?}");
    assert!(
        client.take_received_plaintext().is_empty(),
        "application data sent before Finished must never surface"
    );
}

/// Drives a TLS 1.3 loopback where the client advertises
/// `record_size_limit = client_limit` and the server
/// `record_size_limit = server_limit`.
fn rsl_loopback(
    client_limit: Option<u16>,
    server_limit: Option<u16>,
    tag: &[u8],
) -> (ClientConnection, ServerConnection<HmacDrbg<Sha256>>) {
    let (mut server_config, cert_der) = rsa_server();
    if let Some(l) = server_limit {
        server_config = server_config.configure(|opts| {
            opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(l).unwrap());
        });
    }
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut client_config = client_config(roots);
    if let Some(l) = client_limit {
        client_config = client_config.configure(|opts| {
            opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(l).unwrap());
        });
    }
    let mut crng = HmacDrbg::<Sha256>::fixed(tag, b"client", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(tag, b"server", &[]);
    let mut client = ClientConnection::new(client_config, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    (client, server)
}

/// An RSA self-signed server config whose certificate is padded past
/// 2^14 bytes with a large non-critical private extension (RFC 5280
/// §4.2: unrecognised non-critical extensions are ignored), so the
/// server's `Certificate` cannot fit one record. Plus the DER.
fn oversized_rsa_server12() -> (ServerConfig12, Vec<u8>) {
    use crate::x509::{Extension, GeneralName, extension};
    let key = rsa_test_key_a();
    let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    let name = DistinguishedName::common_name("loopback.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    // 20 000 bytes of padding as a DER OCTET STRING under a private
    // enterprise arc.
    let padding = alloc::vec![0x5au8; 20_000];
    let mut value = alloc::vec![0x04, 0x82];
    value.extend_from_slice(&u16::try_from(padding.len()).unwrap().to_be_bytes());
    value.extend_from_slice(&padding);
    let exts = [
        extension::basic_constraints(false, None),
        extension::subject_alt_name(&[GeneralName::Dns("loopback.example".into())]),
        Extension {
            oid: alloc::vec![1, 3, 6, 1, 4, 1, 99999, 1],
            critical: false,
            value,
        },
    ];
    let cert = Certificate::self_signed_with_extensions(
        &CertSigner::Rsa(&boxed),
        &name,
        &validity,
        1,
        &exts,
    )
    .unwrap();
    let der = cert.to_der().to_vec();
    assert!(
        der.len() > crate::tls::codec::MAX_PLAINTEXT_FRAGMENT,
        "the certificate must exceed one record"
    );
    (
        ServerConfig12::with_rsa(alloc::vec![der.clone()], boxed),
        der,
    )
}

/// A record header claiming a `len`-byte fragment, with no body.
fn bare_record_header(len: usize) -> Vec<u8> {
    let mut h = alloc::vec![ContentType::ApplicationData.as_u8(), 0x03, 0x03];
    h.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    h
}

/// Drives a TLS 1.2 loopback with `record_size_limit` advertised by the
/// client (`client_limit`) and configured on the server (`server_limit`).
fn rsl_loopback_12(
    client_limit: Option<u16>,
    server_limit: Option<u16>,
    tag: &[u8],
) -> (ClientConnection12, ServerConnection12<HmacDrbg<Sha256>>) {
    let (mut server_config, cert_der) = rsa_server12();
    if let Some(l) = server_limit {
        server_config = server_config.configure(|opts| {
            opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(l).unwrap());
        });
    }
    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();
    let mut cfg = client_config12(roots);
    if let Some(l) = client_limit {
        cfg = cfg.configure(|opts| {
            opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(l).unwrap());
        });
    }
    let mut crng = HmacDrbg::<Sha256>::fixed(tag, b"client", &[]);
    let srng = HmacDrbg::<Sha256>::fixed(tag, b"server", &[]);
    let mut client = ClientConnection12::new(cfg, loopback(), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);
    drive_pair(&mut client, &mut server);
    assert!(!client.is_handshaking() && !server.is_handshaking());
    (client, server)
}

/// A plaintext TLS 1.3 ServerHello record for `client`'s X25519 offer,
/// with `trailing` appended INSIDE the same record.
fn synthetic_sh_record_with_trailing(trailing: &[u8]) -> Vec<u8> {
    use crate::tls::codec::{ExtensionType, ServerHello, write_record};
    use crate::tls::{ContentType, ProtocolVersion};
    // key_share: group x25519 ‖ vec_u16(32-byte u-coordinate). The
    // curve base point is a perfectly good peer share.
    let mut ks = Vec::new();
    ks.extend_from_slice(&NamedGroup::X25519.0.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.push(9);
    ks.extend_from_slice(&[0u8; 31]);
    let sh = ServerHello {
        random: [0xAB; 32],
        session_id: Vec::new(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            (ExtensionType::KEY_SHARE, ks),
        ],
    };
    let mut payload = sh.encode();
    payload.extend_from_slice(trailing);
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &payload,
    )
    .unwrap();
    rec
}

/// Re-encrypts a captured TLS 1.3 server flight under `shts` so the
/// protected handshake messages can be regrouped into records. Returns
/// `(plaintext SH record ‖ CCS record, [EE, Certificate,
/// CertificateVerify, Finished] plaintexts)`.
fn split_server_flight(flight: &[u8], shts: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    use crate::tls::ContentType;
    use crate::tls::codec::read_record;
    use crate::tls::crypto::{AeadAlg, HashAlg, RecordCrypter, Secret};

    let mut reader = RecordCrypter::new(HashAlg::Sha256, AeadAlg::Aes128Gcm, &Secret::new(shts));
    let mut prefix = Vec::new();
    let mut messages = Vec::new();
    let mut off = 0usize;
    while let Some(rec) = read_record(&flight[off..]).unwrap() {
        match rec.content_type {
            ContentType::Handshake | ContentType::ChangeCipherSpec => {
                prefix.extend_from_slice(&flight[off..off + rec.len]);
            }
            ContentType::ApplicationData => {
                let mut header = [0u8; 5];
                header.copy_from_slice(&flight[off..off + 5]);
                let (ct, plain) = reader.decrypt(&header, rec.fragment).unwrap();
                assert_eq!(ct, ContentType::Handshake);
                messages.push(plain);
            }
            _ => panic!("unexpected record in the server flight"),
        }
        off += rec.len;
    }
    assert_eq!(off, flight.len());
    assert_eq!(
        messages.len(),
        4,
        "EE, Certificate, CertificateVerify, Finished"
    );
    (prefix, messages)
}
