use super::*;
use crate::tls::RecordSizeLimit;
use crate::tls::limits::MAX_FRAGMENT;

/// A caller that sends without ever popping is refused once the sealed
/// output reaches the cap, without queueing anything or poisoning the
/// connection; after a pop it sends again, and the peer reads every
/// accepted byte.
#[test]
fn send_without_pop_is_bounded() {
    let mut server = Connection::server(&tls13_server_cfg());
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    drive_pair(&mut client, &mut server);
    let chunk = alloc::vec![0x61u8; 64 * 1024];
    let mut accepted = 0usize;
    loop {
        match client.send(&chunk) {
            Ok(()) => accepted += chunk.len(),
            Err(Error::OutputBufferFull) => break,
            Err(e) => panic!("{e:?}"),
        }
        assert!(accepted <= 2 * crate::tls::limits::MAX_PENDING_OUTPUT);
    }
    let queued = client.pending_output();
    assert!(queued <= crate::tls::limits::MAX_PENDING_OUTPUT);
    assert_eq!(client.send(&chunk), Err(Error::OutputBufferFull));
    assert_eq!(client.pending_output(), queued);
    let wire = client.pop();
    assert_eq!(client.pending_output(), 0);
    client.send(&chunk).unwrap();
    accepted += chunk.len();
    let mut wire = wire;
    wire.extend_from_slice(&client.pop());
    let mut read = 0;
    for piece in wire.chunks(64 * 1024) {
        server.feed(piece).unwrap();
        read += server.recv().len();
    }
    assert_eq!(read, accepted);

    let large = alloc::vec![0; crate::tls::limits::MAX_PENDING_OUTPUT];
    client.send(b"x").unwrap();
    let before = client.pending_output();
    assert_eq!(client.send(&large), Err(Error::OutputBufferFull));
    assert_eq!(client.pop().len(), before);
    client.send(&large).unwrap();
    assert!(client.pop().len() > large.len());
}

#[test]
fn sealed_output_counts_every_fragment_and_empty_record() {
    use crate::tls::limits::MAX_PENDING_OUTPUT;
    use SupportedCipherSuite::*;

    for (suite, overhead) in [
        (Aes128GcmSha256, 22),
        (EcdheEcdsaAes128GcmSha256, 29),
        (EcdheEcdsaChaCha20Poly1305Sha256, 21),
    ] {
        let config = ClientConfig::builder(
            ClientPolicy::public().cipher_suites(&[suite]),
            Trust::dangerously_accept_invalid_certificates(),
        )
        .server_name("tls.example")
        .build()
        .unwrap();
        let mut client = Connection::client(&config).unwrap();
        let mut server = Connection::server(&auto_server_cfg());
        drive_pair(&mut client, &mut server);
        // 256 full records less the space for their framing and the first
        // one-byte record. The final fragment is still nonempty.
        let len = MAX_PENDING_OUTPUT - 257 * overhead - 1;
        let data = alloc::vec![42; len + 1];
        client.send(b"x").unwrap();
        assert_eq!(
            client.send(&data),
            Err(Error::OutputBufferFull),
            "{suite:?}"
        );
        assert_eq!(client.pending_output(), overhead + 1);
        client.send(&data[..len]).unwrap();
        assert_eq!(client.pending_output(), MAX_PENDING_OUTPUT);
        assert_eq!(client.send(&[]), Err(Error::OutputBufferFull));
        server.feed(&client.pop()).unwrap();
        client.send(b"y").unwrap();
        server.feed(&client.pop()).unwrap();
        let received = server.recv();
        assert_eq!(received.len(), len + 2);
        assert_eq!((received[0], received[len + 1]), (b'x', b'y'));
        assert!(received[1..=len].iter().all(|&byte| byte == 42));
    }
}

#[test]
fn sealed_output_answers_an_update_before_a_peer_half_close() {
    for coalesced in [true, false] {
        let mut client = Connection::client(&tls13_client_cfg()).unwrap();
        let mut server = Connection::server(&tls13_server_cfg());
        drive_pair(&mut client, &mut server);
        client.request_key_update().unwrap();
        if !coalesced {
            server.feed(&client.pop()).unwrap();
        }
        client.close().unwrap();
        server.feed(&client.pop()).unwrap();
        assert!(server.received_close_notify());
        assert_eq!(server.sent_key_updates(), 1);
        server.send(b"reply").unwrap();
        server.close().unwrap();
        client.feed(&server.pop()).unwrap();
        assert_eq!(client.peer_key_updates(), 1);
        assert_eq!(client.recv(), b"reply");
        assert!(client.received_close_notify());
    }
}

#[test]
fn tls12_initial_record_uses_compatibility_version_only_for_client_hello() {
    for minor in [0, 1, 3, 255] {
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&tls12_server_cfg());
        let mut ch = client.pop();
        ch[2] = minor;
        server.feed(&ch).unwrap();
        drive_pair(&mut client, &mut server);
        client.send(b"x").unwrap();
        let mut record = client.pop();
        record[2] = 1;
        assert_eq!(
            server.feed(&record),
            Err(crate::tls::RecordRule::Version.into())
        );
    }
}

#[test]
fn large_feed_is_terminal_on_error_and_preserves_authenticated_prefix() {
    for (c, s) in [
        (tls12_client_cfg(), tls12_server_cfg()),
        (tls13_client_cfg(), tls13_server_cfg()),
    ] {
        let mut client = Connection::client(&c).unwrap();
        let mut server = Connection::server(&s);
        drive_pair(&mut client, &mut server);
        let payload = alloc::vec![0x41;65537];
        client.send(&payload).unwrap();
        let mut wire = client.pop();
        wire.extend_from_slice(&[23, 3, 3, 0xff, 0xff]);
        assert_eq!(
            server.feed(&wire),
            Err(crate::tls::RecordRule::FragmentLength.into())
        );
        assert_eq!(server.feed(&wire), Err(Error::InappropriateState));
        assert_eq!(server.recv(), payload);
        assert!(server.recv().is_empty());
        assert!(!server.pop().is_empty());
    }
}

/// The deferred server used to re-parse its whole peek
/// buffer from offset 0 on every `feed`, so a ClientHello chopped into
/// one-byte-payload records and delivered a byte at a time cost
/// O(records²) header parses before it resolved. The peeker keeps a
/// cursor now; this drives that worst case end to end (a real 1.3
/// ClientHello is ~1.5 KB → ~1,500 records → ~9,000 one-byte feeds) and
/// checks the handshake still completes.
#[test]
fn auto_server_resolves_a_client_hello_in_one_byte_records_fed_bytewise() {
    let mut client = Connection::client(&tls13_client_cfg()).unwrap();
    let mut server = Connection::server(&auto_server_cfg());
    let ch = client.pop();
    let wire = refragment_handshake_record(&ch, 1);
    assert!(wire.len() > 6 * 1000, "a fragmented CH of >1,000 records");

    for b in &wire {
        server.feed(core::slice::from_ref(b)).unwrap();
    }
    assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    // peek::tests::incremental_peeker_parses_each_record_once counts the
    // work directly. This integration test checks resolution under fragmentation.
    drive_pair(&mut client, &mut server);
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
}

/// Two ends that are connected, each with the limit for what it gets, if it has one.
fn limited(version: ProtocolVersion, client: Option<u16>, server: Option<u16>) -> (Peer, Peer) {
    let limit = |bytes| RecordSizeLimit::new(bytes).unwrap();
    connected_with(
        version,
        |c| match client {
            Some(bytes) => c.record_size_limit(limit(bytes)),
            None => c,
        },
        |s| match server {
            Some(bytes) => s.record_size_limit(limit(bytes)),
            None => s,
        },
    )
}

/// The lengths of the fragments in `wire`.
fn fragment_lengths(wire: &[u8]) -> Vec<usize> {
    let all = super::peer::records(wire).into_iter();
    all.map(|record| record.len() - 5).collect()
}

/// An RSA server whose certificate is padded past
/// 2^14 bytes with a large non-critical private extension (RFC 5280
/// §4.2: unrecognised non-critical extensions are ignored), so the
/// server's `Certificate` cannot fit one record. Plus the DER.
fn oversized_rsa_server(version: ProtocolVersion) -> Served {
    use crate::x509::{Extension, GeneralName, extension};
    let key = straumr_test_crypto::rsa_test_key_a();
    let name = DistinguishedName::common_name(LOOPBACK);
    // 20 000 bytes of padding as a DER OCTET STRING under a private
    // enterprise arc.
    let padding = alloc::vec![0x5au8; 20_000];
    let mut value = alloc::vec![0x04, 0x82];
    value.extend_from_slice(&u16::try_from(padding.len()).unwrap().to_be_bytes());
    value.extend_from_slice(&padding);
    let exts = [
        extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
        extension::subject_alt_name(&[GeneralName::Dns(LOOPBACK.into())]).unwrap(),
        Extension {
            oid: straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99999, 1).into(),
            critical: false,
            value,
        },
    ];
    let cert = Certificate::fixture_self(&CertSigner::Rsa(&key), &name, &validity(), 1, &exts);
    let der = cert.unwrap().to_der().to_vec();
    assert!(
        der.len() > crate::tls::codec::MAX_PLAINTEXT_FRAGMENT,
        "the certificate must exceed one record"
    );
    let key = SigningKey::Rsa(key);
    (serving(version, alloc::vec![der.clone()], key), der)
}

/// RFC 8449 §4: the peer's `record_size_limit` bounds every protected
/// record we send, handshake records included - not only application
/// data. With the client at the minimum limit of 64, each protected
/// record of the server's flight (EncryptedExtensions through Finished)
/// carries at most 63 bytes of content.
#[test]
fn record_size_limit_bounds_handshake_records() {
    let limit = RecordSizeLimit::new(64).unwrap();
    let (mut client, mut server) = ends_with(V13, |c| c.record_size_limit(limit), |s| s);
    let mut protected_records = 0;
    let out = pair::run_watched(&mut client, &mut server, |from, flight| {
        if from == End::Client {
            return;
        }
        // Only protected records are subject to the limit: the
        // ServerHello and the middlebox CCS go out in the clear.
        for record in super::peer::records(flight) {
            if record[0] == ContentType::ApplicationData.as_u8() {
                let len = record.len() - 5;
                assert!(len <= 64 + 16, "a handshake record carries {len} bytes");
                protected_records += 1;
            }
        }
    });
    out.completed();
    // An RSA certificate alone is several hundred bytes, so the flight
    // had to split many times over.
    assert!(
        protected_records > 10,
        "expected a fragmented server flight, saw {protected_records} records"
    );
    // The reassembled handshake authenticated: data flows both ways.
    exchange(&mut client, &mut server);
}

/// The client advertises `record_size_limit = 64`; the server's writes
/// of a 500-byte payload fragment into multiple records (each ciphertext
/// payload at most `64 + 16` bytes - content + tag).
#[test]
fn record_size_limit_fragments_writes() {
    let (mut client, mut server) = limited(V13, Some(64), None);
    // Each server record's plaintext fragment is capped at 63 (64 minus one byte for the
    // inner content type), so we should see ⌈500/63⌉ = 8 records.
    let payload: Vec<u8> = (0..500u16).map(|i| i.to_le_bytes()[0]).collect();
    server.send(&payload).unwrap();
    let wire = server.pop();
    let lengths = fragment_lengths(&wire);
    assert_eq!(lengths.len(), 8);
    assert!(lengths.iter().all(|len| *len <= 64 + 16), "{lengths:?}");
    client.feed(&wire).unwrap();
    assert_eq!(client.recv(), payload);
}

/// RFC 8449 §4: a client may advertise a `record_size_limit` above the
/// TLS 1.3 maximum (a future extension could enable it) and "a server
/// MUST NOT enforce this restriction". The server used to abort with
/// `illegal_parameter`; it must clamp to 2^14 + 1 and carry on.
#[test]
fn server_clamps_record_size_limit_above_protocol_max() {
    use crate::tls::codec::MAX_PLAINTEXT_FRAGMENT;
    let limit = RecordSizeLimit::new(16385).unwrap();
    let (config, der) = oversized_rsa_server(V13);
    let client = client_of(V13, roots_of(&der)).record_size_limit(limit);
    let (mut client, mut server) = (Peer::client(client), Peer::server(config));
    let hello = rewrite_hello(&client.pop(), |hello| {
        let advertised = extension(hello, ExtensionType::RECORD_SIZE_LIMIT);
        assert_eq!(advertised[..], [0x40, 1]);
        *advertised = alloc::vec![0xff, 0xff];
    });
    server.feed(&hello).unwrap();
    // The Certificate goes out in two records, the first of which is as long as one may be.
    let flight = server.sent();
    let lengths: Vec<_> = flight.iter().map(|sent| sent.content.len()).collect();
    assert_eq!(lengths.iter().max(), Some(&MAX_PLAINTEXT_FRAGMENT));
    let (longest, next) = lengths
        .windows(2)
        .map(|pair| (pair[0], pair[1]))
        .max()
        .unwrap();
    assert!(longest + next > der.len(), "{lengths:?}");
}

#[test]
fn both_roles_enforce_record_limits_under_handshake_keys() {
    // EE echoing record_size_limit = 64, followed by an incomplete
    // Certificate. Check both a coalesced EE and a later record.
    let ee = [8, 0, 0, 8, 0, 6, 0, 28, 0, 2, 0, 64];
    let refused = Err(RecordRule::NegotiatedLength.into());
    let heard = || {
        let limit = RecordSizeLimit::new(64).unwrap();
        let (config, _) = rsa_server(V13);
        let client = client_of(V13, RootCertStore::new()).record_size_limit(limit);
        let mut pair = answered(client, config.record_size_limit(limit));
        pair.hear_through(hs_type::SERVER_HELLO).unwrap();
        pair
    };
    let mut partial_cert = [0; 64];
    partial_cert[..4].copy_from_slice(&[11, 0, 1, 0]);
    let mut pair = heard();
    pair.client.enter_handshake();
    pair.client.forge(ContentType::Handshake, &partial_cert);
    assert_eq!(pair.server.feed(&pair.client.pop()), refused);
    assert!(!pair.server.is_handshake_complete());

    for coalesced in [false, true] {
        let mut pair = heard();
        let mut fragment = Vec::new();
        if coalesced {
            fragment.extend_from_slice(&ee);
        } else {
            pair.say(&ee).unwrap();
            assert!(pair.client.record_size_limit_negotiated());
        }
        fragment.extend_from_slice(&[11, 0, 1, 0]);
        fragment.resize(64, 0);
        assert_eq!(pair.say(&fragment), refused);
        assert!(!pair.client.is_handshake_complete());
    }
}

/// RFC 8449 §4: the client advertised `record_size_limit = 256`, so a
/// server record whose TLSInnerPlaintext (content + type byte) exceeds
/// 256 bytes MUST be rejected with `record_overflow`. 255 bytes of
/// content (+1 type byte = 256) is exactly at the limit and passes;
/// 300 bytes is refused.
#[test]
fn client_enforces_own_record_size_limit_on_receive() {
    let (mut client, mut server) = limited(V13, Some(256), Some(256));

    let ok: Vec<u8> = (0..255u8).collect();
    server.forge(ContentType::ApplicationData, &ok);
    client.feed(&server.pop()).unwrap();
    assert_eq!(client.recv(), ok);

    server.forge(ContentType::ApplicationData, &[0x5a; 300]);
    let err = client.feed(&server.pop()).unwrap_err();
    assert_eq!(err, RecordRule::NegotiatedLength.into());
    assert!(client.recv().is_empty());
    // The abort goes on the wire as a (protected) alert record.
    assert!(!client.pop().is_empty());
}

/// Each end is bound by what it has advertised itself: the client by 63 bytes of content, and
/// the server by 255.
#[test]
fn limits_follow_the_hellos_in_each_direction() {
    let (mut client, mut server) = limited(V13, Some(64), Some(256));
    client.forge(ContentType::ApplicationData, &[1; 255]);
    server.feed(&client.pop()).unwrap();
    assert_eq!(server.recv(), [1; 255]);
    server.forge(ContentType::ApplicationData, &[2; 64]);
    assert_eq!(
        client.feed(&server.pop()),
        Err(RecordRule::NegotiatedLength.into())
    );
}

/// The mirror image: the server echoed `record_size_limit = 256`, so an
/// over-limit client record is a `record_overflow` at the server.
#[test]
fn server_enforces_own_record_size_limit_on_receive() {
    let (mut client, mut server) = limited(V13, Some(256), Some(256));

    client.forge(ContentType::ApplicationData, &[0x11; 255]);
    server.feed(&client.pop()).unwrap();
    assert_eq!(server.recv(), [0x11; 255]);

    client.forge(ContentType::ApplicationData, &[0x22; 256]);
    let err = server.feed(&client.pop()).unwrap_err();
    assert_eq!(err, RecordRule::NegotiatedLength.into());
}

/// Without the extension negotiated (the server never sent its own
/// value) nothing below the protocol maximum is refused - the client's
/// advertisement alone imposes no limit on what it accepts.
#[test]
fn record_size_limit_not_enforced_unless_negotiated() {
    let (mut client, mut server) = limited(V13, Some(256), None);
    assert!(!server.record_size_limit_negotiated() && !client.record_size_limit_negotiated());
    let big = [0x33; 4000];
    server.forge(ContentType::ApplicationData, &big);
    client.feed(&server.pop()).unwrap();
    assert_eq!(client.recv(), big);
}

/// A `ChangeCipherSpec` record after the handshake completes is rejected
/// with `unexpected_message` per RFC 8446 §5.
#[test]
fn rejects_ccs_after_handshake() {
    let (mut client, _) = connected(V13);
    let bad = record(ContentType::ChangeCipherSpec, &[0x01]);
    let err = client.feed(&bad).unwrap_err();
    assert_eq!(err, RecordRule::ChangeCipherSpecTurn.into());
}

/// A `ChangeCipherSpec` record carrying anything other than `[0x01]` is
/// rejected with `unexpected_message`.
#[test]
fn rejects_ccs_with_bad_body() {
    let bad = record(ContentType::ChangeCipherSpec, &[0x01, 0x02]);
    let (mut waiting, _) = ends(V13);
    waiting.pop();
    let (client, server, _) = greeted(V13);
    for mut end in [waiting, client, server] {
        let err = end.feed(&bad).unwrap_err();
        assert_eq!(err, RecordRule::ChangeCipherSpecContent.into());
    }
}

/// The TLS 1.2 server framed each handshake message as one
/// plaintext record with the length cast to `u16`, so a `Certificate`
/// past 2^14 bytes was either refused by the peer as `record_overflow`
/// or, past 65535 bytes, framed with a truncated length. RFC 5246
/// §6.2.1 requires the sender to fragment; the client reassembles.
#[test]
fn certificate_past_one_record_spans_records_12() {
    run_with(
        V12,
        oversized_rsa_server(V12),
        &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
}

/// Under an AEAD suite the TLS 1.2 engines keep the `2^14 + 256` ceiling
/// (RFC 5288 expansion is 24 bytes, so anything larger is garbage), on
/// both sides.
#[test]
fn tls12_aead_records_keep_the_tight_bound() {
    // A record header claiming a `len`-byte fragment, with no body.
    let bare = |len: usize| {
        let len = u16::try_from(len).unwrap().to_be_bytes();
        [&[ContentType::ApplicationData.as_u8(), 3, 3][..], &len].concat()
    };
    let (mut client, mut server) = connected(V12);
    client.feed(&bare(MAX_FRAGMENT)).unwrap();
    server.feed(&bare(MAX_FRAGMENT)).unwrap();
    let (mut client, mut server) = connected(V12);
    let refused = Err(RecordRule::FragmentLength.into());
    assert_eq!(client.feed(&bare(MAX_FRAGMENT + 1)), refused);
    assert_eq!(server.feed(&bare(MAX_FRAGMENT + 1)), refused);
}

/// A non-03xx record is outside the ClientHello compatibility range.
#[test]
fn tls12_rejects_pre_tls12_record_version() {
    // SSL 2.0, which is always rejected.
    let old = [&[22, 2, 0, 0, 8][..], &[0; 8]].concat();
    let (mut client, mut server) = ends(V12);
    client.pop();
    for end in [&mut client, &mut server] {
        assert_eq!(end.feed(&old), Err(VersionFault::OpeningRecord.into()));
    }
}

/// RFC 5246 §7.1: exactly one ChangeCipherSpec per direction. A second
/// one - even with the legal `[0x01]` body - must be rejected with
/// `unexpected_message`.
#[test]
fn tls12_rejects_duplicate_ccs() {
    // The window is closed once the handshake is complete, so any that arrives now is refused,
    // a second one among them.
    let (mut client, _) = connected(V12);
    let rec = record(ContentType::ChangeCipherSpec, &[0x01]);
    assert_eq!(
        client.feed(&rec),
        Err(RecordRule::ChangeCipherSpecTurn.into())
    );
}

/// RFC 5246 §7.1: a ChangeCipherSpec arriving BEFORE
/// `ClientKeyExchange` (i.e. before the pending read crypter has been
/// built) is out-of-order and must be rejected with `unexpected_message`.
#[test]
fn tls12_rejects_ccs_before_cke() {
    let (mut client, mut server) = ends(V12);
    server.feed(&client.pop()).unwrap();
    server.pop();
    let rec = record(ContentType::ChangeCipherSpec, &[0x01]);
    assert_eq!(
        server.feed(&rec),
        Err(RecordRule::ChangeCipherSpecTurn.into())
    );
}

/// RFC 8449 §4 on TLS 1.2: the limit is the plaintext fragment length.
/// With `record_size_limit = 256` negotiated, a 256-byte server record
/// passes and a 300-byte one is refused with `record_overflow`; the
/// server's own writes are fragmented to the client's limit.
#[test]
fn tls12_record_size_limit_enforced_on_receive_and_honoured_on_send() {
    let (mut client, mut server) = limited(V12, Some(256), Some(256));
    assert!(client.record_size_limit_negotiated());
    assert!(server.record_size_limit_negotiated());

    server.forge(ContentType::ApplicationData, &[0x44; 256]);
    client.feed(&server.pop()).unwrap();
    assert_eq!(client.recv(), [0x44; 256]);

    // A regular write of 700 bytes is split into ⌈700/256⌉ = 3 records.
    server.send(&[0x55; 700]).unwrap();
    let wire = server.pop();
    assert_eq!(record_count(&wire), 3);
    client.feed(&wire).unwrap();
    assert_eq!(client.recv(), [0x55; 700]);

    server.forge(ContentType::ApplicationData, &[0x66; 300]);
    let err = client.feed(&server.pop()).unwrap_err();
    assert_eq!(err, RecordRule::NegotiatedLength.into());

    // And the server enforces the limit it echoed on the client's records.
    let (mut client, mut server) = limited(V12, Some(256), Some(256));
    client.forge(ContentType::ApplicationData, &[0x66; 300]);
    let err = server.feed(&client.pop()).unwrap_err();
    assert_eq!(err, RecordRule::NegotiatedLength.into());
}

/// TLS 1.2: a server without a configured limit never echoes the
/// extension, so the client's advertisement imposes no receive-side
/// limit.
#[test]
fn tls12_record_size_limit_not_enforced_unless_negotiated() {
    let (mut client, mut server) = limited(V12, Some(256), None);
    assert!(!client.record_size_limit_negotiated());
    assert!(!server.record_size_limit_negotiated());
    server.forge(ContentType::ApplicationData, &[0x77; 4000]);
    client.feed(&server.pop()).unwrap();
    assert_eq!(client.recv(), [0x77; 4000]);
}

/// RFC 8446 §5.1: handshake messages MUST NOT span a key
/// change. The reassembly buffer was never checked when a read key was
/// installed, so plaintext bytes coalesced behind the ServerHello in
/// the same record were consumed as if they had been protected under
/// the freshly installed handshake key. Here a plaintext
/// EncryptedExtensions rides behind the SH and used to advance the
/// client to `WaitCertificate` without a single protected byte.
#[test]
fn client_rejects_plaintext_bytes_coalesced_behind_server_hello() {
    let ee = [8u8, 0, 0, 2, 0, 0];
    for behind in [&[][..], &ee] {
        let (config, der) = rsa_server(V13);
        let mut pair = answered(client_of(V13, roots_of(&der)), config);
        let hello = [&pair.flight[0].content[..], behind].concat();
        let heard = pair.client.feed(&said(&hello));
        if behind.is_empty() {
            heard.unwrap();
        } else {
            let rule = RecordRule::BehindMessage(Message::ServerHello);
            assert_eq!(heard, Err(rule.into()));
        }
        assert_eq!(pair.client.ended(), !behind.is_empty());
    }
}

/// Server analogue: bytes coalesced behind the ClientHello
/// in the same plaintext record were carried across the install of the
/// client-handshake read key. A partial message is used so the old
/// behaviour (silently buffer it and wait for "more") is distinguishable
/// from the fix (`unexpected_message`).
#[test]
fn server_rejects_plaintext_bytes_coalesced_behind_client_hello() {
    let (mut client, mut server) = ends(V13);
    let hello = client.pop();
    assert_eq!(record_count(&hello), 1);
    // The start of a Certificate.
    let coalesced = said(&[&hello[5..], &[0x0b, 0x00]].concat());
    assert_eq!(
        server.feed(&coalesced),
        Err(RecordRule::BehindMessage(Message::ClientHello).into()),
        "plaintext bytes after the key change must be refused"
    );
    assert!(server.ended());
}

/// Bytes trailing the server's `Finished` inside the same
/// handshake-key record were carried across the switch to the
/// application read key and processed as post-handshake messages. A
/// NewSessionTicket riding behind Finished must be refused; the same
/// flight with Finished alone in its record still completes (control).
#[test]
fn client_rejects_handshake_bytes_trailing_finished_across_key_change() {
    let ticket = crate::tls::codec::NewSessionTicket {
        ticket_lifetime: 7200,
        ticket_age_add: 0,
        ticket_nonce: alloc::vec![0u8; 4],
        ticket: alloc::vec![0x41u8; 32],
        extensions: Vec::new(),
    }
    .encode();
    for trailing in [&[][..], &ticket] {
        let (config, der) = rsa_server(V13);
        let mut pair = answered(client_of(V13, roots_of(&der)), config);
        let last = pair.flight.last_mut().unwrap();
        assert_eq!(last.content[0], hs_type::FINISHED);
        last.content.extend_from_slice(trailing);
        for sent in &pair.flight {
            pair.server.forward(sent);
        }
        let heard = pair.client.feed(&pair.server.pop());
        if trailing.is_empty() {
            heard.unwrap();
            assert!(pair.client.is_handshake_complete());
        } else {
            let rule = RecordRule::BehindMessage(Message::Finished);
            assert_eq!(heard, Err(rule.into()), "it spans the key change");
            assert!(!pair.client.is_handshake_complete() && pair.client.ended());
        }
    }
}

/// TLS 1.2 twin (RFC 5246 §6.2.1: handshake messages
/// MUST NOT span a change of cipher spec). A partial plaintext message
/// sitting in the reassembly buffer when the server's CCS arrives used
/// to be completed with bytes decrypted under the new key.
#[test]
fn tls12_client_rejects_handshake_fragment_spanning_ccs() {
    let (mut client, mut server) = ends(V12);
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    client.pop();

    // A partial NewSessionTicket header, then the server's CCS.
    let ccs = record(ContentType::ChangeCipherSpec, &[0x01]);
    let wire = [said(&[0x04, 0x00]), ccs].concat();
    assert_eq!(
        client.feed(&wire),
        Err(RecordRule::HandshakeInterrupted.into())
    );
}

/// The TLS 1.2 client buffered decrypted application
/// data into its receive buffer *before* checking the handshake had
/// completed, so bytes the unauthenticated server sent between its CCS
/// and its Finished could be read on the error path.
#[test]
fn tls12_client_drops_application_data_received_before_finished() {
    let (mut client, mut server) = ends(V12);
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    server.feed(&client.pop()).unwrap();
    // Its ChangeCipherSpec, and then data in the place of its Finished.
    let flight = server.sent();
    assert_eq!(flight[0].kind, ContentType::ChangeCipherSpec);
    assert_eq!(flight[1].content[0], hs_type::FINISHED);
    server.forward(&flight[0]);
    server.forge(ContentType::ApplicationData, b"unauthenticated bytes");
    assert_eq!(
        client.feed(&server.pop()),
        Err(RecordRule::EarlyApplicationData.into())
    );
    assert!(
        client.recv().is_empty(),
        "application data sent before Finished must never surface"
    );
}
