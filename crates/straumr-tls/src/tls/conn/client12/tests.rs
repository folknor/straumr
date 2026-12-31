use super::*;
use crate::test_dates::validity;
use crate::tls::conn::engine::Phase;
use crate::tls::conn::{host, loopback};
use crate::tls::refusal::expect::*;
use crate::tls::{AlertDescription, ContentType, FormRule, ProtocolFault, RecordRule};
use crate::tls::{Due, ExtensionRule, ProtocolVersion, VersionFault};

fn extension(ty: ExtensionType, rule: ExtensionRule) -> Error {
    ProtocolFault::Extension(Message::ServerHello, ty, rule).into()
}

#[test]
fn generates_only_offered_ephemerals() {
    let mut rng = crate::test_util::drbg(b"groups", b"nonce");
    let keys = Ephemerals::try_generate(&mut rng, &[crate::tls::NamedGroup::Secp384r1]).unwrap();
    let groups: Vec<_> = keys.0.iter().map(|(group, _)| *group).collect();
    assert_eq!(groups, [crate::tls::NamedGroup::Secp384r1.tls12().unwrap()]);
    assert_eq!(
        keys.choose(crate::tls::NamedGroup::X25519.tls12().unwrap())
            .err(),
        Some(Error::Internal(InternalFault::MissingEphemeral))
    );
}

impl ClientConnection12 {
    fn state_now(&mut self) -> &mut ClientState12 {
        match &mut self.phase {
            Phase::Handshaking(state) => state,
            _ => panic!("not in a handshake"),
        }
    }

    /// Goes on to where the server's Finished is due, as if there had been a flight of each side,
    /// except that no `ChangeCipherSpec` can come.
    fn pass_flights(&mut self) {
        let Phase::Handshaking(now) = core::mem::replace(&mut self.phase, Phase::Ended) else {
            panic!("not in a handshake");
        };
        let ClientState12::ServerHello(offered) = *now else {
            panic!("the hello was answered");
        };
        let suite = lookup_tls12(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256).unwrap();
        let hello = Hello12 {
            suite,
            client_random: offered.first.offer.random(),
            server_random: crate::tls::codec::ServerRandom([0; 32]),
            extended: true,
        };
        let transcript = offered.first.transcript.with_alg(suite.hash);
        let own = offered
            .first
            .keys
            .choose(crate::tls::NamedGroup::X25519.tls12().unwrap())
            .unwrap();
        let premaster = own.premaster(&[9; 32], Message::ServerKeyExchange).unwrap();
        let (keys, _) = Keys12::derive(hello, premaster, &transcript, None);

        let flown = Box::new(Flown12 {
            group: crate::tls::NamedGroup::X25519.tls12().unwrap(),
            keys,
            transcript,
            server: VerifiedServer::for_test(),
        });
        self.phase = Phase::Handshaking(Box::new(ClientState12::Finished(flown)));
    }

    /// As if the ServerHello that was just handled had echoed `status_request`.
    fn promise_staple(&mut self) {
        let ClientState12::Certificate(_, status) = self.state_now() else {
            panic!("no Certificate is due");
        };
        *status = Staple::Promised;
    }
}

use crate::tls::codec::{ClientHello, ExtensionType, hs_type, read_handshake, read_record};

#[test]
fn suite_filter_keeps_order_and_repetitions() {
    let a = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    let b = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    let mut client = ClientConnection12::new_with_offer(
        CompiledClient::trusting12(RootCertStore::new()),
        host("example.com"),
        &mut crate::test_util::drbg(b"filter", b"nonce"),
        &[
            a,
            CipherSuite::numbered(0xffff),
            b,
            CipherSuite::AES_128_GCM_SHA256,
            a,
        ],
        &[GroupCode::X25519],
    );
    let wire = client.write_tls();
    let record = read_record(&wire).unwrap().unwrap();
    let (_, body) = read_handshake(record.fragment).unwrap();
    assert_eq!(ClientHello::decode(body).unwrap().cipher_suites, [a, b, a]);
}

/// The first emitted bytes are a TLS 1.2 ClientHello carrying our six
/// ECDHE-AEAD suites and the required extensions.
#[test]
fn client12_build_client_hello() {
    let mut rng = crate::test_util::drbg(b"c12-ch", b"nonce");
    let cfg = CompiledClient::trusting12(RootCertStore::new());
    let mut c = ClientConnection12::new(cfg, host("example.com"), &mut rng).unwrap();
    assert!(c.is_handshaking());

    let out = c.write_tls();
    let rec = read_record(&out).unwrap().unwrap();
    assert_eq!(rec.content_type, ContentType::Handshake);
    assert_eq!(rec.len, out.len());

    let (kind, body) = read_handshake(rec.fragment).unwrap();
    assert_eq!(kind, Message::ClientHello);
    let ch = ClientHello::decode(body).unwrap();

    // Six AEAD-ECDHE suites, in this CPU's default order.
    let defaults: Vec<_> = default_suites(crate::tls::ProtocolVersion::TLSv1_2)
        .iter()
        .map(|p| p.id.wire())
        .collect();
    assert_eq!(ch.cipher_suites.len(), 6);
    assert_eq!(ch.cipher_suites, defaults);
    assert!(ch.session_id.is_empty());

    // The required extension set: SNI, supported_groups,
    // signature_algorithms, ec_point_formats, renegotiation_info,
    // and extended_master_secret (RFC 7627 §5.1 - always offered).
    for ty in [
        ExtensionType::SERVER_NAME,
        ExtensionType::SUPPORTED_GROUPS,
        ExtensionType::SIGNATURE_ALGORITHMS,
        ExtensionType::EC_POINT_FORMATS,
        ExtensionType::RENEGOTIATION_INFO,
        ExtensionType::EXTENDED_MASTER_SECRET,
    ] {
        assert!(
            ext::find(&ch.extensions, ty).is_some(),
            "missing extension {ty:?}",
        );
    }
    // EMS must have an empty body (RFC 7627 §5.1).
    let ems_body = ext::find(&ch.extensions, ExtensionType::EXTENDED_MASTER_SECRET).unwrap();
    assert!(ems_body.is_empty(), "EMS body must be empty");
    // We must NOT send `supported_versions` from a TLS 1.2 client, and it
    // asks for no ticket.
    for ty in [
        ExtensionType::SUPPORTED_VERSIONS,
        ExtensionType::SESSION_TICKET,
    ] {
        assert!(ext::find(&ch.extensions, ty).is_none(), "{ty:?}");
    }

    // The `renegotiation_info` body is exactly `[0x00]` (an empty inner
    // `renegotiated_connection` vector).
    let r = ext::find(&ch.extensions, ExtensionType::RENEGOTIATION_INFO).unwrap();
    assert_eq!(r, &[0u8]);
}

/// RFC 6066 §3: an IP-literal server name is not sent as SNI (and is
/// still the identity the certificate is checked against).
#[test]
fn client12_omits_sni_for_ip_literals() {
    for (name, sni) in [
        ("example.com", true),
        ("192.0.2.1", false),
        ("2001:db8::1", false),
    ] {
        let mut rng = crate::test_util::drbg(b"c12-sni-ip", b"nonce");
        let cfg = CompiledClient::trusting12(RootCertStore::new());
        let mut c = ClientConnection12::new(cfg, host(name), &mut rng).unwrap();
        let out = c.write_tls();
        let rec = read_record(&out).unwrap().unwrap();
        let ch = ClientHello::decode(&rec.fragment[4..]).unwrap();
        assert_eq!(
            ext::find(&ch.extensions, ExtensionType::SERVER_NAME).is_some(),
            sni,
            "{name}"
        );
        assert_eq!(c.side.server_name, host(name));
    }
}

/// Build a synthetic ServerHello record (handshake type, plaintext) with
/// the given cipher suite and the given list of extensions; returns the
/// full record bytes (5-byte header + payload).
fn synth_sh_record(suite: CipherSuite, exts: Vec<(ExtensionType, Vec<u8>)>) -> Vec<u8> {
    use crate::tls::codec::write_record;
    let sh = crate::tls::codec::ServerHello {
        random: crate::tls::codec::ServerRandom([0x11u8; 32]),
        session_id: Default::default(),
        cipher_suite: suite,
        extensions: exts,
    };
    let body = sh.encode();
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &body,
    )
    .unwrap();
    rec
}

#[test]
fn client12_does_not_report_a_limit_from_a_refused_server_hello() {
    let mut rng = crate::test_util::drbg(b"limit12", b"nonce");
    let config = CompiledClient::trusting12(RootCertStore::new()).configure(|opts| {
        opts.record_size_limit = Some(crate::tls::RecordSizeLimit::new(256).unwrap());
    });
    let mut client = ClientConnection12::new(config, loopback(), &mut rng).unwrap();
    let hello = synth_sh_record(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        alloc::vec![ext::renegotiation_info_empty(), ext::test_record_limit(512)],
    );
    client.read_tls(&hello);
    assert_eq!(
        client.process_new_packets(),
        Err(Error::ExtendedMasterSecretRequired)
    );
    assert!(!client.record_size_limit_negotiated());
}

#[test]
fn tls12_alpn_is_unsettled_when_the_server_hello_is_refused() {
    let mut rng = crate::test_util::drbg(b"alpn12", b"nonce");
    let config = CompiledClient::trusting12(RootCertStore::new())
        .configure(|opts| opts.alpn_protocols = crate::tls::config::AlpnOffer::of(&[b"http/1.1"]));
    let mut client = ClientConnection12::new(config, loopback(), &mut rng).unwrap();
    let hello = synth_sh_record(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        alloc::vec![
            ext::renegotiation_info_empty(),
            ext::alpn_protocols(&[b"http/1.1"]),
        ],
    );
    client.read_tls(&hello);
    assert_eq!(
        client.process_new_packets(),
        Err(Error::ExtendedMasterSecretRequired)
    );
    assert_eq!(client.alpn_protocol(), None);
}

/// RFC 5246 §7.4.1.4: an extension that answers nothing is
/// `unsupported_extension`, whatever is in it.
#[test]
fn client12_refuses_alpn_it_did_not_offer() {
    let mut rng = crate::test_util::drbg(b"alpn12-unasked", b"nonce");
    let config = CompiledClient::trusting12(RootCertStore::new());
    let mut client = ClientConnection12::new(config, loopback(), &mut rng).unwrap();
    client.read_tls(&synth_sh_record(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        alloc::vec![
            ext::renegotiation_info_empty(),
            ext::extended_master_secret_empty(),
            ext::alpn_protocols(&[b"http/1.1"]),
        ],
    ));
    assert_eq!(
        client.process_new_packets(),
        Err(extension(ExtensionType::ALPN, ExtensionRule::Unasked))
    );
    assert_eq!(client.alpn_protocol(), None);
}

/// Nor does it take a `record_size_limit` that it did not offer. That is the one extension
/// whose contents are read first, so one that is also malformed is `decode_error`.
#[test]
fn client12_reads_an_unasked_record_size_limit_first() {
    const LIMIT: ExtensionType = ExtensionType::RECORD_SIZE_LIMIT;
    for (body, expected, code) in [
        (&[1, 0][..], extension(LIMIT, ExtensionRule::Unasked), 110),
        (
            &[1],
            Message::ServerHello
                .extension(LIMIT)
                .breaks(FormRule::Short),
            50,
        ),
        (
            &[0, 63],
            ProtocolFault::RecordSizeLimit(Message::ServerHello).into(),
            47,
        ),
    ] {
        let mut rng = crate::test_util::drbg(b"limit12-unasked", b"nonce");
        let config = CompiledClient::trusting12(RootCertStore::new());
        let mut client = ClientConnection12::new(config, loopback(), &mut rng).unwrap();
        client.read_tls(&synth_sh_record(
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            alloc::vec![
                ext::renegotiation_info_empty(),
                ext::extended_master_secret_empty(),
                (LIMIT, body.to_vec()),
            ],
        ));
        let error = client.process_new_packets().unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(error.alert().as_u8(), code);
    }
}

/// A message that says it has 16 MiB is refused before any of it is kept.
#[test]
fn client12_refuses_a_giant_message_at_its_header() {
    let mut rng = crate::test_util::drbg(b"c12-reasm", b"nonce");
    let mut conn = ClientConnection12::new(
        CompiledClient::trusting12(RootCertStore::new()),
        host("example.com"),
        &mut rng,
    )
    .unwrap();
    let mut rec = Vec::new();
    crate::tls::codec::write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &[hs_type::SERVER_HELLO, 0xFF, 0xFF, 0xFF],
    )
    .unwrap();
    conn.read_tls(&rec);
    let over = Err(Error::Limit(crate::tls::TlsLimit::HandshakeMessage));
    assert_eq!(conn.process_new_packets(), over);
}

#[test]
fn client12_checks_but_does_not_adopt_a_groups_echo() {
    let ty = ExtensionType::SUPPORTED_GROUPS;
    let place = Message::ServerHello.extension(ty);
    let original = [GroupCode::X25519];
    let groups = ext::supported_groups_list(&original);
    let different = ext::supported_groups_list(&[GroupCode::SECP384R1]);
    let suite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    for (extra, expected) in [
        (alloc::vec![groups.clone()], Ok(())),
        (alloc::vec![different], Ok(())),
        (
            alloc::vec![(ty, alloc::vec![0, 0])],
            Err(place.breaks(FormRule::Empty)),
        ),
        (
            alloc::vec![groups.clone(), groups],
            Err(extension(ty, ExtensionRule::Twice)),
        ),
    ] {
        let mut rng = crate::test_util::drbg(b"groups-echo", b"nonce");
        let mut client = ClientConnection12::new_with_offer(
            CompiledClient::trusting12(RootCertStore::new()),
            loopback(),
            &mut rng,
            &[suite],
            &original,
        );
        let _ = client.write_tls();
        let mut extensions = alloc::vec![
            ext::renegotiation_info_empty(),
            ext::extended_master_secret_empty(),
        ];
        extensions.extend(extra);
        client.read_tls(&synth_sh_record(suite, extensions));
        assert_eq!(client.process_new_packets(), expected);
        if expected.is_ok() {
            let ClientState12::Certificate(running, _) = client.state_now() else {
                panic!("no Certificate is due");
            };
            assert_eq!(running.offer.groups, [crate::tls::NamedGroup::X25519]);
        }
    }
}

/// A ServerHello picking an unsupported cipher suite is rejected with
/// `illegal_parameter`.
#[test]
fn client12_rejects_unknown_suite() {
    let mut rng = crate::test_util::drbg(b"c12-bad-suite", b"nonce");
    let mut c = ClientConnection12::new(
        CompiledClient::trusting12(RootCertStore::new()),
        host("example.com"),
        &mut rng,
    )
    .unwrap();
    let _ = c.write_tls();

    // Carry a `renegotiation_info` empty so we don't trip THAT check;
    // the suite check should fire first.
    let exts = alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8])];
    let sh = synth_sh_record(CipherSuite::numbered(0xFEFE), exts);
    c.read_tls(&sh);
    assert_eq!(
        c.process_new_packets(),
        Err(ProtocolFault::UnofferedSuite12.into())
    );
}

/// RFC 5746 §3.4: a ServerHello missing `renegotiation_info` is rejected.
#[test]
fn client12_rejects_missing_renegotiation_info() {
    let mut rng = crate::test_util::drbg(b"c12-no-reneg", b"nonce");
    let mut c = ClientConnection12::new(
        CompiledClient::trusting12(RootCertStore::new()),
        host("example.com"),
        &mut rng,
    )
    .unwrap();
    let _ = c.write_tls();

    // Pick a suite we offered (AES-128-GCM/SHA256/RSA) but emit NO
    // renegotiation_info - should be rejected.
    let sh = synth_sh_record(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        Vec::new(),
    );
    c.read_tls(&sh);
    assert_eq!(
        c.process_new_packets(),
        Err(ProtocolFault::NoSecureRenegotiation.into())
    );
}

/// RFC 7627 §5.3: when `require_ems = true` (the
/// default) and the client offered EMS (always, per RFC 7627 §5.1),
/// a ServerHello that omits the `extended_master_secret` echo is
/// rejected with `handshake_failure`. Without EMS the master secret
/// is not bound to the handshake transcript, opening the
/// triple-handshake family of cross-protocol attacks.
#[test]
fn client12_rejects_server_omitting_extended_master_secret_by_default() {
    let mut rng = crate::test_util::drbg(b"c12-noems", b"nonce");
    let mut c = ClientConnection12::new(
        CompiledClient::trusting12(RootCertStore::new()),
        host("example.com"),
        &mut rng,
    )
    .unwrap();
    let _ = c.write_tls();

    // SH carries renegotiation_info (passes RFC 5746) but no
    // extended_master_secret echo - must abort.
    let exts = alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8])];
    let sh = synth_sh_record(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, exts);
    c.read_tls(&sh);
    assert!(matches!(
        c.process_new_packets(),
        Err(Error::ExtendedMasterSecretRequired)
    ));
}

/// With `with_require_ems(false)` the client accepts
/// a legacy server that doesn't echo EMS, and waits for its Certificate.
#[test]
fn client12_accepts_no_ems_when_requirement_disabled() {
    let mut rng = crate::test_util::drbg(b"c12-noems-opt", b"nonce");
    let mut c = ClientConnection12::new(
        CompiledClient::trusting12(RootCertStore::new())
            .configure(|opts| opts.require_extended_master_secret = false),
        host("example.com"),
        &mut rng,
    )
    .unwrap();
    let _ = c.write_tls();

    let exts = alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8])];
    let sh = synth_sh_record(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, exts);
    c.read_tls(&sh);
    assert_eq!(c.process_new_packets(), Ok(()));
    assert!(matches!(c.state_now(), ClientState12::Certificate(..)));
}

/// A ServerHello selecting TLS 1.3 via `supported_versions` from a 1.2
/// client is rejected (we never offered the extension, so a server
/// echoing one is misbehaving).
#[test]
fn client12_rejects_tls13_supported_versions() {
    let mut rng = crate::test_util::drbg(b"c12-1.3-downgrade", b"nonce");
    let mut c = ClientConnection12::new(
        CompiledClient::trusting12(RootCertStore::new()),
        host("example.com"),
        &mut rng,
    )
    .unwrap();
    let _ = c.write_tls();

    let exts = alloc::vec![
        (ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8]),
        (
            ExtensionType::SUPPORTED_VERSIONS,
            alloc::vec![0x03u8, 0x04u8],
        ),
    ];
    let sh = synth_sh_record(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, exts);
    c.read_tls(&sh);
    assert_eq!(
        c.process_new_packets(),
        Err(VersionFault::ServerHello12Extension.into())
    );
}

/// RFC 5246 §6.2.1: a zero-length plaintext Handshake fragment must be
/// rejected, not silently absorbed into the reassembly buffer (an
/// attacker could otherwise stream empty records for free).
#[test]
fn client12_rejects_empty_handshake_fragment() {
    use crate::tls::codec::write_record;
    let mut rng = crate::test_util::drbg(b"c12-empty-hs", b"nonce");
    let mut c = ClientConnection12::new(
        CompiledClient::trusting12(RootCertStore::new()),
        host("example.com"),
        &mut rng,
    )
    .unwrap();
    let _ = c.write_tls();
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &[],
    )
    .unwrap();
    c.read_tls(&rec);
    assert_eq!(
        c.process_new_packets(),
        Err(RecordRule::EmptyHandshake.into())
    );
}

/// The inbound buffer is compacted once per `process_new_packets` call,
/// so a partially received record stays buffered while the bytes already
/// consumed are dropped exactly once.
#[test]
fn client12_compacts_the_inbound_buffer_once_per_call() {
    use crate::tls::codec::write_record;
    let mut rng = crate::test_util::drbg(b"c12-compact", b"nonce");
    let mut c = ClientConnection12::new(
        CompiledClient::trusting12(RootCertStore::new()),
        host("example.com"),
        &mut rng,
    )
    .unwrap();
    let _ = c.write_tls();
    // Two complete (rejected-later) records plus a truncated third.
    let sh = synth_sh_record(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        alloc::vec![(ExtensionType::RENEGOTIATION_INFO, alloc::vec![0u8])],
    );
    let mut partial = Vec::new();
    write_record(
        &mut partial,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &[hs_type::SERVER_HELLO, 0, 0, 16],
    )
    .unwrap();
    partial.truncate(7);
    let mut wire = sh.clone();
    wire.extend_from_slice(&partial);
    c.read_tls(&wire);
    // The SH is refused, as it leaves out the extended master secret. The
    // consumed prefix is dropped all the same and the partial record is kept.
    assert_eq!(
        c.process_new_packets(),
        Err(Error::ExtendedMasterSecretRequired)
    );
    assert_eq!(
        c.records.io.in_off, 0,
        "the read cursor is reset by compaction"
    );
    assert_eq!(
        c.records.io.inbuf.len(),
        partial.len(),
        "only the incomplete trailing record stays buffered"
    );
}

/// A fatal-level `user_canceled` / `no_renegotiation` alert is fatal:
/// only the warning level is the benign case RFC 5246 §7.2.1 describes.
#[test]
fn client12_treats_fatal_level_warning_alerts_as_fatal() {
    use crate::tls::codec::write_record;
    for (level, fatal) in [(1u8, false), (2u8, true)] {
        let mut rng = crate::test_util::drbg(b"c12-alert-level", b"nonce");
        let mut c = ClientConnection12::new(
            CompiledClient::trusting12(RootCertStore::new()),
            host("example.com"),
            &mut rng,
        )
        .unwrap();
        let _ = c.write_tls();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Alert,
            ProtocolVersion::TLSv1_2,
            &[level, AlertDescription::UserCanceled.as_u8()],
        )
        .unwrap();
        c.read_tls(&rec);
        let r = c.process_new_packets();
        if fatal {
            assert!(matches!(
                r,
                Err(Error::AlertReceived(AlertDescription::UserCanceled))
            ));
            assert!(!c.is_handshake_complete());
        } else {
            // Warning level: ignored, the handshake is still running.
            r.unwrap();
            assert!(c.is_handshaking());
        }
    }
}

/// RFC 5246 §7.4.9: the server's Finished arrives under the new cipher
/// spec. A plaintext Finished - no ChangeCipherSpec, so no read crypter
/// installed - must be refused outright (`unexpected_message`), not run
/// through the verify_data comparison as if it could complete. One that has
/// not even the length of a Finished is `decode_error` for that.
#[test]
fn client12_rejects_server_finished_without_change_cipher_spec() {
    let length = Message::Finished
        .field(Field::Body)
        .breaks(FormRule::Length);
    plaintext_finished(12, &ProtocolFault::FinishedBeforeChange.into(), 10);
    plaintext_finished(11, &length, 50);
}

/// What could have come instead depends on what came before.
#[test]
fn client12_names_the_message_that_was_due() {
    use crate::tls::conn::{ServerConfig12, ServerConnection12};
    let (chain, key) = p256_identity();
    // Of the server's flight, which has one message in each record.
    for (asks, messages, due) in [
        (false, 1, Due::Certificate),
        (false, 2, Due::StatusOrKeyExchange),
        (false, 3, Due::HelloDoneOrRequest),
        (true, 4, Due::ServerHelloDone),
    ] {
        let mut client = unchecked_client(b"c12-due", None);
        let config = ServerConfig12::with_ecdsa(chain.clone(), key.clone()).configure(|opts| {
            if asks {
                let mut roots = RootCertStore::new();
                roots.add_der(chain[0].clone()).unwrap();
                let auth = crate::tls::ClientAuth::new(roots, crate::tls::ClientAuthMode::Required)
                    .unwrap();
                opts.client_auth = Some(auth);
            }
        });
        let mut server =
            ServerConnection12::new(config, crate::test_util::drbg(b"c12-due-s", b"nonce"));
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        let flight = server.write_tls();
        let mut at = 0;
        for message in 0..messages {
            let len = read_record(&flight[at..]).unwrap().unwrap().len;
            client.read_tls(&flight[at..at + len]);
            client.process_new_packets().unwrap();
            at += len;
            if message == 0 {
                client.promise_staple();
            }
        }
        assert_eq!(
            client.handle_handshake_for_test(&[hs_type::FINISHED, 0, 0, 0]),
            Err(ProtocolFault::OutOfTurn(Message::Finished, due).into())
        );
    }
}

fn plaintext_finished(len: u8, expected: &Error, code: u8) {
    use crate::tls::codec::write_record;
    let mut rng = crate::test_util::drbg(b"c12-finished-no-ccs", b"nonce");
    let mut c = ClientConnection12::new(
        CompiledClient::trusting12(RootCertStore::new()),
        host("example.com"),
        &mut rng,
    )
    .unwrap();
    let _ = c.write_tls();
    c.pass_flights();

    let mut msg = alloc::vec![hs_type::FINISHED, 0, 0, len];
    msg.resize(4 + usize::from(len), 0);
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &msg,
    )
    .unwrap();
    c.read_tls(&rec);
    let error = c.process_new_packets().unwrap_err();
    assert_eq!(&error, expected);
    assert_eq!(error.alert().as_u8(), code);
    assert!(!c.is_handshake_complete());
}

/// This client asks for no session ticket. A server may announce one only
/// to a client that did (RFC 5246 §7.4.1.4), and may send one only once
/// announced (RFC 5077 §3.3), so both are refused.
#[test]
fn client12_refuses_a_session_ticket() {
    use crate::tls::codec::write_record;
    let start = || {
        let mut rng = crate::test_util::drbg(b"c12-nst", b"nonce");
        let cfg = CompiledClient::trusting12(RootCertStore::new());
        let mut c = ClientConnection12::new(cfg, host("example.com"), &mut rng).unwrap();
        let _ = c.write_tls();
        c
    };

    let mut c = start();
    c.read_tls(&synth_sh_record(
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        alloc::vec![
            ext::renegotiation_info_empty(),
            ext::extended_master_secret_empty(),
            (ExtensionType::SESSION_TICKET, Vec::new()),
        ],
    ));
    assert_eq!(
        c.process_new_packets(),
        Err(extension(
            ExtensionType::SESSION_TICKET,
            ExtensionRule::NotOfTls12
        ))
    );

    let mut c = start();
    c.pass_flights();
    // NewSessionTicket { lifetime_hint = 3600, ticket = 0xEE * 16 }.
    let mut msg = alloc::vec![hs_type::NEW_SESSION_TICKET, 0, 0, 22];
    msg.extend_from_slice(&3600u32.to_be_bytes());
    msg.extend_from_slice(&16u16.to_be_bytes());
    msg.extend_from_slice(&[0xEE; 16]);
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &msg,
    )
    .unwrap();
    c.read_tls(&rec);
    let ticket = ProtocolFault::OutOfTurn(Message::NewSessionTicket, Due::Finished);
    assert_eq!(c.process_new_packets(), Err(ticket.into()));
}

/// The TLS 1.2 counterpart of the TLS 1.3 check: with a clock that has no
/// reading and no configured `verification_time`, the server chain used
/// to be validated with no reference time (validity never checked). It
/// is refused with `NoVerificationTime`; a configured time or a clock
/// reading admits it.
#[test]
fn client12_chain_verification_without_a_clock_fails_closed() {
    let key = crate::test_util::rsa_test_key_a();
    let validity = validity();
    let der = crate::x509::Certificate::rsa_server_cert(
        &key,
        &crate::x509::DistinguishedName::common_name(crate::tls::conn::LOOPBACK),
        &validity,
        crate::tls::conn::LOOPBACK,
    )
    .to_der()
    .to_vec();
    let roots = || {
        let mut r = RootCertStore::new();
        r.add_der(der.clone()).unwrap();
        r
    };
    let verify_with = |time: Option<crate::x509::Time>, clock: bool| {
        let mut config = CompiledClient::trusting12(roots());
        if let Some(time) = time {
            let options = config.options();
            options.trust.change(|trust| trust.verification_time(time));
        }
        if !clock {
            config.options().clock = straumr_test_support::HandClock::undated();
        }
        let mut rng = crate::test_util::drbg(b"no-clock-12", b"nonce");
        let mut c = ClientConnection12::new(config, loopback(), &mut rng).unwrap();
        let mut server = crate::tls::conn::ServerConnection12::new(
            crate::tls::conn::ServerConfig12::with_rsa(alloc::vec![der.clone()], key.clone()),
            crate::test_util::drbg(b"no-clock-12-s", b"nonce"),
        );
        server.read_tls(&c.write_tls());
        server.process_new_packets().unwrap();
        c.read_tls(&server.write_tls());
        c.process_new_packets()
    };
    let pinned = Some(crate::x509::Time::utc(2025, 6, 1, 0, 0, 0));
    verify_with(pinned, true).unwrap();
    verify_with(None, true).unwrap();
    verify_with(pinned, false).unwrap();
    assert_eq!(verify_with(None, false), Err(Error::NoVerificationTime));
}

/// RFC 6066 §8 lets a server that echoed `status_request` leave out the
/// `CertificateStatus`. The caller's verifier then runs on the next
/// message.
#[test]
fn client12_promised_staple_left_out_reaches_the_verifier() {
    use crate::tls::conn::{ServerConfig12, ServerConnection12};
    struct Refuses;
    impl crate::tls::CertificateVerifier for Refuses {
        fn verify(
            &self,
            _: &crate::tls::PeerCertificates<'_>,
        ) -> Result<(), crate::tls::VerifierError> {
            Err(AlertDescription::AccessDenied.into())
        }
    }
    let (chain, key) = p256_identity();
    for refuses in [false, true] {
        let server_cfg = ServerConfig12::with_ecdsa(chain.clone(), key.clone());
        let verifier: Option<Arc<dyn crate::tls::CertificateVerifier>> = if refuses {
            Some(Arc::new(Refuses))
        } else {
            None
        };
        let mut client = unchecked_client(b"c12-staple-left-out", verifier);
        let srng = crate::test_util::drbg(b"c12-staple-left-out-s", b"nonce");
        let mut server = ServerConnection12::new(server_cfg, srng);
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        let flight = server.write_tls();
        let hello = read_record(&flight).unwrap().unwrap().len;
        client.read_tls(&flight[..hello]);
        client.process_new_packets().unwrap();
        client.promise_staple();
        client.read_tls(&flight[hello..]);
        let outcome = client.process_new_packets();
        if !refuses {
            outcome.unwrap();
            assert!(matches!(client.state_now(), ClientState12::Finished(_)));
        } else {
            assert_eq!(outcome, Err(by_alert(AlertDescription::AccessDenied)));
        }
    }
}

/// A self-signed certificate for `loopback.example`, and its key.
fn p256_identity() -> (Vec<Vec<u8>>, straumr_crypto::ec::EcdsaPrivateKey) {
    use crate::x509::{CertSigner, Certificate, DistinguishedName};
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    let mut rng = crate::test_util::drbg(b"c12-p256", b"nonce");
    let key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let cert = Certificate::fixture_self_hosts(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name(crate::tls::conn::LOOPBACK),
        &validity(),
        1,
        crate::x509::DeclaredRole::EndEntity,
        &[crate::tls::conn::LOOPBACK],
    )
    .unwrap();
    (alloc::vec![cert.to_der().to_vec()], key)
}

/// A client that leaves the chain of its server to `verifier`, if there is one.
fn unchecked_client(
    seed: &[u8],
    verifier: Option<Arc<dyn crate::tls::CertificateVerifier>>,
) -> ClientConnection12 {
    let config = CompiledClient::trusting12(RootCertStore::new()).configure(|opts| {
        opts.trust = match verifier {
            Some(verifier) => crate::tls::SoleVerifier::dangerously_trust(verifier).into(),
            None => crate::tls::Trust::dangerously_accept_invalid_certificates(),
        };
    });
    let mut rng = crate::test_util::drbg(seed, b"nonce");
    ClientConnection12::new(config, loopback(), &mut rng).unwrap()
}

/// The baseline has to be available, even if the server prefers another suite.
/// Override the compiled offer to exercise the check on the actual hello.
#[test]
fn tls12_h2_requires_the_baseline_in_the_offer() {
    let baseline = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
    let chosen = CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384;
    let p256 = GroupCode::SECP256R1;
    let x = GroupCode::X25519;
    for (suites, groups, accepted) in [
        (&[chosen, baseline][..], &[x, p256][..], true),
        (&[chosen, baseline], &[GroupCode::SECP384R1], true),
        (&[chosen], &[GroupCode::SECP384R1], false),
        (&[chosen, baseline], &[x], false),
        (&[chosen], &[x, p256], false),
    ] {
        let mut rng = crate::test_util::drbg(b"h2-baseline", b"nonce");
        let config = CompiledClient::trusting12(RootCertStore::new())
            .configure(|opts| opts.alpn_protocols = crate::tls::config::AlpnOffer::of(&[b"h2"]));
        let mut client =
            ClientConnection12::new_with_offer(config, loopback(), &mut rng, suites, groups);
        let _ = client.write_tls();
        client.read_tls(&synth_sh_record(
            chosen,
            alloc::vec![
                ext::renegotiation_info_empty(),
                ext::extended_master_secret_empty(),
                ext::alpn_protocols(&[b"h2"]),
            ],
        ));
        if accepted {
            client.process_new_packets().unwrap();
            assert_eq!(client.alpn_protocol(), Some(crate::ALPN_H2));
        } else {
            assert_eq!(
                client.process_new_packets(),
                Err(Error::Internal(InternalFault::HandshakeState))
            );
            assert_eq!(client.alpn_protocol(), None);
        }
    }
}
