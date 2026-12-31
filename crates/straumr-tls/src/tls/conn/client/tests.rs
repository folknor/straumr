use super::*;
use crate::test_dates::validity;
use crate::tls::Due;
use crate::tls::codec::{with_len_u16, with_len_u24};

use crate::tls::AlertDescription;
use crate::tls::ContentType;
use crate::tls::codec::{ClientHello, ExtensionType, read_handshake, read_record};
use crate::tls::conn::engine::Phase;
use crate::tls::conn::{host, loopback};
use ExtensionRule::{Misplaced, Missing, Twice, Unasked};
use straumr_crypto::ec::CurveId;

fn extension(message: Message, ty: ExtensionType, rule: ExtensionRule) -> Error {
    Fault::Extension(message, ty, rule).into()
}

impl ClientConnection {
    fn receive_hello(&mut self, raw: &[u8]) -> Result<(), Error> {
        let (kind, body) = read_handshake(raw)?;
        assert_eq!((kind, raw.len()), (Message::ServerHello, 4 + body.len()));
        self.handle_handshake_for_test(raw)
    }

    fn receive_ee(&mut self, raw: &[u8]) -> Result<(), Error> {
        self.pass_hello(ClientState::EncryptedExtensions);
        self.handle_handshake_for_test(raw)
    }

    fn state_now(&self) -> &ClientState {
        match &self.phase {
            Phase::Handshaking(state) => state,
            _ => panic!("not in a handshake"),
        }
    }

    fn offered(&self) -> &Offered {
        match self.state_now() {
            ClientState::ServerHello(offered) => offered,
            _ => panic!("the hello was answered"),
        }
    }

    /// Goes on to `state` as if there had been a ServerHello and what follows it. The record
    /// layer is left as it is.
    fn pass_hello(&mut self, state: impl FnOnce(Box<Keyed>) -> ClientState) {
        let Phase::Handshaking(now) = core::mem::replace(&mut self.phase, Phase::Ended) else {
            panic!("not in a handshake");
        };
        let ClientState::ServerHello(offered) = *now else {
            panic!("the hello was answered");
        };
        let Round::First(transcript, _, _) = offered.round else {
            panic!("there was a retry");
        };
        let suite = lookup_suite(CipherSuite::AES_128_GCM_SHA256).unwrap();
        self.assume_hello(suite.id, crate::tls::NamedGroup::X25519);
        let keyed = Keyed {
            exchange: super::super::completion::Exchange {
                suite: suite.id,
                group: crate::tls::NamedGroup::X25519,
                retried: false,
            },
            transcript: transcript.with_alg(suite.hash),
            prepared_signer: offered.prepared_signer,
            offer: offered.offer,
            server: Box::new(ServerKeys {
                schedule: KeySchedule::handshake(
                    suite,
                    crate::tls::crypto::kex::tls13::Shared::fixture(&[0; 32]),
                    &crate::tls::crypto::TranscriptHash::from([0; 32]),
                )
                .0,
                secret: TrafficSecret::aes128([0x55; 32]),
            }),
            client: Box::new(TrafficSecret::aes128(CLIENT_HANDSHAKE)),
        };
        self.phase = Phase::Handshaking(Box::new(state(Box::new(keyed))));
    }

    /// Goes on to where the server's `Certificate` or `CertificateRequest` is due.
    fn await_certificate(&mut self) {
        self.pass_hello(|keyed| ClientState::Certificate(keyed, CertificateAnswer::NotAsked));
    }

    /// What it will do about the server's `CertificateRequest`, if there was one.
    fn answer(&self) -> Option<Option<SignatureScheme>> {
        match self.state_now() {
            ClientState::Certificate(_, CertificateAnswer::NotAsked) => None,
            ClientState::Certificate(_, CertificateAnswer::Without) => Some(None),
            ClientState::Certificate(_, CertificateAnswer::Under(scheme)) => Some(Some(*scheme)),
            _ => panic!("no Certificate is due"),
        }
    }

    /// What came in the server's `Certificate`.
    fn shown(&self) -> &ServerCertificates {
        match self.state_now() {
            ClientState::CertificateVerify(_, _, certificates) => certificates,
            _ => panic!("no CertificateVerify is due"),
        }
    }
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut raw = alloc::vec![kind];
    with_len_u24(&mut raw, |raw| raw.extend_from_slice(body));
    raw
}

#[test]
fn downgrade_moves_the_original_transcript_and_wire_offer_once() {
    let mut rng = crate::test_util::drbg(b"handoff", b"nonce");
    let config = CompiledClient::trusting(RootCertStore::new()).spanning();
    let (_, first, out) =
        ClientConnection::prepare(config, host("example.com"), &mut rng, None).unwrap();
    let original = first.transcript.buffered_bytes().as_ptr();
    let wire = &out[..];
    let (kind, body) = read_handshake(wire).unwrap();
    assert_eq!(kind, Message::ClientHello);
    assert_eq!(wire.len(), 4 + body.len());
    let ch = ClientHello::decode(body).unwrap();

    let hello = first.tls12(&mut rng).unwrap();
    assert_eq!(hello.transcript.buffered_bytes().as_ptr(), original);
    assert_eq!(hello.transcript.buffered_bytes(), wire);
    assert_eq!(hello.offer.random(), ch.random);
    assert_eq!(hello.offer.suites(), ch.cipher_suites);
    let find = |ty| ext::find(&ch.extensions, ty).unwrap();
    assert_eq!(
        hello
            .offer
            .groups
            .iter()
            .map(|g| g.to_wire())
            .collect::<Vec<_>>(),
        ext::parse_supported_groups(find(ExtensionType::SUPPORTED_GROUPS), Message::ClientHello)
            .unwrap()
    );
    let schemes = ExtensionType::SIGNATURE_ALGORITHMS;
    assert_eq!(
        hello.offer.schemes,
        ext::parse_signature_algorithms(find(schemes), Message::ClientHello.extension(schemes))
            .unwrap()
    );
    assert_eq!(hello.offer.extensions(), ch.extensions);

    assert!(hello.offer.offered(ExtensionType::EXTENDED_MASTER_SECRET));
}

#[test]
fn tls12_suite_in_a_tls13_answer_is_the_peers_choice() {
    for (random, message) in [
        ([0x11; 32], Message::ServerHello),
        (crate::tls::codec::HRR_RANDOM.0, Message::HelloRetryRequest),
    ] {
        let mut rng = crate::test_util::drbg(b"mixed", b"nonce");
        let config = CompiledClient::trusting(RootCertStore::new()).spanning();
        let mut client = ClientConnection::new(config, host("example.com"), &mut rng).unwrap();
        let cipher_suite = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
        assert!(client.offered().offer.suites().contains(&cipher_suite));
        let raw = ServerHello {
            random: crate::tls::codec::ServerRandom(random),
            session_id: Default::default(),
            cipher_suite,
            extensions: alloc::vec![(ExtensionType::SUPPORTED_VERSIONS, alloc::vec![3, 4])],
        }
        .encode();
        let error = client.receive_hello(&raw).unwrap_err();
        assert_eq!(error, Fault::SuiteOfTls12(message).into());
        assert_eq!(error.alert(), AlertDescription::IllegalParameter);
    }
}

/// TLS 1.2 must check the suite for that version even on a mixed offer.
#[test]
fn tls13_suite_in_a_tls12_answer_is_an_illegal_parameter() {
    use crate::tls::conn::ClientConnection12;
    let mut rng = crate::test_util::drbg(b"mixed12", b"nonce");
    let config = CompiledClient::trusting(RootCertStore::new()).spanning();
    let (_, first, _) =
        ClientConnection::prepare(config, host("example.com"), &mut rng, None).unwrap();
    let cipher_suite = CipherSuite::AES_128_GCM_SHA256;
    assert!(first.offer.suites().contains(&cipher_suite));
    let raw = ServerHello {
        random: crate::tls::codec::ServerRandom([0x11; 32]),
        session_id: Default::default(),
        cipher_suite,
        extensions: alloc::vec![
            ext::renegotiation_info_empty(),
            ext::extended_master_secret_empty(),
        ],
    }
    .encode();
    let side = super::super::client12::Client12 {
        common: CompiledClient::trusting12(RootCertStore::new()).common,
        server_name: host("example.com"),
    };
    let mut adopted = ClientConnection12::opened(
        side,
        first.tls12(&mut rng).unwrap(),
        super::super::opening::First::Fixture,
        Default::default(),
    );
    let error = adopted.handle_handshake_for_test(&raw).unwrap_err();
    assert_eq!(error, Fault::UnofferedSuite12.into());
    assert_eq!(error.alert(), AlertDescription::IllegalParameter);
}

/// Of two things that are wrong with a hello of the server, and which one is told. A
/// HelloRetryRequest follows the same order as a ServerHello.
#[test]
fn the_first_fault_of_a_server_hello_is_told() {
    use crate::tls::codec::{DOWNGRADE_SENTINEL_TLS12, HRR_RANDOM};
    const SH: Message = Message::ServerHello;
    const HRR: Message = Message::HelloRetryRequest;
    const VERSIONS: ExtensionType = ExtensionType::SUPPORTED_VERSIONS;
    let new = CipherSuite::AES_128_GCM_SHA256;
    let old = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
    let plain = [0x11; 32];
    let mut marked = plain;
    marked[24..].copy_from_slice(&DOWNGRADE_SENTINEL_TLS12);
    let right = || (VERSIONS, alloc::vec![3, 4]);
    let cut = || (VERSIONS, alloc::vec![3]);
    let short = |message: Message, ty| message.extension(ty).breaks(FormRule::Short);
    let downgrade = || Fault::DowngradeSentinel.into();
    for (random, suite, extensions, expected, code) in [
        // Not even a selection of TLS 1.3 makes up for the mark.
        (marked, new, alloc::vec![right()], downgrade(), 47),
        (marked, new, alloc::vec![cut()], downgrade(), 47),
        (plain, old, alloc::vec![cut()], short(SH, VERSIONS), 50),
        (
            HRR_RANDOM.0,
            old,
            alloc::vec![cut()],
            short(HRR, VERSIONS),
            50,
        ),
        (
            HRR_RANDOM.0,
            old,
            Vec::new(),
            VersionFault::RetryWithoutVersion.into(),
            70,
        ),
        (
            HRR_RANDOM.0,
            new,
            alloc::vec![
                right(),
                (ExtensionType::COOKIE, alloc::vec![0; 8193]),
                (ExtensionType::KEY_SHARE, alloc::vec![0]),
            ],
            short(HRR, ExtensionType::KEY_SHARE),
            50,
        ),
    ] {
        let mut rng = crate::test_util::drbg(b"two-faults", b"nonce");
        let config = CompiledClient::trusting(RootCertStore::new()).spanning();
        let mut client = ClientConnection::new(config, host("example.com"), &mut rng).unwrap();
        let raw = ServerHello {
            random: crate::tls::codec::ServerRandom(random),
            session_id: Default::default(),
            cipher_suite: suite,
            extensions,
        }
        .encode();
        let error = client.receive_hello(&raw).unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(error.alert().as_u8(), code);
    }
}

#[test]
fn client_hello_is_well_formed() {
    let mut rng = crate::test_util::drbg(b"p8-client", b"nonce");
    let config = CompiledClient::trusting(RootCertStore::new());
    let mut client = ClientConnection::new(config, host("example.com"), &mut rng).unwrap();
    assert!(client.is_handshaking());

    let out = client.write_tls();
    let rec = read_record(&out).unwrap().unwrap();
    assert_eq!(rec.content_type, ContentType::Handshake);
    assert_eq!(rec.len, out.len());

    let (kind, body) = read_handshake(rec.fragment).unwrap();
    assert_eq!(kind, Message::ClientHello);
    let ch = ClientHello::decode(body).unwrap();

    let defaults: Vec<_> = default_suites(ProtocolVersion::TLSv1_3)
        .iter()
        .map(|p| p.id.wire())
        .collect();
    assert_eq!(ch.cipher_suites.len(), 3);
    assert_eq!(ch.cipher_suites, defaults);
    assert!(ch.session_id.is_empty());
    for ty in [
        ExtensionType::SERVER_NAME,
        ExtensionType::SUPPORTED_GROUPS,
        ExtensionType::SIGNATURE_ALGORITHMS,
        ExtensionType::SUPPORTED_VERSIONS,
        ExtensionType::KEY_SHARE,
    ] {
        assert!(ext::find(&ch.extensions, ty).is_some());
    }
    // X25519 and P-256 are offered but not shared.
    let sg = ext::find(&ch.extensions, ExtensionType::SUPPORTED_GROUPS).unwrap();
    assert_eq!(
        ext::parse_supported_groups(sg, Message::ClientHello).unwrap(),
        [
            GroupCode::X25519MLKEM768,
            GroupCode::SECP384R1MLKEM1024,
            GroupCode::SECP384R1,
            GroupCode::X25519,
            GroupCode::SECP256R1
        ]
    );
    let ks = ext::find(&ch.extensions, ExtensionType::KEY_SHARE).unwrap();
    let shares = ext::parse_client_key_shares(ks).unwrap();
    let share_groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
    assert_eq!(
        share_groups,
        [GroupCode::X25519MLKEM768, GroupCode::SECP384R1]
    );
}

/// Neither hello asks for tickets or offers a PSK, and the one for both
/// versions leaves out the `session_ticket` of TLS 1.2 as well.
#[test]
fn client_hellos_ask_for_no_tickets() {
    for offer_tls12 in [false, true] {
        let mut config = CompiledClient::trusting(RootCertStore::new());
        if offer_tls12 {
            config = config.spanning();
        }
        let mut rng = crate::test_util::drbg(b"ch-no-tickets", b"nonce");
        let mut client = ClientConnection::new(config, host("example.com"), &mut rng).unwrap();
        let out = client.write_tls();
        let msg = read_record(&out).unwrap().unwrap().fragment.to_vec();
        let ch = ClientHello::decode(&msg[4..]).unwrap();
        assert!(ch.session_id.is_empty());
        for ty in [
            ExtensionType::PSK_KEY_EXCHANGE_MODES,
            ExtensionType::PRE_SHARED_KEY,
            ExtensionType::EARLY_DATA,
            ExtensionType::SESSION_TICKET,
            ExtensionType::SERVER_CERTIFICATE_TYPE,
            ExtensionType::CLIENT_CERTIFICATE_TYPE,
        ] {
            assert!(ext::find(&ch.extensions, ty).is_none(), "{ty:?}");
        }
    }
}

#[test]
fn rejects_garbage_server_hello() {
    let mut rng = crate::test_util::drbg(b"p8-client-2", b"nonce");
    let mut client = ClientConnection::new(
        CompiledClient::trusting(RootCertStore::new()),
        host("h"),
        &mut rng,
    )
    .unwrap();
    let _ = client.write_tls();
    // A handshake record claiming to be a (truncated) ServerHello.
    client.read_tls(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]);
    let version = Message::ServerHello.field(Field::LegacyVersion);
    assert_eq!(
        client.process_new_packets(),
        Err(version.breaks(FormRule::Short))
    );
}

// RFC 8446 §4.1.3: the ServerHello MUST echo the ClientHello's
// `legacy_session_id`. This client always offers an empty session id, so a
// ServerHello that echoes a non-empty one is a protocol violation and must
// abort with illegal_parameter (fail-closed hardening).
#[test]
fn rejects_server_hello_with_nonempty_session_id_echo() {
    let mut rng = crate::test_util::drbg(b"sh-sid-echo", b"nonce");
    let mut client = ClientConnection::new(
        CompiledClient::trusting(RootCertStore::new()),
        host("h"),
        &mut rng,
    )
    .unwrap();
    let _ = client.write_tls();

    // A ServerHello with a non-HRR random, a non-empty session_id, and an
    // otherwise plausible suite. The session_id echo check fires before any
    // suite/version/key_share processing, so this minimal SH reaches it.
    let sh = ServerHello {
        random: crate::tls::codec::ServerRandom([0x11; 32]),
        session_id: alloc::vec![0xab; 4].into(), // non-empty: we offered empty
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![(ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04],)],
    };
    let raw = sh.encode();
    assert_eq!(
        client.receive_hello(&raw),
        Err(Fault::SessionIdEcho(Message::ServerHello).into())
    );
}

#[test]
fn alpn_is_unsettled_when_encrypted_extensions_are_refused() {
    let mut rng = crate::test_util::drbg(b"alpn13", b"nonce");
    let mut config = CompiledClient::trusting(RootCertStore::new());
    config.options().alpn_protocols = crate::tls::config::AlpnOffer::of(&[b"h2"]);
    let mut client = ClientConnection::new(config, host("h"), &mut rng).unwrap();
    let mut raw = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS];
    with_len_u24(&mut raw, |body| {
        with_len_u16(body, |extensions| {
            // ALPN selects h2, but the SNI acknowledgement must be empty.
            for (ty, bytes) in [
                ext::alpn_protocols(&[b"h2"]),
                (ExtensionType::SERVER_NAME, alloc::vec![0]),
            ] {
                extensions.extend_from_slice(&ty.codepoint().to_be_bytes());
                with_len_u16(extensions, |out| out.extend_from_slice(&bytes));
            }
        });
    });
    let name = Message::EncryptedExtensions.extension(ExtensionType::SERVER_NAME);
    assert_eq!(
        client.receive_ee(&raw),
        Err(name.breaks(FormRule::NotEmpty))
    );
    assert_eq!(client.alpn_protocol(), None);
}

// RFC 8446 §4.2: a TLS 1.3 handshake message must not contain two
// extensions with the same type. The EE walker rejects duplicates
// with `illegal_parameter`.
#[test]
fn client_rejects_duplicate_ee_extension() {
    let mut rng = crate::test_util::drbg(b"h1-ee-dup", b"nonce");
    let mut config = CompiledClient::trusting(RootCertStore::new());
    // Offer "h2" so the ALPN extension survives the offer-match gate
    // and we actually exercise the duplicate-detection path. (Without
    // this, the second `alpn` is fine on its own but the test would
    // be checking the wrong code path.)
    config.options().alpn_protocols = crate::tls::config::AlpnOffer::of(&[b"h2"]);
    let mut client = ClientConnection::new(config, host("h"), &mut rng).unwrap();
    // One ALPN extension carrying a single protocol "h2".
    // ProtocolNameList: u16 length, then one entry (u8 length || bytes).
    let alpn_body: alloc::vec::Vec<u8> = alloc::vec![
        0x00, 0x03, // protocol_name_list length = 3
        0x02, // entry length 2
        b'h', b'2',
    ];
    // Wire bytes for one extension: type(2) || length(2) || body.
    let mut ext = alloc::vec::Vec::new();
    ext.extend_from_slice(&(ExtensionType::ALPN.codepoint()).to_be_bytes());
    ext.extend_from_slice(&u16::try_from(alpn_body.len()).unwrap().to_be_bytes());
    ext.extend_from_slice(&alpn_body);
    // Duplicate it.
    let mut all_exts = ext.clone();
    all_exts.extend_from_slice(&ext);
    // EE body = extensions_block_len(2) || all_exts.
    let mut body = alloc::vec::Vec::new();
    body.extend_from_slice(&u16::try_from(all_exts.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&all_exts);
    // Handshake header: msg_type(1=EE)=8 || length_u24 || body.
    let mut raw = alloc::vec::Vec::new();
    raw.push(hs_type::ENCRYPTED_EXTENSIONS);
    raw.push(0x00);
    raw.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    raw.extend_from_slice(&body);

    assert_eq!(
        client.receive_ee(&raw),
        Err(extension(
            Message::EncryptedExtensions,
            ExtensionType::ALPN,
            Twice
        ))
    );
}

/// RFC 8446 §4.3.1: EncryptedExtensions is exactly one
/// extensions vector; bytes after it are a malformed message.
#[test]
fn client_rejects_trailing_bytes_after_ee_extensions() {
    let receive = |raw: &[u8]| {
        let mut rng = crate::test_util::drbg(b"ee-trailing", b"nonce");
        let config = CompiledClient::trusting(RootCertStore::new());
        let mut client = ClientConnection::new(config, host("h"), &mut rng).unwrap();
        client.receive_ee(raw)
    };
    // EE body = extensions_len(2)=0 ‖ one stray byte.
    let body = [0u8, 0, 0xFF];
    let mut raw = alloc::vec![
        hs_type::ENCRYPTED_EXTENSIONS,
        0x00,
        0x00,
        u8::try_from(body.len()).unwrap()
    ];
    raw.extend_from_slice(&body);
    let whole = Message::EncryptedExtensions.field(Field::Body);
    assert_eq!(receive(&raw), Err(whole.breaks(FormRule::Trailing)));
    // Control: the same message without the stray byte parses.
    let raw_ok = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0x00, 0x00, 0x02, 0x00, 0x00];
    receive(&raw_ok).unwrap();
}

/// A client whose clock has no reading and with no configured
/// `verification_time` used to validate the server chain with no
/// reference time at all - every notBefore / notAfter check skipped. It
/// is now `NoVerificationTime`; with a configured time (or a clock
/// reading) the chain passes and the handshake fails only later, on the
/// mismatched CertificateVerify scheme.
#[test]
fn chain_verification_without_a_clock_fails_closed() {
    use straumr_test_support::{HandClock, VALID_FROM};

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
    let verify_body = |time: Option<crate::x509::Time>, clock: bool, body: &[u8]| {
        let mut config = CompiledClient::trusting(roots());
        if let Some(time) = time {
            let options = config.options();
            options.trust.change(|trust| trust.verification_time(time));
        }
        config.options().clock = if clock {
            HandClock::dated(core::time::Duration::from_secs(VALID_FROM + 1))
        } else {
            HandClock::undated()
        };
        let mut rng = crate::test_util::drbg(b"no-clock-13", b"nonce");
        let mut client = ClientConnection::new(config, loopback(), &mut rng).unwrap();
        let certificates = Box::new(ServerCertificates::bare(
            CertChain::new(alloc::vec![der.clone()]).unwrap(),
        ));
        client.pass_hello(|keyed| {
            ClientState::CertificateVerify(keyed, CertificateAnswer::NotAsked, certificates)
        });
        client.handle_handshake_for_test(&message(hs_type::CERTIFICATE_VERIFY, body))
    };
    // CertificateVerify { ecdsa_secp256r1_sha256, 256 zero bytes }:
    // a scheme that cannot match the RSA leaf, so a chain that
    // passes surfaces as `SchemeKey`.
    let misfit = [&[4, 3, 1, 0][..], &[0; 256]].concat();
    let unfit = Err(Fault::SchemeKey(Message::CertificateVerify).into());
    let verify_with = |time, clock| verify_body(time, clock, &misfit);
    let verify = |time| verify_with(time, true);
    let pinned = Some(crate::x509::Time::utc(2025, 6, 1, 0, 0, 0));
    let with_time = verify(pinned);
    assert_eq!(with_time, unfit);

    let no_time = verify(None);

    assert_eq!(no_time, unfit);

    // No pinned time and a clock with no reading: refused before any
    // certificate check, with an error that does not blame the peer.
    assert_eq!(
        verify_with(None, false).err(),
        Some(Error::NoVerificationTime)
    );
    assert_eq!(verify_with(pinned, false), unfit);

    // The vector of the signature belongs to the message, and what is in it does not.
    let length = straumr_crypto::rsa::VerifyError::InvalidLength;
    let invalid = Error::PeerSignatureInvalid(crate::x509::Error::Rsa(length));
    let form = |field, rule| Message::CertificateVerify.field(field).breaks(rule);
    for (vector, expected, alert) in [
        (&[0, 0][..], invalid.clone(), 51),
        (&[0, 1, 0], invalid, 51),
        (&[0, 1], form(Field::Signature, FormRule::Short), 50),
        (&[0, 0, 1], form(Field::Body, FormRule::Trailing), 50),
    ] {
        let body = [&[8, 4], vector].concat();
        let error = verify_body(pinned, true, &body).unwrap_err();
        assert_eq!(error, expected, "{vector:?}");
        assert_eq!(error.alert().as_u8(), alert);
    }
}

/// The manual EncryptedExtensions walk caps the extension count at
/// `MAX_EXTENSIONS` so its linear duplicate scan cannot be driven
/// quadratic by an attacker stuffing tens of thousands of (distinct,
/// otherwise-ignored) extensions into the EE body. The over-limit case
/// is rejected as our limit; exactly `MAX_EXTENSIONS` is fine.
#[test]
fn client_caps_ee_extension_count() {
    let most = crate::tls::limits::MAX_EXTENSIONS.max();

    // Build an EE body with `n` distinct empty extensions of unknown
    // (GREASE-ish) types.
    fn ee_with_n_exts(n: usize) -> alloc::vec::Vec<u8> {
        let mut all_exts = alloc::vec::Vec::new();
        for i in 0..n {
            // Distinct unknown extension type; empty body.
            let ty = 0x1a1a_u16.wrapping_add(u16::try_from(i).unwrap());
            all_exts.extend_from_slice(&ty.to_be_bytes());
            all_exts.extend_from_slice(&0u16.to_be_bytes());
        }
        let mut body = alloc::vec::Vec::new();
        body.extend_from_slice(&u16::try_from(all_exts.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&all_exts);
        let mut raw = alloc::vec::Vec::new();
        raw.push(hs_type::ENCRYPTED_EXTENSIONS);
        raw.push(0x00);
        raw.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        raw.extend_from_slice(&body);
        raw
    }

    // Exactly MAX_EXTENSIONS distinct extensions get through the cap;
    // being unsolicited they are then refused (RFC 8446 §4.2) - but with
    // `unsupported_extension`, not the cap's error.
    let mut rng = crate::test_util::drbg(b"h1-ee-cap-ok", b"nonce");
    let mut client = ClientConnection::new(
        CompiledClient::trusting(RootCertStore::new()),
        host("h"),
        &mut rng,
    )
    .unwrap();
    let err = client.receive_ee(&ee_with_n_exts(most)).unwrap_err();
    assert_eq!(
        err,
        extension(
            Message::EncryptedExtensions,
            ExtensionType::numbered(0x1a1a),
            Unasked
        ),
        "exactly MAX_EXTENSIONS must pass the cap"
    );

    // One more crosses the ceiling.
    let mut rng2 = crate::test_util::drbg(b"h1-ee-cap-bad", b"nonce");
    let mut client2 = ClientConnection::new(
        CompiledClient::trusting(RootCertStore::new()),
        host("h"),
        &mut rng2,
    )
    .unwrap();
    let err = client2.receive_ee(&ee_with_n_exts(most + 1)).unwrap_err();
    assert_eq!(err, Error::Limit(crate::tls::TlsLimit::Extensions));
}

/// A stapled CRL counts on an X.509 leaf whose client asked for one.
/// Unasked it is `unsupported_extension` wherever it is (RFC 8446 §4.2),
/// and asked for but on another entry it is refused rather than
/// overlooked. Verification does not come into it.
#[test]
fn a_stapled_crl_is_taken_from_an_x509_leaf_that_was_asked() {
    // Two entries, or one, with the CRL on the one numbered `at`.
    let certificate = |entries: usize, at: Option<usize>| {
        let crl = [(ExtensionType::STAPLED_CRL, &[0xaa][..])];
        let entries: Vec<_> = (0..entries)
            .map(|index| if at == Some(index) { &crl[..] } else { &[] })
            .collect();
        certificate_body(&entries)
    };
    let unasked = || extension(Message::Certificate, ExtensionType::STAPLED_CRL, Unasked);
    for (asked, at, expected) in [
        (true, None, Ok(None)),
        (true, Some(0), Ok(Some(&[0xaa][..]))),
        (true, Some(1), Err(Fault::CrlAboveLeaf.into())),
        (false, None, Ok(None)),
        (false, Some(0), Err(unasked())),
        (false, Some(1), Err(unasked())),
    ] {
        let mut rng = crate::test_util::drbg(b"crl-placement", b"nonce");
        let config = CompiledClient::trusting(RootCertStore::new())
            .configure(|opts| opts.trust.change(|trust| trust.request_stapled_crl(asked)));
        let mut client = ClientConnection::new(config, host("h"), &mut rng).unwrap();
        client.await_certificate();
        let raw = message(hs_type::CERTIFICATE, &certificate(2, at));
        let result = client.handle_handshake_for_test(&raw);
        assert_eq!(
            result.map(|()| client.shown().crl()),
            expected,
            "{asked} {at:?}"
        );
    }
}

type Extensions<'a> = &'a [(ExtensionType, &'a [u8])];

fn extension_block(extensions: Extensions<'_>) -> Vec<u8> {
    let mut block = Vec::new();
    crate::tls::codec::with_len_u16(&mut block, |b| {
        for (ty, body) in extensions {
            b.extend_from_slice(&ty.codepoint().to_be_bytes());
            crate::tls::codec::with_len_u16(b, |b| b.extend_from_slice(body));
        }
    });
    block
}

/// A server's `Certificate` body, one entry for each list of extensions.
fn certificate_body(entries: &[Extensions<'_>]) -> Vec<u8> {
    let mut body = alloc::vec![0u8];
    with_len_u24(&mut body, |list| {
        for extensions in entries {
            with_len_u24(list, |der| der.extend_from_slice(&[0x30, 0x00]));
            list.extend_from_slice(&extension_block(extensions));
        }
    });
    body
}

const SIGNED_CERTIFICATE_TIMESTAMP: ExtensionType = ExtensionType::numbered(0x0012);
const GREASE: ExtensionType = ExtensionType::numbered(0x1a1a);

/// Every extension of every entry in a server's `Certificate` is judged:
/// one we did not send is `unsupported_extension`, one that has no place
/// there `illegal_parameter` (RFC 8446 §4.2). An OCSP response may be on
/// any certificate, and its framing is read wherever it is.
#[test]
fn every_extension_of_a_server_certificate_is_judged() {
    type Entry<'a> = Extensions<'a>;
    type Case<'a> = (&'a [Entry<'a>], Result<&'a [Option<u8>], Error>);
    const PLAIN: Entry<'_> = &[];
    const OCSP: Entry<'_> = &[(ExtensionType::STATUS_REQUEST, &[1, 0, 0, 1, 0xaa])];
    const OTHER_OCSP: Entry<'_> = &[(ExtensionType::STATUS_REQUEST, &[1, 0, 0, 1, 0xbb])];
    const EMPTY_OCSP: Entry<'_> = &[(ExtensionType::STATUS_REQUEST, &[1, 0, 0, 0])];
    const CUT_OCSP: Entry<'_> = &[(ExtensionType::STATUS_REQUEST, &[1, 0, 0, 2, 0xaa])];
    const CUT_OCSP_UNKNOWN: Entry<'_> = &[
        (ExtensionType::STATUS_REQUEST, &[1, 0, 0, 2, 0xaa]),
        (GREASE, &[]),
    ];
    const NO_OCSP: Entry<'_> = &[(ExtensionType::STATUS_REQUEST, &[2, 0, 0, 1, 0xaa])];
    const SCT: Entry<'_> = &[(SIGNED_CERTIFICATE_TIMESTAMP, &[0, 0])];
    const UNKNOWN: Entry<'_> = &[(GREASE, &[])];
    const ALPN: Entry<'_> = &[(ExtensionType::ALPN, &[0, 3, 2, b'h', b'2'])];
    const COOKIE: Entry<'_> = &[(ExtensionType::COOKIE, &[0, 1, 1])];
    const KEY_SHARE: Entry<'_> = &[(ExtensionType::KEY_SHARE, &[0, 29])];
    const VERSIONS: Entry<'_> = &[(ExtensionType::SUPPORTED_VERSIONS, &[3, 4])];
    let unasked = |ty| Err(extension(Message::Certificate, ty, Unasked));
    let misplaced = |ty| Err(extension(Message::Certificate, ty, Misplaced));
    let form = |field, rule| Err(Message::Certificate.field(field).breaks(rule));
    let foreign = || Err(Fault::StatusType(Message::Certificate).into());
    let cases: &[Case<'_>] = &[
        (&[], form(Field::Certificates, FormRule::Empty)),
        (&[PLAIN, PLAIN], Ok(&[None, None])),
        (&[OCSP, OTHER_OCSP], Ok(&[Some(0xaa), Some(0xbb)])),
        (&[PLAIN, OTHER_OCSP], Ok(&[None, Some(0xbb)])),
        (&[CUT_OCSP], form(Field::StatusResponse, FormRule::Short)),
        (
            &[PLAIN, CUT_OCSP],
            form(Field::StatusResponse, FormRule::Short),
        ),
        (
            &[PLAIN, EMPTY_OCSP],
            form(Field::StatusResponse, FormRule::Empty),
        ),
        (&[NO_OCSP], foreign()),
        (&[PLAIN, NO_OCSP], foreign()),
        (&[SCT], unasked(SIGNED_CERTIFICATE_TIMESTAMP)),
        (&[OCSP, SCT], unasked(SIGNED_CERTIFICATE_TIMESTAMP)),
        (&[UNKNOWN], unasked(GREASE)),
        (&[PLAIN, UNKNOWN], unasked(GREASE)),
        // Whether all of an entry may be there comes before what is in any.
        (&[CUT_OCSP_UNKNOWN], unasked(GREASE)),
        (&[ALPN], unasked(ExtensionType::ALPN)),
        // It has no place there either.
        (&[COOKIE], unasked(ExtensionType::COOKIE)),
        (&[KEY_SHARE], misplaced(ExtensionType::KEY_SHARE)),
        (
            &[PLAIN, VERSIONS],
            misplaced(ExtensionType::SUPPORTED_VERSIONS),
        ),
    ];
    for (index, (entries, expected)) in cases.iter().enumerate() {
        let mut rng = crate::test_util::drbg(b"certificate-extensions", b"nonce");
        // Without a CA to trust it would not ask for OCSP responses.
        let config = CompiledClient::trusting(RootCertStore::new()).configure(|opts| {
            opts.trust = crate::tls::Trust::dangerously_accept_invalid_certificates();
        });
        let mut client = ClientConnection::new(config, host("h"), &mut rng).unwrap();
        client.await_certificate();
        let raw = message(hs_type::CERTIFICATE, &certificate_body(entries));
        let result = client.handle_handshake_for_test(&raw);
        assert_eq!(
            result.map(|()| (0..entries.len())
                .map(|i| client
                    .shown()
                    .chain()
                    .ocsp_response(crate::tls::OcspIndex(i))
                    .map(<[u8]>::to_vec))
                .collect::<Vec<_>>()),
            expected
                .clone()
                .map(|staples| staples.iter().map(|s| s.map(|b| alloc::vec![b])).collect()),
            "case {index}"
        );
    }
}

/// A server may put into a `CertificateRequest` and a `NewSessionTicket`
/// what we never sent. Unknown extensions are ignored there, among them
/// the private code point of the stapled CRL, and known ones that have no
/// place are refused (RFC 8446 §4.2).
#[test]
fn requests_and_tickets_refuse_only_misplaced_extensions() {
    let requested = |extra: &[(ExtensionType, &[u8])]| {
        let mut extensions = alloc::vec![(ExtensionType::SIGNATURE_ALGORITHMS, &[0, 2, 8, 7][..])];
        extensions.extend_from_slice(extra);
        let mut body = alloc::vec![0u8];
        body.extend_from_slice(&extension_block(&extensions));
        crate::tls::codec::parse_certificate_request_13(&body).map(|_| ())
    };
    let ticket = |extensions: &[(ExtensionType, &[u8])]| {
        let mut body = alloc::vec![0, 0, 0, 60, 0, 0, 0, 0, 1, 7, 0, 1, 9];
        body.extend_from_slice(&extension_block(extensions));
        crate::tls::codec::validate_new_session_ticket(&body)
    };
    // Go's server asks for a staple and for timestamps like this.
    for (ty, body) in [
        (ExtensionType::STATUS_REQUEST, &[][..]),
        (SIGNED_CERTIFICATE_TIMESTAMP, &[]),
        (ExtensionType::COMPRESS_CERTIFICATE, &[2, 0, 1]),
        (GREASE, &[]),
        (ExtensionType::STAPLED_CRL, &[]),
    ] {
        assert_eq!(requested(&[(ty, body)]), Ok(()), "{ty:?}");
    }
    let cert = ExtensionType::SIGNATURE_ALGORITHMS_CERT;
    assert_eq!(
        requested(&[(cert, &[0, 0])]),
        Err(Message::CertificateRequest
            .extension(cert)
            .breaks(FormRule::Empty))
    );
    let early = (ExtensionType::EARLY_DATA, &[0, 0, 1, 0][..]);
    assert_eq!(ticket(&[early]), Ok(()));
    assert_eq!(
        ticket(&[(ExtensionType::EARLY_DATA, &[0, 1, 0])]),
        Err(Message::NewSessionTicket
            .extension(ExtensionType::EARLY_DATA)
            .breaks(FormRule::Length))
    );
    let in_request = |ty| Err(extension(Message::CertificateRequest, ty, Misplaced));
    let in_ticket = |ty| Err(extension(Message::NewSessionTicket, ty, Misplaced));
    for ty in [GREASE, ExtensionType::STAPLED_CRL] {
        assert_eq!(ticket(&[(ty, &[])]), Ok(()), "{ty:?}");
    }
    for ty in [
        ExtensionType::KEY_SHARE,
        ExtensionType::SERVER_NAME,
        ExtensionType::ALPN,
    ] {
        assert_eq!(requested(&[(ty, &[])]), in_request(ty));
        assert_eq!(ticket(&[(ty, &[])]), in_ticket(ty));
    }
    assert_eq!(requested(&[early]), in_request(ExtensionType::EARLY_DATA));
    assert_eq!(
        ticket(&[(ExtensionType::STATUS_REQUEST, &[])]),
        in_ticket(ExtensionType::STATUS_REQUEST)
    );
}

/// RFC 8446 §4.3.2 / §4.4.3: `CertificateRequest.signature_algorithms`
/// is mandatory and the client's CertificateVerify MUST use one of the
/// schemes it lists. The client used to ignore the list and sign with
/// its key's own scheme; a key that cannot sign under an offered scheme
/// must instead yield an empty Certificate.
#[test]
fn client_honours_certificate_request_signature_algorithms() {
    use crate::tls::opts::EngineIdentity;

    let cr = |sig_algs: Option<&[u16]>| -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(algs) = sig_algs {
            exts.extend_from_slice(
                &ExtensionType::SIGNATURE_ALGORITHMS
                    .codepoint()
                    .to_be_bytes(),
            );
            let mut list = Vec::new();
            for a in algs {
                list.extend_from_slice(&a.to_be_bytes());
            }
            exts.extend_from_slice(&u16::try_from(list.len() + 2).unwrap().to_be_bytes());
            exts.extend_from_slice(&u16::try_from(list.len()).unwrap().to_be_bytes());
            exts.extend_from_slice(&list);
        }
        let mut body = alloc::vec![0u8]; // empty certificate_request_context
        body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&exts);
        let mut raw = alloc::vec![
            hs_type::CERTIFICATE_REQUEST,
            0,
            0,
            u8::try_from(body.len()).unwrap()
        ];
        raw.extend_from_slice(&body);
        raw
    };
    // P-384, so that a request for P-256 alone does not fit it.
    let client_with_p384 = |tag: &[u8]| {
        let mut rng = crate::test_util::drbg(tag, b"nonce");
        let key =
            straumr_crypto::ec::EcdsaPrivateKey::try_generate(CurveId::P384, &mut rng).unwrap();
        let cc = EngineIdentity::with_ecdsa(alloc::vec![alloc::vec![0x30, 0x00]], key);
        let config = CompiledClient::trusting(RootCertStore::new())
            .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc)));
        let mut c = ClientConnection::new(config, host("h"), &mut rng).unwrap();
        c.await_certificate();
        c
    };

    // The key's scheme is offered: it is what we will sign with.
    let mut client = client_with_p384(b"cr-offered");
    let raw = cr(Some(&[
        SignatureScheme::ECDSA_SECP256R1_SHA256.codepoint(),
        SignatureScheme::ECDSA_SECP384R1_SHA384.codepoint(),
    ]));
    client.handle_handshake_for_test(&raw).unwrap();
    let ours = Some(Some(SignatureScheme::ECDSA_SECP384R1_SHA384));
    assert_eq!(client.answer(), ours);

    // Not offered: no usable scheme, so the Certificate will be empty.
    let mut client = client_with_p384(b"cr-unoffered");
    let raw = cr(Some(&[SignatureScheme::ECDSA_SECP256R1_SHA256.codepoint()]));
    client.handle_handshake_for_test(&raw).unwrap();
    assert_eq!(client.answer(), Some(None));

    // Nor without a certificate, and there is one request at most all the same.
    let finished = [hs_type::FINISHED, 0, 0, 0];
    let repeated = Fault::Repeated(Message::CertificateRequest);
    let early = |due| Fault::OutOfTurn(Message::Finished, due);
    for (asked, next, expected) in [
        (false, &finished[..], early(Due::CertificateOrRequest)),
        (true, &raw[..], repeated),
        (true, &finished[..], early(Due::Certificate)),
    ] {
        let mut rng = crate::test_util::drbg(b"cr-no-identity", b"nonce");
        let config = CompiledClient::trusting(RootCertStore::new());
        let mut client = ClientConnection::new(config, host("h"), &mut rng).unwrap();
        client.await_certificate();
        if asked {
            client.handle_handshake_for_test(&raw).unwrap();
        }
        assert_eq!(client.answer(), asked.then_some(None));
        let refused = client.handle_handshake_for_test(next);
        assert_eq!(refused, Err(expected.into()));
    }

    // An external key picks its first scheme the server also offered.
    let mut rng = crate::test_util::drbg(b"cr-external", b"nonce");
    let cc = EngineIdentity::with_external(
        external_chain(CurveId::P384),
        alloc::vec![
            SignatureScheme::numbered(0x0808),
            SignatureScheme::ECDSA_SECP384R1_SHA384
        ],
    );
    let mut client = ClientConnection::new(
        CompiledClient::trusting(RootCertStore::new())
            .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(cc))),
        host("h"),
        &mut rng,
    )
    .unwrap();
    client.await_certificate();
    let raw = cr(Some(&[SignatureScheme::ECDSA_SECP384R1_SHA384.codepoint()]));
    client.handle_handshake_for_test(&raw).unwrap();
    let ours = Some(Some(SignatureScheme::ECDSA_SECP384R1_SHA384));
    assert_eq!(client.answer(), ours);

    // No signature_algorithms at all: missing_extension.
    let mut client = client_with_p384(b"cr-missing");
    let raw = cr(None);
    assert_eq!(
        client.handle_handshake_for_test(&raw),
        Err(extension(
            Message::CertificateRequest,
            ExtensionType::SIGNATURE_ALGORITHMS,
            Missing
        ))
    );
}

/// RFC 8446 §4.2: a server MUST NOT answer with an extension the client
/// did not offer, and the client MUST abort with `unsupported_extension`
/// when it does. ServerHello and HelloRetryRequest have a fixed allowed
/// set; EncryptedExtensions is checked against what this ClientHello
/// actually offered.
#[test]
fn client_rejects_unsolicited_extensions() {
    use crate::tls::codec::{CipherSuite, HRR_RANDOM, ServerHello};

    let ee = |exts: &[(u16, Vec<u8>)]| -> Vec<u8> {
        let mut all = Vec::new();
        for (ty, body) in exts {
            all.extend_from_slice(&ty.to_be_bytes());
            all.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
            all.extend_from_slice(body);
        }
        let mut b = Vec::new();
        b.extend_from_slice(&u16::try_from(all.len()).unwrap().to_be_bytes());
        b.extend_from_slice(&all);
        let mut raw = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0];
        raw.extend_from_slice(&u16::try_from(b.len()).unwrap().to_be_bytes());
        raw.extend_from_slice(&b);
        raw
    };
    let fresh = |tag: &[u8]| {
        let mut rng = crate::test_util::drbg(tag, b"nonce");
        ClientConnection::new(
            CompiledClient::trusting(RootCertStore::new()),
            host("h"),
            &mut rng,
        )
        .unwrap()
    };

    // ServerHello carrying ALPN (only legal in EncryptedExtensions).
    let sh = ServerHello {
        random: crate::tls::codec::ServerRandom([0x11; 32]),
        session_id: Default::default(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            ext::alpn_protocols(&[b"h2"]),
        ],
    };
    let raw = sh.encode();
    let mut client = fresh(b"unsol-sh");
    let _ = client.write_tls();
    assert_eq!(
        client.receive_hello(&raw),
        Err(extension(
            Message::ServerHello,
            ExtensionType::ALPN,
            Unasked
        ))
    );

    // A server that selects a PSK nobody offered.
    let sh = ServerHello {
        random: crate::tls::codec::ServerRandom([0x11; 32]),
        session_id: Default::default(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            (ExtensionType::PRE_SHARED_KEY, alloc::vec![0, 0]),
        ],
    };
    let raw = sh.encode();
    let mut client = fresh(b"unsol-psk");
    let _ = client.write_tls();
    assert_eq!(
        client.receive_hello(&raw),
        Err(extension(
            Message::ServerHello,
            ExtensionType::PRE_SHARED_KEY,
            Unasked
        ))
    );

    // HelloRetryRequest carrying `pre_shared_key` (ServerHello-only).
    let hrr = ServerHello {
        random: HRR_RANDOM,
        session_id: Default::default(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            ext::hrr_key_share(crate::tls::NamedGroup::X25519),
            (ExtensionType::PRE_SHARED_KEY, alloc::vec![0, 0]),
        ],
    };
    let raw = hrr.encode();
    let mut client = fresh(b"unsol-hrr");
    let _ = client.write_tls();
    assert_eq!(
        client.receive_hello(&raw),
        Err(extension(
            Message::HelloRetryRequest,
            ExtensionType::PRE_SHARED_KEY,
            Unasked
        ))
    );

    for exts in [
        alloc::vec![(0x0039, alloc::vec![0u8; 4])],
        alloc::vec![(0x0001u16, alloc::vec![0x01u8])], // max_fragment_length
        alloc::vec![(
            ExtensionType::ALPN.codepoint(),
            ext::alpn_protocols(&[b"h2"]).1
        )],
        alloc::vec![(ExtensionType::EARLY_DATA.codepoint(), Vec::new())],
        alloc::vec![(
            ExtensionType::SERVER_CERTIFICATE_TYPE.codepoint(),
            alloc::vec![2]
        )],
        alloc::vec![(
            ExtensionType::CLIENT_CERTIFICATE_TYPE.codepoint(),
            alloc::vec![0]
        )],
    ] {
        let mut client = fresh(b"unsol-ee");
        let _ = client.write_tls();
        let err = client.receive_ee(&ee(&exts)).unwrap_err();
        let ty = ExtensionType::numbered(exts[0].0);
        assert_eq!(err, extension(Message::EncryptedExtensions, ty, Unasked));
    }
    // Offered, but without a place in the message, or malformed there.
    let sh = ServerHello {
        random: crate::tls::codec::ServerRandom([0x11; 32]),
        session_id: Default::default(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            ext::supported_groups_list(&[GroupCode::X25519]),
        ],
    };
    let raw = sh.encode();
    let mut client = fresh(b"misplaced-sh");
    assert_eq!(
        client.receive_hello(&raw),
        Err(extension(
            Message::ServerHello,
            ExtensionType::SUPPORTED_GROUPS,
            Misplaced
        ))
    );
    const EE: Message = Message::EncryptedExtensions;
    for (ty, body, expected) in [
        (
            ExtensionType::KEY_SHARE,
            alloc::vec![0u8, 29],
            extension(EE, ExtensionType::KEY_SHARE, Misplaced),
        ),
        (
            ExtensionType::SERVER_NAME,
            alloc::vec![0],
            EE.extension(ExtensionType::SERVER_NAME)
                .breaks(FormRule::NotEmpty),
        ),
        (
            ExtensionType::SUPPORTED_GROUPS,
            alloc::vec![0, 3, 0, 29],
            EE.extension(ExtensionType::SUPPORTED_GROUPS)
                .breaks(FormRule::Short),
        ),
    ] {
        let mut client = fresh(b"misplaced-ee");
        assert_eq!(
            client.receive_ee(&ee(&[(ty.codepoint(), body)])),
            Err(expected),
            "{ty:?}"
        );
    }
    // Whether all of them may be there comes before what is in any.
    let mut client = fresh(b"unsol-ee-order");
    let result = client.receive_ee(&ee(&[
        (ExtensionType::SERVER_NAME.codepoint(), alloc::vec![0]),
        (ExtensionType::EARLY_DATA.codepoint(), Vec::new()),
    ]));
    assert_eq!(
        result,
        Err(extension(EE, ExtensionType::EARLY_DATA, Unasked))
    );
    // Control: an offered extension (`supported_groups`) is accepted.
    let mut client = fresh(b"unsol-ee-ok");
    let _ = client.write_tls();
    client
        .receive_ee(&ee(&[(
            ExtensionType::SUPPORTED_GROUPS.codepoint(),
            ext::supported_groups_list(&[GroupCode::X25519]).1,
        )]))
        .unwrap();
}

/// RFC 6066 §3: an IP-literal reference identity never goes out as SNI,
/// so a server acknowledging `server_name` in EncryptedExtensions is
/// answering an extension the client did not send.
#[test]
fn client_rejects_sni_ack_when_connecting_by_ip() {
    let mut raw = alloc::vec![hs_type::ENCRYPTED_EXTENSIONS, 0, 0, 6, 0, 4];
    raw.extend_from_slice(&ExtensionType::SERVER_NAME.codepoint().to_be_bytes());
    raw.extend_from_slice(&[0, 0]);
    for (name, expect_ok) in [
        ("example.com", true),
        ("192.0.2.1", false),
        ("2001:db8::1", false),
    ] {
        let mut rng = crate::test_util::drbg(b"sni-ack-ip", b"nonce");
        let mut client = ClientConnection::new(
            CompiledClient::trusting(RootCertStore::new()),
            host(name),
            &mut rng,
        )
        .unwrap();
        let _ = client.write_tls();
        let res = client.receive_ee(&raw);
        if expect_ok {
            res.unwrap();
        } else {
            let expected = extension(
                Message::EncryptedExtensions,
                ExtensionType::SERVER_NAME,
                Unasked,
            );
            assert_eq!(res, Err(expected), "{name}");
        }
    }
}

/// RFC 6066 §3: "Literal IPv4 and IPv6 addresses are not permitted in
/// HostName." Connecting by IP omits `server_name`, on the pure-1.3 and
/// the version-spanning hello alike; a DNS name still sends it.
#[test]
fn client_hello_omits_sni_for_ip_literals() {
    for offer_tls12 in [false, true] {
        for (name, sni) in [
            ("example.com", true),
            ("192.0.2.1", false),
            ("2001:db8::1", false),
            ("::ffff:192.0.2.1", false),
        ] {
            let mut cfg = CompiledClient::trusting(RootCertStore::new());
            if offer_tls12 {
                cfg = cfg.spanning();
            }
            let mut rng = crate::test_util::drbg(b"ch-sni-ip", b"nonce");
            let mut client = ClientConnection::new(cfg, host(name), &mut rng).unwrap();
            let out = client.write_tls();
            let msg = read_record(&out).unwrap().unwrap().fragment.to_vec();
            let ch = ClientHello::decode(&msg[4..]).unwrap();
            assert_eq!(
                ext::find(&ch.extensions, ExtensionType::SERVER_NAME).is_some(),
                sni,
                "{name} (offer_tls12 = {offer_tls12})"
            );
        }
    }
}

const CLIENT_HANDSHAKE: [u8; 32] = [0x44; 32];
const CLIENT_APPLICATION: [u8; 32] = [0x11; 32];
const SERVER_APPLICATION: [u8; 32] = [0x22; 32];

/// One direction of a peer that follows its key updates.
struct Direction {
    secret: TrafficSecret,
    crypter: crate::tls::crypto::RecordCrypter,
}
impl Direction {
    fn new(secret: TrafficSecret) -> Self {
        Self {
            crypter: secret.crypter(),
            secret,
        }
    }
    fn step(&mut self) {
        *self = Self::new(self.secret.next());
    }
    fn seal(&mut self, ct: ContentType, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        self.crypter.encrypt_into(ct, content, &mut out).unwrap();
        out
    }
    fn key_update(&mut self, ask: u8) -> Vec<u8> {
        let out = self.seal(ContentType::Handshake, &[24, 0, 0, 1, ask]);
        self.step();
        out
    }
    /// Takes one record off `wire`.
    fn open(&mut self, wire: &mut Vec<u8>) -> (ContentType, Vec<u8>) {
        let rec = read_record(wire).unwrap().unwrap();
        let mut record = rec.fragment.to_vec();
        let (ct, end) = self
            .crypter
            .decrypt_in_place(&rec.header, &mut record)
            .unwrap();
        drop(wire.drain(..rec.len));
        record.truncate(end);
        (ct, record)
    }
}

/// A client that waits for a signature, behind the Finished of a server.
fn awaiting_signature(seed: &[u8]) -> (ClientConnection, Direction) {
    let mut rng = crate::test_util::drbg(seed, b"nonce");
    let scheme = SignatureScheme::numbered(0x0403);
    let own = crate::tls::opts::EngineIdentity::with_external(
        external_chain(straumr_crypto::ec::CurveId::P256),
        vec![scheme],
    );
    let mut client = ClientConnection::new(
        CompiledClient::trusting(RootCertStore::new())
            .configure(|opts| opts.identity = Some(alloc::sync::Arc::new(own))),
        host("h"),
        &mut rng,
    )
    .unwrap();
    let _ = client.write_tls();
    let server_secret = TrafficSecret::aes128([0x55; 32]);
    let records = &mut client.records;
    records.set_write(TrafficSecret::aes128(CLIENT_HANDSHAKE).crypter());
    records
        .install_handshake_read(Message::ServerHello, server_secret.crypter(), None)
        .unwrap();
    let server = PeerFinished::for_test(VerifiedServer::for_test());
    let read = Box::new(TrafficSecret::aes128(SERVER_APPLICATION));
    records.install_application(&server, read).unwrap();
    let identity = client.side.common.identity.clone().unwrap();
    client.pass_hello(|keyed| {
        ClientState::Signature(Box::new(UnsignedFlight {
            unsigned: Unsigned {
                scheme,
                content: alloc::vec![0x20; 64],
            },
            certificate: certificate_message(None),
            identity,
            tail: Tail {
                exchange: keyed.exchange,
                transcript: keyed.transcript,
                handshake: keyed.client,
                application: Box::new(TrafficSecret::aes128(CLIENT_APPLICATION)),
                exporter: Box::new(ExporterSecret::fixture([0x66; 32])),
                server,
            },
        }))
    });
    assert!(client.pending_signature().is_some());
    let server = Direction::new(TrafficSecret::aes128(SERVER_APPLICATION));
    (client, server)
}

/// A client that waits for the signature of its `CertificateVerify` (external mTLS
/// signer) keeps the rest of its flight. A fatal error
/// or alert used to close the connection but leave that flight in place, so
/// a later `provide_signature` emitted CertificateVerify + Finished,
/// installed application keys and reported the handshake complete on a
/// dead connection. It must refuse and emit nothing.
#[test]
fn provide_signature_after_failure_does_not_resurrect_connection() {
    let check_dead = |client: &mut ClientConnection| {
        assert!(client.pending_signature().is_none());
        assert!(matches!(
            client.provide_signature(&[0x33; 64]),
            Err(Error::InappropriateState)
        ));
        assert!(!client.is_handshake_complete());
        assert!(matches!(client.phase, Phase::Ended));
        assert!(client.send_application_data(b"x").is_err());
        assert!(client.write_tls().is_empty(), "nothing may be emitted");
    };

    // A fatal alert of the peer, and a close_notify before completion. Data
    // that came before them is lost.
    for alert in [
        AlertDescription::HandshakeFailure,
        AlertDescription::CloseNotify,
    ] {
        let (mut client, mut server) = awaiting_signature(b"sig-after-alert");
        client.read_tls(&server.seal(ContentType::ApplicationData, b"early"));
        client.read_tls(&server.key_update(0));
        client.read_tls(&server.seal(ContentType::Alert, &[2, alert.as_u8()]));
        let error = client.process_new_packets().unwrap_err();
        assert_eq!(error, Error::AlertReceived(alert));
        check_dead(&mut client);
        assert!(client.take_received_plaintext().is_empty());
        assert_eq!(client.peer_key_updates(), 1);
    }

    // A local protocol error (`fail()`): the peer sends a message of the
    // handshake once more while our flight is suspended.
    let (mut client, mut server) = awaiting_signature(b"sig-after-fail");
    client.read_tls(&server.seal(ContentType::Handshake, &[20, 0, 0, 0]));
    assert_eq!(
        client.process_new_packets(),
        Err(Fault::AfterFinished(Message::Finished).into())
    );
    let _ = client.write_tls(); // the fatal alert
    check_dead(&mut client);

    // Control: while genuinely suspended, the signature is accepted. No key is known for
    // this identity, so nobody asks whose it is.
    let (mut client, _) = awaiting_signature(b"sig-live");
    supply_signature(&mut client);
    assert!(client.is_handshake_complete());
}

/// The server is past its Finished and uses its application keys, which it may update,
/// while the client still waits for a signature. The two directions do not disturb each
/// other, and nothing the server sent is seen before the handshake is complete.
#[test]
fn a_server_goes_on_while_the_client_waits_for_a_signature() {
    let waiting = || {
        let (mut client, mut server) = awaiting_signature(b"half-rtt");
        let before = client
            .pending_signature()
            .map(|(scheme, content)| (scheme, content.to_vec()));
        client.read_tls(&server.seal(ContentType::ApplicationData, b"one "));
        client.read_tls(&server.key_update(1));
        client.read_tls(&server.seal(ContentType::ApplicationData, b"two "));
        // Half of another update.
        client.read_tls(&server.seal(ContentType::Handshake, &[24, 0]));
        client.process_new_packets().unwrap();
        assert_eq!(
            client.pending_signature(),
            before.as_ref().map(|(s, bytes)| (*s, bytes.as_slice()))
        );
        assert!(client.take_received_plaintext().is_empty());
        for early in [
            client.send_application_data(b"x"),
            client.request_key_update(),
        ] {
            assert_eq!(early, Err(Error::InappropriateState));
        }
        assert!(client.write_tls().is_empty());
        (client, server)
    };

    let (mut client, mut server) = waiting();
    supply_signature(&mut client);
    let mut wire = client.write_tls();
    let mut handshake = Direction::new(TrafficSecret::aes128(CLIENT_HANDSHAKE));
    for message in [11, 15, 20] {
        let (ct, body) = handshake.open(&mut wire);
        assert_eq!((ct, body[0]), (ContentType::Handshake, message));
    }
    // The answer that is owed is no part of the flight.
    assert!(wire.is_empty());
    assert_eq!(client.take_received_plaintext(), b"one two ");

    client.read_tls(&server.seal(ContentType::Handshake, &[0, 1, 0]));
    server.step();
    client.read_tls(&server.seal(ContentType::ApplicationData, b"three"));
    client.process_new_packets().unwrap();
    assert_eq!(client.take_received_plaintext(), b"three");
    assert_eq!(
        (client.peer_key_updates(), client.sent_key_updates()),
        (2, 0)
    );
    // Nor does what is received later call for it, but our own data does: one
    // answer, under the first application key.
    assert!(client.write_tls().is_empty());
    client.send_application_data(b"four").unwrap();
    let mut wire = client.write_tls();
    let mut ours = Direction::new(TrafficSecret::aes128(CLIENT_APPLICATION));
    let answer = (ContentType::Handshake, vec![24, 0, 0, 1, 0]);
    assert_eq!(ours.open(&mut wire), answer);
    ours.step();
    let data = (ContentType::ApplicationData, b"four".to_vec());
    assert_eq!(ours.open(&mut wire), data);
    assert!(wire.is_empty());

    // Also if the first request is complete only behind our Finished.
    let (mut client, mut server) = awaiting_signature(b"straddling");
    let update = server.key_update(1);
    let (most, last) = update.split_at(update.len() - 1);
    client.read_tls(most);
    client.process_new_packets().unwrap();
    supply_signature(&mut client);
    client.write_tls();
    client.read_tls(last);
    client.process_new_packets().unwrap();
    assert_eq!(client.peer_key_updates(), 1);
    assert!(client.write_tls().is_empty());

    // Given up: one alert under the handshake key, and the data is not given out.
    let (mut client, _) = waiting();
    client.abort(AlertDescription::InternalError);
    let mut wire = client.write_tls();
    let mut handshake = Direction::new(TrafficSecret::aes128(CLIENT_HANDSHAKE));
    let alert = (ContentType::Alert, vec![2, 80]);
    assert_eq!(handshake.open(&mut wire), alert);
    assert!(wire.is_empty() && client.take_received_plaintext().is_empty());

    // Closed: the client still follows the server as far as its last alert, and keeps
    // and answers nothing.
    let (mut client, mut server) = waiting();
    // As much as is kept for a reader. It must not hold up what follows.
    client.records.io.app_in = vec![0; crate::tls::limits::MAX_PENDING_PLAINTEXT.max()].into();
    client.send_close_notify().unwrap();
    let mut wire = client.write_tls();
    let mut handshake = Direction::new(TrafficSecret::aes128(CLIENT_HANDSHAKE));
    let goodbye = (ContentType::Alert, vec![1, 0]);
    assert_eq!(handshake.open(&mut wire), goodbye);
    assert!(matches!(client.phase, Phase::Cancelled(None)));
    client.read_tls(&server.seal(ContentType::Handshake, &[0, 1, 1]));
    server.step();
    client.read_tls(&server.seal(ContentType::ApplicationData, b"three"));
    client.process_new_packets().unwrap();
    assert!(client.records.io.app_in.is_empty());
    client.read_tls(&server.seal(ContentType::Alert, &[1, 0]));
    let error = client.process_new_packets().unwrap_err();
    assert_eq!(error, Error::AlertReceived(AlertDescription::CloseNotify));
    assert!(wire.is_empty() && client.write_tls().is_empty());
    assert!(client.take_received_plaintext().is_empty());
}

/// A HelloRetryRequest cookie is echoed verbatim in CH2, so an
/// oversized one used to make the ClientHello encoder overflow its
/// `u16` extensions-block length and panic - a pre-auth remote crash.
/// It must be rejected with `illegal_parameter` instead, as our limit on the body
/// of the extension, before that is read.
#[test]
fn client_rejects_oversized_hrr_cookie() {
    use crate::tls::codec::{CipherSuite, HRR_RANDOM, ServerHello};

    // An `opaque cookie<..>` of 65000 bytes, and one that would be malformed. The body of
    // the last is at the limit, so its form is what is wrong with it.
    let over = Error::Limit(crate::tls::TlsLimit::RetryCookie);
    let empty = Message::HelloRetryRequest
        .extension(ExtensionType::COOKIE)
        .breaks(FormRule::Empty);
    for (length, len, expected) in [
        (65_000u16, 65_000, over.clone()),
        (0, 8191, over),
        (0, 8190, empty),
    ] {
        let mut cookie_body = length.to_be_bytes().to_vec();
        cookie_body.extend(core::iter::repeat_n(0x41u8, len));
        let hrr = ServerHello {
            random: HRR_RANDOM,
            session_id: alloc::vec![].into(),
            cipher_suite: CipherSuite::AES_128_GCM_SHA256,
            extensions: alloc::vec![
                (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
                (ExtensionType::numbered(0x002c), cookie_body),
            ],
        };
        let raw = hrr.encode();
        let mut rng = crate::test_util::drbg(b"hrr-big-cookie", b"nonce");
        let config = CompiledClient::trusting(RootCertStore::new());
        let mut client = ClientConnection::new(config, host("example.com"), &mut rng).unwrap();
        assert_eq!(client.receive_hello(&raw), Err(expected), "{len}");
    }

    // Control: a small cookie is still accepted and echoed.
    let mut rng2 = crate::test_util::drbg(b"hrr-ok-cookie", b"nonce");
    let mut client2 = ClientConnection::new(
        CompiledClient::trusting(RootCertStore::new()),
        host("example.com"),
        &mut rng2,
    )
    .unwrap();
    let _ = client2.write_tls();
    let hrr_ok = ServerHello {
        random: HRR_RANDOM,
        session_id: alloc::vec![].into(),
        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
        extensions: alloc::vec![
            (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04]),
            (
                ExtensionType::numbered(0x002c),
                alloc::vec![0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]
            ),
        ],
    };
    let raw_ok = hrr_ok.encode();
    client2
        .receive_hello(&raw_ok)
        .expect("a normal-sized cookie is processable");
    let reply = client2.write_tls();
    let record = read_record(&reply).unwrap().unwrap();
    assert_eq!(record.content_type, ContentType::Handshake);
    let (kind, body) = read_handshake(record.fragment).unwrap();
    assert_eq!(kind, Message::ClientHello);
    let second = ClientHello::decode(body).unwrap();
    assert_eq!(
        ext::find(&second.extensions, ExtensionType::COOKIE).unwrap(),
        &[0, 4, 0xde, 0xad, 0xbe, 0xef]
    );
}

/// Some servers send tickets to a client that asked for none (wolfSSL
/// does). They are checked and dropped, whatever their size and however
/// long they claim to last, and count as traffic without data.
#[test]
fn unasked_session_tickets_are_dropped() {
    let ticket = |len: usize, lifetime: u32| {
        crate::tls::codec::NewSessionTicket {
            ticket_lifetime: lifetime,
            ticket_age_add: 7,
            ticket_nonce: alloc::vec![0; 8],
            ticket: alloc::vec![0x5a; len],
            extensions: Vec::new(),
        }
        .encode()
    };
    let (mut client, mut server) = awaiting_signature(b"nst-unasked");
    supply_signature(&mut client);
    client.write_tls();
    for (len, lifetime) in [(1, 0), (64, 3600), (60_000, u32::MAX)] {
        client
            .handle_handshake_for_test(&ticket(len, lifetime))
            .unwrap();
    }
    assert_eq!(
        client.handle_handshake_for_test(&ticket(0, 3600)),
        Err(Message::NewSessionTicket
            .field(Field::Ticket)
            .breaks(FormRule::Empty))
    );
    // They are counted where the record layer delivers them.
    let mut record = || server.seal(ContentType::Handshake, &ticket(64, 3600));
    let most = crate::tls::limits::MAX_QUIET_MESSAGES.max();
    for _ in 0..most {
        client.read_tls(&record());
        client.process_new_packets().unwrap();
    }
    client.read_tls(&record());
    let flood = client.process_new_packets().err();
    assert_eq!(
        flood,
        Some(Error::Limit(crate::tls::TlsLimit::QuietMessages))
    );
}

fn supply_signature(client: &mut ClientConnection) {
    let (scheme, content) = client.pending_signature().unwrap();
    assert_eq!(scheme, SignatureScheme::ECDSA_SECP256R1_SHA256);
    let signature = external_key(straumr_crypto::ec::CurveId::P256)
        .sign::<straumr_crypto::hash::Sha256>(content)
        .unwrap()
        .to_der();
    client.provide_signature(&signature).unwrap();
}

fn external_key(curve: straumr_crypto::ec::CurveId) -> straumr_crypto::ec::EcdsaPrivateKey {
    straumr_crypto::ec::EcdsaPrivateKey::from_bytes(curve, &[1]).unwrap()
}

fn external_chain(curve: straumr_crypto::ec::CurveId) -> Vec<Vec<u8>> {
    use crate::x509::{CertSigner, Certificate, DeclaredRole, DistinguishedName};
    let key = external_key(curve);
    let cert = Certificate::fixture_self_hosts(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("client"),
        &crate::test_dates::validity(),
        1,
        DeclaredRole::EndEntity,
        &[],
    )
    .unwrap();
    alloc::vec![cert.to_der().to_vec()]
}
