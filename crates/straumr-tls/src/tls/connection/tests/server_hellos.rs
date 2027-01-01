//! What a client makes of the hello of a server, in both versions. The records are made here, as
//! no server of ours would send them.
use super::*;
use crate::tls::TlsLimit;
use crate::tls::codec::{HRR_RANDOM, ServerRandom};

const PLAIN: ServerRandom = ServerRandom([0x11; 32]);
const AES: CipherSuite = CipherSuite::AES_128_GCM_SHA256;
const RSA12: CipherSuite = CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256;
const ECDSA12: CipherSuite = CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;

/// A client that has said its hello.
fn waiting(versions: &[ProtocolVersion]) -> Peer {
    waiting_with(client_offering(versions, RootCertStore::new()))
}

fn waiting_with(config: ClientTargetBuilder) -> Peer {
    let mut client = Peer::client(config);
    client.pop();
    client
}

fn extension_fault(message: Message, ty: ExtensionType, rule: ExtensionRule) -> Error {
    ProtocolFault::Extension(message, ty, rule).into()
}

/// A hello of a server of TLS 1.2 that does what it has to.
fn hello12(extra: &[codec::RawExtension]) -> Vec<u8> {
    let mut extensions = alloc::vec![
        ext::renegotiation_info_empty(),
        ext::extended_master_secret_empty(),
    ];
    extensions.extend_from_slice(extra);
    hello_of(PLAIN, RSA12, extensions)
}

#[test]
fn tls12_suite_in_a_tls13_answer_is_the_peers_choice() {
    for (random, message) in [
        (PLAIN, Message::ServerHello),
        (HRR_RANDOM, Message::HelloRetryRequest),
    ] {
        let mut client = Peer::client(client_offering(&[V13, V12], RootCertStore::new()));
        let offer = client_hello(&client.pop()).cipher_suites;
        assert!(offer.contains(&ECDSA12));
        let error = client
            .feed(&hello13(random, ECDSA12, Vec::new()))
            .unwrap_err();
        assert_eq!(error, ProtocolFault::SuiteOfTls12(message).into());
        assert_eq!(error.alert(), AlertDescription::IllegalParameter);
    }
}

/// TLS 1.2 must check the suite for that version even on a mixed offer.
#[test]
fn tls13_suite_in_a_tls12_answer_is_an_illegal_parameter() {
    let mut client = Peer::client(client_offering(&[V13, V12], RootCertStore::new()));
    let offer = client_hello(&client.pop()).cipher_suites;
    assert!(offer.contains(&AES));
    let hello = hello_of(
        PLAIN,
        AES,
        alloc::vec![
            ext::renegotiation_info_empty(),
            ext::extended_master_secret_empty(),
        ],
    );
    let error = client.feed(&hello).unwrap_err();
    assert_eq!(error, ProtocolFault::UnofferedSuite12.into());
    assert_eq!(error.alert(), AlertDescription::IllegalParameter);
}

/// Of two things that are wrong with a hello of the server, and which one is told. A
/// HelloRetryRequest follows the same order as a ServerHello.
#[test]
fn the_first_fault_of_a_server_hello_is_told() {
    const SH: Message = Message::ServerHello;
    const HRR: Message = Message::HelloRetryRequest;
    const VERSIONS: ExtensionType = ExtensionType::SUPPORTED_VERSIONS;
    let mut marked = PLAIN;
    marked.0[24..].copy_from_slice(&codec::DOWNGRADE_SENTINEL_TLS12);
    let right = || (VERSIONS, alloc::vec![3, 4]);
    let cut = || (VERSIONS, alloc::vec![3]);
    let short = |message: Message, ty| message.extension(ty).breaks(FormRule::Short);
    let downgrade = || ProtocolFault::DowngradeSentinel.into();
    for (random, suite, extensions, expected, code) in [
        // Not even a selection of TLS 1.3 makes up for the mark.
        (marked, AES, alloc::vec![right()], downgrade(), 47),
        (marked, AES, alloc::vec![cut()], downgrade(), 47),
        (PLAIN, ECDSA12, alloc::vec![cut()], short(SH, VERSIONS), 50),
        (
            HRR_RANDOM,
            ECDSA12,
            alloc::vec![cut()],
            short(HRR, VERSIONS),
            50,
        ),
        (
            HRR_RANDOM,
            ECDSA12,
            Vec::new(),
            VersionFault::RetryWithoutVersion.into(),
            70,
        ),
        (
            HRR_RANDOM,
            AES,
            alloc::vec![
                right(),
                (ExtensionType::COOKIE, alloc::vec![0; 8193]),
                (ExtensionType::KEY_SHARE, alloc::vec![0]),
            ],
            short(HRR, ExtensionType::KEY_SHARE),
            50,
        ),
    ] {
        let mut client = waiting(&[V13, V12]);
        let error = client
            .feed(&hello_of(random, suite, extensions))
            .unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(error.alert().as_u8(), code);
    }
}

/// A handshake record claiming to be a (truncated) ServerHello.
#[test]
fn rejects_garbage_server_hello() {
    let version = Message::ServerHello.field(Field::LegacyVersion);
    assert_eq!(
        waiting(&[V13]).feed(&said(&[hs_type::SERVER_HELLO, 0, 0, 0])),
        Err(version.breaks(FormRule::Short))
    );
}

/// RFC 8446 §4.1.3: the ServerHello MUST echo the ClientHello's `legacy_session_id`. This
/// client always offers an empty one, so a ServerHello that echoes another is a protocol
/// violation and must abort with illegal_parameter. That is looked at before its key_share,
/// which this one does not have.
#[test]
fn rejects_server_hello_with_nonempty_session_id_echo() {
    let mut hello = server_hello(&hello13(PLAIN, AES, Vec::new()));
    hello.session_id = crate::tls::codec::SessionId::of(alloc::vec![0xab; 4]);
    assert_eq!(
        waiting(&[V13]).feed(&said(&hello.encode())),
        Err(ProtocolFault::SessionIdEcho(Message::ServerHello).into())
    );
}

/// RFC 8446 §4.2: a server MUST NOT answer with an extension the client did not offer, and the
/// client MUST abort with `unsupported_extension` when it does. ServerHello and
/// HelloRetryRequest have a fixed allowed set.
#[test]
fn client_rejects_unsolicited_extensions_of_a_server_hello() {
    use ExtensionRule::{Misplaced, Unasked};
    let psk = || (ExtensionType::PRE_SHARED_KEY, alloc::vec![0, 0]);
    let share = || ext::hrr_key_share(NamedGroup::X25519);
    for (random, extensions, ty, rule) in [
        // Only legal in EncryptedExtensions.
        (
            PLAIN,
            alloc::vec![ext::alpn_protocols(&[b"h2"])],
            ExtensionType::ALPN,
            Unasked,
        ),
        // A server that selects a PSK nobody offered.
        (
            PLAIN,
            alloc::vec![psk()],
            ExtensionType::PRE_SHARED_KEY,
            Unasked,
        ),
        // What only a ServerHello may have.
        (
            HRR_RANDOM,
            alloc::vec![share(), psk()],
            ExtensionType::PRE_SHARED_KEY,
            Unasked,
        ),
        // Offered, but without a place in the message.
        (
            PLAIN,
            alloc::vec![ext::supported_groups_list(&[GroupCode::X25519])],
            ExtensionType::SUPPORTED_GROUPS,
            Misplaced,
        ),
    ] {
        let message = if random == HRR_RANDOM {
            Message::HelloRetryRequest
        } else {
            Message::ServerHello
        };
        assert_eq!(
            waiting(&[V13]).feed(&hello13(random, AES, extensions)),
            Err(extension_fault(message, ty, rule))
        );
    }
}

/// A HelloRetryRequest cookie is echoed verbatim in CH2, so an
/// oversized one used to make the ClientHello encoder overflow its
/// `u16` extensions-block length and panic - a pre-auth remote crash.
/// It must be rejected with `illegal_parameter` instead, as our limit on the body
/// of the extension, before that is read.
#[test]
fn client_rejects_oversized_hrr_cookie() {
    // An `opaque cookie<..>` of 65000 bytes, and one that would be malformed. The body of
    // the last is at the limit, so its form is what is wrong with it.
    let over = Error::Limit(TlsLimit::RetryCookie);
    let empty = Message::HelloRetryRequest
        .extension(ExtensionType::COOKIE)
        .breaks(FormRule::Empty);
    for (length, len, expected) in [
        (65_000u16, 65_000, over.clone()),
        (0, 8191, over),
        (0, 8190, empty),
    ] {
        let mut cookie = length.to_be_bytes().to_vec();
        cookie.extend(core::iter::repeat_n(0x41u8, len));
        let retry = server_hello(&hello13(HRR_RANDOM, AES, Vec::new()));
        let mut retry = retry;
        retry.extensions.push((ExtensionType::COOKIE, cookie));
        // More than one record holds.
        let wire: Vec<_> = retry
            .encode()
            .chunks(crate::tls::limits::MAX_PLAINTEXT_FRAGMENT)
            .flat_map(said)
            .collect();
        assert_eq!(waiting(&[V13]).feed(&wire), Err(expected), "{len}");
    }

    // Control: a small cookie is still accepted and echoed.
    let mut client = waiting(&[V13]);
    client
        .feed(&retry_with_cookie(&[0xde, 0xad, 0xbe, 0xef]))
        .unwrap();
    let second = client_hello(&client.pop());
    assert_eq!(
        ext::find(&second.extensions, ExtensionType::COOKIE),
        Some(&[0, 4, 0xde, 0xad, 0xbe, 0xef][..])
    );
}

/// What was settled by a hello that is refused behind it is not told.
#[test]
fn client12_reports_nothing_from_a_refused_server_hello() {
    let limit = crate::tls::RecordSizeLimit::new(256).unwrap();
    let config = client_of(V12, RootCertStore::new())
        .record_size_limit(limit)
        .alpn(names(&[b"http/1.1"]));
    let mut client = waiting_with(config);
    let hello = hello_of(
        PLAIN,
        RSA12,
        alloc::vec![
            ext::renegotiation_info_empty(),
            ext::test_record_limit(512),
            ext::alpn_protocols(&[b"http/1.1"]),
        ],
    );
    assert_eq!(
        client.feed(&hello),
        Err(Error::ExtendedMasterSecretRequired)
    );
    assert!(!client.record_size_limit_negotiated());
    assert_eq!(client.alpn_selected(), None);
}

/// RFC 5246 §7.4.1.4: an extension that answers nothing is
/// `unsupported_extension`, whatever is in it.
#[test]
fn client12_refuses_alpn_it_did_not_offer() {
    let mut client = waiting(&[V12]);
    assert_eq!(
        client.feed(&hello12(&[ext::alpn_protocols(&[b"http/1.1"])])),
        Err(extension_fault(
            Message::ServerHello,
            ExtensionType::ALPN,
            ExtensionRule::Unasked
        ))
    );
    assert_eq!(client.alpn_selected(), None);
}

/// Nor does it take a `record_size_limit` that it did not offer. That is the one extension
/// whose contents are read first, so one that is also malformed is `decode_error`.
#[test]
fn client12_reads_an_unasked_record_size_limit_first() {
    const LIMIT: ExtensionType = ExtensionType::RECORD_SIZE_LIMIT;
    const SH: Message = Message::ServerHello;
    let unasked = extension_fault(SH, LIMIT, ExtensionRule::Unasked);
    let short = SH.extension(LIMIT).breaks(FormRule::Short);
    let small = ProtocolFault::RecordSizeLimit(SH).into();
    for (body, expected, code) in [
        (&[1, 0][..], unasked, 110),
        (&[1], short, 50),
        (&[0, 63], small, 47),
    ] {
        let hello = hello12(&[(LIMIT, body.to_vec())]);
        let error = waiting(&[V12]).feed(&hello).unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(error.alert().as_u8(), code);
    }
}

/// A message that says it has 16 MiB is refused before any of it is kept.
#[test]
fn client12_refuses_a_giant_message_at_its_header() {
    assert_eq!(
        waiting(&[V12]).feed(&said(&[hs_type::SERVER_HELLO, 0xff, 0xff, 0xff])),
        Err(Error::Limit(TlsLimit::HandshakeMessage))
    );
}

/// Some servers say which groups they have. That is checked and does not change what the client
/// offered: with a server that names another group, the one that was offered is used.
#[test]
fn client12_checks_but_does_not_adopt_a_groups_echo() {
    let ty = ExtensionType::SUPPORTED_GROUPS;
    let place = Message::ServerHello.extension(ty);
    let groups = ext::supported_groups_list(&[GroupCode::X25519]);
    let different = ext::supported_groups_list(&[GroupCode::SECP384R1]);
    for (extra, expected) in [
        (alloc::vec![groups.clone()], Ok(())),
        (alloc::vec![different], Ok(())),
        (
            alloc::vec![(ty, alloc::vec![0, 0])],
            Err(place.breaks(FormRule::Empty)),
        ),
        (
            alloc::vec![groups.clone(), groups],
            Err(extension_fault(
                Message::ServerHello,
                ty,
                ExtensionRule::Twice,
            )),
        ),
    ] {
        let (server, der) = rsa_server(V12);
        let client = client_of(V12, roots_of(&der)).offering(&[RSA12], &[GroupCode::X25519]);
        let Answered {
            mut client,
            mut flight,
            ..
        } = answered(client, server);
        let mut hello = server_hello(&said(&flight[0].content));
        hello.extensions.extend(extra);
        flight[0].content = hello.encode();
        let wire: Vec<_> = flight.iter().flat_map(|sent| said(&sent.content)).collect();
        // It answers the whole flight, whose key exchange is with X25519. That the two ends
        // have seen another hello would come out at the Finished.
        assert_eq!(client.feed(&wire), expected);
        let answer = if expected.is_ok() {
            ContentType::Handshake
        } else {
            ContentType::Alert
        };
        assert_eq!(client.pop()[0], answer.as_u8());
    }
}

/// A ServerHello picking an unsupported cipher suite is rejected with
/// `illegal_parameter`, also if it has no extended master secret.
#[test]
fn client12_rejects_unknown_suite() {
    let secure = alloc::vec![ext::renegotiation_info_empty()];
    assert_eq!(
        waiting(&[V12]).feed(&hello_of(PLAIN, CipherSuite::numbered(0xfefe), secure)),
        Err(ProtocolFault::UnofferedSuite12.into())
    );
}

/// RFC 5746 §3.4: a ServerHello missing `renegotiation_info` is rejected.
#[test]
fn client12_rejects_missing_renegotiation_info() {
    assert_eq!(
        waiting(&[V12]).feed(&hello_of(PLAIN, RSA12, Vec::new())),
        Err(ProtocolFault::NoSecureRenegotiation.into())
    );
}

/// RFC 7627 §5.3: where the secret has to be extended, which is the default, a ServerHello that
/// omits the echo of `extended_master_secret` is rejected with `handshake_failure`. Without it
/// the master secret is not bound to the handshake transcript, which opens the
/// triple-handshake family of attacks. A client that does not insist goes on.
#[test]
fn client12_rejects_server_omitting_extended_master_secret_by_default() {
    for required in [true, false] {
        let config = client_of(V12, RootCertStore::new()).require_extended_master_secret(required);
        let mut client = waiting_with(config);
        let secure = alloc::vec![ext::renegotiation_info_empty()];
        let heard = client.feed(&hello_of(PLAIN, RSA12, secure));
        if required {
            assert_eq!(heard, Err(Error::ExtendedMasterSecretRequired));
            continue;
        }
        heard.unwrap();
        // The Certificate is due.
        let done = client.feed(&said(&message(hs_type::SERVER_HELLO_DONE, &[])));
        let due = crate::tls::Due::Certificate;
        let early = ProtocolFault::OutOfTurn(Message::ServerHelloDone, due);
        assert_eq!(done, Err(early.into()));
    }
}

/// A ServerHello selecting TLS 1.3 via `supported_versions` from a 1.2
/// client is rejected (we never offered the extension, so a server
/// echoing one is misbehaving).
#[test]
fn client12_rejects_tls13_supported_versions() {
    let versions = (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![3, 4]);
    assert_eq!(
        waiting(&[V12]).feed(&hello12(&[versions])),
        Err(VersionFault::ServerHello12Extension.into())
    );
}

/// RFC 5246 §6.2.1: a zero-length plaintext Handshake fragment must be
/// rejected, not silently absorbed into the reassembly buffer (an
/// attacker could otherwise stream empty records for free).
#[test]
fn client12_rejects_empty_handshake_fragment() {
    for mut client in [waiting(&[V12]), fixtures::greeted(V12).0] {
        let refused = Err(RecordRule::EmptyHandshake.into());
        assert_eq!(client.feed(&said(&[])), refused);
    }
}

/// A fatal-level `user_canceled` / `no_renegotiation` alert is fatal:
/// only the warning level is the benign case RFC 5246 §7.2.1 describes.
#[test]
fn client12_treats_fatal_level_warning_alerts_as_fatal() {
    let canceled = AlertDescription::UserCanceled;
    for (level, fatal, greeted) in [
        (1, false, false),
        (2, true, false),
        (1, false, true),
        (2, true, true),
    ] {
        let mut client = if greeted {
            fixtures::greeted(V12).0
        } else {
            waiting(&[V12])
        };
        let heard = client.feed(&record(ContentType::Alert, &[level, canceled.as_u8()]));
        if fatal {
            assert_eq!(heard.unwrap_err().peer_alert(), Some(canceled));
        } else {
            // Ignored, the handshake is still running.
            heard.unwrap();
        }
        assert_eq!(client.ended(), fatal);
    }
}

/// This client asks for no session ticket. A server may announce one only
/// to a client that did (RFC 5246 §7.4.1.4), and may send one only once
/// announced (RFC 5077 §3.3), so both are refused.
#[test]
fn client12_refuses_a_session_ticket() {
    let announced = hello12(&[(ExtensionType::SESSION_TICKET, Vec::new())]);
    assert_eq!(
        waiting(&[V12]).feed(&announced),
        Err(extension_fault(
            Message::ServerHello,
            ExtensionType::SESSION_TICKET,
            ExtensionRule::NotOfTls12
        ))
    );

    let (mut client, mut server) = ends(V12);
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    client.pop();
    // NewSessionTicket { lifetime_hint = 3600, ticket = 0xEE * 16 }.
    let mut ticket = alloc::vec![0, 0, 0x0e, 0x10, 0, 16];
    ticket.extend_from_slice(&[0xee; 16]);
    let ticket = message(hs_type::NEW_SESSION_TICKET, &ticket);
    let early = ProtocolFault::OutOfTurn(Message::NewSessionTicket, crate::tls::Due::Finished);
    assert_eq!(client.feed(&said(&ticket)), Err(early.into()));
}

/// RFC 9113 §9.2.2 has a suite and a curve that have to be available for h2, even if the server
/// prefers another suite. A client cannot offer h2 without them.
#[test]
fn tls12_h2_requires_the_baseline_in_the_offer() {
    use crate::tls::Http2Baseline as Lacks;
    let chosen = CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384;
    let (x, p256) = (GroupCode::X25519, GroupCode::SECP256R1);
    let p384 = GroupCode::SECP384R1;
    for (suites, groups, lacks) in [
        (&[chosen, RSA12][..], &[x, p256][..], None),
        (&[chosen, RSA12], &[p384], None),
        (&[chosen], &[p384], Some(Lacks::Suite)),
        (&[chosen, RSA12], &[x], Some(Lacks::Curve)),
        (&[chosen], &[x, p256], Some(Lacks::Suite)),
        (&[chosen], &[x], Some(Lacks::Both)),
    ] {
        let config = client_of(V12, RootCertStore::new())
            .offering(suites, groups)
            .alpn(names(&[b"h2"]));
        if let Some(lacks) = lacks {
            assert_eq!(config.check(), Err(ConfigError::Http2Baseline(lacks)));
            continue;
        }
        let mut client = waiting_with(config);
        let extensions = alloc::vec![
            ext::renegotiation_info_empty(),
            ext::extended_master_secret_empty(),
            ext::alpn_protocols(&[b"h2"]),
        ];
        client.feed(&hello_of(PLAIN, chosen, extensions)).unwrap();
        assert_eq!(client.alpn_selected(), Some(crate::ALPN_H2));
    }
}
