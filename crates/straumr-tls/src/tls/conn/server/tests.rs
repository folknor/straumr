use super::*;
use crate::test_util::rsa_test_key_a;
use crate::tls::ContentType;
use crate::tls::codec::read_record;
use crate::tls::refusal::expect::{Fault, *};
use crate::tls::{FormRule, KeyShareRule, ProtocolFault, RecordRule};
use crate::x509::{Certificate, DistinguishedName, Time, Validity};
use straumr_crypto::hash::Sha256;
use straumr_crypto::rsa::RsaPrivateKey;
use straumr_test_support::from_hex_vec;

/// That the hello has no such extension.
fn missing(ty: ExtensionType) -> Error {
    ProtocolFault::Extension(Message::ClientHello, ty, ExtensionRule::Missing).into()
}

/// An RNG that returns a fixed script of bytes, then zeros - to reproduce
/// the RFC 8448 server random and ephemeral key exactly.
struct ScriptedRng {
    data: Vec<u8>,
    pos: usize,
}
impl straumr_crypto::rng::CryptoRng for ScriptedRng {}
impl RngCore for ScriptedRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), straumr_crypto::rng::RngError> {
        for b in dest.iter_mut() {
            *b = self.data.get(self.pos).copied().unwrap_or(0);
            self.pos += 1;
        }
        Ok(())
    }
}

fn test_server_config() -> ServerConfig {
    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("straumr test server");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
    let boxed = RsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    ServerConfig::with_rsa(alloc::vec![cert.to_der().to_vec()], boxed)
}

// RFC 8448 §3: feed the exact ClientHello and seed the server's random and
// ephemeral key; the emitted ServerHello and derived server handshake
// traffic secret must match the trace byte-for-byte.
#[test]
fn rfc8448_server_hello_byte_exact() {
    let client_hello = from_hex_vec(include_str!(
        "../../../../testdata/rfc8448_client_hello.hex"
    ));
    let expected_sh = from_hex_vec(include_str!(
        "../../../../testdata/rfc8448_server_hello.hex"
    ));

    // Script: server random (from the trace ServerHello) || server x25519
    // private key (from the trace).
    let server_random =
        from_hex_vec("a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e26928");
    let server_priv =
        from_hex_vec("b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e");
    let mut script = server_random;
    script.extend_from_slice(&server_priv);
    let rng = ScriptedRng {
        data: script,
        pos: 0,
    };

    // The trace negotiates AES-128-GCM, whatever this CPU would prefer, and
    // X25519, though its client supports P-384 as well.
    let mut config = test_server_config().with_groups(alloc::vec![NamedGroup::X25519]);
    config.cipher_suites = alloc::vec![crate::tls::SupportedCipherSuite::Aes128GcmSha256.params()];
    let mut server = ServerConnection::new(config, rng);

    // Frame the ClientHello as a plaintext handshake record and feed it.
    let mut record = alloc::vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&u16::try_from(client_hello.len()).unwrap().to_be_bytes());
    record.extend_from_slice(&client_hello);
    server.read_tls(&record);
    server.process_new_packets().unwrap();

    // The first emitted record is the plaintext ServerHello.
    let out = server.write_tls();
    let rec = read_record(&out).unwrap().unwrap();
    assert_eq!(rec.content_type, ContentType::Handshake);
    assert_eq!(rec.fragment, &expected_sh[..]);

    // And the derived server handshake traffic secret matches the trace.
    assert_eq!(
        server.server_handshake_traffic_secret().unwrap().as_slice(),
        from_hex_vec("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
    );
}

/// A server flight suspended for an external `CertificateVerify`
/// signature must not outlive the connection: once a fatal error has
/// parked the engine in `Closed`, `provide_signature` is refused instead
/// of emitting CertificateVerify + Finished and reviving the handshake.
#[test]
fn provide_signature_cannot_revive_a_closed_connection() {
    let client_hello = from_hex_vec(include_str!(
        "../../../../testdata/rfc8448_client_hello.hex"
    ));
    let chain = test_server_config().identity.chain().to_vec();
    // rsa_pss_rsae_sha256, which the RFC 8448 ClientHello offers.
    let cfg = ServerConfig::with_external(chain, alloc::vec![SignatureScheme::RSA_PSS_RSAE_SHA256])
        .with_groups(alloc::vec![NamedGroup::X25519]);
    let mut server = ServerConnection::new(
        cfg,
        ScriptedRng {
            data: alloc::vec![0u8; 64],
            pos: 0,
        },
    );

    let mut record = alloc::vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&u16::try_from(client_hello.len()).unwrap().to_be_bytes());
    record.extend_from_slice(&client_hello);
    server.read_tls(&record);
    server.process_new_packets().unwrap();
    assert!(server.state == State::AwaitingCertVerifySignature);
    assert!(server.pending_signature().is_some());
    let _ = server.write_tls();

    // No message may come now, by the state alone. In plaintext the record is refused before.
    assert_eq!(
        server.dispatch_handshake(&[hs_type::FINISHED, 0, 0, 0]),
        Err(ProtocolFault::BeforeServerFinished(Message::Finished).into())
    );

    // A stray plaintext handshake message while suspended is fatal and
    // closes the connection, taking the parked flight with it.
    server.read_tls(&[0x16, 0x03, 0x03, 0, 4, hs_type::FINISHED, 0, 0, 0]);
    assert_eq!(
        server.process_new_packets(),
        Err(RecordRule::PlaintextHandshake.into())
    );
    assert!(matches!(
        server.state,
        State::Closed(Closed {
            reason: CloseReason::Failed,
            completed: false
        })
    ));
    assert!(server.pending_signature().is_none());
    let _ = server.write_tls();

    // The late signature is refused and emits nothing.
    assert!(matches!(
        server.provide_signature(&[0u8; 256]),
        Err(Error::InappropriateState)
    ));
    assert!(matches!(
        server.state,
        State::Closed(Closed {
            reason: CloseReason::Failed,
            completed: false
        })
    ));
    assert!(!server.wants_write());
}

/// RFC 8446 §5: "If an implementation detects a change_cipher_spec
/// record received before the first ClientHello message ... it MUST be
/// treated as an unexpected record type." The server used to drop it as
/// middlebox noise.
#[test]
fn ccs_before_the_first_client_hello_is_unexpected() {
    let rng = ScriptedRng {
        data: Vec::new(),
        pos: 0,
    };
    let mut server = ServerConnection::new(test_server_config(), rng);
    server.read_tls(&[20, 0x03, 0x03, 0, 1, 1]);
    assert_eq!(
        server.process_new_packets(),
        Err(RecordRule::ChangeCipherSpecTurn.into())
    );
}

// RFC 8446 §4.2.11: pre_shared_key MUST be the last extension in the
// ClientHello.
#[test]
fn server_rejects_psk_not_last_in_clienthello() {
    use crate::tls::codec::{CipherSuite, ClientHello, ExtensionType};

    let rng = ScriptedRng {
        data: alloc::vec![0u8; 256],
        pos: 0,
    };
    let mut server = ServerConnection::new(test_server_config(), rng);

    // A CH whose extension list is `[PRE_SHARED_KEY, KEY_SHARE]` - PSK
    // is NOT the last extension. The placement check fires before its body
    // is read.
    let psk_body: alloc::vec::Vec<u8> = alloc::vec![0u8; 4];
    let ks_body: alloc::vec::Vec<u8> = alloc::vec![0u8; 2];
    let ch = ClientHello {
        legacy_version: 0x0303,
        random: [0x11; 32],
        session_id: alloc::vec::Vec::new(),
        cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
        extensions: alloc::vec![
            (ExtensionType::PRE_SHARED_KEY, psk_body),
            (ExtensionType::KEY_SHARE, ks_body),
        ],
    };
    let raw = ch.encode();
    // raw = msg_type(1) || length(3) || body. Body is raw[4..].
    let body = &raw[4..];
    let err = server
        .on_client_hello(hs_type::CLIENT_HELLO, body, &raw)
        .unwrap_err();
    assert_eq!(err, ProtocolFault::PskOrder.into());
}

/// Feeds a forged TLS 1.3 ClientHello carrying exactly `extensions` to a
/// fresh server and returns the handshake error (if any).
fn forged_ch_result(
    extensions: alloc::vec::Vec<(crate::tls::codec::ExtensionType, alloc::vec::Vec<u8>)>,
) -> Result<(), Error> {
    use crate::tls::codec::{CipherSuite, ClientHello};
    let rng = ScriptedRng {
        data: alloc::vec![0u8; 256],
        pos: 0,
    };
    let mut server = ServerConnection::new(test_server_config(), rng);
    let ch = ClientHello {
        legacy_version: 0x0303,
        random: [0x22; 32],
        session_id: alloc::vec::Vec::new(),
        cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
        extensions,
    };
    let raw = ch.encode();
    server.on_client_hello(hs_type::CLIENT_HELLO, &raw[4..], &raw)
}

#[test]
fn hello_form_checks_keep_their_alert_precedence() {
    let malformed_versions = (ExtensionType::SUPPORTED_VERSIONS, alloc::vec![3, 3, 4, 0]);
    let bad_psk = (ExtensionType::PRE_SHARED_KEY, Vec::new());
    // A misplaced PSK is refused before errors in its lists or the versions.
    assert_eq!(
        forged_ch_result(alloc::vec![bad_psk, malformed_versions.clone()]),
        Err(ProtocolFault::PskOrder.into())
    );
    // Version decoding comes before checking for a missing key share.
    assert_eq!(
        forged_ch_result(alloc::vec![malformed_versions]),
        Err(Message::ClientHello
            .extension(ExtensionType::SUPPORTED_VERSIONS)
            .breaks(FormRule::CutEntry))
    );
    // The pair is mandatory before either member's body is interpreted.
    assert_eq!(
        forged_ch_result(alloc::vec![
            ext::client_supported_versions(),
            (ExtensionType::KEY_SHARE, Vec::new())
        ]),
        Err(missing(ExtensionType::SUPPORTED_GROUPS))
    );
}

/// The extension set of a well-formed TLS 1.3 ClientHello: every
/// mandatory extension (RFC 8446 §9.2) plus `psk_key_exchange_modes`.
/// The §9.2 tests below drop one entry at a time.
fn well_formed_ch_extensions()
-> alloc::vec::Vec<(crate::tls::codec::ExtensionType, alloc::vec::Vec<u8>)> {
    alloc::vec![
        ext::client_supported_versions(),
        ext::supported_groups_list(&[NamedGroup::X25519]),
        ext::signature_algorithms(),
        ext::psk_key_exchange_modes(&[1]),
        ext::client_key_shares(&[(NamedGroup::X25519, alloc::vec![0x42u8; 32])]),
    ]
}

/// The baseline forged CH is accepted, so the negative tests below prove something.
#[test]
fn well_formed_forged_ch_passes_mandatory_extension_checks() {
    assert_eq!(forged_ch_result(well_formed_ch_extensions()), Ok(()));
}

/// RFC 8446 §9.2: a TLS 1.3 ClientHello without `key_share` (and not
/// offering PSK-only key exchange) MUST be refused with
/// `missing_extension`.
#[test]
fn server_missing_extension_when_key_share_absent() {
    let exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
        .into_iter()
        .filter(|(t, _)| *t != ExtensionType::KEY_SHARE && *t != ExtensionType::SUPPORTED_GROUPS)
        .collect();
    let err = forged_ch_result(exts).unwrap_err();
    assert_eq!(err, ProtocolFault::NoKeyExchange.into());
    assert_eq!(err.alert().as_u8(), 109);
}

/// RFC 8446 §9.2: `supported_groups` without `key_share` is
/// `missing_extension`.
#[test]
fn server_missing_extension_when_key_share_absent_but_groups_present() {
    let exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
        .into_iter()
        .filter(|(t, _)| *t != ExtensionType::KEY_SHARE)
        .collect();
    let err = forged_ch_result(exts).unwrap_err();
    assert_eq!(err, missing(ExtensionType::KEY_SHARE));
    assert_eq!(err.alert().as_u8(), 109);
}

/// RFC 8446 §9.2: `key_share` without `supported_groups` is
/// `missing_extension`.
#[test]
fn server_missing_extension_when_supported_groups_absent() {
    let exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
        .into_iter()
        .filter(|(t, _)| *t != ExtensionType::SUPPORTED_GROUPS)
        .collect();
    let err = forged_ch_result(exts).unwrap_err();
    assert_eq!(err, missing(ExtensionType::SUPPORTED_GROUPS));
    assert_eq!(err.alert().as_u8(), 109);
}

/// Feeds a forged TLS 1.3 ClientHello advertising `groups` and sharing
/// `shares` to a default-config server and returns the server with the
/// handshake result.
fn default_server_after_ch(
    groups: &[NamedGroup],
    shares: &[(NamedGroup, Vec<u8>)],
) -> (
    ServerConnection<straumr_crypto::rng::HmacDrbg<Sha256>>,
    Result<(), Error>,
) {
    let rng = crate::test_util::drbg(b"default-server", b"nonce");
    let mut server = ServerConnection::new(test_server_config(), rng);
    let raw = forged_hello(groups, shares).encode();
    let res = server.on_client_hello(hs_type::CLIENT_HELLO, &raw[4..], &raw);
    (server, res)
}

fn forged_hello(groups: &[NamedGroup], shares: &[(NamedGroup, Vec<u8>)]) -> ClientHello {
    ClientHello {
        legacy_version: 0x0303,
        random: [0x22; 32],
        session_id: alloc::vec::Vec::new(),
        cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
        extensions: alloc::vec![
            ext::client_supported_versions(),
            ext::supported_groups_list(groups),
            ext::signature_algorithms(),
            ext::client_key_shares(shares),
        ],
    }
}

/// RFC 8446 §4.1.1 / §4.2.8: with no group list configured, a client
/// that advertises an implemented group but sends no share for it (here
/// an empty `key_share`) MUST get a HelloRetryRequest, not
/// `handshake_failure`.
#[test]
fn default_server_retries_on_empty_key_share() {
    let (server, res) = default_server_after_ch(&[NamedGroup::SECP384R1], &[]);
    res.expect("an empty key_share must trigger a HelloRetryRequest");
    assert!(server.state == State::WaitClientHelloRetry);
    assert!(matches!(
        server.hrr,
        Some(Retry::Requested {
            group: NamedGroup::SECP384R1,
            ..
        })
    ));
}

#[test]
fn shares_are_an_ordered_subset_of_supported_groups() {
    let groups = [NamedGroup::X25519, NamedGroup::SECP256R1];
    let share = (groups[0], alloc::vec![42;32]);
    let p256 = (groups[1], alloc::vec![4;65]);
    for (list, fault) in [
        (
            [share.clone(), share.clone()],
            ProtocolFault::DuplicateShare,
        ),
        ([p256, share.clone()], ProtocolFault::ShareOrder),
    ] {
        assert_eq!(default_server_after_ch(&groups, &list).1, Err(fault.into()));
    }
    assert_eq!(
        default_server_after_ch(&groups[1..], &[share]).1,
        Err(ProtocolFault::ShareOrder.into())
    );
}

/// A share for `group` that is a valid public key. The hybrid's ML-KEM half is
/// one of a client's own.
fn valid_share(group: NamedGroup) -> (NamedGroup, Vec<u8>) {
    let mut rng = crate::test_util::drbg(b"valid-share", b"nonce");
    let mut point = |curve| {
        EcdhPrivateKey::try_generate(curve, &mut rng)
            .unwrap()
            .public_key()
            .to_sec1()
    };
    let share = match group {
        NamedGroup::SECP256R1 => point(CurveId::P256),
        NamedGroup::SECP384R1 => point(CurveId::P384),
        NamedGroup::X25519 => X25519PrivateKey::try_generate(&mut rng)
            .unwrap()
            .public_key()
            .as_bytes()
            .to_vec(),
        _ => {
            let (_, key) = straumr_crypto::mlkem::MlKem768DecapsKey::from_seeds(&[1; 32], &[2; 32]);
            let mut share = key.to_bytes().to_vec();
            share.extend_from_slice(&valid_share(NamedGroup::X25519).1);
            share
        }
    };
    (group, share)
}

/// The server takes its best group of those the client supports, whatever the
/// client prefers, and asks for a share rather than take a worse one it has.
#[test]
fn the_best_common_group_wins_shared_or_not() {
    use NamedGroup as G;
    const HYBRID: G = G::X25519MLKEM768;
    const GREASE: G = NamedGroup::numbered(0x0a0a);
    for (supported, shared, expected, retry) in [
        // The best one is shared, and last on the client's list.
        (
            &[G::X25519, G::SECP384R1, HYBRID][..],
            &[G::X25519, G::SECP384R1, HYBRID][..],
            HYBRID,
            false,
        ),
        (
            &[G::X25519, G::SECP384R1],
            &[G::X25519, G::SECP384R1],
            G::SECP384R1,
            false,
        ),
        (&[GREASE, G::X25519], &[G::X25519], G::X25519, false),
        // The best one is not shared, and others are.
        (&[HYBRID, G::X25519], &[G::X25519], HYBRID, true),
        (
            &[HYBRID, G::SECP384R1, G::X25519],
            &[G::SECP384R1, G::X25519],
            HYBRID,
            true,
        ),
        (
            &[G::X25519, G::SECP256R1, G::SECP384R1],
            &[G::X25519],
            G::SECP384R1,
            true,
        ),
        // A share for a group that this server does not use.
        (&[G::SECP256R1, G::X25519], &[G::SECP256R1], G::X25519, true),
        (&[G::X25519], &[], G::X25519, true),
    ] {
        let shares: Vec<_> = shared.iter().map(|&g| valid_share(g)).collect();
        let (server, result) = default_server_after_ch(supported, &shares);
        let context = alloc::format!("{supported:?} {shared:?}");
        assert_eq!(result, Ok(()), "{context}");
        if retry {
            assert!(server.state == State::WaitClientHelloRetry, "{context}");
            assert!(
                matches!(server.hrr, Some(Retry::Requested { group, .. }) if group == expected),
                "{context}"
            );
            assert_eq!(server.negotiated_group, None, "{context}");
        } else {
            assert!(server.hrr.is_none(), "{context}");
            assert_eq!(server.negotiated_group, Some(expected), "{context}");
        }
    }
}

/// The second hello has exactly one share, for the group that was asked for,
/// and is otherwise the first one, with every extension in its place.
#[test]
fn the_second_hello_answers_what_was_asked() {
    const X: NamedGroup = NamedGroup::X25519;
    const P: NamedGroup = NamedGroup::SECP384R1;
    let answer = |change: &dyn Fn(&mut ClientHello), shares: &[NamedGroup]| {
        let (mut server, first) = default_server_after_ch(&[X, P], &[valid_share(X)]);
        assert_eq!(first, Ok(()));
        assert!(server.state == State::WaitClientHelloRetry);
        let shares: Vec<_> = shares.iter().map(|&g| valid_share(g)).collect();
        let mut hello = forged_hello(&[X, P], &shares);
        change(&mut hello);
        let raw = hello.encode();
        let result = server.on_client_hello_retry(hs_type::CLIENT_HELLO, &raw[4..], &raw);
        result.map(|()| server.negotiated_group)
    };
    let same = |_: &mut ClientHello| ();
    assert_eq!(answer(&same, &[P]), Ok(Some(P)));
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
        hello
            .extensions
            .retain(|(ty, _)| *ty != ExtensionType::KEY_SHARE);
    };
    assert_eq!(
        answer(&removed, &[P]),
        Err(missing(ExtensionType::KEY_SHARE))
    );
}

/// RFC 8446 §4.1.4. A retry needs both the outstanding request and
/// the original suite. Only an internal state error can lose either.
#[test]
fn hello_retry_needs_the_saved_request_and_suite() {
    use crate::tls::codec::write_record;
    let x = NamedGroup::X25519;
    let mut record = Vec::new();
    write_record(
        &mut record,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &forged_hello(&[x], &[valid_share(x)]).encode(),
    )
    .unwrap();
    for lose_request in [true, false] {
        let (mut server, result) = default_server_after_ch(&[x], &[]);
        result.unwrap();
        assert!(server.state == State::WaitClientHelloRetry);
        server.write_tls();
        if lose_request {
            server.hrr = None;
        } else {
            server.suite = None;
        }
        server.read_tls(&record);
        let fault = if lose_request {
            crate::tls::InternalFault::MissingRetry
        } else {
            crate::tls::InternalFault::MissingRetrySuite
        };
        assert_eq!(server.process_new_packets(), Err(Error::Internal(fault)));
        assert_eq!(server.write_tls(), [21, 3, 3, 0, 2, 2, 40]);
    }
}

/// RFC 8446 §4.1.4. The dispatcher never asks twice. Exercise
/// the emission guard directly, before any alert can be queued.
#[test]
#[cfg_attr(
    debug_assertions,
    should_panic(expected = "second HelloRetryRequest attempted")
)]
fn hello_retry_cannot_be_emitted_twice() {
    let x = NamedGroup::X25519;
    let (mut server, result) = default_server_after_ch(&[x], &[]);
    result.unwrap();
    let suite = server.suite.unwrap();
    let err = server
        .emit_hello_retry_request(forged_hello(&[x], &[]), Vec::new(), suite, x)
        .unwrap_err();
    assert_eq!(err, Error::Internal(crate::tls::InternalFault::SecondRetry));
    assert_eq!(err.alert().as_u8(), 40);
}

/// A bad share for the best group is the client's fault. It is not asked for
/// again, and no other group takes its place.
#[test]
fn a_bad_share_for_the_best_group_ends_the_handshake() {
    let mut bad = valid_share(NamedGroup::SECP384R1);
    bad.1[40] ^= 1;
    let (server, result) = default_server_after_ch(
        &[NamedGroup::SECP384R1, NamedGroup::X25519],
        &[bad, valid_share(NamedGroup::X25519)],
    );
    let point = ProtocolFault::KeyShare(Message::ClientHello, KeyShareRule::Point);
    assert_eq!(result, Err(point.into()));
    assert!(server.hrr.is_none());
}

/// A client without a group of ours cannot be served (`handshake_failure`,
/// RFC 8446 §4.1.1), with or without a retry. By default that includes one
/// that has only P-256.
#[test]
fn default_server_refuses_clients_without_a_common_group() {
    let p256 = [valid_share(NamedGroup::SECP256R1)];
    for (group, shares) in [
        (NamedGroup::numbered(0x0a0a), &[][..]),
        (NamedGroup::SECP256R1, &[]),
        (NamedGroup::SECP256R1, &p256),
    ] {
        let (server, res) = default_server_after_ch(&[group], shares);
        assert_eq!(res, Err(Error::NothingInCommon(Negotiated::Group)));
        assert!(server.hrr.is_none());
    }
}

/// RFC 8446 §4.2.3 / §9.2: certificate authentication without
/// `signature_algorithms` is `missing_extension`.
#[test]
fn server_missing_extension_when_signature_algorithms_absent() {
    let exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
        .into_iter()
        .filter(|(t, _)| *t != ExtensionType::SIGNATURE_ALGORITHMS)
        .collect();
    let err = forged_ch_result(exts).unwrap_err();
    assert_eq!(err, missing(ExtensionType::SIGNATURE_ALGORITHMS));
    assert_eq!(err.alert().as_u8(), 109);
}

/// RFC 8446 §4.2.9: `pre_shared_key` without `psk_key_exchange_modes`
/// MUST abort with `missing_extension`.
#[test]
fn server_missing_extension_when_psk_offered_without_modes() {
    let mut exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
        .into_iter()
        .filter(|(t, _)| *t != ExtensionType::PSK_KEY_EXCHANGE_MODES)
        .collect();
    exts.push(ext::client_pre_shared_key(&[(&[0x77; 16], 32)]));
    let err = forged_ch_result(exts).unwrap_err();
    assert_eq!(err, missing(ExtensionType::PSK_KEY_EXCHANGE_MODES));
    assert_eq!(err.alert().as_u8(), 109);
}

/// RFC 8446 §4.2.9: a client that only offers `psk_ke` may legally omit
/// `key_share` - that shape is well-formed, so the refusal (no PSK is ever
/// accepted) is `handshake_failure`, not `missing_extension`. Nor does it
/// need `signature_algorithms`, which only a certificate calls for.
#[test]
fn server_psk_ke_only_without_key_share_is_not_missing_extension() {
    let mut exts: alloc::vec::Vec<_> = well_formed_ch_extensions()
        .into_iter()
        .filter(|(t, _)| {
            *t != ExtensionType::KEY_SHARE
                && *t != ExtensionType::SUPPORTED_GROUPS
                && *t != ExtensionType::PSK_KEY_EXCHANGE_MODES
        })
        .collect();
    exts.push(ext::psk_key_exchange_modes(&[0]));
    exts.push(ext::client_pre_shared_key(&[(&[0x77; 16], 32)]));
    let bare = exts
        .iter()
        .filter(|(t, _)| *t != ExtensionType::SIGNATURE_ALGORITHMS)
        .cloned()
        .collect();
    for exts in [exts, bare] {
        let expected = Err(Error::NothingInCommon(Negotiated::PskOnly));
        assert_eq!(forged_ch_result(exts), expected);
    }
}

/// An offered PSK is checked and passed over: the certificate handshake
/// runs, and needs what one needs.
#[test]
fn an_offered_psk_is_checked_and_passed_over() {
    let outcome = |psk: Vec<u8>, drop: Option<ExtensionType>, retry: bool| {
        let mut crng = crate::test_util::drbg(b"psk-c", b"n");
        let share = X25519PrivateKey::try_generate(&mut crng)
            .unwrap()
            .public_key();
        let shares = if retry {
            Vec::new()
        } else {
            alloc::vec![(NamedGroup::X25519, share.as_bytes().to_vec())]
        };
        let mut extensions = alloc::vec![
            ext::client_supported_versions(),
            ext::supported_groups_list(&[NamedGroup::X25519]),
            ext::signature_algorithms(),
            ext::psk_key_exchange_modes(&[99, 1]),
            ext::client_key_shares(&shares),
            (ExtensionType::PRE_SHARED_KEY, psk),
        ];
        extensions.retain(|(ty, _)| Some(*ty) != drop);
        let raw = ClientHello {
            legacy_version: 0x0303,
            random: [0x22; 32],
            session_id: Vec::new(),
            cipher_suites: alloc::vec![crate::tls::codec::CipherSuite::AES_128_GCM_SHA256],
            extensions,
        }
        .encode();
        let mut server = ServerConnection::new(test_server_config(), crng);
        server
            .on_client_hello(hs_type::CLIENT_HELLO, &raw[4..], &raw)
            .map(|()| {
                (
                    server.state == State::WaitClientFinished,
                    server.hrr.is_some(),
                )
            })
    };
    // Also with a binder no hash of ours has.
    let good = ext::client_pre_shared_key(&[(b"ticket", 32), (b"other", 64)]).1;
    assert_eq!(outcome(good.clone(), None, false), Ok((true, false)));
    assert_eq!(outcome(good.clone(), None, true), Ok((false, true)));
    assert_eq!(
        outcome(good, Some(ExtensionType::SIGNATURE_ALGORITHMS), false),
        Err(missing(ExtensionType::SIGNATURE_ALGORITHMS))
    );
    // What a client marks as early data has an empty body and a PSK.
    let early_data = Message::ClientHello.extension(ExtensionType::EARLY_DATA);
    for (early, psk, expected) in [
        (&[][..], true, Ok(())),
        (&[0], true, Err(early_data.breaks(FormRule::NotEmpty))),
        (&[], false, Err(ProtocolFault::EarlyDataWithoutPsk.into())),
    ] {
        let mut extensions = well_formed_ch_extensions();
        extensions.push((ExtensionType::EARLY_DATA, early.to_vec()));
        if psk {
            extensions.push(ext::client_pre_shared_key(&[(b"ticket", 32)]));
        }
        assert_eq!(forged_ch_result(extensions), expected, "{early:?} {psk}");
    }
    let short = ext::client_pre_shared_key(&[(b"ticket", 31)]).1;
    for retry in [false, true] {
        let binder = Message::ClientHello.field(Field::PskBinder);
        assert_eq!(
            outcome(short.clone(), None, retry),
            Err(binder.breaks(FormRule::TooShort))
        );
    }
}

/// Builds a TLS 1.3 `Certificate` handshake message (header + body) from a
/// single-cert chain, returning `(body, raw)`. Empty
/// `certificate_request_context` and empty per-cert extensions.
fn encode_client_certificate_13(cert_der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut entries = Vec::new();
    let len = cert_der.len();
    entries.extend_from_slice(&[
        len.to_le_bytes()[2],
        len.to_le_bytes()[1],
        len.to_le_bytes()[0],
    ]);
    entries.extend_from_slice(cert_der);
    entries.extend_from_slice(&[0u8, 0u8]); // u16 extensions length = 0

    let mut body = Vec::new();
    body.push(0u8); // certificate_request_context length = 0
    let outer = entries.len();
    body.extend_from_slice(&[
        outer.to_le_bytes()[2],
        outer.to_le_bytes()[1],
        outer.to_le_bytes()[0],
    ]);
    body.extend_from_slice(&entries);

    let mut raw = alloc::vec![hs_type::CERTIFICATE];
    let bl = body.len();
    raw.extend_from_slice(&[
        bl.to_le_bytes()[2],
        bl.to_le_bytes()[1],
        bl.to_le_bytes()[0],
    ]);
    raw.extend_from_slice(&body);
    (body, raw)
}

/// The TLS 1.3 mTLS server enforces the client cert's
/// `notBefore`/`notAfter`. With a pinned verification time, an expired
/// client cert is rejected. (Self-signed leaf == its own trust anchor.)
#[test]
fn tls13_mtls_rejects_expired_client_cert() {
    use crate::tls::pki::RootCertStore;
    use crate::x509::CertSigner;

    let key = crate::test_util::p384_key(b"f1-13-expired");
    let name = DistinguishedName::common_name("expired-client");
    let validity = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2020, 12, 31, 23, 59, 59),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &["expired-client"],
    )
    .unwrap();
    let cert_der = cert.to_der().to_vec();

    let mut roots = RootCertStore::new();
    roots.add_der(cert_der.clone()).unwrap();

    let cfg = test_server_config()
        .configure(|opts| {
            opts.client_auth = Some(crate::tls::ClientAuth::new(roots, true).unwrap());
        })
        .configure(|opts| opts.verification_time = Some(Time::utc(2026, 1, 1, 0, 0, 0)));
    let rng = crate::test_util::drbg(b"f1-13-s", b"nonce");
    let mut s = ServerConnection::new(cfg, rng);
    s.state = State::WaitClientCertificate;

    let (body, raw) = encode_client_certificate_13(&cert_der);
    assert_eq!(
        why(s.on_client_certificate(hs_type::CERTIFICATE, &body, &raw)),
        Fault::at(Reason::Expired, 0)
    );
}

/// In TLS 1.3 an in-window client cert is still accepted under
/// the same enforced verification time.
#[test]
fn tls13_mtls_accepts_valid_client_cert() {
    use crate::tls::pki::RootCertStore;
    use crate::x509::CertSigner;

    let key = crate::test_util::p384_key(b"f1-13-valid");
    let name = DistinguishedName::common_name("valid-client");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &["valid-client"],
    )
    .unwrap();
    let cert_der = cert.to_der().to_vec();

    let mut roots = RootCertStore::new();
    roots.add_der(cert_der.clone()).unwrap();

    let cfg = test_server_config()
        .configure(|opts| {
            opts.client_auth = Some(crate::tls::ClientAuth::new(roots, true).unwrap());
        })
        .configure(|opts| opts.verification_time = Some(Time::utc(2026, 1, 1, 0, 0, 0)));
    let rng = crate::test_util::drbg(b"f1-13-s-ok", b"nonce");
    let mut s = ServerConnection::new(cfg, rng);
    s.state = State::WaitClientCertificate;

    let (body, raw) = encode_client_certificate_13(&cert_der);
    s.on_client_certificate(hs_type::CERTIFICATE, &body, &raw)
        .expect("in-window client cert should be accepted");
    assert_eq!(s.client_cert_chain.as_ref().unwrap().as_slice().len(), 1);
    assert!(s.client_leaf_key.is_some());
    assert!(s.state == State::WaitClientCertVerify);
}

/// RFC 8446 §4.2.8.2: P-256/P-384 key shares must be uncompressed
/// points. A compressed (`0x02`/`0x03`) share of an otherwise valid
/// point is `illegal_parameter`, for its length already.
#[test]
fn compressed_ec_key_share_is_rejected() {
    for (curve, group) in [
        (CurveId::P256, NamedGroup::SECP256R1),
        (CurveId::P384, NamedGroup::SECP384R1),
    ] {
        let cfg = test_server_config().with_groups(alloc::vec![group]);
        let mut server = ServerConnection::new(cfg, crate::test_util::drbg(b"cmp-s", b"nonce"));
        let mut crng = crate::test_util::drbg(b"cmp-c", b"nonce");
        let full = EcdhPrivateKey::try_generate(curve, &mut crng)
            .unwrap()
            .public_key()
            .to_sec1();
        let flen = (full.len() - 1) / 2;
        let mut compressed = alloc::vec![0x02 | (full[full.len() - 1] & 1)];
        compressed.extend_from_slice(&full[1..1 + flen]);
        let ch1 = ClientHello {
            legacy_version: 0x0303,
            random: [0x55; 32],
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::client_supported_versions(),
                ext::supported_groups_list(&[group]),
                ext::signature_algorithms(),
                ext::client_key_shares(&[(group, compressed)]),
            ],
        }
        .encode();
        assert_eq!(
            server.on_client_hello(hs_type::CLIENT_HELLO, &ch1[4..], &ch1),
            Err(ProtocolFault::KeyShare(Message::ClientHello, KeyShareRule::Length).into())
        );
    }
}
