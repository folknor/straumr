//! What may come when: every state of a handshake takes the message it waits for, and only a
//! peer that did all it was asked for completes one.

use super::*;
use crate::tls::opts::EngineIdentity;
use crate::tls::{CertificateMessageLimit, ClientAuth, Due, TlsLimit};
use alloc::sync::Arc;

/// A client with a certificate and a TLS 1.2 server that requires it.
fn mutual12(seed: &[u8]) -> (ClientConnection12, ServerConnection12<FixtureDrbg<Sha256>>) {
    let (server_config, server_cert) = ecdsa_server12();
    let (client_cert, client_key) = p384_client_cert(seed);
    let (mut roots, mut server_roots) = (RootCertStore::new(), RootCertStore::new());
    roots.add_der(server_cert).unwrap();
    server_roots.add_der(client_cert.clone()).unwrap();
    let server_config = server_config.configure(|opts| {
        opts.verification_time = Some(fixture_time());
        opts.client_auth =
            Some(ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Required).unwrap());
    });
    let identity = EngineIdentity::with_ecdsa(alloc::vec![client_cert], client_key);
    let config = client_config12(roots).configure(|opts| opts.identity = Some(Arc::new(identity)));
    let mut rng = crate::test_util::drbg(seed, b"c");
    let client = ClientConnection12::new(config, loopback(), &mut rng).unwrap();
    let server = ServerConnection12::new(server_config, crate::test_util::drbg(seed, b"s"));
    (client, server)
}

fn records(wire: &[u8]) -> Vec<&[u8]> {
    let mut rest = wire;
    let mut out = Vec::new();
    while !rest.is_empty() {
        let (record, behind) = rest.split_at(read_record(rest).unwrap().unwrap().len);
        out.push(record);
        rest = behind;
    }
    out
}

/// A client that has shown a certificate has to prove that it is its own before it changes its
/// keys. The keys are known by then, so nothing but the state can tell.
#[test]
fn tls12_no_change_of_keys_comes_before_the_proof() {
    // Certificate, ClientKeyExchange, CertificateVerify, ChangeCipherSpec, Finished.
    for before in 0..=3 {
        let (mut client, mut server) = mutual12(b"early-change");
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        let flight = client.write_tls();
        let flight = records(&flight);
        assert_eq!((flight.len(), flight[3][0]), (5, 20));
        for record in &flight[..before] {
            server.read_tls(record);
            server.process_new_packets().unwrap();
        }
        server.read_tls(flight[3]);
        let changed = server.process_new_packets();
        if before < 3 {
            let turn = RecordRule::ChangeCipherSpecTurn;
            assert_eq!(changed, Err(turn.into()), "{before}");
            assert!(!server.is_handshaking());
        } else {
            changed.unwrap();
            server.read_tls(flight[4]);
            server.process_new_packets().unwrap();
            assert!(server.is_handshake_complete() && server.peer_certificates().is_some());
        }
    }
}

/// The same in TLS 1.3.
fn mutual13(seed: &[u8]) -> (ClientConnection, ServerConnection<FixtureDrbg<Sha256>>) {
    let (server_config, server_cert) = p384_server();
    let (client_cert, client_key) = p384_client_cert(seed);
    let (mut roots, mut server_roots) = (RootCertStore::new(), RootCertStore::new());
    roots.add_der(server_cert).unwrap();
    server_roots.add_der(client_cert.clone()).unwrap();
    let server_config = server_config.configure(|opts| {
        opts.verification_time = Some(fixture_time());
        opts.client_auth =
            Some(ClientAuth::new(server_roots, crate::tls::ClientAuthMode::Required).unwrap());
    });
    let identity = EngineIdentity::with_ecdsa(alloc::vec![client_cert], client_key);
    let config = client_config(roots).configure(|opts| opts.identity = Some(Arc::new(identity)));
    let client = ClientConnection::new_with_offer(
        config,
        loopback(),
        &mut crate::test_util::drbg(seed, b"c"),
        &[CipherSuite::AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
    let server = ServerConnection::new(server_config, crate::test_util::drbg(seed, b"s"));
    (client, server)
}

/// Every type of message in every state of the four handshakes, with client authentication, so
/// that no state is left out. `due` has what may come once the peer has sent that many records
/// of its flight, and whatever else comes ends the handshake.
#[test]
fn each_state_takes_only_the_message_that_is_due() {
    fn hold<E: Side>(due: &[&[Message]], reach: impl Fn(usize) -> Engine<E>, passed_over: bool) {
        let known = [
            0u8, 1, 2, 4, 5, 8, 11, 12, 13, 14, 15, 16, 20, 22, 24, 25, 255,
        ];
        for (at, due) in due.iter().enumerate() {
            for kind in known {
                let message = Message::of(kind);
                let mut engine = reach(at);
                assert!(engine.is_handshaking());
                let result = engine.handle_handshake_for_test(&[kind, 0, 0, 0]);
                assert!(!engine.is_handshake_complete(), "{at} {message:?}");
                let told = result.as_ref().map_err(Error::alert);
                if due.contains(&message) {
                    let empty = message == Message::ServerHelloDone;
                    assert_eq!(result.is_ok(), empty, "{at} {message:?}");
                    assert_ne!(told, Err(AlertDescription::UnexpectedMessage), "{at}");
                } else if passed_over && message == Message::HelloRequest {
                    assert_eq!(result, Ok(()));
                    assert!(engine.is_handshaking());
                } else {
                    let turn = Err(AlertDescription::UnexpectedMessage);
                    assert_eq!(told, turn, "{at} {message:?}: {result:?}");
                    assert!(!engine.is_handshaking());
                }
            }
        }
    }
    fn hello<C: Side, S: Side>(
        (mut client, mut server): (Engine<C>, Engine<S>),
    ) -> (Engine<C>, Engine<S>) {
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        (client, server)
    }
    /// The client behind so many records of the server.
    fn client<C: Side, S: Side>(pair: (Engine<C>, Engine<S>), read: usize) -> Engine<C> {
        let (mut client, mut server) = hello(pair);
        client.read_tls(&records(&server.write_tls())[..read].concat());
        client.process_new_packets().unwrap();
        client
    }
    /// The server behind its flight and so many records of the client's answer.
    fn server<C: Side, S: Side>(pair: (Engine<C>, Engine<S>), read: usize) -> Engine<S> {
        let (mut client, mut server) = hello(pair);
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        server.read_tls(&records(&client.write_tls())[..read].concat());
        server.process_new_packets().unwrap();
        server
    }
    use Message as M;
    let (pair12, pair13) = (|| mutual12(b"turns"), || mutual13(b"turns"));
    hold(
        &[
            &[M::ServerHello],
            // Its ChangeCipherSpec changes nothing.
            &[M::EncryptedExtensions],
            &[M::EncryptedExtensions],
            &[M::CertificateRequest, M::Certificate],
            &[M::Certificate],
            &[M::CertificateVerify],
            &[M::Finished],
        ],
        |read| client(pair13(), read),
        false,
    );
    hold(&[&[M::ClientHello]], |_| pair13().1, false);
    hold(
        &[
            &[M::Certificate],
            &[M::Certificate],
            &[M::CertificateVerify],
            &[M::Finished],
        ],
        |read| server(pair13(), read),
        false,
    );
    hold(
        &[
            &[M::ServerHello],
            &[M::Certificate],
            &[M::ServerKeyExchange],
            &[M::CertificateRequest, M::ServerHelloDone],
            &[M::ServerHelloDone],
            &[M::Finished],
        ],
        |read| client(pair12(), read),
        true,
    );
    hold(&[&[M::ClientHello]], |_| pair12().1, false);
    hold(
        &[
            &[M::Certificate],
            &[M::ClientKeyExchange],
            &[M::CertificateVerify],
            &[M::Finished],
            &[M::Finished],
        ],
        |read| server(pair12(), read),
        false,
    );
}

/// Whoever is asked for a certificate and goes on without a `Certificate` gets nowhere.
#[test]
fn a_required_certificate_cannot_be_passed_over() {
    let skipped = |message| Err(ProtocolFault::OutOfTurn(message, Due::Certificate).into());
    let (mut client, mut server) = mutual12(b"passed-over");
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    client.read_tls(&server.write_tls());
    client.process_new_packets().unwrap();
    let flight = client.write_tls();
    server.read_tls(records(&flight)[1]);
    let refused = server.process_new_packets();
    assert_eq!(refused, skipped(Message::ClientKeyExchange));

    let (config, cert) = rsa_server();
    let (client_cert, _) = p384_client_cert(b"passed-over");
    let mut roots = RootCertStore::new();
    roots.add_der(client_cert).unwrap();
    let config = config.configure(|opts| {
        opts.client_auth =
            Some(ClientAuth::new(roots, crate::tls::ClientAuthMode::Required).unwrap());
    });
    let (mut client, mut server) = pair13(config, cert, b"passed-over");
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    server.write_tls();
    // What is in it does not matter, right or wrong.
    let mut finished = alloc::vec![hs_type::FINISHED, 0, 0, 32];
    finished.resize(36, 0);
    let refused = server.handle_handshake_for_test(&finished);
    assert_eq!(refused, skipped(Message::Finished));
    assert!(!server.is_handshake_complete() && !server.is_handshaking());
}

fn pair13(
    config: ServerConfig,
    cert: Vec<u8>,
    seed: &[u8],
) -> (ClientConnection, ServerConnection<FixtureDrbg<Sha256>>) {
    let mut roots = RootCertStore::new();
    roots.add_der(cert).unwrap();
    let mut rng = crate::test_util::drbg(seed, b"c");
    let client = ClientConnection::new_with_offer(
        client_config(roots),
        loopback(),
        &mut rng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
    let server = ServerConnection::new(config, crate::test_util::drbg(seed, b"s"));
    (client, server)
}

/// A client can say nothing between its hello and our Finished. While that waits for a
/// signature, a message that has only begun is refused by its first byte, and not once it is
/// complete, which could be when it would be right.
#[test]
fn nothing_begins_while_a_server_waits_for_its_signature() {
    use crate::tls::codec::SignatureScheme;
    let (_, cert) = p384_server();
    let begun = Err(ProtocolFault::BeforeServerFinished(Message::Finished).into());
    for (parts, behind) in [
        (&[&[20u8][..]][..], false),
        (&[&[20, 0, 0, 48]], false),
        (&[&[20, 0], &[0, 48]], false),
        (&[&[20, 0]], true),
    ] {
        let scheme = SignatureScheme::ECDSA_SECP384R1_SHA384;
        let config = ServerConfig::with_external(alloc::vec![cert.clone()], alloc::vec![scheme]);
        let (mut client, mut server) = pair13(config, cert.clone(), b"begun-early");
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        assert!(server.pending_signature().is_some());
        let mut key = client.client_handshake_traffic_secret().unwrap().crypter();
        for part in parts {
            server.read_tls(&key.encrypt(ContentType::Handshake, part).unwrap());
        }
        if behind {
            // A record that would be refused for itself.
            server.read_tls(&[99, 3, 3, 0, 1, 0]);
        }
        assert_eq!(server.process_new_packets(), begun);
        assert!(server.pending_signature().is_none());
        let late = server.provide_signature(&[0; 64]);
        assert_eq!(late, Err(Error::InappropriateState));
    }

    // An alert is no message of the handshake.
    let config = ServerConfig::with_external(
        alloc::vec![cert.clone()],
        alloc::vec![SignatureScheme::ECDSA_SECP384R1_SHA384],
    );
    let (mut client, mut server) = pair13(config, cert, b"begun-early");
    server.read_tls(&client.write_tls());
    server.process_new_packets().unwrap();
    server.read_tls(&[21, 3, 3, 0, 2, 1, 90]);
    server.process_new_packets().unwrap();
    assert!(server.pending_signature().is_some());
}

/// A goodbye does not lift the limit on a Certificate that was due by then, nor does it let the
/// handshake go on.
#[test]
fn a_goodbye_keeps_the_limit_of_the_certificate_that_was_due() {
    for (length, expected) in [
        (
            1021u16,
            Some(Error::Limit(TlsLimit::CertificateMessage(1024))),
        ),
        (1020, None),
    ] {
        let (mut client, mut server) = mutual12(b"goodbye-limit");
        alloc::sync::Arc::make_mut(&mut client.side.common).certificate_message =
            CertificateMessageLimit::new(1024).unwrap();
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        let flight = server.write_tls();
        client.read_tls(records(&flight)[0]);
        client.process_new_packets().unwrap();
        client.send_close_notify().unwrap();
        assert!(client.is_handshaking());
        let goodbye = client.write_tls();
        assert_eq!(goodbye, [21, 3, 3, 0, 2, 1, 0]);

        let mut message = alloc::vec![hs_type::CERTIFICATE, 0];
        message.extend_from_slice(&length.to_be_bytes());
        let record = |body: &[u8]| {
            let mut out = Vec::new();
            let version = ProtocolVersion::TLSv1_2;
            crate::tls::codec::write_record(&mut out, ContentType::Handshake, version, body)
                .unwrap();
            out
        };
        client.read_tls(&record(&message));
        let header = client.process_new_packets();
        assert_eq!(header.err(), expected);
        if expected.is_none() {
            client.read_tls(&record(&alloc::vec![0; usize::from(length)]));
            let whole = client.process_new_packets();
            assert_eq!(whole, Err(Error::HandshakeCancelled));
        }
        assert!(client.write_tls().is_empty(), "nothing follows a goodbye");
    }
}

/// The end of the handshake, data and a failure can come in one read. What was authenticated
/// before the failure is still given out.
#[test]
fn a_failure_behind_the_handshake_leaves_what_came_before_it() {
    fn check<C: Side, S: Side>(client: &mut Engine<C>, server: &mut Engine<S>) {
        server.read_tls(&client.write_tls());
        server.process_new_packets().unwrap();
        client.read_tls(&server.write_tls());
        client.process_new_packets().unwrap();
        // A TLS 1.2 client is complete only behind the server's Finished, but has its key.
        client.send_early(b"last words").unwrap();
        client.send_early(b"x").unwrap();
        let mut wire = client.write_tls();
        *wire.last_mut().unwrap() ^= 1;
        server.read_tls(&wire);
        assert_eq!(server.process_new_packets(), Err(Error::BadRecordMac));
        assert!(server.is_handshake_complete());
        assert_eq!(server.take_received_plaintext(), b"last words");
        let again = server.process_new_packets();
        assert_eq!(again, Ok(()), "there is nothing left to read");
    }
    let (config, cert) = rsa_server();
    let (mut client, mut server) = pair13(config, cert, b"one-read");
    check(&mut client, &mut server);
    let (mut client, mut server) = mutual12(b"one-read");
    check(&mut client, &mut server);
}

/// An alert that ends the connection is told also when the peer has used up what it may send
/// without data. TLS 1.2 charges for it as for any other.
#[test]
fn the_last_alert_at_the_quiet_limit() {
    let most = usize::from(crate::tls::limits::MAX_QUIET_MESSAGES.max());
    let canceled = [21, 3, 3, 0, 2, 1, 90].repeat(most);
    let fatal = [21, 3, 3, 0, 2, 2, 40];
    let quiet = Error::Limit(TlsLimit::QuietMessages);
    let told = Error::AlertReceived(crate::tls::AlertDescription::HandshakeFailure);

    let mut client = x25519_client(b"quiet-alert");
    client.write_tls();
    client.read_tls(&canceled);
    client.process_new_packets().unwrap();
    client.read_tls(&fatal);
    assert_eq!(client.process_new_packets(), Err(told));
    assert!(client.write_tls().is_empty());

    let (mut client, _) = mutual12(b"quiet-alert");
    client.write_tls();
    client.read_tls(&canceled);
    client.process_new_packets().unwrap();
    client.read_tls(&fatal);
    assert_eq!(client.process_new_packets(), Err(quiet));
}
