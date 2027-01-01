//! What may come when: every state of a handshake takes the message it waits for, and only a
//! peer that did all it was asked for completes one.
use super::peer::records;
use super::*;
use crate::tls::{CertificateMessageLimit, Due, TlsLimit};

/// A client with a certificate and a server that requires it.
fn mutual(version: ProtocolVersion) -> (Peer, Peer) {
    mutual_with(version, |c| c)
}

fn mutual_with(
    version: ProtocolVersion,
    client: impl FnOnce(ClientTargetBuilder) -> ClientTargetBuilder,
) -> (Peer, Peer) {
    let (config, server_cert) = p384_server(version);
    let (client_cert, key) = p384_identity(b"phases-client", "audit-client");
    let config = config.client_auth(asking(&client_cert, ClientAuthMode::Required));
    let identity = Identity::new(alloc::vec![client_cert], key).unwrap();
    let client = client(client_of(version, roots_of(&server_cert)).identity(identity));
    (Peer::client(client), Peer::server(config))
}

/// A client that has shown a certificate has to prove that it is its own before it changes its
/// keys. The keys are known by then, so nothing but the state can tell.
#[test]
fn tls12_no_change_of_keys_comes_before_the_proof() {
    // Certificate, ClientKeyExchange, CertificateVerify, ChangeCipherSpec, Finished.
    for before in 0..=3 {
        let (mut client, mut server) = mutual(V12);
        server.feed(&client.pop()).unwrap();
        client.feed(&server.pop()).unwrap();
        let flight = client.pop();
        let flight = records(&flight);
        assert_eq!((flight.len(), flight[3][0]), (5, 20));
        for record in &flight[..before] {
            server.feed(record).unwrap();
        }
        let changed = server.feed(flight[3]);
        if before < 3 {
            let turn = RecordRule::ChangeCipherSpecTurn;
            assert_eq!(changed, Err(turn.into()), "{before}");
            assert!(server.ended());
        } else {
            changed.unwrap();
            server.feed(flight[4]).unwrap();
            assert!(server.is_handshake_complete() && server.peer_certificates().is_some());
        }
    }
}

/// Two ends, and which of them is judged. The other one says what it is made to say.
struct Turn {
    client: Peer,
    server: Peer,
    judged: End,
}

impl Turn {
    /// The client behind so many records of the server.
    fn client(version: ProtocolVersion, read: usize) -> Self {
        let (mut client, mut server) = mutual(version);
        server.feed(&client.pop()).unwrap();
        for sent in &server.sent()[..read] {
            server.forward(sent);
        }
        client.feed(&server.pop()).unwrap();
        Self {
            client,
            server,
            judged: End::Client,
        }
    }

    /// The server behind its flight and so many records of the client's answer.
    fn server(version: ProtocolVersion, read: usize) -> Self {
        let (mut client, mut server) = mutual(version);
        server.feed(&client.pop()).unwrap();
        client.feed(&server.pop()).unwrap();
        for sent in &client.sent()[..read] {
            client.forward(sent);
        }
        server.feed(&client.pop()).unwrap();
        // Its ChangeCipherSpec is the first of those, and changes nothing.
        if version == V13 && read <= 1 {
            client.enter_handshake();
        }
        Self {
            client,
            server,
            judged: End::Server,
        }
    }

    /// A server that has heard nothing.
    fn listening(version: ProtocolVersion) -> Self {
        let (client, server) = mutual(version);
        Self {
            client,
            server,
            judged: End::Server,
        }
    }

    fn ends(&mut self) -> (&mut Peer, &mut Peer) {
        match self.judged {
            End::Client => (&mut self.client, &mut self.server),
            End::Server => (&mut self.server, &mut self.client),
        }
    }
}

/// Every type of message in every state of the four handshakes, with client authentication, so
/// that no state is left out. `due` has what may come once the peer has sent that many records
/// of its flight, and whatever else comes ends the handshake.
#[test]
fn each_state_takes_only_the_message_that_is_due() {
    fn hold(due: &[&[Message]], reach: impl Fn(usize) -> Turn, passed_over: bool) {
        let known = [
            0u8, 1, 2, 4, 5, 8, 11, 12, 13, 14, 15, 16, 20, 22, 24, 25, 255,
        ];
        for (at, due) in due.iter().enumerate() {
            for kind in known {
                let name = Message::of(kind);
                let mut turn = reach(at);
                let (judged, other) = turn.ends();
                assert!(!judged.ended() && !judged.is_handshake_complete());
                // The ClientHello of the peer has gone out, or is not to.
                other.sent();
                other.forge(ContentType::Handshake, &message(kind, &[]));
                let result = judged.feed(&other.pop());
                assert!(!judged.is_handshake_complete(), "{at} {name:?}");
                let told = result.as_ref().map_err(Error::alert);
                if due.contains(&name) {
                    let empty = name == Message::ServerHelloDone;
                    assert_eq!(result.is_ok(), empty, "{at} {name:?}");
                    assert_ne!(told, Err(AlertDescription::UnexpectedMessage), "{at}");
                } else if passed_over && name == Message::HelloRequest {
                    assert_eq!(result, Ok(()));
                    assert!(!judged.ended());
                } else {
                    let turn = Err(AlertDescription::UnexpectedMessage);
                    assert_eq!(told, turn, "{at} {name:?}: {result:?}");
                    assert!(judged.ended());
                }
            }
        }
    }
    use Message as M;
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
        |read| Turn::client(V13, read),
        false,
    );
    hold(&[&[M::ClientHello]], |_| Turn::listening(V13), false);
    hold(
        &[
            &[M::Certificate],
            &[M::Certificate],
            &[M::CertificateVerify],
            &[M::Finished],
        ],
        |read| Turn::server(V13, read),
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
        |read| Turn::client(V12, read),
        true,
    );
    hold(&[&[M::ClientHello]], |_| Turn::listening(V12), false);
    hold(
        &[
            &[M::Certificate],
            &[M::ClientKeyExchange],
            &[M::CertificateVerify],
            &[M::Finished],
            &[M::Finished],
        ],
        |read| Turn::server(V12, read),
        false,
    );
}

/// Whoever is asked for a certificate and goes on without a `Certificate` gets nowhere.
#[test]
fn a_required_certificate_cannot_be_passed_over() {
    let skipped = |message| Err(ProtocolFault::OutOfTurn(message, Due::Certificate).into());
    for (version, next) in [(V12, Message::ClientKeyExchange), (V13, Message::Finished)] {
        let (config, der) = rsa_server(version);
        let (trusted, _) = p384_identity(b"passed-over", "audit-client");
        let config = config.client_auth(asking(&trusted, ClientAuthMode::Required));
        let mut client = Peer::client(client_of(version, roots_of(&der)));
        let mut server = Peer::server(config);
        server.feed(&client.pop()).unwrap();
        client.feed(&server.pop()).unwrap();
        for sent in client.sent() {
            if sent.kind != ContentType::Handshake || sent.content[0] != hs_type::CERTIFICATE {
                client.forward(&sent);
            }
        }
        assert_eq!(server.feed(&client.pop()), skipped(next));
        assert!(!server.is_handshake_complete() && server.ended());
    }
}

/// A server whose signature somebody else makes, and its client, which has heard all that
/// comes before it.
fn waiting() -> (Peer, Peer) {
    let (der, _) = p384_identity(b"begun-early", LOOPBACK);
    let schemes = alloc::vec![SignatureScheme::ECDSA_SECP384R1_SHA384];
    let key = SigningKey::External { schemes };
    let mut client = Peer::client(client_of(V13, roots_of(&der)));
    let mut server = Peer::server(serving(V13, alloc::vec![der], key));
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    assert!(server.signature_request().is_some());
    (client, server)
}

/// A client can say nothing between its hello and our Finished. While that waits for a
/// signature, a message that has only begun is refused by its first byte, and not once it is
/// complete, which could be when it would be right.
#[test]
fn nothing_begins_while_a_server_waits_for_its_signature() {
    let begun = Err(ProtocolFault::BeforeServerFinished(Message::Finished).into());
    for (parts, behind) in [
        (&[&[20u8][..]][..], false),
        (&[&[20, 0, 0, 48]], false),
        (&[&[20, 0], &[0, 48]], false),
        (&[&[20, 0]], true),
    ] {
        let (mut client, mut server) = waiting();
        client.enter_handshake();
        for part in parts {
            client.forge(ContentType::Handshake, part);
        }
        let mut wire = client.pop();
        if behind {
            // A record that would be refused for itself.
            wire.extend_from_slice(&[99, 3, 3, 0, 1, 0]);
        }
        assert_eq!(server.feed(&wire), begun);
        assert!(server.signature_request().is_none());
        let late = server.provide_signature(alloc::vec![0; 64]);
        assert_eq!(late, Err(Error::InappropriateState));
    }

    // An alert is no message of the handshake.
    let (_, mut server) = waiting();
    server.feed(&[21, 3, 3, 0, 2, 1, 90]).unwrap();
    assert!(server.signature_request().is_some());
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
        let limit = CertificateMessageLimit::new(1024).unwrap();
        let (mut client, mut server) = mutual_with(V12, |c| c.max_certificate_message(limit));
        server.feed(&client.pop()).unwrap();
        client.feed(records(&server.pop())[0]).unwrap();
        client.close().unwrap();
        let goodbye = client.pop();
        assert_eq!(goodbye, [21, 3, 3, 0, 2, 1, 0]);

        let mut header = alloc::vec![hs_type::CERTIFICATE, 0];
        header.extend_from_slice(&length.to_be_bytes());
        assert_eq!(client.feed(&said(&header)).err(), expected);
        if expected.is_none() {
            let whole = client.feed(&said(&alloc::vec![0; usize::from(length)]));
            assert_eq!(whole, Err(Error::HandshakeCancelled));
        }
        assert!(client.pop().is_empty(), "nothing follows a goodbye");
    }
}

/// The end of the handshake, data and a failure can come in one read. What was authenticated
/// before the failure is still given out.
#[test]
fn a_failure_behind_the_handshake_leaves_what_came_before_it() {
    for version in [V12, V13] {
        let (mut client, mut server) = mutual(version);
        server.feed(&client.pop()).unwrap();
        client.feed(&server.pop()).unwrap();
        // A TLS 1.2 client is complete only behind the server's Finished, but has its key.
        client.forge(ContentType::ApplicationData, b"last words");
        client.forge(ContentType::ApplicationData, b"x");
        let mut wire = client.pop();
        *wire.last_mut().unwrap() ^= 1;
        assert_eq!(server.feed(&wire), Err(Error::BadRecordMac));
        assert!(server.is_handshake_complete());
        assert_eq!(server.recv(), b"last words");
        assert!(server.ended() && server.recv().is_empty());
    }
}

/// An alert that ends the connection is told also when the peer has used up what it may send
/// without data. TLS 1.2 charges for it as for any other.
#[test]
fn the_last_alert_at_the_quiet_limit() {
    let most = usize::from(crate::tls::limits::MAX_QUIET_MESSAGES.max());
    let quiet = Error::Limit(TlsLimit::QuietMessages);
    for (version, heard) in [(V12, false), (V13, false), (V12, true), (V13, true)] {
        let (mut client, mut server) = if heard {
            let (client, mut server, _) = greeted(version);
            if version == V13 {
                // The client is there, and hears nothing in the clear any more.
                server.enter_handshake();
            }
            (client, server)
        } else {
            mutual(version)
        };
        client.pop();
        // The hello of the server counts as well.
        for _ in usize::from(heard)..most {
            server.forge(ContentType::Alert, &[1, 90]);
        }
        client.feed(&server.pop()).unwrap();
        server.forge(ContentType::Alert, &[2, 40]);
        let error = client.feed(&server.pop()).unwrap_err();
        if version == V12 {
            assert_eq!(error, quiet);
        } else {
            let told = Some(AlertDescription::HandshakeFailure);
            assert_eq!(error.peer_alert(), told);
            assert!(client.pop().is_empty());
        }
    }
}

/// What could have come instead depends on what came before.
#[test]
fn client12_names_the_message_that_was_due() {
    // Of the server's flight, which has one message in each record.
    for (asks, messages, due) in [
        (false, 1, Due::Certificate),
        (false, 2, Due::StatusOrKeyExchange),
        (false, 3, Due::HelloDoneOrRequest),
        (true, 4, Due::ServerHelloDone),
    ] {
        let (mut config, der) = rsa_server(V12);
        if asks {
            config = config.client_auth(asking(&der, ClientAuthMode::Required));
        }
        // Who trusts a CA asks for a staple, and who has nothing but pins does not.
        let ca = p256_key(b"somebody");
        let role = crate::x509::DeclaredRole::Ca { path_len: None };
        let mut trusted = roots_of(&der);
        trusted
            .add_der(self_issued(&CertSigner::Ecdsa(&ca), "somebody", role))
            .unwrap();
        let Answered {
            mut client, flight, ..
        } = answered(client_of(V12, trusted), config);
        for (at, sent) in flight[..messages].iter().enumerate() {
            let mut content = sent.content.clone();
            if at == 0 {
                // The server says that it has a staple, which is still to come.
                let mut hello = server_hello(&said(&content));
                hello.extensions.push(ext::status_request_sh_ack());
                content = hello.encode();
            }
            client.feed(&said(&content)).unwrap();
        }
        assert_eq!(
            client.feed(&said(&message(hs_type::FINISHED, &[]))),
            Err(ProtocolFault::OutOfTurn(Message::Finished, due).into())
        );
    }
}

/// RFC 5246 §7.4.9: a Finished arrives under the new cipher
/// spec. One in plaintext - no ChangeCipherSpec, so no key to read with -
/// must be refused outright (`unexpected_message`), not run
/// through the verify_data comparison as if it could complete. One that has
/// not even the length of a Finished is `decode_error` for that.
fn refuses_a_plaintext_finished(judge: End) {
    let length = Message::Finished.field(Field::Body);
    for (len, expected, code) in [
        (12, ProtocolFault::FinishedBeforeChange.into(), 10),
        (11, length.breaks(FormRule::Length), 50),
    ] {
        let (mut client, mut server) = ends(V12);
        server.feed(&client.pop()).unwrap();
        client.feed(&server.pop()).unwrap();
        let judge = if judge == End::Client {
            &mut client
        } else {
            let key_exchange = client.sent().remove(0);
            client.forward(&key_exchange);
            server.feed(&client.pop()).unwrap();
            &mut server
        };
        let finished = message(hs_type::FINISHED, &alloc::vec![0; len]);
        let error = judge.feed(&said(&finished)).unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(error.alert().as_u8(), code);
        assert!(!judge.is_handshake_complete());
    }
}

#[test]
fn client12_rejects_server_finished_without_change_cipher_spec() {
    refuses_a_plaintext_finished(End::Client);
}

#[test]
fn server12_reads_a_finished_before_it_asks_for_the_keys() {
    refuses_a_plaintext_finished(End::Server);
}

/// A server flight suspended for the signature of its `CertificateVerify` must not outlive the
/// connection: once a fatal error has
/// ended it, `provide_signature` is refused instead
/// of emitting CertificateVerify + Finished and reviving the handshake.
#[test]
fn provide_signature_cannot_revive_a_closed_connection() {
    let (_, mut server) = waiting();
    // A stray plaintext handshake message while suspended is fatal and
    // closes the connection, taking the parked flight with it.
    assert_eq!(
        server.feed(&said(&message(hs_type::FINISHED, &[]))),
        Err(RecordRule::PlaintextHandshake.into())
    );
    assert!(server.ended() && server.signature_request().is_none());
    server.pop();
    // The late signature is refused and emits nothing.
    let late = server.provide_signature(alloc::vec![0; 256]);
    assert_eq!(late, Err(Error::InappropriateState));
    assert!(server.ended() && server.pending_output() == 0);
}
