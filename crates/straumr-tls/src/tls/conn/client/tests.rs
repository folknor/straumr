//! What the state of a client holds, and when. What it does is tested as a connection.
use super::*;
use crate::tls::codec::{ClientHello, read_handshake, read_record};
use crate::tls::conn::engine::Phase;
use crate::tls::conn::{Start, Started};
use crate::tls::connection::tests::fixtures::*;
use crate::tls::connection::tests::peer::Peer;
use crate::tls::{ClientAuthMode, Identity, RootCertStore, SigningKey};

/// The first hello moves into TLS 1.2 as it was sent, and nothing of it is made again.
#[test]
fn downgrade_moves_the_original_transcript_and_wire_offer_once() {
    let mut rng = straumr_test_crypto::drbg(b"handoff", b"nonce");
    let versions = [ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2];
    let target = client_offering(&versions, RootCertStore::new());
    let target = target.build().unwrap();
    let engines = CompiledClient::clone(&target.engines);
    let (_, first, out) =
        ClientConnection::prepare(engines, target.server_name.clone(), &mut rng).unwrap();
    let original = first.transcript.buffered_bytes().as_ptr();
    let wire = &out[..];
    let (kind, body) = read_handshake(wire).unwrap();
    assert_eq!(kind, Message::ClientHello);
    assert_eq!(wire.len(), 4 + body.len());
    let sent = ClientHello::decode(body).unwrap();

    let hello = first.tls12(&mut rng).unwrap();
    assert_eq!(hello.transcript.buffered_bytes().as_ptr(), original);
    assert_eq!(hello.transcript.buffered_bytes(), wire);
    assert_eq!(hello.offer.random(), sent.random);
    assert_eq!(hello.offer.suites(), sent.cipher_suites);
    let find = |ty| ext::find(&sent.extensions, ty).unwrap();
    let groups: Vec<_> = hello
        .offer
        .groups
        .offered()
        .iter()
        .map(|g| g.to_wire())
        .collect();
    let listed = find(ExtensionType::SUPPORTED_GROUPS);
    assert_eq!(
        groups,
        ext::parse_supported_groups(listed, Message::ClientHello).unwrap()
    );
    let schemes = ExtensionType::SIGNATURE_ALGORITHMS;
    assert_eq!(
        hello.offer.schemes,
        ext::parse_signature_algorithms(find(schemes), Message::ClientHello.extension(schemes))
            .unwrap()
    );
    assert_eq!(hello.offer.extensions(), sent.extensions);
    assert!(hello.offer.offered(ExtensionType::EXTENDED_MASTER_SECRET));
}

/// The client drops its ephemeral key-exchange secrets (EC keys,
/// ML-KEM keys and their seeds) once the ServerHello's key
/// agreement is done. The key schedule and the secret of the server for the handshake go with
/// the server's Finished, however long a device then takes to sign: the master secret would
/// undo the key updates of the server meanwhile. Each state holds its own secrets and no
/// others, so the state says which are left.
#[test]
fn client_discards_ephemeral_keys_after_server_hello() {
    fn state(client: &ClientConnection) -> &ClientState {
        match &client.phase {
            Phase::Handshaking(state) => state,
            _ => panic!("not in a handshake"),
        }
    }
    let (own, _) = p256_identity(b"awaited", "client");
    let schemes = alloc::vec![SignatureScheme::ECDSA_SECP256R1_SHA256];
    let (server, der) = rsa_server(V13);
    let server = server.client_auth(asking(&own, ClientAuthMode::Required));
    let mut server = Peer::server(server);
    let identity = Identity::new(alloc::vec![own], SigningKey::External { schemes });
    let target = client_of(V13, roots_of(&der)).identity(identity.unwrap());

    let mut start = Start::client(&target.build().unwrap()).unwrap();
    let mut hello = Vec::new();
    start.io.write_tls_into(&mut hello);
    server.feed(&hello).unwrap();
    let flight = server.pop();
    let (first, rest) = flight.split_at(read_record(&flight).unwrap().unwrap().len);
    let Some(Started::Client13(mut client)) = start.advance(first).unwrap() else {
        panic!("it has the ServerHello of TLS 1.3");
    };
    // The exchange is in the round.
    let ClientState::ServerHello(offered) = state(&client) else {
        panic!("the hello was answered");
    };
    assert!(matches!(offered.round, Round::First(..)));
    client.process_new_packets().unwrap();
    // The schedule and the secrets of both sides.
    assert!(matches!(
        state(&client),
        ClientState::EncryptedExtensions(_)
    ));

    let (most, last) = rest.split_at(rest.len() - 1);
    client.read_tls(most);
    client.process_new_packets().unwrap();
    assert!(matches!(state(&client), ClientState::Finished(..)));
    client.read_tls(last);
    client.process_new_packets().unwrap();
    // Our own secret for the handshake alone, which our Finished needs.
    assert!(matches!(state(&client), ClientState::Signature(_)));

    let (_, content) = client.pending_signature().unwrap();
    let key = p256_key(b"awaited");
    let signature = key.sign::<straumr_crypto::hash::Sha256>(content).unwrap();
    client.provide_signature(&signature.to_der()).unwrap();
    assert!(client.is_handshake_complete());
}
