//! Who the two ends of most handshakes here are, and how the hellos of one are taken apart.
use super::peer::{Peer, record, records};
use crate::test_dates::validity;
use crate::tls::codec::{
    self, CipherSuite, ClientHello, ExtensionType, GroupCode, RawExtension, ServerHello,
    extension as ext, hs_type,
};
use crate::tls::connection::tests::pair::drive_pair;
use crate::tls::{
    ClientAuth, ClientAuthMode, ClientConfig, ClientPolicy, ClientTargetBuilder, ContentType,
    HandshakeMessage as Message, Identity, NamedGroup, ProtocolVersion, RootCertStore,
    ServerConfig, ServerConfigBuilder, ServerPolicy, SigningKey, Trust,
};
use crate::x509::{CertSigner, Certificate, DeclaredRole, DistinguishedName, Time, Validity};
use alloc::vec::Vec;
use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

pub(crate) const LOOPBACK: &str = "loopback.example";
pub(crate) const V12: ProtocolVersion = ProtocolVersion::TLSv1_2;
pub(crate) const V13: ProtocolVersion = ProtocolVersion::TLSv1_3;

/// Within the time of every certificate here.
pub(crate) fn fixture_time() -> Time {
    Time::utc(2026, 5, 1, 0, 0, 0)
}

/// A P-256 key that is the same for the same seed.
pub(crate) fn p256_key(seed: &[u8]) -> EcdsaPrivateKey {
    let mut rng = straumr_test_crypto::drbg(seed, b"nonce");
    EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap()
}

/// A certificate for `name` that `signer` issued to itself.
pub(crate) fn self_issued(signer: &CertSigner<'_>, name: &str, role: DeclaredRole) -> Vec<u8> {
    self_issued_for(signer, name, role, &validity())
}

/// The same for a time of the caller's.
pub(crate) fn self_issued_for(
    signer: &CertSigner<'_>,
    name: &str,
    role: DeclaredRole,
    validity: &Validity,
) -> Vec<u8> {
    let subject = DistinguishedName::common_name(name);
    let cert = Certificate::fixture_self_hosts(signer, &subject, validity, 1, role, &[name]);
    cert.unwrap().to_der().to_vec()
}

fn leaf(signer: &CertSigner<'_>, name: &str) -> Vec<u8> {
    self_issued(signer, name, DeclaredRole::EndEntity)
}

pub(crate) fn rsa_identity() -> (Vec<u8>, SigningKey) {
    let key = straumr_test_crypto::rsa_test_key_a();
    (leaf(&CertSigner::Rsa(&key), LOOPBACK), SigningKey::Rsa(key))
}

pub(crate) fn p256_identity(seed: &[u8], name: &str) -> (Vec<u8>, SigningKey) {
    let key = p256_key(seed);
    (leaf(&CertSigner::Ecdsa(&key), name), SigningKey::Ecdsa(key))
}

pub(crate) fn p384_identity(seed: &[u8], name: &str) -> (Vec<u8>, SigningKey) {
    let key = straumr_test_crypto::p384_key(seed);
    (leaf(&CertSigner::Ecdsa(&key), name), SigningKey::Ecdsa(key))
}

/// A server with every group there is, so that the client picks one by its offer.
pub(crate) fn serving(
    version: ProtocolVersion,
    chain: Vec<Vec<u8>>,
    key: SigningKey,
) -> ServerConfigBuilder {
    let policy = ServerPolicy::public().versions(&[version]);
    let identity = Identity::new(chain, key).unwrap();
    ServerConfig::builder(policy.with_groups(&NamedGroup::ALL), identity).dated(fixture_time())
}

/// A server, and the certificate for the roots of its clients.
pub(crate) type Served = (ServerConfigBuilder, Vec<u8>);

fn served(version: ProtocolVersion, (der, key): (Vec<u8>, SigningKey)) -> Served {
    (serving(version, alloc::vec![der.clone()], key), der)
}
pub(crate) fn rsa_server(version: ProtocolVersion) -> Served {
    served(version, rsa_identity())
}
pub(crate) fn p256_server(version: ProtocolVersion) -> Served {
    served(version, p256_identity(b"loopback-ec-key", LOOPBACK))
}
pub(crate) fn p384_server(version: ProtocolVersion) -> Served {
    served(version, p384_identity(b"loopback-server", LOOPBACK))
}

/// A trust store holding exactly `der`.
pub(crate) fn roots_of(der: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::new();
    roots.add_der(der).unwrap();
    roots
}

/// A client of [`LOOPBACK`] that trusts `roots`, which can be none.
pub(crate) fn client_of(version: ProtocolVersion, roots: RootCertStore) -> ClientTargetBuilder {
    client_offering(&[version], roots)
}

pub(crate) fn client_offering(
    versions: &[ProtocolVersion],
    roots: RootCertStore,
) -> ClientTargetBuilder {
    ClientConfig::builder(
        ClientPolicy::public().versions(versions),
        Trust::over(roots),
    )
    .server_name(LOOPBACK)
    .dated(fixture_time())
}

/// The same with no certificate checked, for what has nothing to do with trust.
pub(crate) fn credulous(version: ProtocolVersion) -> ClientTargetBuilder {
    client_of(version, RootCertStore::new()).trust(Trust::dangerously_accept_invalid_certificates())
}

/// Whoever asks for a client certificate, and trusts `der` alone.
pub(crate) fn asking(der: &[u8], mode: ClientAuthMode) -> ClientAuth {
    ClientAuth::new(roots_of(der), mode).unwrap()
}

/// Two ends that have said nothing yet.
pub(crate) fn ends(version: ProtocolVersion) -> (Peer, Peer) {
    ends_with(version, |c| c, |s| s)
}

/// The same with settings of their own.
pub(crate) fn ends_with(
    version: ProtocolVersion,
    client: impl FnOnce(ClientTargetBuilder) -> ClientTargetBuilder,
    server: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> (Peer, Peer) {
    let (config, der) = rsa_server(version);
    (
        Peer::client(client(client_of(version, roots_of(&der)))),
        Peer::server(server(config)),
    )
}

/// Two ends of which each has heard the hello of the other, and the rest of what the server said.
/// So each has the engine of `version`, which an end that waits for a hello has not.
pub(crate) fn greeted(version: ProtocolVersion) -> (Peer, Peer, Vec<u8>) {
    let (mut client, mut server) = ends(version);
    server.feed(&client.pop()).unwrap();
    let flight = server.pop();
    let (hello, rest) = flight.split_at(records(&flight)[0].len());
    client.feed(hello).unwrap();
    (client, server, rest.to_vec())
}

/// Two ends that have done their handshake.
pub(crate) fn connected(version: ProtocolVersion) -> (Peer, Peer) {
    connected_with(version, |c| c, |s| s)
}

pub(crate) fn connected_with(
    version: ProtocolVersion,
    client: impl FnOnce(ClientTargetBuilder) -> ClientTargetBuilder,
    server: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> (Peer, Peer) {
    let (mut client, mut server) = ends_with(version, client, server);
    drive_pair(&mut client, &mut server);
    (client, server)
}

/// Two ends of which the server has answered, with what it said, and the client has not heard
/// of it.
pub(crate) fn answered(client: ClientTargetBuilder, server: ServerConfigBuilder) -> Answered {
    let mut client = Peer::client(client);
    let mut server = Peer::server(server);
    server.feed(&client.pop()).unwrap();
    let flight = server.sent();
    Answered {
        client,
        server,
        flight,
    }
}

pub(crate) struct Answered {
    pub(crate) client: Peer,
    pub(crate) server: Peer,
    /// The records of the server, none of which was passed on.
    pub(crate) flight: Vec<super::peer::Sent>,
}

impl Answered {
    /// The client gets what the server says as far as the last message of `kind`. What the
    /// server is then made to say comes in the place of the rest.
    pub(crate) fn hear_through(&mut self, kind: u8) -> Result<(), crate::tls::Error> {
        let is = |sent: &super::peer::Sent| {
            sent.kind == ContentType::Handshake && sent.content[0] == kind
        };
        let last = self.flight.iter().rposition(is).expect("such a message");
        for sent in self.flight.drain(..=last) {
            self.server.forward(&sent);
        }
        self.client.feed(&self.server.pop())
    }

    /// The server says `message` next, in a record of its own.
    pub(crate) fn say(&mut self, message: &[u8]) -> Result<(), crate::tls::Error> {
        self.server.forge(ContentType::Handshake, message);
        self.client.feed(&self.server.pop())
    }
}

/// Data gets there both ways.
pub(crate) fn exchange(client: &mut Peer, server: &mut Peer) {
    for (from, to) in [(0, 1), (1, 0)] {
        let both = [&mut *client, &mut *server];
        both[from].send(b"some data").unwrap();
        let wire = both[from].pop();
        both[to].feed(&wire).unwrap();
        assert_eq!(both[to].recv(), b"some data");
    }
}

/// Names for ALPN.
pub(crate) fn names(all: &[&[u8]]) -> Vec<Vec<u8>> {
    all.iter().map(|name| name.to_vec()).collect()
}

/// A handshake message in a record in the clear.
pub(crate) fn said(message: &[u8]) -> Vec<u8> {
    record(ContentType::Handshake, message)
}

/// A handshake message of `kind`.
pub(crate) fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut raw = alloc::vec![kind];
    codec::with_len_u24(&mut raw, |raw| raw.extend_from_slice(body));
    raw
}

/// The ClientHello in a record.
pub(crate) fn client_hello(wire: &[u8]) -> ClientHello {
    let record = codec::read_record(wire).unwrap().unwrap();
    assert_eq!(record.content_type, ContentType::Handshake);
    let (name, body) = codec::read_handshake(record.fragment).unwrap();
    assert_eq!(name, Message::ClientHello);
    ClientHello::decode(body).unwrap()
}

/// The ServerHello or HelloRetryRequest in the first record.
pub(crate) fn server_hello(wire: &[u8]) -> ServerHello {
    let record = codec::read_record(wire).unwrap().unwrap();
    assert_eq!(record.fragment[0], hs_type::SERVER_HELLO);
    ServerHello::decode(&record.fragment[4..]).unwrap()
}

/// The `key_share` entries of a ClientHello in a record.
pub(crate) fn hello_shares(wire: &[u8]) -> Vec<(GroupCode, Vec<u8>)> {
    let hello = client_hello(wire);
    let shares = ext::find(&hello.extensions, ExtensionType::KEY_SHARE).unwrap();
    ext::parse_client_key_shares(shares).unwrap()
}

/// How many records there are.
pub(crate) fn record_count(wire: &[u8]) -> usize {
    records(wire).len()
}

/// A hello of a server that selects TLS 1.3, as a record.
pub(crate) fn hello13(
    random: codec::ServerRandom,
    suite: CipherSuite,
    extensions: Vec<RawExtension>,
) -> Vec<u8> {
    let mut all = alloc::vec![(ExtensionType::SUPPORTED_VERSIONS, alloc::vec![3, 4])];
    all.extend(extensions);
    hello_of(random, suite, all)
}

/// A hello of a server with nothing but this in it, as a record.
pub(crate) fn hello_of(
    random: codec::ServerRandom,
    suite: CipherSuite,
    extensions: Vec<RawExtension>,
) -> Vec<u8> {
    let hello = ServerHello {
        random,
        session_id: Default::default(),
        cipher_suite: suite,
        extensions,
    };
    said(&hello.encode())
}

/// A list of extensions with the length in front of it.
pub(crate) fn extension_block(extensions: &[RawExtension]) -> Vec<u8> {
    let mut block = Vec::new();
    codec::with_len_u16(&mut block, |block| {
        for (kind, body) in extensions {
            codec::put_u16(block, kind.codepoint());
            codec::with_len_u16(block, |block| block.extend_from_slice(body));
        }
    });
    block
}

/// A `key_share` of a server.
pub(crate) fn server_share(group: GroupCode, key: &[u8]) -> RawExtension {
    let mut body = Vec::new();
    codec::put_u16(&mut body, group.codepoint());
    codec::with_len_u16(&mut body, |b| b.extend_from_slice(key));
    (ExtensionType::KEY_SHARE, body)
}

/// A HelloRetryRequest for `group`.
pub(crate) fn retry_for(suite: CipherSuite, group: GroupCode) -> Vec<u8> {
    let body = group.codepoint().to_be_bytes().to_vec();
    let share = (ExtensionType::KEY_SHARE, body);
    hello13(codec::HRR_RANDOM, suite, alloc::vec![share])
}

/// One with a cookie and nothing else.
pub(crate) fn retry_with_cookie(cookie: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    codec::with_len_u16(&mut body, |b| b.extend_from_slice(cookie));
    let cookie = (ExtensionType::COOKIE, body);
    hello13(
        codec::HRR_RANDOM,
        CipherSuite::AES_128_GCM_SHA256,
        alloc::vec![cookie],
    )
}

/// A ClientHello in a record, with a change to it.
pub(crate) fn rewrite_hello(wire: &[u8], change: impl FnOnce(&mut ClientHello)) -> Vec<u8> {
    let mut hello = client_hello(wire);
    change(&mut hello);
    said(&hello.encode())
}

/// The body of an extension that the hello has.
pub(crate) fn extension(hello: &mut ClientHello, kind: ExtensionType) -> &mut Vec<u8> {
    let mut all = hello.extensions.iter_mut();
    &mut all.find(|e| e.0 == kind).expect("such an extension").1
}

/// The ClientHello of somebody who does not know of Extended Master Secret.
pub(crate) fn without_ems(wire: &[u8]) -> Vec<u8> {
    rewrite_hello(wire, |hello| {
        let ems = |e: &RawExtension| e.0 == ExtensionType::EXTENDED_MASTER_SECRET;
        assert!(hello.extensions.iter().any(ems));
        hello.extensions.retain(|e| !ems(e));
    })
}

/// Two ends of TLS 1.2 without Extended Master Secret. The client offers it and the server
/// does not hear of that. So each sees another ClientHello, and gets a Finished that says what
/// it saw. That both computed the right one for what they did see is checked first.
pub(crate) fn connected_without_ems() -> (Peer, Peer) {
    let (mut client, mut server) = ends_with(
        V12,
        |c| c.require_extended_master_secret(false),
        |s| s.require_extended_master_secret(false),
    );
    let hello = client.pop();
    let heard = without_ems(&hello);
    server.feed(&heard).unwrap();
    // What the client and the server took part in.
    let mut seen = [hello[5..].to_vec(), heard[5..].to_vec()];
    for turn in 0..3 {
        let own = usize::from(turn != 1);
        let (from, to) = match own {
            1 => (&mut server, &mut client),
            _ => (&mut client, &mut server),
        };
        for sent in from.sent() {
            if sent.kind != ContentType::Handshake {
                from.forward(&sent);
                continue;
            }
            let mut told = sent.clone();
            if sent.content[0] == hs_type::FINISHED {
                assert_eq!(sent.content, from.finished12(&seen[own]));
                told.content = from.finished12(&seen[1 - own]);
                assert_ne!(told.content, sent.content);
            }
            seen[own].extend_from_slice(&sent.content);
            seen[1 - own].extend_from_slice(&told.content);
            from.forward(&told);
        }
        to.feed(&from.pop()).unwrap();
    }
    assert!(client.is_handshake_complete() && server.is_handshake_complete());
    (client, server)
}

/// A handshake with an RSA server of TLS 1.3, and data both ways.
pub(crate) fn run(suites: &[CipherSuite], groups: &[GroupCode]) {
    run_with(V13, rsa_server(V13), suites, groups);
}

/// The same with any server.
pub(crate) fn run_with(
    version: ProtocolVersion,
    (config, der): Served,
    suites: &[CipherSuite],
    groups: &[GroupCode],
) {
    let client = client_of(version, roots_of(&der)).offering(suites, groups);
    let (mut client, mut server) = (Peer::client(client), Peer::server(config));
    drive_pair(&mut client, &mut server);
    for end in [&client, &server] {
        assert_eq!(end.negotiated_cipher_suite().unwrap().wire(), suites[0]);
        assert_eq!(end.negotiated_group().unwrap().to_wire(), groups[0]);
    }
    exchange(&mut client, &mut server);
}

/// The same with a change to its shares.
pub(crate) fn rewrite_shares(
    wire: &[u8],
    change: impl FnOnce(&mut Vec<(GroupCode, Vec<u8>)>),
) -> Vec<u8> {
    rewrite_hello(wire, |hello| {
        let body = extension(hello, ExtensionType::KEY_SHARE);
        let mut shares = ext::parse_client_key_shares(body).unwrap();
        change(&mut shares);
        *body = ext::client_key_shares(&shares).1;
    })
}

/// A `Certificate` with this chain in it, and nothing beside.
pub(crate) fn certificates(version: ProtocolVersion, chain: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    if version == V13 {
        body.push(0); // no context
    }
    codec::with_len_u24(&mut body, |list| {
        for der in chain {
            codec::with_len_u24(list, |cert| cert.extend_from_slice(der));
            if version == V13 {
                list.extend_from_slice(&[0, 0]); // no extensions
            }
        }
    });
    message(hs_type::CERTIFICATE, &body)
}
