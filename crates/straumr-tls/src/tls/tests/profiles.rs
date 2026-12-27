//! What each profile refuses, at each place where an algorithm can turn up: the key of a
//! leaf, that of an issuer, the signature of the handshake, the key exchange and the
//! responder of a stapled response. By version and by role, from whole configurations.
//!
//! A peer that keeps to what it was offered never gets that far, so these do not. In
//! TLS 1.3 it is one of ours with an [`Identity::hostile`]. TLS 1.2 has its handshake in the
//! clear, so there an honest one is rewritten on the way, see [`Lie`].

use super::super::translate::{ClientEngines, ServerEngine, ServerEngines};
use super::options::{HOST, now, roots_of, validity};
use crate::signature_registry::{AlgorithmId, SignaturePolicy, SignatureScheme};
use crate::tls::NamedGroup::{Secp256r1, Secp384r1, Secp384r1MlKem1024, X25519, X25519MlKem768};
use crate::tls::ProtocolVersion::{TLSv1_2, TLSv1_3};
use crate::tls::SupportedCipherSuite as Suite;
use crate::tls::codec::{self, NamedGroup as Wire, hs_type};
use crate::tls::pair::run;
use crate::tls::plan::CertificateRequestPlan;
use crate::tls::refusal::expect::*;
use crate::tls::{
    ClientAuth, ClientConfig, ClientConfigBuilder, ClientPolicy, ConfigError, Connection, Error,
    HandshakeMessage as Message, HandshakeSigner, Identity, IssuerPolicy, NamedGroup, Negotiated,
    PolicySetting, ProtocolFault, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConfigBuilder, ServerPolicy, SignOp, SignProgress, SigningKey, Trust,
};
use crate::tls::{LocalSigner, PrivateAuthentication as Auth, PrivateExchange as Exchange};
use crate::x509::{
    CertSigner, Certificate, DistinguishedName, Extension, OcspResponseBuilder, SignatureAlgId,
    extension, oid,
};
use alloc::{boxed::Box, format, string::String, sync::Arc, vec, vec::Vec};
use straumr_crypto::algorithm_oid;
use straumr_crypto::der::algorithm_identifier;
use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};
use straumr_crypto::hash::{Sha256, Sha384, Sha512};
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::mldsa::{ParameterSet, PrivateKey};

/// What a policy starts from and what was taken away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Policy {
    Public,
    /// Without P-256 issuers.
    StrictIssuers,
    /// Without P-256 signatures.
    NoAuth,
    /// Without P-256 and X25519 for the key exchange.
    NoExchange,
    /// Without either.
    NoCurve256,
    Hybrid,
    Private,
    PrivateP384,
}
use Policy::*;

const POLICIES: [Policy; 7] = [
    Public,
    StrictIssuers,
    NoAuth,
    NoExchange,
    NoCurve256,
    Hybrid,
    Private,
];

macro_rules! narrowed {
    ($policy:ident, $which:expr, $versions:expr) => {{
        let public = || $policy::public().versions($versions);
        match $which {
            Public => public(),
            StrictIssuers => public().issuers(IssuerPolicy::refuse_p256()),
            NoAuth => public().no_256_bit_authentication(),
            NoExchange => public().no_256_bit_key_exchange(),
            NoCurve256 => public()
                .no_256_bit_authentication()
                .no_256_bit_key_exchange(),
            Hybrid => public().hybrid_only(),
            Private => $policy::private(),
            PrivateP384 => $policy::private_with(Exchange::Secp384r1MlKem1024, Auth::P384),
        }
    }};
}

impl Policy {
    fn client(self, versions: &[ProtocolVersion]) -> ClientPolicy {
        narrowed!(ClientPolicy, self, versions)
    }

    fn server(self, versions: &[ProtocolVersion]) -> ServerPolicy {
        narrowed!(ServerPolicy, self, versions)
    }

    /// The version that is spoken, and those that this end has. With both of them another part
    /// of the code sets the engine up.
    fn ways(self) -> &'static [(ProtocolVersion, &'static [ProtocolVersion])] {
        const NEW: (ProtocolVersion, &[ProtocolVersion]) = (TLSv1_3, &[TLSv1_3]);
        match self {
            Hybrid | Private | PrivateP384 => &[NEW],
            _ => &[
                NEW,
                (TLSv1_3, &[TLSv1_2, TLSv1_3]),
                (TLSv1_2, &[TLSv1_2]),
                (TLSv1_2, &[TLSv1_2, TLSv1_3]),
            ],
        }
    }

    /// The keys that may sign a handshake.
    fn signs(self) -> &'static [Kind] {
        match self {
            Public | StrictIssuers | NoExchange | Hybrid => &[P256, P384, Rsa],
            NoAuth | NoCurve256 => &[P384, Rsa],
            Private | PrivateP384 => &[P384],
        }
    }
}

/// The kind of a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    P256,
    P384,
    P521,
    Rsa,
    Ed25519,
    MlDsa(ParameterSet),
    /// No key for signatures at all.
    X25519Key,
}
use Kind::*;

const KINDS: [Kind; 9] = [
    P256,
    P384,
    P521,
    Rsa,
    Ed25519,
    X25519Key,
    MlDsa(ParameterSet::MlDsa44),
    MlDsa(ParameterSet::MlDsa65),
    MlDsa(ParameterSet::MlDsa87),
];

/// Somebody with a name and a key.
struct Party {
    name: DistinguishedName,
    kind: Kind,
    /// A handshake signing key, when available.
    key: Option<SigningKey>,
}

impl Party {
    /// The name and the kind give the key, but for RSA, which has two.
    fn new(name: &str, kind: Kind) -> Self {
        let ecdsa = |curve| {
            let mut rng = crate::test_util::drbg(name.as_bytes(), b"profiles");
            let key = BoxedEcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
            Some(SigningKey::Ecdsa(key))
        };
        Self {
            name: DistinguishedName::common_name(name),
            kind,
            key: match kind {
                MlDsa(set) => Some(SigningKey::MlDsa(PrivateKey::from_seed(
                    set,
                    &straumr_crypto::hash::sha256(name.as_bytes()),
                ))),
                P256 => ecdsa(CurveId::P256),
                P384 => ecdsa(CurveId::P384),
                P521 => ecdsa(CurveId::P521),
                Rsa if name == "issuer" => {
                    Some(SigningKey::Rsa(crate::test_util::rsa_test_key_b()))
                }
                Rsa => Some(SigningKey::Rsa(crate::test_util::rsa_test_key_a())),
                Ed25519 | X25519Key => None,
            },
        }
    }

    fn key(&self) -> SigningKey {
        self.key.clone().unwrap()
    }

    fn signer(&self) -> Option<CertSigner<'_>> {
        self.key.as_ref().map(|key| match key {
            SigningKey::MlDsa(key) => CertSigner::MlDsa(key),
            SigningKey::Ecdsa(key) => CertSigner::Ecdsa(key),
            SigningKey::Rsa(key) => CertSigner::Rsa(key),
            SigningKey::External { .. } => unreachable!(),
        })
    }

    fn spki(&self) -> Vec<u8> {
        use straumr_crypto::der::{encode_bit_string, encode_oid, encode_sequence};
        match (&self.signer(), self.kind) {
            (Some(signer), _) => signer.public_key().to_spki_der(),
            (None, Ed25519) => encode_sequence(
                &[
                    encode_sequence(&encode_oid(algorithm_oid::ID_ED25519)),
                    encode_bit_string(&[9; 32]),
                ]
                .concat(),
            ),
            (None, _) => {
                let key = straumr_crypto::ec::x25519::X25519PublicKey::from_bytes([9; 32]);
                AnyPublicKey::X25519(key).to_spki_der()
            }
        }
    }

    /// A certificate for `subject`.
    fn certify(&self, subject: &Self, serial: u64, extensions: &[Extension]) -> Vec<u8> {
        let algorithm = match (self.signer(), self.kind) {
            (Some(signer), _) => signer.algorithm_identifier(),
            (None, Ed25519) => algorithm_identifier(algorithm_oid::ID_ED25519, false),
            // It cannot sign, so it says whatever is permitted.
            (None, _) => algorithm_identifier(algorithm_oid::ECDSA_WITH_SHA384, false),
        };
        self.certify_with(subject, serial, extensions, algorithm, |tbs| {
            self.signer()
                .map_or_else(|| vec![0x5a; 64], |signer| signer.sign(tbs).unwrap())
        })
    }

    /// By hand, since the keys and the hashes can be of a kind that no builder takes.
    fn certify_with(
        &self,
        subject: &Self,
        serial: u64,
        extensions: &[Extension],
        algorithm: Vec<u8>,
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        use straumr_crypto::der::{encode_bit_string, encode_sequence};
        let tbs = crate::x509::cert::build_tbs_raw(
            serial,
            &self.name.to_der(),
            &subject.name.to_der(),
            &validity(),
            &subject.spki(),
            &algorithm,
            extensions,
        )
        .unwrap();
        let signature = sign(&tbs);
        encode_sequence(&[tbs, algorithm, encode_bit_string(&signature)].concat())
    }

    fn ca(&self, subject: &Self) -> Vec<u8> {
        self.certify(
            subject,
            2,
            &[extension::basic_constraints(true, None).unwrap()],
        )
    }

    fn leaf(&self, subject: &Self) -> Vec<u8> {
        let extensions = crate::x509::cert::legacy_extensions(false, &[HOST]);
        self.certify(subject, 7, &extensions)
    }

    /// What this one shows if `ca` certified it.
    fn under(&self, ca: &Self) -> Identity {
        Identity::new(vec![ca.leaf(self)], self.key()).unwrap()
    }

    /// What it signs a handshake with if it is asked for nothing else.
    fn scheme(&self) -> u16 {
        match self.kind {
            P256 => 0x0403,
            P384 => 0x0503,
            P521 => 0x0603,
            Rsa => 0x0804,
            MlDsa(ParameterSet::MlDsa44) => 0x0904,
            MlDsa(ParameterSet::MlDsa65) => 0x0905,
            MlDsa(ParameterSet::MlDsa87) => 0x0906,
            Ed25519 | X25519Key => unreachable!(),
        }
    }
}

/// `key` under what `scheme` says in TLS 1.2, where any curve goes with any hash. 64 bytes
/// of nothing if the two do not fit.
fn signature(key: Option<&SigningKey>, scheme: u16, message: &[u8]) -> Vec<u8> {
    match (key, scheme) {
        (Some(SigningKey::Ecdsa(key)), 0x0403) => key.sign::<Sha256>(message).unwrap().to_der(),
        (Some(SigningKey::Ecdsa(key)), 0x0503) => key.sign::<Sha384>(message).unwrap().to_der(),
        (Some(SigningKey::Ecdsa(key)), 0x0603) => key.sign::<Sha512>(message).unwrap().to_der(),
        (Some(key @ SigningKey::Rsa(_)), 0x0401 | 0x0501 | 0x0601 | 0x0804..=0x080b)
            if scheme != 0x0807 && scheme != 0x0808 =>
        {
            let mut rng = straumr_crypto::rng::OsRng;
            let scheme = SignatureScheme(scheme);
            key.sign(TLSv1_2, scheme, message, Some(&mut rng)).unwrap()
        }
        (Some(SigningKey::MlDsa(key)), 0x0904..=0x0906) => key
            .try_sign(&mut straumr_crypto::rng::OsRng, message)
            .unwrap(),
        _ => vec![0x5a; 64],
    }
}

/// The key of a hostile end in TLS 1.3.
struct Forger(Option<SigningKey>);

impl HandshakeSigner for Forger {
    fn schemes(&self) -> Vec<SignatureScheme> {
        Vec::new()
    }
    fn start_sign(
        &self,
        scheme: SignatureScheme,
        message: &[u8],
        _: &dyn straumr_crypto::rng::EntropySource,
    ) -> Result<Box<dyn SignOp>, Error> {
        let signed = signature(self.0.as_ref(), scheme.0, message);
        Ok(Box::new(Forged(Some(signed))))
    }
}

struct Forged(Option<Vec<u8>>);

impl SignOp for Forged {
    fn resume(&mut self) -> Result<SignProgress, Error> {
        Ok(SignProgress::Done(self.0.take().unwrap()))
    }
}

/// Shows `chain` and signs under `scheme` with `key`, whatever it was asked for.
fn hostile(chain: Vec<Vec<u8>>, scheme: u16, key: Option<&SigningKey>) -> Identity {
    let signer = Arc::new(Forger(key.cloned()));
    Identity::hostile(chain, SignatureScheme(scheme), signer)
}

/// What one end of TLS 1.2 says in place of what it would.
#[derive(Default)]
struct Lie<'a> {
    shows: Option<Vec<Vec<u8>>>,
    /// Under this scheme by this key, over what the other end sees.
    signs: Option<(u16, Option<&'a SigningKey>)>,
    /// This group, with a share that is good in it.
    group: Option<(u16, Vec<u8>)>,
}

/// The handshake messages in the clear in `wire`, headers included.
fn messages(wire: &[u8]) -> Vec<Vec<u8>> {
    const HANDSHAKE: u8 = 22;
    let mut stream = Vec::new();
    let mut rest = wire;
    while rest.first() == Some(&HANDSHAKE) {
        let record = codec::read_record(rest).unwrap().unwrap();
        stream.extend_from_slice(record.fragment);
        rest = &rest[record.len..];
    }
    let mut split = Vec::new();
    while !stream.is_empty() {
        let len = u32::from_be_bytes([0, stream[1], stream[2], stream[3]]);
        let after = stream.split_off(4 + usize::try_from(len).unwrap());
        split.push(core::mem::replace(&mut stream, after));
    }
    split
}

fn record(message: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    let handshake = crate::tls::ContentType::Handshake;
    codec::write_record(&mut wire, handshake, TLSv1_2, message).unwrap();
    wire
}

fn certificate_message(chain: &[Vec<u8>]) -> Vec<u8> {
    let mut message = vec![hs_type::CERTIFICATE];
    codec::with_len_u24(&mut message, |body| {
        codec::with_len_u24(body, |list| {
            for cert in chain {
                codec::with_len_u24(list, |c| c.extend_from_slice(cert));
            }
        });
    });
    message
}

/// What became of the signature of the end that lies.
type Judged = Result<Option<u16>, Error>;

/// A handshake of TLS 1.2 up to the signature of the server, which lies.
#[expect(
    clippy::unwrap_in_result,
    reason = "Only the end that judges may refuse, and the rest has to work"
)]
fn lying_server(client: &ClientConfig, server: &ServerConfig, lie: &Lie<'_>) -> Judged {
    let mut client = Connection::client(client).unwrap();
    let mut server = Connection::server(server);
    let hello = client.pop();
    server.feed(&hello).unwrap();
    let flight = messages(&server.pop());
    let ours = codec::ClientHello::decode(&hello[9..]).unwrap().random;
    let theirs = codec::ServerHello::decode(&flight[0][4..]).unwrap().random;
    let mut wire = Vec::new();
    for message in flight {
        let said = match (message[0], &lie.shows) {
            (hs_type::CERTIFICATE, Some(chain)) => certificate_message(chain),
            (hs_type::SERVER_KEY_EXCHANGE, _) => {
                let mut said = codec::ServerKeyExchange::decode(&message[4..]).unwrap();
                if let Some((group, share)) = &lie.group {
                    said.group = Wire(*group);
                    said.point.clone_from(share);
                }
                if let Some((scheme, key)) = lie.signs {
                    let over = codec::signed_message(&ours, &theirs, said.group, &said.point);
                    said.scheme = SignatureScheme(scheme);
                    said.signature = signature(key, scheme, &over);
                }
                said.encode()
            }
            _ => message,
        };
        wire.extend(record(&said));
    }
    client.feed(&wire)?;
    Ok(accepted(&client))
}

/// The same up to that of the client.
#[expect(
    clippy::unwrap_in_result,
    reason = "Only the end that judges may refuse, and the rest has to work"
)]
fn lying_client(client: &ClientConfig, server: &ServerConfig, lie: &Lie<'_>) -> Judged {
    let mut client = Connection::client(client).unwrap();
    let mut server = Connection::server(server);
    let hello = client.pop();
    server.feed(&hello).unwrap();
    let flight = server.pop();
    client.feed(&flight).unwrap();
    let mut transcript = [messages(&hello), messages(&flight)].concat().concat();
    let (mut wire, mut signed) = (Vec::new(), false);
    // The rest is encrypted, and is about what was really said.
    for message in messages(&client.pop()) {
        let said = match (message[0], &lie.shows, lie.signs) {
            (hs_type::CERTIFICATE, Some(chain), _) => certificate_message(chain),
            (hs_type::CERTIFICATE_VERIFY, _, Some((scheme, key))) => {
                signed = true;
                let mut said = vec![hs_type::CERTIFICATE_VERIFY];
                codec::with_len_u24(&mut said, |body| {
                    codec::put_u16(body, scheme);
                    let signature = signature(key, scheme, &transcript);
                    codec::with_len_u16(body, |b| b.extend_from_slice(&signature));
                });
                said
            }
            _ => message,
        };
        transcript.extend_from_slice(&said);
        wire.extend(record(&said));
    }
    assert_eq!(signed, lie.signs.is_some());
    server.feed(&wire)?;
    Ok(accepted(&server))
}

fn accepted(end: &Connection) -> Option<u16> {
    let scheme = end.session.seen().negotiated().peer_signature_scheme;
    scheme.map(|scheme| scheme.0)
}

fn client(policy: ClientPolicy, roots: &RootCertStore) -> ClientConfigBuilder {
    ClientConfig::builder(policy, Trust::roots(roots.clone()).unwrap())
        .server_name(HOST)
        .verification_time(now())
}

/// Any that speaks `version`, to be the other end.
fn peer(version: ProtocolVersion, roots: &RootCertStore) -> ClientConfigBuilder {
    client(ClientPolicy::public().versions(&[version]), roots)
}

fn server(policy: ServerPolicy, identity: Identity) -> ServerConfigBuilder {
    ServerConfig::builder(policy, identity).verification_time(now())
}

fn asking(server: ServerConfigBuilder, roots: &RootCertStore) -> ServerConfig {
    let server = server.client_auth(ClientAuth::new(roots.clone(), true).unwrap());
    server.build().unwrap()
}

/// Both verdicts of a handshake, which reached its end if both are good, in `version`.
fn meet(
    client: &ClientConfig,
    server: &ServerConfig,
    version: ProtocolVersion,
) -> (Result<(), Error>, Result<(), Error>) {
    let mut client = Connection::client(client).unwrap();
    let mut server = Connection::server(server);
    let out = run(&mut client, &mut server);
    if out.client.is_ok() && out.server.is_ok() {
        for end in [&client, &server] {
            assert!(end.is_handshake_complete());
            assert_eq!(end.negotiated_version(), Some(version));
        }
    }
    (out.client, out.server)
}

/// The verdict of the end that judges, with the signature that it took. If that is good, the
/// other end is content as well and all is done.
fn verdict(judge: &Connection, own: Result<(), Error>, other: &Result<(), Error>) -> Judged {
    own?;
    assert_eq!(other, &Ok(()));
    assert!(judge.is_handshake_complete());
    Ok(accepted(judge))
}

/// What a peer shows and signs, whatever it was offered.
struct Shown<'a> {
    /// The key of the leaf is of a kind that both can use, so that an honest peer gets to where
    /// it can be made to say the rest.
    party: &'a Party,
    chain: Vec<Vec<u8>>,
    scheme: u16,
    key: Option<&'a SigningKey>,
}

impl<'a> Shown<'a> {
    /// Nothing is wrong with the signature.
    fn by(party: &'a Party, chain: Vec<Vec<u8>>) -> Self {
        Self {
            party,
            chain,
            scheme: party.scheme(),
            key: party.key.as_ref(),
        }
    }

    fn lie(&self) -> Lie<'a> {
        Lie {
            shows: Some(self.chain.clone()),
            signs: Some((self.scheme, self.key)),
            group: None,
        }
    }

    fn hostile(&self) -> Identity {
        hostile(self.chain.clone(), self.scheme, self.key)
    }

    /// As the server of `judge`.
    #[expect(
        clippy::unwrap_in_result,
        reason = "Only the end that judges may refuse, and the rest has to work"
    )]
    fn to_client(&self, judge: &ClientConfig, version: ProtocolVersion) -> Judged {
        let public = ServerPolicy::public().versions(&[version]);
        if version == TLSv1_2 {
            let honest = self.party.under(&Party::new("root", P384));
            let honest = server(public, honest).build().unwrap();
            return lying_server(judge, &honest, &self.lie());
        }
        let mut judge = Connection::client(judge).unwrap();
        let server = server(public, self.hostile()).build().unwrap();
        let out = run(&mut judge, &mut Connection::server(&server));
        verdict(&judge, out.client, &out.server)
    }

    /// As a client of `judge`, which is one of [`judging`].
    #[expect(
        clippy::unwrap_in_result,
        reason = "Only the end that judges may refuse, and the rest has to work"
    )]
    fn to_server(&self, judge: &ServerConfig, version: ProtocolVersion) -> Judged {
        let root = Party::new("root", P384);
        let peer = peer(version, &roots_of(&root.ca(&root)));
        if version == TLSv1_2 {
            let honest = peer.identity(self.party.under(&root)).build().unwrap();
            return lying_client(&honest, judge, &self.lie());
        }
        let mut judge = Connection::server(judge);
        let client = peer.identity(self.hostile()).build().unwrap();
        let out = run(&mut Connection::client(&client).unwrap(), &mut judge);
        verdict(&judge, out.server, &out.client)
    }
}

/// A server that asks for certificates below `roots`.
fn judging(policy: ServerPolicy, roots: &RootCertStore) -> ServerConfig {
    let own = Party::new("server", P384).under(&Party::new("root", P384));
    asking(server(policy, own), roots)
}

#[test]
fn a_chain_with_mldsa_cannot_be_sent_in_tls12() {
    let issuer = Party::new("issuer", MlDsa(ParameterSet::MlDsa65));
    let leaf = Party::new("leaf", P384);
    for chain in [
        vec![issuer.leaf(&leaf)],
        vec![leaf.leaf(&leaf), issuer.ca(&issuer)],
        // Even if the only ML-DSA identifier is an unrelated subject's.
        vec![leaf.leaf(&leaf), leaf.ca(&issuer)],
    ] {
        let identity = Identity::new(chain, leaf.key()).unwrap();
        let old = &[TLSv1_2];
        let c = client(
            ClientPolicy::public().versions(old),
            &crate::tls::trust::a_strangers_root(),
        )
        .identity(identity.clone());
        let s = server(ServerPolicy::public().versions(old), identity.clone());
        for error in [c.build().err(), s.build().err()] {
            assert_eq!(error, Some(ConfigError::IdentityNotPermitted));
        }
        let both = client(
            ClientPolicy::public(),
            &crate::tls::trust::a_strangers_root(),
        )
        .identity(identity.clone())
        .build()
        .unwrap();
        assert_eq!(both.offer().versions, [TLSv1_3]);
        let both = server(ServerPolicy::public(), identity).build().unwrap();
        assert!(matches!(both.engines.engine, ServerEngine::Tls13(_)));
    }
}

/// What somebody says to a peer whose signature is in this message.
type Refusal = fn(Message) -> Error;
/// The scheme was not offered.
const UNOFFERED: Refusal = |signed| ProtocolFault::UnofferedScheme(signed).into();
/// It was, and does not go with the key of the leaf.
const MISFIT: Refusal = |signed| ProtocolFault::SchemeKey(signed).into();

/// The message that a server signs.
fn by_server_signed(version: ProtocolVersion) -> Message {
    if version == TLSv1_2 {
        Message::ServerKeyExchange
    } else {
        Message::CertificateVerify
    }
}

/// Every kind of key in the leaf of a server.
#[test]
fn a_client_takes_only_the_leaves_of_its_profile() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    for policy in POLICIES {
        for &(version, versions) in policy.ways() {
            let client = client(policy.client(versions), &roots).build().unwrap();
            for kind in KINDS {
                let what = format!("{policy:?} {version:?} of {versions:?}: {kind:?}");
                let party = Party::new("leaf", kind);
                let serve = |identity| {
                    let public = ServerPolicy::public().versions(&[version]);
                    server(public, identity).build().unwrap()
                };
                let show = || vec![ca.leaf(&party)];
                if !policy.signs().contains(&kind) {
                    let result = if version == TLSv1_3 {
                        // Under a scheme that is offered, which is looked at first.
                        let signer = Party::new("other", P384).key();
                        let server = serve(hostile(show(), 0x0503, Some(&signer)));
                        meet(&client, &server, version).0
                    } else {
                        let honest = serve(Party::new("honest", Rsa).under(&ca));
                        let lie = Lie {
                            shows: Some(show()),
                            ..Lie::default()
                        };
                        lying_server(&client, &honest, &lie).map(drop)
                    };
                    assert_eq!(result, Err(refused(Reason::DisallowedKey)), "{what}");
                    continue;
                }
                let expected = match (policy, version, kind) {
                    // Its groups name the curves of certificates.
                    (NoExchange, TLSv1_2, P256) => {
                        let key = party.key();
                        let honest = serve(Party::new("honest", P384).under(&ca));
                        let lie = Lie {
                            shows: Some(show()),
                            signs: Some((0x0403, Some(&key))),
                            group: None,
                        };
                        let said = lying_server(&client, &honest, &lie);
                        assert_eq!(said, Err(ProtocolFault::CertificateCurve.into()), "{what}");
                        Err(Error::NothingInCommon(Negotiated::Group))
                    }
                    // Nothing in the offer could keep P-256 out, so there is no ECDSA. With
                    // TLS 1.3 beside it the scheme is there and the suite is not.
                    (NoAuth, TLSv1_2, P384) => Err(Error::NothingInCommon(if versions.len() > 1 {
                        Negotiated::CipherSuite
                    } else {
                        Negotiated::SignatureScheme
                    })),
                    _ => Ok(()),
                };
                let (ours, theirs) = meet(&client, &serve(party.under(&ca)), version);
                assert_eq!(theirs, expected, "{what}");
                assert_eq!(ours.is_ok(), expected.is_ok(), "{what}");
            }
        }
    }
}

/// And in that of a client. No list says which curves it may have, but the key decides.
#[test]
fn a_server_takes_only_the_leaves_of_its_profile() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    for policy in POLICIES {
        for &(version, versions) in policy.ways() {
            let own = Party::new("server", P384).under(&ca);
            let server = asking(server(policy.server(versions), own), &roots);
            for kind in KINDS {
                let what = format!("{policy:?} {version:?} of {versions:?}: {kind:?}");
                let party = Party::new("leaf", kind);
                let connect = |identity| peer(version, &roots).identity(identity).build().unwrap();
                if policy.signs().contains(&kind) {
                    let out = meet(&connect(party.under(&ca)), &server, version);
                    assert_eq!(out, (Ok(()), Ok(())), "{what}");
                    continue;
                }
                let shows = vec![ca.leaf(&party)];
                let result = if version == TLSv1_3 {
                    let client = connect(hostile(shows, 0x0503, None));
                    meet(&client, &server, version).1
                } else {
                    let lie = Lie {
                        shows: Some(shows),
                        ..Lie::default()
                    };
                    let honest = connect(Party::new("honest", Rsa).under(&ca));
                    lying_client(&honest, &server, &lie).map(drop)
                };
                assert_eq!(result, Err(refused(Reason::DisallowedKey)), "{what}");
            }
        }
    }
}

#[test]
fn the_issuers_of_a_server_have_keys_of_the_profile() {
    judge_issuers(true);
}

#[test]
fn the_issuers_of_a_client_have_keys_of_the_profile() {
    judge_issuers(false);
}

/// Every kind of key in an intermediate and in an anchor, which nobody sends, for servers
/// or for clients. The rule for issuers and the permitted signatures are told apart.
fn judge_issuers(of_servers: bool) {
    let root = Party::new("root", P384);
    for policy in [Public, StrictIssuers, NoAuth, NoCurve256, Private] {
        // With the ban on signatures alone a client has only RSA for TLS 1.2.
        let leaf = Party::new("leaf", if policy == NoAuth { Rsa } else { P384 });
        let fate = |kind, intermediate: bool| {
            let at = intermediate.then_some(1);
            let refused = |reason: Reason| {
                let reason = if intermediate {
                    Reason::RejectedIssuerCandidate(reason.into())
                } else {
                    reason
                };
                Err(Fault::at(reason, at).into())
            };
            match (policy, kind) {
                (_, P384) | (Public, P256) => Ok(()),
                (StrictIssuers, P256) => Err(Fault::at(Reason::P256Issuer, at).into()),
                (Public | StrictIssuers | NoAuth | NoCurve256, P521 | Rsa) => Ok(()),
                // The anchor is not looked at before it is tried, and then the algorithm
                // comes first. None of these profiles permits ML-DSA or private RSA.
                (_, MlDsa(_)) | (Private, Rsa) if !intermediate => {
                    Err(Fault::at(Reason::DisallowedAlgorithm, 0).into())
                }
                _ => refused(Reason::DisallowedKey),
            }
        };
        for kind in KINDS {
            let issuer = Party::new("issuer", kind);
            let through = (
                vec![issuer.leaf(&leaf), root.ca(&issuer)],
                roots_of(&root.ca(&root)),
                fate(kind, true),
            );
            let mut cases = vec![(true, through)];
            let mut store = RootCertStore::new();
            let installed = store.add_der(issuer.ca(&issuer));
            // Nobody can trust what cannot be read. A key that signs nothing can be read.
            assert_eq!(installed.is_ok(), kind != Ed25519);
            if installed.is_ok() {
                let below = (vec![issuer.leaf(&leaf)], store, fate(kind, false));
                cases.push((false, below));
            }
            for (intermediate, (chain, roots, expected)) in cases {
                for &(version, versions) in policy.ways() {
                    let what = format!(
                        "{policy:?} {version:?} of {versions:?}: {kind:?}, between: {intermediate}"
                    );
                    let shown = Shown::by(&leaf, chain.clone());
                    let result = if of_servers {
                        let judge = client(policy.client(versions), &roots).build();
                        shown.to_client(&judge.unwrap(), version)
                    } else {
                        shown.to_server(&judging(policy.server(versions), &roots), version)
                    };
                    let expected = expected.clone().map(|()| Some(leaf.scheme()));
                    assert_eq!(result, expected, "{what}");
                }
            }
        }
    }
}

/// A path that is refused is not the end if there is another. The same certificates fail with
/// the forbidden anchor alone. One that is trusted as itself has no issuer.
#[test]
fn a_forbidden_issuer_costs_a_strict_client_nothing_else() {
    let (weak, strong) = (Party::new("weak", P256), Party::new("strong", P384));
    let (ca, leaf) = (Party::new("ca", P384), Party::new("leaf", P384));
    let (only_weak, only_strong) = (roots_of(&weak.ca(&weak)), roots_of(&strong.ca(&strong)));
    let mut both = only_weak.clone();
    both.add_der(strong.ca(&strong)).unwrap();
    let crossed = vec![ca.leaf(&leaf), weak.ca(&ca), strong.ca(&ca)];
    let pinned = vec![weak.leaf(&leaf)];
    let pin = roots_of(&pinned[0]);
    let anchor = |reason| Err(Fault::at(reason, None).into());
    let fine = || Ok(Some(0x0503));
    for (policy, refusal) in [
        (Public, fine()),
        (StrictIssuers, anchor(Reason::P256Issuer)),
        (NoCurve256, anchor(Reason::DisallowedKey)),
        (Private, anchor(Reason::DisallowedKey)),
    ] {
        for &(version, versions) in policy.ways() {
            for (chain, roots, expected) in [
                (&crossed, &only_weak, refusal.clone()),
                (&crossed, &only_strong, fine()),
                (&crossed, &both, fine()),
                (&pinned, &pin, fine()),
            ] {
                let judge = client(policy.client(versions), roots).build().unwrap();
                let result = Shown::by(&leaf, chain.clone()).to_client(&judge, version);
                assert_eq!(result, expected, "{policy:?} {version:?} of {versions:?}");
            }
        }
    }
}

/// The list of schemes for certificates is advice. In TLS 1.3 it has one hash for P-384, and a
/// certificate can have another.
#[test]
fn a_profile_takes_more_certificates_than_it_can_name() {
    let (ca, leaf) = (Party::new("ca", P384), Party::new("leaf", P384));
    let roots = roots_of(&ca.ca(&ca));
    let judge = client(ClientPolicy::private(), &roots).build().unwrap();
    let advice = judge.offer().certificate_schemes.clone();
    assert_eq!(advice, Some(vec![SignatureScheme(0x0503)]));
    let extensions = crate::x509::cert::legacy_extensions(false, &[HOST]);
    for (algorithm, scheme) in [
        (algorithm_oid::ECDSA_WITH_SHA256, 0x0403),
        (algorithm_oid::ECDSA_WITH_SHA384, 0x0503),
        (algorithm_oid::ECDSA_WITH_SHA512, 0x0603),
    ] {
        let algorithm = algorithm_identifier(algorithm, false);
        let sign = |tbs: &[u8]| signature(ca.key.as_ref(), scheme, tbs);
        let chain = vec![ca.certify_with(&leaf, 7, &extensions, algorithm, sign)];
        let shown = Shown::by(&leaf, chain);
        assert_eq!(shown.to_client(&judge, TLSv1_3), Ok(Some(0x0503)));
        let judge = judging(ServerPolicy::private(), &roots);
        assert_eq!(shown.to_server(&judge, TLSv1_3), Ok(Some(0x0503)));
    }
}

/// The schemes that a peer can claim, each with a signature that is what it says where the
/// key can make one. Only what was offered counts, however good the signature is.
#[test]
fn a_handshake_signature_is_one_that_was_offered() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    let leaf = Party::new("leaf", P384);
    let stranger = Party::new("stranger", P384);
    // The others offer the schemes of the first.
    for policy in [Public, NoAuth, NoCurve256, Private] {
        let banned = policy != Public;
        for &(version, versions) in policy.ways() {
            if (policy, version) == (NoAuth, TLSv1_2) {
                // Its client has no suite for this key. The next test has one for RSA.
                continue;
            }
            // What 0x0403 comes to with a P-384 key. In TLS 1.2 it is one for any curve. A
            // client that offers TLS 1.3 besides cannot say it, though it would permit it.
            let sha256 = |by_client: bool| match (version == TLSv1_2, banned) {
                (false, false) => Err(MISFIT),
                (false, true) => Err(UNOFFERED),
                (true, true) if by_client && versions.len() > 1 => Err(UNOFFERED),
                (true, _) => Ok(Some(0x0403)),
            };
            let rsa = Err(if policy == Private { UNOFFERED } else { MISFIT });
            let (own, fine) = (leaf.key.as_ref(), Ok(Some(0x0503)));
            const WRONG: Refusal = |_| {
                Error::PeerSignatureInvalid(crate::x509::Error::Ec(
                    straumr_crypto::ec::Error::Verification,
                ))
            };
            let (wrong, nothing) = (Err(WRONG), Err(UNOFFERED));
            let by_client = client(policy.client(versions), &roots).build().unwrap();
            let by_server = judging(policy.server(versions), &roots);
            for (scheme, key, client, server) in [
                (0x0503, own, fine, fine),
                (0x0403, own, sha256(true), sha256(false)),
                (0x0603, own, nothing, nothing),
                (0x0804, own, rsa, rsa),
                // Ed25519, Ed448 and SHA-1.
                (0x0807, None, nothing, nothing),
                (0x0808, None, nothing, nothing),
                (0x0904, None, nothing, nothing),
                (0x0905, None, nothing, nothing),
                (0x0906, None, nothing, nothing),
                (0x0203, None, nothing, nothing),
                // By somebody without the key of the certificate.
                (0x0503, stranger.key.as_ref(), wrong, wrong),
            ] {
                let what = format!("{policy:?} {version:?} of {versions:?}: {scheme:#06x}");
                let shown = Shown {
                    party: &leaf,
                    chain: vec![ca.leaf(&leaf)],
                    scheme,
                    key,
                };
                let client = client.map_err(|refusal| refusal(by_server_signed(version)));
                let server = server.map_err(|refusal| refusal(Message::CertificateVerify));
                assert_eq!(shown.to_client(&by_client, version), client, "{what}");
                assert_eq!(shown.to_server(&by_server, version), server, "{what}");
            }
            if version == TLSv1_3 {
                // A server that has nothing but P-256 and does everything right with it, but
                // that it was not asked for it.
                let p256 = Party::new("leaf", P256);
                let shown = Shown::by(&p256, vec![ca.leaf(&p256)]);
                let expected = if banned {
                    Err(UNOFFERED(Message::CertificateVerify))
                } else {
                    Ok(Some(0x0403))
                };
                let result = shown.to_client(&by_client, version);
                assert_eq!(result, expected, "{policy:?} of {versions:?}");
            }
        }
    }
}

/// With the ban on P-256 signatures alone a client of TLS 1.2 meets servers with RSA only.
#[test]
fn a_client_that_has_only_rsa_left_is_as_strict_with_it() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    let leaf = Party::new("leaf", Rsa);
    let stranger = Party::new("issuer", Rsa);
    let own = leaf.key.as_ref();
    for versions in [&[TLSv1_2][..], &[TLSv1_2, TLSv1_3]] {
        let by_client = client(NoAuth.client(versions), &roots).build().unwrap();
        let by_server = judging(NoAuth.server(versions), &roots);
        // The scheme for P-384 is there for TLS 1.3.
        let ecdsa = Err(if versions.len() > 1 {
            MISFIT
        } else {
            UNOFFERED
        });
        const WRONG: Refusal = |_| {
            Error::PeerSignatureInvalid(crate::x509::Error::Rsa(
                straumr_crypto::rsa::Error::Verification,
            ))
        };
        for (scheme, key, client, server) in [
            (0x0804, own, Ok(Some(0x0804)), Ok(Some(0x0804))),
            (0x0401, own, Ok(Some(0x0401)), Ok(Some(0x0401))),
            (0x0501, own, Ok(Some(0x0501)), Ok(Some(0x0501))),
            (0x0601, own, Err(UNOFFERED), Err(UNOFFERED)),
            (0x0809, own, Err(MISFIT), Err(MISFIT)),
            (0x0403, own, Err(UNOFFERED), Err(MISFIT)),
            (0x0503, own, ecdsa, Err(MISFIT)),
            (0x0807, None, Err(UNOFFERED), Err(UNOFFERED)),
            (0x0804, stranger.key.as_ref(), Err(WRONG), Err(WRONG)),
        ] {
            let shown = Shown {
                party: &leaf,
                chain: vec![ca.leaf(&leaf)],
                scheme,
                key,
            };
            let what = format!("{versions:?}: {scheme:#06x}");
            let client = client.map_err(|refusal| refusal(Message::ServerKeyExchange));
            let server = server.map_err(|refusal| refusal(Message::CertificateVerify));
            assert_eq!(shown.to_client(&by_client, TLSv1_2), client, "{what}");
            assert_eq!(shown.to_server(&by_server, TLSv1_2), server, "{what}");
        }
    }
}

/// A server of TLS 1.2 names hashes and no curves. A key that it admits may use either of
/// the hashes, with the ban on P-256 too.
#[test]
fn a_tls12_server_judges_the_hash_and_the_key_together() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    for (policy, kinds) in [
        (Public, &[P256, P384][..]),
        (NoExchange, &[P256, P384]),
        (NoAuth, &[P384]),
        (NoCurve256, &[P384]),
    ] {
        for versions in [&[TLSv1_2][..], &[TLSv1_2, TLSv1_3]] {
            let judge = judging(policy.server(versions), &roots);
            for &kind in kinds {
                let leaf = Party::new("leaf", kind);
                for (scheme, expected) in [
                    (0x0403, Ok(Some(0x0403))),
                    (0x0503, Ok(Some(0x0503))),
                    (0x0603, Err(UNOFFERED(Message::CertificateVerify))),
                    (0x0807, Err(UNOFFERED(Message::CertificateVerify))),
                ] {
                    let shown = Shown {
                        scheme,
                        ..Shown::by(&leaf, vec![ca.leaf(&leaf)])
                    };
                    let result = shown.to_server(&judge, TLSv1_2);
                    assert_eq!(result, expected, "{policy:?} {kind:?} {scheme:#06x}");
                }
            }
        }
    }
}

/// Whoever judges the chain, or nobody, the server has to have the key of its leaf.
#[test]
fn a_client_that_checks_no_chain_still_checks_the_signature() {
    struct Anyone;
    impl crate::tls::CertificateVerifier for Anyone {
        fn verify(
            &self,
            _: &crate::tls::PeerCertificates<'_>,
        ) -> Result<(), crate::tls::VerifierError> {
            Ok(())
        }
    }
    let (ca, leaf) = (Party::new("ca", P384), Party::new("leaf", P384));
    let stranger = Party::new("stranger", P384);
    for &(version, versions) in Public.ways() {
        let bare = |policy: Policy| {
            ClientConfig::builder(policy.client(versions), Trust::in_a_stranger()).server_name(HOST)
        };
        for judge in [
            bare(Public).trust(Trust::dangerously_accept_invalid_certificates()),
            bare(NoCurve256).trust(Trust::dangerously_accept_invalid_certificates()),
            // The chain is its business, so only the public policy goes with it.
            bare(Public).trust(Trust::platform_verifier(Arc::new(Anyone))),
        ] {
            let judge = judge.build().unwrap();
            for (key, expected) in [
                (&leaf.key, Ok(Some(0x0503))),
                (
                    &stranger.key,
                    Err(Error::PeerSignatureInvalid(crate::x509::Error::Ec(
                        straumr_crypto::ec::Error::Verification,
                    ))),
                ),
            ] {
                let shown = Shown {
                    key: key.as_ref(),
                    ..Shown::by(&leaf, vec![ca.leaf(&leaf)])
                };
                let result = shown.to_client(&judge, version);
                assert_eq!(result, expected, "{version:?} of {versions:?}");
            }
        }
    }
}

/// The offer and the leaf stop everything that a profile forbids, so what each engine asks
/// of the signature itself never shows. Here an engine offers more than its policy has: the
/// key is good for another hash, and only the pair of the two is not permitted.
#[test]
fn every_engine_holds_the_signature_to_its_own_policy() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    let leaf = Party::new("leaf", P256);
    // As if 0x0403 had been taken out to ban P-256.
    let pairs = SignaturePolicy::empty()
        .permit(AlgorithmId::EcdsaP256Sha384)
        .permit(AlgorithmId::EcdsaP384Sha384);
    let modern = SignaturePolicy::modern();
    let refusal = Error::DisallowedSignature {
        scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
        algorithm: AlgorithmId::EcdsaP256Sha256,
    };
    for version in [TLSv1_2, TLSv1_3] {
        let own = || leaf.under(&ca);
        let honest = server(ServerPolicy::public().versions(&[version]), own());
        let honest = honest.build().unwrap();
        let mut judge = peer(version, &roots).build().unwrap();
        let engines = Arc::clone(&judge.engines);
        for (policy, expected) in [(&modern, None), (&pairs, Some(refusal.clone()))] {
            judge.engines = Arc::new(ClientEngines {
                common: {
                    let mut common = (*engines.common).clone();
                    common.signature_policy = policy.clone();
                    Arc::new(common)
                },
                plan: engines.plan.clone(),
                offer: Arc::clone(&engines.offer),
                signer: None,
                rng: Arc::clone(&engines.rng),
            });
            let (result, other) = meet(&judge, &honest, version);
            assert_eq!(other.is_ok(), expected.is_none());
            assert_eq!(result.err(), expected, "client, {version:?}");
        }

        let honest = peer(version, &roots).identity(own()).build().unwrap();
        let mut judge = asking(
            server(ServerPolicy::public().versions(&[version]), own()),
            &roots,
        );
        let engines = Arc::clone(&judge.engines);
        for (policy, expected) in [(&modern, None), (&pairs, Some(refusal.clone()))] {
            let mut common = (*engines.common).clone();
            common.signature_policy = policy.clone();
            let common = Arc::new(common);
            let identity =
                crate::tls::opts::EngineIdentity::new(judge.identity().identity(), &modern);
            let identity = Arc::new(identity);
            let request =
                CertificateRequestPlan::new(version, &modern, &IssuerPolicy::accept_p256());
            let engine = if version == TLSv1_2 {
                let mut config = crate::tls::conn::ServerConfig12::new(
                    Arc::clone(&common),
                    identity,
                    &engines.plan,
                );
                config.request = request;
                ServerEngine::Tls12(Arc::new(config))
            } else {
                let mut config = crate::tls::conn::ServerConfig::new(
                    Arc::clone(&common),
                    identity,
                    &engines.plan,
                    None,
                    Vec::new(),
                );
                config.request = request;
                ServerEngine::Tls13(Arc::new(config))
            };
            judge.engines = Arc::new(ServerEngines {
                plan: engines.plan.clone(),
                common,
                engine,
                signer: None,
                rng: Arc::clone(&engines.rng),
            });
            let (other, result) = meet(&honest, &judge, version);
            // A client of TLS 1.3 is done before it is judged.
            assert!(expected.is_some() || other.is_ok());
            assert_eq!(result.err(), expected, "server, {version:?}");
        }
    }
}

/// Every scheme with every key, in both versions, by the sets of signatures that there are.
/// A policy says no to a signature that is good, and nothing else gets as far as a policy.
#[test]
fn a_signature_counts_by_scheme_key_and_version() {
    use crate::tls::crypto::verify_signature;
    use straumr_crypto::hash::HashId;
    use straumr_crypto::keys::PssRestriction;
    let party = |kind| Party::new("table", kind);
    let public = |party: &Party| party.signer().unwrap().public_key();
    let rsa = party(Rsa);
    let AnyPublicKey::Rsa(modulus) = public(&rsa) else {
        unreachable!()
    };
    let pss = |restriction| AnyPublicKey::RsaPss(modulus.clone(), restriction);
    let x25519 = AnyPublicKey::from_spki_der(&party(X25519Key).spki()).unwrap();
    let keys = [
        ("p256", public(&party(P256)), party(P256).key),
        ("p384", public(&party(P384)), party(P384).key),
        ("p521", public(&party(P521)), party(P521).key),
        ("rsa", public(&rsa), rsa.key.clone()),
        ("pss", pss(PssRestriction::Unrestricted), rsa.key.clone()),
        ("x25519", x25519, None),
        (
            "ml-dsa-44",
            public(&party(MlDsa(ParameterSet::MlDsa44))),
            party(MlDsa(ParameterSet::MlDsa44)).key,
        ),
        (
            "ml-dsa-65",
            public(&party(MlDsa(ParameterSet::MlDsa65))),
            party(MlDsa(ParameterSet::MlDsa65)).key,
        ),
        (
            "ml-dsa-87",
            public(&party(MlDsa(ParameterSet::MlDsa87))),
            party(MlDsa(ParameterSet::MlDsa87)).key,
        ),
        (
            "pss256",
            pss(PssRestriction::for_hash(HashId::Sha256)),
            rsa.key.clone(),
        ),
    ];
    const SIGNED: Message = Message::CertificateVerify;
    // What can be right at all, before anybody has a say.
    const RSAE: [u16; 3] = [0x0804, 0x0805, 0x0806];
    const PSS: [u16; 3] = [0x0809, 0x080a, 0x080b];
    const PKCS1: [u16; 3] = [0x0401, 0x0501, 0x0601];
    const ECDSA: [u16; 3] = [0x0403, 0x0503, 0x0603];
    let possible = |version, scheme: u16, key: &str| match key {
        "rsa" => RSAE.contains(&scheme) || version == TLSv1_2 && PKCS1.contains(&scheme),
        "pss" => PSS.contains(&scheme),
        "pss256" => scheme == 0x0809,
        "x25519" => false,
        "ml-dsa-44" => version == TLSv1_3 && scheme == 0x0904,
        "ml-dsa-65" => version == TLSv1_3 && scheme == 0x0905,
        "ml-dsa-87" => version == TLSv1_3 && scheme == 0x0906,
        curve if version == TLSv1_3 => {
            [("p256", 0x0403), ("p384", 0x0503), ("p521", 0x0603)].contains(&(curve, scheme))
        }
        _ => ECDSA.contains(&scheme),
    };
    // What the version has at all. The rest is unknown to it whatever the key is.
    const MLDSA: [u16; 3] = [0x0904, 0x0905, 0x0906];
    let known = |version, scheme: u16| {
        let own = if version == TLSv1_2 { PKCS1 } else { MLDSA };
        [ECDSA, RSAE, PSS, own].concat().contains(&scheme)
    };
    let modern = SignaturePolicy::modern;
    for (name, policy, keys_permitted, schemes_barred) in [
        // PKCS#1 with SHA-512, and SHA-512 with ECDSA, are for certificates.
        (
            "public",
            modern(),
            &["p256", "p384", "rsa", "pss", "pss256"][..],
            &[0x0601, 0x0603][..],
        ),
        (
            "without P-256",
            modern().without_curve(CurveId::P256),
            &["p384", "rsa", "pss", "pss256"],
            &[0x0601, 0x0603],
        ),
        (
            "large RSA",
            modern().with_min_rsa_bits(2049),
            &["p256", "p384"],
            &[0x0603],
        ),
        (
            "transition",
            Auth::P384OrMlDsa.signatures(),
            &["p384", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"],
            &[0x0403, 0x0603],
        ),
        (
            "ML-DSA",
            Auth::MlDsa.signatures(),
            &["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"],
            &[],
        ),
        (
            "private",
            SignaturePolicy::private(),
            &["p384"],
            &[0x0403, 0x0603],
        ),
    ] {
        for version in [TLSv1_2, TLSv1_3] {
            let schemes = [
                &ECDSA[..],
                &RSAE,
                &PSS,
                &PKCS1,
                &[0x0807, 0x0808, 0x0203, 0x0904, 0x0905, 0x0906],
            ]
            .concat();
            for scheme in schemes {
                for (kind, public, key) in &keys {
                    let what = format!("{name} {version:?} {scheme:#06x} {kind}");
                    let signed = signature(key.as_ref(), scheme, b"message");
                    let judge = |signed: &[u8]| {
                        let scheme = SignatureScheme(scheme);
                        verify_signature(
                            version, SIGNED, scheme, public, b"message", signed, &policy,
                        )
                    };
                    let permitted =
                        keys_permitted.contains(kind) && !schemes_barred.contains(&scheme);
                    let result = judge(&signed);
                    if !possible(version, scheme, kind) {
                        let fault = if known(version, scheme) {
                            ProtocolFault::SchemeKey(SIGNED)
                        } else {
                            ProtocolFault::SchemeVersion(SIGNED)
                        };
                        assert_eq!(result, Err(fault.into()), "{what}");
                    } else if permitted {
                        assert_eq!(result, Ok(()), "{what}");
                        let mut broken = signed.clone();
                        *broken.last_mut().unwrap() ^= 1;
                        let result = judge(&broken);
                        assert!(
                            matches!(result, Err(Error::PeerSignatureInvalid(_))),
                            "{what}: {result:?}"
                        );
                    } else {
                        let named = matches!(
                            result,
                            Err(Error::DisallowedSignature { scheme: s, .. }) if s.0 == scheme
                        );
                        assert!(named, "{what}: {result:?}");
                    }
                }
            }
        }
    }
}

/// The groups that a client takes, best first.
fn client_groups(policy: Policy, version: ProtocolVersion) -> &'static [NamedGroup] {
    match (policy, version) {
        (Hybrid | Private, _) => &[X25519MlKem768],
        (PrivateP384, _) => &[Secp384r1MlKem1024],
        (NoExchange | NoCurve256, TLSv1_3) => &[X25519MlKem768, Secp384r1],
        (NoExchange | NoCurve256, _) => &[Secp384r1],
        (_, TLSv1_3) => &[X25519MlKem768, Secp384r1, X25519, Secp256r1],
        _ => &[Secp384r1, X25519, Secp256r1],
    }
}

/// Peers that have one group each, for either role. The end with a P-384 certificate would
/// miss the curve first in TLS 1.2, so there it is an RSA one.
#[test]
fn a_key_exchange_has_a_group_of_the_profile() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    for policy in POLICIES.into_iter().chain([PrivateP384]) {
        for &(version, versions) in policy.ways() {
            let kind = if version == TLSv1_2 { Rsa } else { P384 };
            let identity = Party::new("server", kind).under(&ca);
            for group in NamedGroup::ALL {
                if matches!(group, X25519MlKem768 | Secp384r1MlKem1024) && version == TLSv1_2 {
                    continue;
                }
                let what = format!("{policy:?} {version:?} of {versions:?}: {group:?}");
                let judge = |client: &ClientConfig, server: &ServerConfig, taken: bool, retried| {
                    let mut client = Connection::client(client).unwrap();
                    let mut server = Connection::server(server);
                    let out = run(&mut client, &mut server);
                    if !taken {
                        let expected = Err(Error::NothingInCommon(Negotiated::Group));
                        assert_eq!(out.server, expected, "{what}");
                        return;
                    }
                    assert_eq!((out.client, out.server), (Ok(()), Ok(())), "{what}");
                    for end in [&client, &server] {
                        let info = end.handshake_info().unwrap();
                        assert_eq!(info.version, version, "{what}");
                        assert_eq!((info.group, info.retried), (group, retried), "{what}");
                    }
                };

                let ours = client(policy.client(versions), &roots).build().unwrap();
                let one = ServerPolicy::public()
                    .versions(&[version])
                    .with_groups(&[group]);
                let one = server(one, identity.clone()).build().unwrap();
                let shared = matches!(group, X25519MlKem768 | Secp384r1MlKem1024 | Secp384r1);
                let taken = client_groups(policy, version).contains(&group);
                judge(&ours, &one, taken, version == TLSv1_3 && !shared);

                let ours = server(policy.server(versions), identity.clone());
                let ours = ours.build().unwrap();
                let one = ClientPolicy::public()
                    .versions(&[version])
                    .with_groups(&[group]);
                let one = client(one, &roots).build().unwrap();
                // No server takes P-256.
                judge(&one, &ours, taken && group != Secp256r1, false);
            }
        }
    }
}

/// A share of a server in TLS 1.2 for the group with this number, if it could have one.
fn share(group: u16) -> Vec<u8> {
    let mut rng = crate::test_util::drbg(b"share", b"profiles");
    let mut on = |curve| {
        let key = straumr_crypto::ec::BoxedEcdhPrivateKey::try_generate(curve, &mut rng).unwrap();
        key.public_key().to_sec1()
    };
    match group {
        0x17 => on(CurveId::P256),
        0x18 => on(CurveId::P384),
        0x19 => on(CurveId::P521),
        0x1d => {
            let key = straumr_crypto::ec::x25519::X25519PrivateKey::try_generate(&mut rng).unwrap();
            key.public_key().as_bytes().to_vec()
        }
        // Nothing here has X448, and the hybrids are too long for the message.
        _ => vec![9; 56],
    }
}

/// A server that names a group which is not in the offer, in each message that names one.
/// The numbers are those of P-256, P-384, P-521, X25519, X448 and the hybrids.
#[test]
fn a_server_cannot_choose_another_group() {
    use crate::tls::codec::{CipherSuite, ExtensionType, HRR_RANDOM, ServerHello};
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    for policy in POLICIES.into_iter().chain([PrivateP384]) {
        for &(version, versions) in policy.ways() {
            let ours = client(policy.client(versions), &roots).build().unwrap();
            let offered = client_groups(policy, version);
            for group in [0x17, 0x18, 0x19, 0x1d, 0x1e, 0x11ec, 0x11ed] {
                if offered.iter().any(|g| g.codepoint() == group) {
                    continue;
                }
                let what = format!("{policy:?} {version:?} of {versions:?}: {group:#06x}");
                if version == TLSv1_2 {
                    // The hello for both versions has the hybrid, and this version has none.
                    let hello = Connection::client(&ours).unwrap().pop();
                    let hello = codec::ClientHello::decode(&hello[9..]).unwrap();
                    let said =
                        codec::extension::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS);
                    let said = codec::extension::parse_supported_groups(
                        said.unwrap(),
                        Message::ClientHello,
                    )
                    .unwrap();
                    assert_eq!(said.contains(&Wire(0x11ec)), versions.len() > 1, "{what}");
                    assert!(!said.contains(&Wire(0x11ed)), "{what}");
                    let kind = if policy == NoAuth { Rsa } else { P384 };
                    let party = Party::new("leaf", kind);
                    let public = ServerPolicy::public().versions(&[version]);
                    let honest = server(public, party.under(&ca)).build().unwrap();
                    // Signed again each time and with a share that would do, so that it is about
                    // the group alone.
                    for (group, expected) in [
                        (
                            Some((group, share(group))),
                            Err(ProtocolFault::UnofferedGroup12.into()),
                        ),
                        (None, Ok(Some(party.scheme()))),
                    ] {
                        let lie = Lie {
                            shows: None,
                            signs: Some((party.scheme(), party.key.as_ref())),
                            group,
                        };
                        let result = lying_server(&ours, &honest, &lie);
                        assert_eq!(result, expected, "{what}");
                    }
                    continue;
                }
                // To ask for it is refused for the group alone. To take it is also to take a
                // share that there was not.
                let mut share = group.to_be_bytes().to_vec();
                let ask = share.clone();
                codec::with_len_u16(&mut share, |key| key.extend_from_slice(&[4; 32]));
                for (random, body, fault) in [
                    (HRR_RANDOM, ask, ProtocolFault::RetryUnoffered),
                    ([7; 32], share, ProtocolFault::UnsharedGroup),
                ] {
                    let hello = ServerHello {
                        random,
                        session_id: Vec::new(),
                        cipher_suite: CipherSuite::AES_128_GCM_SHA256,
                        extensions: vec![
                            (ExtensionType::SUPPORTED_VERSIONS, vec![3, 4]),
                            (ExtensionType::KEY_SHARE, body),
                        ],
                    };
                    let mut client = Connection::client(&ours).unwrap();
                    client.pop();
                    let result = client.feed(&record(&hello.encode()));
                    assert_eq!(result.err(), Some(fault.into()), "{what}");
                }
            }
        }
    }
}

/// A server of any profile asks for its best group rather than take a worse one that it has
/// a key for.
#[test]
fn a_server_asks_for_the_best_group_of_its_profile() {
    let ca = Party::new("ca", P384);
    let roots = roots_of(&ca.ca(&ca));
    for policy in POLICIES.into_iter().chain([PrivateP384]) {
        let own = Party::new("server", P384).under(&ca);
        let server = server(policy.server(&[TLSv1_3]), own).build().unwrap();
        for shares in [&[Secp384r1][..], &[]] {
            let best = client_groups(policy, TLSv1_3)[0];
            let mut sparing = ClientPolicy::public().first_shares(shares);
            if policy == PrivateP384 {
                sparing = sparing.with_groups(&[best, Secp384r1]);
            }
            let mut client = Connection::client(&client(sparing, &roots).build().unwrap()).unwrap();
            let out = run(&mut client, &mut Connection::server(&server));
            assert_eq!((out.client, out.server), (Ok(()), Ok(())));
            let info = client.handshake_info().unwrap();
            assert_eq!((info.group, info.retried), (best, true), "{policy:?}");
        }
    }
}

/// Who vouches with a response is neither a leaf nor an issuer, and is held to the
/// signatures of a profile and not to its rule for issuers.
#[test]
fn an_ocsp_responder_has_a_key_of_the_profile() {
    let ca = Party::new("ca", P384);
    let root = ca.ca(&ca);
    let roots = roots_of(&root);
    let cert = |der: Vec<u8>| Certificate::from_der(der).unwrap();
    let purpose = [
        extension::basic_constraints(false, None).unwrap(),
        extension::extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
    ];
    let outside = Err(OcspCheckError::SignaturePolicy);
    for policy in [Public, StrictIssuers, NoAuth, NoCurve256, Private] {
        let strict = matches!(policy, NoAuth | NoCurve256 | Private);
        let leaf = Party::new("leaf", if policy == NoAuth { Rsa } else { P384 });
        let certificate = cert(ca.leaf(&leaf));
        let good =
            || OcspResponseBuilder::good(&certificate, &cert(root.clone()), now(), None).unwrap();
        let mut cases = Vec::new();
        for kind in KINDS {
            let responder = Party::new("responder", kind);
            let delegated = ca.certify(&responder, 20, &purpose);
            let builder = good().delegated_responder_cert(delegated);
            let other = Party::new("other", P384);
            let signer = responder.signer().or(other.signer()).unwrap();
            let response = builder.sign(&signer).unwrap().to_der().to_vec();
            let expected = match kind {
                P384 => Ok(()),
                P256 if !strict => Ok(()),
                P521 | Rsa if policy != Private => Ok(()),
                P256 | P521 | Rsa => outside.clone(),
                X25519Key | MlDsa(_) => outside.clone(),
                // Its certificate has no key that can be read.
                Ed25519 => Err(OcspCheckError::X509(
                    crate::x509::Error::UnsupportedAlgorithm,
                )),
            };
            cases.push((format!("{kind:?}"), response, expected));
        }
        // The issuer itself, with a hash that handshakes do not have with this curve.
        let SigningKey::Ecdsa(key) = ca.key() else {
            unreachable!()
        };
        let prepared = good()
            .prepare(SignatureAlgId::Ecdsa(straumr_crypto::hash::HashId::Sha256))
            .unwrap();
        let signed = key.sign::<Sha256>(prepared.tbs()).unwrap().to_der();
        let response = prepared.finish(&signed).unwrap().to_der().to_vec();
        cases.push((String::from("the issuer, SHA-256"), response, Ok(())));

        for (who, response, expected) in cases {
            let expected = expected.map_err(|check| {
                let refusal = OcspRefusal::Check(check);
                stapled(Reason::OcspResponse(refusal), 0, 0)
            });
            for &(version, versions) in policy.ways() {
                let what = format!("{policy:?} {version:?} of {versions:?}: {who}");
                let public = ServerPolicy::public().versions(&[version]);
                let server = server(public, leaf.under(&ca))
                    .staple(|own| own.stapled_ocsp_response(response.clone()));
                let client = client(policy.client(versions), &roots).build().unwrap();
                let mut client = Connection::client(&client).unwrap();
                let mut server = Connection::server(&server.build().unwrap());
                let out = run(&mut client, &mut server);
                assert_eq!(out.client, expected, "{what}");
                if expected.is_ok() {
                    assert_eq!(out.server, Ok(()), "{what}");
                    assert_eq!(client.peer_ocsp_response(0), Some(&response[..]), "{what}");
                }
            }
        }
    }
}

/// What a server has for its clients, in numbers of the wire: groups, suites in any order,
/// and what it asks of their signatures and certificates. The offers of clients are in
/// `policy.rs`.
#[test]
fn the_exact_terms_of_each_server_profile() {
    type Terms = (Vec<u16>, Vec<u16>, Vec<u16>, Vec<u16>);
    const PSS: [u16; 6] = [0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b];
    let terms = |groups: &[Wire], suites: Vec<Suite>, request: &CertificateRequestPlan| -> Terms {
        let numbers = |list: &[SignatureScheme]| list.iter().map(|s| s.0).collect();
        let mut suites: Vec<_> = suites.iter().map(|s| s.codepoint()).collect();
        suites.sort_unstable();
        (
            groups.iter().map(|g| g.0).collect(),
            suites,
            numbers(&request.schemes),
            numbers(&request.certificate_schemes),
        )
    };
    let of = |policy: ServerPolicy, kind| {
        let ca = Party::new("ca", P384);
        let roots = roots_of(&ca.ca(&ca));
        let server = asking(
            server(policy, Party::new("server", kind).under(&ca)),
            &roots,
        );
        let (new, old) = match &server.engines.engine {
            ServerEngine::Tls13(new) => (new, None),
            ServerEngine::Both { tls13, tls12 } => (tls13, Some(tls12)),
            ServerEngine::Tls12(_) => panic!("no TLS 1.3"),
        };
        let ids =
            |suites: &[crate::tls::crypto::SuiteParams]| suites.iter().map(|s| s.id).collect();
        let old = old.map(|old| {
            // As it is on the wire. There is one list, for both.
            let hello = Connection::client(&peer(TLSv1_2, &roots).build().unwrap());
            let mut connection = Connection::server(&server);
            connection.feed(&hello.unwrap().pop()).unwrap();
            let flight = messages(&connection.pop());
            let request = flight.iter().find(|m| m[0] == hs_type::CERTIFICATE_REQUEST);
            let request = codec::CertificateRequest12::decode(&request.unwrap()[4..]).unwrap();
            assert_eq!(request.sig_schemes, old.request.schemes);
            assert_eq!((request.cert_types, request.cas), (vec![1, 64], vec![]));
            let mut terms = terms(&old.groups, ids(&old.cipher_suites), &old.request);
            terms.3.clear();
            terms
        });
        // The same for TLS 1.3, where the client has to open it first.
        let peer = if matches!(kind, MlDsa(_)) || new.groups == [Wire(0x11ed)] {
            let exchange = if new.groups == [Wire(0x11ed)] {
                Exchange::Secp384r1MlKem1024
            } else {
                Exchange::X25519MlKem768
            };
            client(
                ClientPolicy::private_with(exchange, Auth::P384OrMlDsa),
                &roots,
            )
        } else {
            peer(TLSv1_3, &roots)
        };
        let ours = peer.build().unwrap();
        let mut ours = ours.engines.tls13(ours.server_name.clone()).unwrap();
        let rng = super::ConfigRng::new(&server.engines.rng);
        let mut connection = crate::tls::conn::ServerConnection::new(Arc::clone(new), rng);
        connection.read_tls(&ours.write_tls());
        connection.process_new_packets().unwrap();
        ours.read_tls(&connection.write_tls());
        ours.process_new_packets().unwrap();
        // An empty context, and the length of the extensions.
        let request = &ours.certificate_request;
        let length = usize::from(u16::from_be_bytes([request[1], request[2]]));
        assert_eq!((request[0], length), (0, request.len() - 3));
        let lists = codec::parse_extensions(&request[3..], Message::CertificateRequest).unwrap();
        let sent: Vec<_> = lists
            .iter()
            .map(|(ty, body)| {
                let list = Message::CertificateRequest.extension(*ty);
                let schemes = codec::extension::parse_signature_algorithms(body, list).unwrap();
                (*ty, schemes)
            })
            .collect();
        use codec::ExtensionType as Ext;
        let plan = &new.request;
        let expected = [
            (Ext::SIGNATURE_ALGORITHMS, plan.schemes.clone()),
            (
                Ext::SIGNATURE_ALGORITHMS_CERT,
                plan.certificate_schemes.clone(),
            ),
        ];
        assert_eq!(sent, expected);
        (terms(&new.groups, ids(&new.cipher_suites), plan), old)
    };
    let new = || vec![0x1301, 0x1302, 0x1303];
    let of_ecdsa = || vec![0xc02b, 0xc02c, 0xcca9];
    let asked = |ecdsa: &[u16]| [ecdsa, &PSS].concat();
    let old_schemes = || [&[0x0403, 0x0503], &PSS[..], &[0x0401, 0x0501]].concat();
    let certificates = |ecdsa: &[u16]| [ecdsa, &PSS, &[0x0401, 0x0501, 0x0601]].concat();
    let everything = || certificates(&[0x0403, 0x0503, 0x0603]);
    let public = |suites| {
        (
            (
                vec![0x11ec, 0x18, 0x1d],
                new(),
                asked(&[0x0403, 0x0503]),
                everything(),
            ),
            Some((vec![0x18, 0x1d], suites, old_schemes(), vec![])),
        )
    };
    assert_eq!(of(ServerPolicy::public(), P384), public(of_ecdsa()));
    assert_eq!(of(ServerPolicy::public(), P256), public(of_ecdsa()));
    let of_rsa = vec![0xc02f, 0xc030, 0xcca8];
    assert_eq!(of(ServerPolicy::public(), Rsa), public(of_rsa));
    // In TLS 1.2 0x0403 is SHA-256 with P-384.
    assert_eq!(
        of(ServerPolicy::public().no_256_bit_authentication(), P384),
        (
            (
                vec![0x11ec, 0x18, 0x1d],
                new(),
                asked(&[0x0503]),
                certificates(&[0x0503, 0x0603]),
            ),
            Some((vec![0x18, 0x1d], of_ecdsa(), old_schemes(), vec![])),
        )
    );
    // Who issues is another question than who signs a handshake.
    let mut strict = public(of_ecdsa());
    strict.0.3 = certificates(&[0x0503, 0x0603]);
    let refuse = ServerPolicy::public().issuers(IssuerPolicy::refuse_p256());
    assert_eq!(of(refuse, P384), strict);
    assert_eq!(
        of(ServerPolicy::private(), P384),
        ((vec![0x11ec], new(), vec![0x0503], vec![0x0503]), None)
    );
    for (exchange, group) in EXCHANGES {
        for (auth, schemes, kind) in PRIVATE_AUTH {
            assert_eq!(
                of(ServerPolicy::private_with(exchange, auth), kind),
                (
                    (
                        vec![group.codepoint()],
                        new(),
                        schemes.to_vec(),
                        schemes.to_vec()
                    ),
                    None
                )
            );
            let policy = ClientPolicy::private_with(exchange, auth);
            let offer = policy.offer().unwrap();
            assert_eq!(offer.versions, [TLSv1_3]);
            assert_eq!(offer.groups, [group]);
            assert_eq!(offer.first_shares, [group]);
            let names: Vec<_> = schemes.iter().copied().map(SignatureScheme).collect();
            assert_eq!(offer.signature_schemes, names);
            assert_eq!(offer.certificate_schemes, Some(names));
            assert_eq!(
                policy
                    .clone()
                    .no_256_bit_authentication()
                    .hybrid_only()
                    .offer()
                    .unwrap(),
                offer
            );
            assert_eq!(
                policy.versions(&[TLSv1_2]).offer().unwrap_err(),
                ConfigError::NotInProfile(PolicySetting::Versions)
            );
        }
    }
}

/// What cannot be is found by `build`, in either role, in whichever order it was asked for.
#[test]
fn an_impossible_narrowing_builds_nothing() {
    use ConfigError as E;
    let beyond = |setting| Some(E::NotInProfile(setting));
    let ca = Party::new("ca", P384);
    let old = Suite::EcdheEcdsaAes128GcmSha256;
    macro_rules! check {
        ($policy:ident, $build:expr) => {
            let build = $build;
            let (public, private) = ($policy::public, $policy::private);
            for (policy, expected) in [
                (public(), None),
                (private(), None),
                (
                    $policy::private_with(Exchange::Secp384r1MlKem1024, Auth::P384)
                        .hybrid_only()
                        .no_256_bit_key_exchange()
                        .key_exchange_groups(&[Secp384r1MlKem1024]),
                    None,
                ),
                (
                    $policy::private_with(Exchange::Secp384r1MlKem1024, Auth::P384)
                        .versions(&[TLSv1_2]),
                    beyond(PolicySetting::Versions),
                ),
                (
                    $policy::private_with(Exchange::Secp384r1MlKem1024, Auth::P384)
                        .key_exchange_groups(&[X25519MlKem768]),
                    beyond(PolicySetting::KeyExchangeGroups),
                ),
                (
                    private().key_exchange_groups(&[Secp384r1MlKem1024]),
                    beyond(PolicySetting::KeyExchangeGroups),
                ),
                (
                    public().key_exchange_groups(&[Secp384r1MlKem1024]),
                    beyond(PolicySetting::KeyExchangeGroups),
                ),
                (
                    private().versions(&[TLSv1_3, TLSv1_2]),
                    beyond(PolicySetting::Versions),
                ),
                (
                    private().key_exchange_groups(&[X25519MlKem768, Secp384r1]),
                    beyond(PolicySetting::KeyExchangeGroups),
                ),
                (
                    private().cipher_suites(&[Suite::Aes128GcmSha256, old]),
                    beyond(PolicySetting::CipherSuites),
                ),
                (
                    private().issuers(IssuerPolicy::accept_p256()),
                    beyond(PolicySetting::Issuers),
                ),
                (
                    public()
                        .issuers(IssuerPolicy::accept_p256())
                        .no_256_bit_authentication(),
                    beyond(PolicySetting::Issuers),
                ),
                (
                    public().versions(&[TLSv1_2]).tls13_only(),
                    Some(E::NoUsableVersions),
                ),
                (
                    public()
                        .key_exchange_groups(&[X25519])
                        .key_exchange_groups(&[Secp384r1]),
                    Some(E::NoUsableGroups),
                ),
                (
                    public()
                        .key_exchange_groups(&[X25519])
                        .no_256_bit_key_exchange(),
                    Some(E::NoUsableGroups),
                ),
                (
                    public().hybrid_only().versions(&[TLSv1_2]),
                    Some(E::NoUsableGroups),
                ),
                (
                    public().tls13_only().cipher_suites(&[old]),
                    Some(E::NoUsableCipherSuites),
                ),
                (
                    public()
                        .cipher_suites(&[Suite::Aes128GcmSha256])
                        .cipher_suites(&[Suite::Aes256GcmSha384]),
                    Some(E::NoUsableCipherSuites),
                ),
            ] {
                let what = format!("{policy:?}");
                assert_eq!(build(policy), expected, "{what}");
            }
        };
    }
    let own = || Party::new("own", P384).under(&ca);
    check!(ClientPolicy, |p| ClientConfig::builder(
        p,
        Trust::in_a_stranger()
    )
    .build()
    .err());
    check!(ServerPolicy, |p| ServerConfig::builder(p, own())
        .build()
        .err());

    // A server never had P-256. A client without another signature has nothing for TLS 1.2
    // to offer, unless its groups say that there is none on P-256.
    let with_p256 = ServerPolicy::public().key_exchange_groups(&[Secp384r1, Secp256r1]);
    let refused = ServerConfig::builder(with_p256, own()).build().err();
    assert_eq!(refused, beyond(PolicySetting::KeyExchangeGroups));
    let stuck = ClientPolicy::public()
        .versions(&[TLSv1_2])
        .no_256_bit_authentication()
        .min_rsa_bits(u32::MAX);
    let build = |policy| {
        ClientConfig::builder(policy, Trust::in_a_stranger())
            .build()
            .err()
    };
    assert_eq!(build(stuck.clone()), Some(E::NoUsableSignatureSchemes));
    assert_eq!(build(stuck.no_256_bit_key_exchange()), None);
    // Nor does a client share a key for a group that would only invite a worse choice.
    for (policy, group) in [
        (ClientPolicy::public(), X25519),
        (ClientPolicy::public(), Secp256r1),
        (ClientPolicy::private(), Secp384r1),
        (ClientPolicy::private(), Secp384r1MlKem1024),
        (ClientPolicy::public(), Secp384r1MlKem1024),
        (
            ClientPolicy::private_with(Exchange::Secp384r1MlKem1024, Auth::P384),
            Secp384r1MlKem1024,
        ),
    ] {
        let refused = build(policy.first_shares(&[X25519MlKem768, group]));
        assert_eq!(refused, beyond(PolicySetting::FirstShares));
    }

    for (exchange, group) in EXCHANGES {
        for (auth, _, kind) in PRIVATE_AUTH {
            let private = ClientPolicy::private_with(exchange, auth);
            let c = ClientConfig::builder(
                private.clone(),
                Trust::dangerously_accept_invalid_certificates(),
            );
            assert_eq!(
                c.build().err(),
                beyond(PolicySetting::UncheckedCertificates)
            );
            let c = ClientConfig::builder(
                private.clone(),
                Trust::in_a_stranger().dangerously_accept_invalid_hostnames(),
            );
            assert_eq!(c.build().err(), beyond(PolicySetting::UncheckedNames));
            assert_eq!(
                build(private.clone().issuers(IssuerPolicy::accept_p256())),
                beyond(PolicySetting::Issuers)
            );
            let other = if group == X25519MlKem768 {
                Secp384r1MlKem1024
            } else {
                X25519MlKem768
            };
            assert_eq!(
                build(private.key_exchange_groups(&[other])),
                beyond(PolicySetting::KeyExchangeGroups)
            );
            let key = Party::new("own", kind);
            let s = ServerPolicy::private_with(exchange, auth);
            let check = |policy| ServerConfig::builder(policy, key.under(&key)).build().err();
            assert_eq!(
                check(s.clone().key_exchange_groups(&[other])),
                beyond(PolicySetting::KeyExchangeGroups)
            );
            assert_eq!(
                check(s.clone().versions(&[TLSv1_2])),
                beyond(PolicySetting::Versions)
            );
            assert_eq!(
                check(s.issuers(IssuerPolicy::accept_p256())),
                beyond(PolicySetting::Issuers)
            );
        }
    }
    let private = ClientPolicy::private_with(Exchange::Secp384r1MlKem1024, Auth::P384)
        .first_shares(&[Secp384r1MlKem1024]);
    assert_eq!(build(private.clone()), None);
    let unsafe_client =
        ClientConfig::builder(private, Trust::dangerously_accept_invalid_certificates());
    assert_eq!(
        unsafe_client.build().err(),
        beyond(PolicySetting::UncheckedCertificates)
    );
    let relaxed = ServerConfig::builder(
        ServerPolicy::private_with(Exchange::Secp384r1MlKem1024, Auth::P384),
        own(),
    )
    .require_extended_master_secret(false);
    assert_eq!(
        relaxed.build().err(),
        beyond(PolicySetting::ExtendedMasterSecret)
    );

    // A key outside claims another curve than it has. In either role that is not believed.
    let chain = vec![ca.leaf(&Party::new("outside", P256))];
    let schemes = vec![SignatureScheme(0x0403), SignatureScheme(0x0503)];
    let outside = Identity::new(chain, SigningKey::External { schemes }).unwrap();
    for policy in [NoAuth, NoCurve256, Private] {
        let versions = &[TLSv1_2, TLSv1_3];
        let client = ClientConfig::builder(policy.client(versions), Trust::in_a_stranger())
            .identity(outside.clone());
        let server = ServerConfig::builder(policy.server(versions), outside.clone());
        let none = Some(E::IdentityNotPermitted);
        assert_eq!(
            (client.build().err(), server.build().err()),
            (none.clone(), none)
        );
        // One that is replaced leaves the policy as it was.
        let server = ServerConfig::builder(policy.server(versions), own());
        let server = server
            .build()
            .unwrap()
            .to_builder()
            .identity(outside.clone());
        assert_eq!(server.build().err(), Some(E::IdentityNotPermitted));
    }
}

const EXCHANGES: [(Exchange, NamedGroup); 2] = [
    (Exchange::X25519MlKem768, X25519MlKem768),
    (Exchange::Secp384r1MlKem1024, Secp384r1MlKem1024),
];

const ML44: Kind = MlDsa(ParameterSet::MlDsa44);
const ML65: Kind = MlDsa(ParameterSet::MlDsa65);
const ML87: Kind = MlDsa(ParameterSet::MlDsa87);

const PRIVATE_AUTH: [(Auth, &[u16], Kind); 3] = [
    (Auth::P384, &[0x0503], P384),
    (Auth::P384OrMlDsa, &[0x0906, 0x0905, 0x0904, 0x0503], ML65),
    (Auth::MlDsa, &[0x0906, 0x0905, 0x0904], ML87),
];

#[test]
fn mldsa_local_and_external_identities_match_the_private_profile() {
    for kind in [P256, P384, P521, Rsa, ML44, ML65, ML87] {
        let party = Party::new("leaf", kind);
        let chain = vec![party.leaf(&party)];
        let local = Identity::new(chain.clone(), party.key()).unwrap();
        let external =
            Identity::with_signer(chain, Arc::new(LocalSigner::new(party.key()))).unwrap();
        for (exchange, _) in EXCHANGES {
            for (auth, schemes, _) in PRIVATE_AUTH {
                for id in [&local, &external] {
                    let allowed = schemes.contains(&party.scheme());
                    let c = client(
                        ClientPolicy::private_with(exchange, auth),
                        &crate::tls::trust::a_strangers_root(),
                    )
                    .identity(id.clone());
                    let s = server(ServerPolicy::private_with(exchange, auth), id.clone());
                    for error in [c.build().err(), s.build().err()] {
                        assert_eq!(
                            error,
                            (!allowed).then_some(ConfigError::IdentityNotPermitted),
                            "{kind:?} {auth:?}"
                        );
                    }
                }
            }
        }
        if matches!(kind, MlDsa(_)) {
            for id in [local, external] {
                let c = client(
                    ClientPolicy::public(),
                    &crate::tls::trust::a_strangers_root(),
                )
                .identity(id.clone());
                let s = server(ServerPolicy::public(), id);
                assert_eq!(c.build().err(), Some(ConfigError::IdentityNotPermitted));
                assert_eq!(s.build().err(), Some(ConfigError::IdentityNotPermitted));
            }
        }
    }
}

#[test]
fn mldsa_paths_and_peer_signatures_follow_the_selected_mode() {
    let transition = Auth::P384OrMlDsa;
    let exchange = Exchange::X25519MlKem768;
    let strict = ClientPolicy::private_with(exchange, Auth::MlDsa);
    let classic = Party::new("classic", P384);
    let pq = Party::new("pq", ML65);
    let ca = Party::new("issuer", ML44);
    let leaf = Party::new("leaf", ML87);
    let cross = vec![ca.leaf(&leaf), classic.ca(&ca), pq.ca(&ca)];
    let mut both = roots_of(&classic.ca(&classic));
    let by_classic = roots_of(&classic.ca(&classic));
    both.add_der(pq.ca(&pq)).unwrap();
    let pin = vec![classic.leaf(&leaf)];
    let reverse = vec![pq.leaf(&classic)];
    let check = |chain: &[Vec<u8>], roots: &RootCertStore, policy, party: &Party| {
        let judge = client(policy, roots).build().unwrap();
        Shown::by(party, chain.to_vec()).to_client(&judge, TLSv1_3)
    };
    assert_eq!(
        check(&cross, &both, strict.clone(), &leaf),
        Ok(Some(0x0906))
    );
    assert!(check(&cross, &by_classic, strict.clone(), &leaf).is_err());
    assert_eq!(
        check(&pin, &roots_of(&pin[0]), strict.clone(), &leaf),
        Ok(Some(0x0906))
    );
    assert_eq!(
        check(&reverse, &roots_of(&reverse[0]), strict, &classic),
        Err(UNOFFERED(Message::CertificateVerify))
    );
    for (chain, party) in [(&pin, &leaf), (&reverse, &classic)] {
        let policy = ClientPolicy::private_with(exchange, transition);
        assert_eq!(check(chain, &both, policy, party), Ok(Some(party.scheme())));
    }

    // The other end can sign correctly under the wrong declared set or
    // ignore a list that permits only one family. Check both engines.
    for (auth, schemes, own) in PRIVATE_AUTH {
        let root = Party::new("root", own);
        let roots = roots_of(&root.ca(&root));
        let judge = client(ClientPolicy::private_with(exchange, auth), &roots)
            .build()
            .unwrap();
        let server = asking(
            server(
                ServerPolicy::private_with(exchange, auth),
                Party::new("server", own).under(&root),
            ),
            &roots,
        );
        let party = Party::new("peer", own);
        for scheme in [0x0503, 0x0904, 0x0905, 0x0906] {
            let shown = Shown {
                party: &party,
                chain: vec![root.leaf(&party)],
                scheme,
                key: party.key.as_ref(),
            };
            let expected = if scheme == party.scheme() {
                Ok(Some(scheme))
            } else if schemes.contains(&scheme) {
                Err(MISFIT(Message::CertificateVerify))
            } else {
                Err(UNOFFERED(Message::CertificateVerify))
            };
            assert_eq!(shown.to_client(&judge, TLSv1_3), expected);
            let peer = client(ClientPolicy::private_with(exchange, transition), &roots)
                .identity(shown.hostile())
                .build()
                .unwrap();
            let mut judge = Connection::server(&server);
            let result = run(&mut Connection::client(&peer).unwrap(), &mut judge);
            assert_eq!(verdict(&judge, result.server, &result.client), expected);
        }
    }
}

#[test]
fn mldsa_manual_signers_receive_the_complete_input_and_must_sign_it() {
    let ca = Party::new("issuer", ML44);
    let roots = roots_of(&ca.ca(&ca));
    let leaf = Party::new("leaf", ML65);
    let SigningKey::MlDsa(key) = leaf.key() else {
        unreachable!()
    };
    let external =
        |schemes| Identity::new(vec![ca.leaf(&leaf)], SigningKey::External { schemes }).unwrap();
    let exchange = Exchange::X25519MlKem768;
    let policy = ServerPolicy::private_with(exchange, Auth::MlDsa);
    let wrong = external(vec![SignatureScheme::MLDSA44, SignatureScheme::MLDSA87]);
    assert_eq!(
        server(policy.clone(), wrong).build().err(),
        Some(ConfigError::IdentityNotPermitted)
    );
    let id = external(vec![SignatureScheme::MLDSA87, SignatureScheme::MLDSA65]);
    let c = client(
        ClientPolicy::private_with(exchange, Auth::MlDsa).first_shares(&[]),
        &roots,
    )
    .identity(id.clone())
    .build()
    .unwrap();
    let s = asking(server(policy, id), &roots);
    for bad in [Some(true), Some(false), None] {
        let mut client = Connection::client(&c).unwrap();
        let mut server = Connection::server(&s);
        server.feed(&client.pop()).unwrap();
        client.feed(&server.pop()).unwrap();
        server.feed(&client.pop()).unwrap();
        let sign = |end: &mut Connection, is_server| {
            let request = end.signature_request().unwrap();
            assert_eq!(request.scheme, SignatureScheme::MLDSA65);
            assert_eq!(end.drive().err(), Some(Error::ManualSignatureRequired));
            assert!(end.handshake_info().is_none());
            assert_eq!(&request.message[..64], &[0x20; 64]);
            let context = if is_server {
                b"TLS 1.3, server CertificateVerify\0"
            } else {
                b"TLS 1.3, client CertificateVerify\0"
            };
            let hash_at = 64 + context.len();
            assert_eq!(&request.message[64..hash_at], context);
            assert!(matches!(request.message.len() - hash_at, 32 | 48));
            let mut sig = key
                .try_sign(&mut straumr_crypto::rng::OsRng, &request.message)
                .unwrap();
            if bad == Some(is_server) {
                sig[0] ^= 1;
                assert_eq!(end.provide_signature(sig), Err(Error::OwnSignatureInvalid));
                return false;
            }
            end.provide_signature(sig).unwrap();
            true
        };
        if !sign(&mut server, true) {
            continue;
        }
        client.feed(&server.pop()).unwrap();
        if !sign(&mut client, false) {
            continue;
        }
        let out = run(&mut client, &mut server);
        assert_eq!((out.client, out.server), (Ok(()), Ok(())));
        for end in [&client, &server] {
            let info = end.handshake_info().unwrap();
            assert!(info.retried);
            assert_eq!(info.peer_signature_scheme, Some(SignatureScheme::MLDSA65));
        }
    }
}

#[test]
fn mldsa_signing_entropy_is_fallible_on_either_side() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use straumr_crypto::rng::EntropySource;
    use straumr_crypto::rng::RngError;
    struct FailOnSignature(AtomicUsize);
    impl EntropySource for FailOnSignature {
        fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
            // The client draws scalar, seeds, random. The server draws
            // random, scalar and encapsulation randomness. Signing follows.
            if self.0.fetch_add(1, Ordering::Relaxed) == 3 {
                assert_eq!(dest.len(), 32);
                dest[..16].fill(3);
                return Err(RngError::Unavailable);
            }
            dest.fill(1);
            Ok(())
        }
    }
    let fail = || Arc::new(FailOnSignature(AtomicUsize::new(0)));
    let ca = Party::new("issuer", ML44);
    let leaf = Party::new("leaf", ML65);
    let exchange = Exchange::Secp384r1MlKem1024;
    let c = client(
        ClientPolicy::private_with(exchange, Auth::MlDsa),
        &roots_of(&ca.ca(&ca)),
    )
    .identity(leaf.under(&ca))
    .build()
    .unwrap();
    let s = server(
        ServerPolicy::private_with(exchange, Auth::MlDsa),
        leaf.under(&ca),
    )
    .rng(fail())
    .build()
    .unwrap();
    let error = Error::Entropy(RngError::Unavailable);
    assert_eq!(
        Connection::client(&c.to_builder().rng(fail()).build().unwrap()).err(),
        Some(error.clone())
    );
    let mut c = Connection::client(&c).unwrap();
    assert_eq!(Connection::server(&s).feed(&c.pop()), Err(error.clone()));
    assert_eq!(
        LocalSigner::new(leaf.key())
            .start_sign(
                SignatureScheme::MLDSA65,
                b"m",
                &FailOnSignature(AtomicUsize::new(3))
            )
            .err(),
        Some(error)
    );
}

#[test]
fn mldsa_issuers_and_delegated_responders_use_chain_permissions() {
    let exchange = Exchange::X25519MlKem768;
    let transition = ClientPolicy::private_with(exchange, Auth::P384OrMlDsa);
    let authority = |party: &Party| roots_of(&party.ca(party));
    for (auth, schemes, own) in PRIVATE_AUTH {
        let server_policy = ServerPolicy::private_with(exchange, auth);
        let client_policy = ClientPolicy::private_with(exchange, auth);
        let root = Party::new("root", own);
        let roots = authority(&root);
        let leaf = Party::new("leaf", own);
        let own_id = leaf.under(&root);
        let cert = |der| Certificate::from_der(der).unwrap();
        let good = OcspResponseBuilder::good(
            &cert(own_id.chain().leaf().to_vec()),
            &cert(root.ca(&root)),
            now(),
            None,
        )
        .unwrap();
        for kind in [P256, P384, P521, Rsa, ML44, ML65, ML87] {
            let issuer = Party::new("issuer", kind);
            let permitted = schemes.contains(&issuer.scheme());
            let what = format!("{auth:?} with {kind:?}");
            let through = vec![issuer.leaf(&leaf), root.ca(&issuer)];
            let shown = Identity::new(through.clone(), leaf.key()).unwrap();
            let error =
                (!permitted).then_some(ConfigError::IdentityIssuerNotPermitted { index: 0 });
            assert_eq!(
                server(server_policy.clone(), shown.clone()).build().err(),
                error,
                "{what}"
            );
            assert_eq!(
                client(client_policy.clone(), &roots)
                    .identity(shown)
                    .build()
                    .err(),
                error,
                "{what}"
            );
            for (chain, store) in [
                (through, roots.clone()),
                (vec![issuer.leaf(&leaf)], authority(&issuer)),
            ] {
                let shown = Shown::by(&leaf, chain);
                let c = client(client_policy.clone(), &store).build().unwrap();
                let result = shown.to_client(&c, TLSv1_3);
                assert_eq!(result.is_ok(), permitted, "{what} {result:?}");
                let s = asking(server(server_policy.clone(), own_id.clone()), &store);
                let peer = client(transition.clone(), &roots)
                    .identity(shown.hostile())
                    .build()
                    .unwrap();
                let result = meet(&peer, &s, TLSv1_3).1;
                assert_eq!(result.is_ok(), permitted, "{what} {result:?}");
            }

            let delegated = root.certify(
                &issuer,
                20,
                &[
                    extension::basic_constraints(false, None).unwrap(),
                    extension::extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
                ],
            );
            let response = good
                .clone()
                .delegated_responder_cert(delegated)
                .sign(&issuer.signer().unwrap())
                .unwrap();
            let s = server(server_policy.clone(), own_id.clone())
                .staple(|own| own.stapled_ocsp_response(response.to_der().to_vec()))
                .build()
                .unwrap();
            let c = client(client_policy.clone(), &roots).build().unwrap();
            let result = meet(&c, &s, TLSv1_3).0;
            let outside = Reason::OcspResponse(OcspRefusal::Check(OcspCheckError::SignaturePolicy));
            assert_eq!(
                result,
                if permitted {
                    Ok(())
                } else {
                    Err(stapled(outside, 0, 0))
                },
                "{what}"
            );
        }
    }
}
