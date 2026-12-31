//! What each profile refuses, at each place where an algorithm can turn up: the key of a
//! leaf, that of an issuer, the signature of the handshake, the key exchange and the
//! responder of a stapled response. By version and by role, from whole configurations.
//!
//! A peer that keeps to what it was offered never gets that far, so these do not. In
//! TLS 1.3 it is one of ours with an [`Identity::hostile`]. TLS 1.2 has its handshake in the
//! clear, so there an honest one is rewritten on the way, see [`Lie`].

use super::options::{HOST, now, roots_of, validity};
use crate::signature_registry::{AlgorithmId, SignaturePolicy, SignatureScheme};
use crate::tls::NamedGroup::{Secp256r1, Secp384r1, Secp384r1MlKem1024, X25519, X25519MlKem768};
use crate::tls::ProtocolVersion::{TLSv1_2, TLSv1_3};
use crate::tls::SupportedCipherSuite as Suite;
use crate::tls::codec::{self, GroupCode as Wire, hs_type};
use crate::tls::config::compile::{CompiledClient, ServerEngine, ServerEngines};
use crate::tls::pair::run;
use crate::tls::plan::{Request12, Request13};
use crate::tls::refusal::expect::*;
use crate::tls::{
    ClientAuth, ClientConfig, ClientPolicy, ClientTargetBuilder, ConfigError, Connection, Error,
    HandshakeMessage as Message, HandshakeSigner, Identity, IssuerPolicy, Mismatch, NamedGroup,
    PolicySetting, ProtocolFault, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConfigBuilder, ServerPolicy, SignOp, SignProgress, SigningKey, Trust,
};
use crate::tls::{PrivateAuthentication as Auth, PrivateExchange as Exchange};
use crate::x509::{
    CertSigner, Certificate, DistinguishedName, Extension, ResponseData, SignatureAlgorithm,
    extension, oid,
};
use alloc::{boxed::Box, format, string::String, sync::Arc, vec, vec::Vec};
use straumr_crypto::algorithm_oid;
use straumr_crypto::der::algorithm_identifier;
use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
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
    /// With the hybrid that is not the default.
    PrivateX25519,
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
            PrivateX25519 => $policy::private_with(Exchange::X25519MlKem768, Auth::P384),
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
            Hybrid | Private | PrivateX25519 => &[NEW],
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
            Private | PrivateX25519 => &[P384],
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
            let key = EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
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
            SigningKey::External { .. } | SigningKey::Device { .. } => unreachable!(),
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
                let key = straumr_crypto::ec::X25519PublicKey::from_bytes([9; 32]);
                AnyPublicKey::X25519(key).to_spki_der()
            }
        }
    }

    /// A certificate for `subject`.
    fn certify(&self, subject: &Self, serial: u64, extensions: &[Extension]) -> Vec<u8> {
        let algorithm = match (self.signer(), self.kind) {
            (Some(signer), _) => signer.algorithm_identifier(),
            (None, Ed25519) => algorithm_identifier(
                algorithm_oid::ID_ED25519,
                straumr_crypto::der::Parameters::Absent,
            ),
            // It cannot sign, so it says whatever is permitted.
            (None, _) => algorithm_identifier(
                algorithm_oid::ECDSA_WITH_SHA384,
                straumr_crypto::der::Parameters::Absent,
            ),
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
            &[extension::basic_constraints(
                crate::x509::DeclaredRole::Ca { path_len: None },
            )],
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
            let mut rng = straumr_base::entropy::OsRng;
            let scheme = SignatureScheme::numbered(scheme);
            key.sign(TLSv1_2, scheme, message, Some(&mut rng)).unwrap()
        }
        (Some(SigningKey::MlDsa(key)), 0x0904..=0x0906) => key
            .try_sign(&mut straumr_base::entropy::OsRng, message)
            .unwrap()
            .into_bytes(),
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
        _: &dyn straumr_base::entropy::EntropySource,
    ) -> Result<Box<dyn SignOp>, crate::tls::SignerFailure> {
        let signed = signature(self.0.as_ref(), scheme.codepoint(), message);
        Ok(Box::new(Forged(Some(signed))))
    }
}

struct Forged(Option<Vec<u8>>);

impl SignOp for Forged {
    fn resume(&mut self) -> Result<SignProgress, crate::tls::SignerFailure> {
        Ok(SignProgress::Done(self.0.take().unwrap()))
    }
}

/// Shows `chain` and signs under `scheme` with `key`, whatever it was asked for.
fn hostile(chain: Vec<Vec<u8>>, scheme: u16, key: Option<&SigningKey>) -> Identity {
    let signer = Arc::new(Forger(key.cloned()));
    Identity::hostile(chain, SignatureScheme::numbered(scheme), signer)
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
fn lying_server(client: &crate::tls::ClientTarget, server: &ServerConfig, lie: &Lie<'_>) -> Judged {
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
                if let Some((_, share)) = &lie.group {
                    said.point.clone_from(share);
                }
                if let Some((scheme, key)) = lie.signs {
                    let mut over = codec::signed_message(
                        crate::tls::crypto::prf::Randoms {
                            client: &ours,
                            server: &theirs,
                        },
                        said.group,
                        &said.point,
                    );
                    if let Some((group, _)) = &lie.group {
                        over[65..67].copy_from_slice(&group.to_be_bytes());
                    }
                    said.scheme = SignatureScheme::numbered(scheme);
                    said.signature = signature(key, scheme, &over);
                }
                let mut encoded = said.encode();
                if let Some((group, _)) = &lie.group {
                    encoded[5..7].copy_from_slice(&group.to_be_bytes());
                }
                encoded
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
fn lying_client(client: &crate::tls::ClientTarget, server: &ServerConfig, lie: &Lie<'_>) -> Judged {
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
    let scheme = end.session.seen().negotiated().peer_signature_scheme();
    scheme.map(SignatureScheme::codepoint)
}

fn client(policy: ClientPolicy, roots: &RootCertStore) -> ClientTargetBuilder {
    ClientConfig::builder(policy, Trust::roots(roots.clone()).unwrap())
        .server_name(HOST)
        .verification_time(now())
}

/// Any that speaks `version`, to be the other end. It has the groups of every profile, so
/// that none is refused for that.
fn peer(version: ProtocolVersion, roots: &RootCertStore) -> ClientTargetBuilder {
    let policy = ClientPolicy::public().versions(&[version]);
    client(policy.with_groups(&NamedGroup::ALL), roots)
}

/// The same for a server.
fn serving(version: ProtocolVersion) -> ServerPolicy {
    let groups = [X25519MlKem768, Secp384r1MlKem1024, Secp384r1, X25519];
    let policy = ServerPolicy::public().versions(&[version]);
    policy.with_groups(&groups)
}

fn server(policy: ServerPolicy, identity: Identity) -> ServerConfigBuilder {
    ServerConfig::builder(policy, identity).verification_time(now())
}

fn asking(server: ServerConfigBuilder, roots: &RootCertStore) -> ServerConfig {
    let server = server
        .client_auth(ClientAuth::new(roots.clone(), crate::tls::ClientAuthMode::Required).unwrap());
    server.build().unwrap()
}

/// Both verdicts of a handshake, which reached its end if both are good, in `version`.
fn meet(
    client: &crate::tls::ClientTarget,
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
    fn to_client(&self, judge: &crate::tls::ClientTarget, version: ProtocolVersion) -> Judged {
        let any = serving(version);
        if version == TLSv1_2 {
            let honest = self.party.under(&Party::new("root", P384));
            let honest = server(any, honest).build().unwrap();
            return lying_server(judge, &honest, &self.lie());
        }
        let mut judge = Connection::client(judge).unwrap();
        let server = server(any, self.hostile()).build().unwrap();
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
    for (index, chain) in [0, 1, 1].into_iter().zip([
        vec![issuer.leaf(&leaf)],
        vec![leaf.leaf(&leaf), issuer.ca(&issuer)],
        // Even if the only ML-DSA identifier is an unrelated subject's.
        vec![leaf.leaf(&leaf), leaf.ca(&issuer)],
    ]) {
        let identity = Identity::new(chain, leaf.key()).unwrap();
        let old = &[TLSv1_2];
        let c = client(
            ClientPolicy::public().versions(old),
            &crate::tls::trust::a_strangers_root(),
        )
        .identity(identity.clone());
        let s = server(ServerPolicy::public().versions(old), identity.clone());
        for error in [c.build().err(), s.build().err()] {
            assert_eq!(
                error,
                Some(ConfigError::IdentityNotPermitted(
                    crate::tls::IdentityRefusal::Tls12(crate::tls::IdentityExclusion::Chain {
                        index: crate::tls::IdentityIndex(index)
                    })
                ))
            );
        }
        let both = client(
            ClientPolicy::public(),
            &crate::tls::trust::a_strangers_root(),
        )
        .identity(identity.clone())
        .build()
        .unwrap();
        assert_eq!(both.offer().versions(), [TLSv1_3]);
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
                let serve = |identity| server(serving(version), identity).build().unwrap();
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
                        Err(Error::NothingInCommon(Mismatch::Group))
                    }
                    // Nothing in the offer could keep P-256 out, so there is no ECDSA. With
                    // TLS 1.3 beside it the scheme is there and the suite is not.
                    (NoAuth, TLSv1_2, P384) => Err(Error::NothingInCommon(if versions.len() > 1 {
                        Mismatch::CipherSuite
                    } else {
                        Mismatch::SignatureScheme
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
                Err(Fault::positioned(reason, at.map(crate::tls::ChainIndex)).into())
            };
            match (policy, kind) {
                (_, P384) | (Public, P256) => Ok(()),
                (StrictIssuers, P256) => Err(Fault::positioned(
                    Reason::P256Issuer,
                    at.map(crate::tls::ChainIndex),
                )
                .into()),
                (Public | StrictIssuers | NoAuth | NoCurve256, P521 | Rsa) => Ok(()),
                // The anchor is not looked at before it is tried, and then the algorithm
                // comes first. None of these profiles permits ML-DSA or private RSA.
                (_, MlDsa(_)) | (Private, Rsa) if !intermediate => Err(Fault::positioned(
                    Reason::DisallowedAlgorithm,
                    crate::tls::ChainIndex(0),
                )
                .into()),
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
    let anchor = |reason| Err(Fault::positioned(reason, None).into());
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
    let advice = judge.offer().certificate_schemes().map(<[_]>::to_vec);
    assert_eq!(advice, Some(vec![SignatureScheme::numbered(0x0503)]));
    let extensions = crate::x509::cert::legacy_extensions(false, &[HOST]);
    for (algorithm, scheme) in [
        (algorithm_oid::ECDSA_WITH_SHA256, 0x0403),
        (algorithm_oid::ECDSA_WITH_SHA384, 0x0503),
        (algorithm_oid::ECDSA_WITH_SHA512, 0x0603),
    ] {
        let algorithm = algorithm_identifier(algorithm, straumr_crypto::der::Parameters::Absent);
        let sign = |tbs: &[u8]| signature(ca.key.as_ref(), scheme, tbs);
        let chain = vec![ca.certify_with(&leaf, 7, &extensions, algorithm, sign)];
        let shown = Shown::by(&leaf, chain);
        assert_eq!(shown.to_client(&judge, TLSv1_3), Ok(Some(0x0503)));
        let judge = judging(ServerPolicy::private(), &roots);
        assert_eq!(shown.to_server(&judge, TLSv1_3), Ok(Some(0x0503)));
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
        extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
        extension::extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
    ];
    let outside = Err(OcspCheckError::KeyPolicy);
    for policy in [Public, StrictIssuers, NoAuth, NoCurve256, Private] {
        let strict = matches!(policy, NoAuth | NoCurve256 | Private);
        let leaf = Party::new("leaf", if policy == NoAuth { Rsa } else { P384 });
        let certificate = cert(ca.leaf(&leaf));
        let good = || ResponseData::good(&certificate, &cert(root.clone()), now(), None).unwrap();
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
                P256 | P521 | X25519Key => outside.clone(),
                Rsa | MlDsa(_) => Err(OcspCheckError::SignaturePolicy),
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
            .prepare(SignatureAlgorithm::Ecdsa(
                straumr_crypto::hash::HashId::Sha256,
            ))
            .unwrap();
        let signed = key.sign::<Sha256>(prepared.tbs()).unwrap().to_der();
        let response = prepared.finish(&signed).unwrap().to_der().to_vec();
        cases.push((String::from("the issuer, SHA-256"), response, Ok(())));

        for (who, response, expected) in cases {
            let expected = expected.map_err(|check| {
                let refusal = OcspRefusal::Check(check);
                stapled(
                    Reason::OcspResponse(refusal),
                    crate::tls::ChainIndex(0),
                    crate::tls::OcspIndex(0),
                )
            });
            for &(version, versions) in policy.ways() {
                let what = format!("{policy:?} {version:?} of {versions:?}: {who}");
                let server = server(serving(version), leaf.under(&ca))
                    .staple(|own| own.stapled_ocsp_response(response.clone()));
                let client = client(policy.client(versions), &roots).build().unwrap();
                let mut client = Connection::client(&client).unwrap();
                let mut server = Connection::server(&server.build().unwrap());
                let out = run(&mut client, &mut server);
                assert_eq!(out.client, expected, "{what}");
                if expected.is_ok() {
                    assert_eq!(out.server, Ok(()), "{what}");
                    assert_eq!(
                        client.peer_ocsp_response(crate::tls::OcspIndex(0)),
                        Some(&response[..]),
                        "{what}"
                    );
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
    let terms = |groups: &[crate::tls::NamedGroup],
                 suites: Vec<Suite>,
                 handshake: &[SignatureScheme],
                 advice: &[SignatureScheme]|
     -> Terms {
        let numbers = |list: &[SignatureScheme]| list.iter().map(|s| s.codepoint()).collect();
        let mut suites: Vec<_> = suites.iter().map(|s| s.codepoint()).collect();
        suites.sort_unstable();
        (
            groups.iter().map(|g| g.codepoint()).collect(),
            suites,
            numbers(handshake),
            numbers(advice),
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
        fn ids<T>(
            suites: &[crate::tls::crypto::SuiteParams<T>],
        ) -> Vec<crate::tls::SupportedCipherSuite> {
            suites.iter().map(|s| s.id).collect()
        }
        let old = old.map(|old| {
            // As it is on the wire. There is one list, for both.
            let hello = Connection::client(&peer(TLSv1_2, &roots).build().unwrap());
            let mut connection = Connection::server(&server);
            connection.feed(&hello.unwrap().pop()).unwrap();
            let flight = messages(&connection.pop());
            let request = flight.iter().find(|m| m[0] == hs_type::CERTIFICATE_REQUEST);
            let request = codec::CertificateRequest12::decode(&request.unwrap()[4..]).unwrap();
            assert_eq!(request.sig_schemes, old.request.schemes);
            assert_eq!(
                (request.cert_types, request.cas),
                (
                    vec![
                        crate::tls::crypto::SigKind::Rsa,
                        crate::tls::crypto::SigKind::Ecdsa
                    ],
                    vec![]
                )
            );
            terms(
                &old.groups.iter().map(|g| g.name()).collect::<Vec<_>>(),
                ids(&old.cipher_suites),
                &old.request.schemes,
                &[],
            )
        });
        // The same for TLS 1.3, where the client has to open it first.
        let peer = if matches!(kind, MlDsa(_)) || new.groups == [Secp384r1MlKem1024] {
            let exchange = if new.groups == [Secp384r1MlKem1024] {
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
        let rng = super::ConfigRng::new(&server.engines.common.rng);
        let mut connection = crate::tls::conn::ServerConnection::new(Arc::clone(new), rng);
        connection.read_tls(&ours.write_tls());
        connection.process_new_packets().unwrap();
        ours.read_tls(&connection.write_tls());
        ours.process_new_packets().unwrap();
        // An empty context, and the length of the extensions.
        let request = ours.certificate_request();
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
                plan.certificate_schemes.list().unwrap().to_vec(),
            ),
        ];
        assert_eq!(sent, expected);
        (
            terms(
                &new.groups,
                ids(&new.cipher_suites),
                &plan.schemes,
                plan.certificate_schemes.list().unwrap(),
            ),
            old,
        )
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
                vec![0x11ec, 0x11ed, 0x18],
                new(),
                asked(&[0x0403, 0x0503]),
                everything(),
            ),
            Some((vec![0x18], suites, old_schemes(), vec![])),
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
                vec![0x11ec, 0x11ed, 0x18],
                new(),
                asked(&[0x0503]),
                certificates(&[0x0503, 0x0603]),
            ),
            Some((vec![0x18], of_ecdsa(), old_schemes(), vec![])),
        )
    );
    // Who issues is another question than who signs a handshake.
    let mut strict = public(of_ecdsa());
    strict.0.3 = certificates(&[0x0503, 0x0603]);
    let refuse = ServerPolicy::public().issuers(IssuerPolicy::refuse_p256());
    assert_eq!(of(refuse, P384), strict);
    assert_eq!(
        of(ServerPolicy::private(), P384),
        ((vec![0x11ed], new(), vec![0x0503], vec![0x0503]), None)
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
            assert_eq!(offer.versions(), [TLSv1_3]);
            assert_eq!(offer.groups, [group]);
            assert_eq!(offer.first_shares, [group]);
            let names: Vec<_> = schemes
                .iter()
                .copied()
                .map(SignatureScheme::numbered)
                .collect();
            assert_eq!(offer.signature_schemes, names);
            assert_eq!(offer.certificate_schemes(), Some(names.as_slice()));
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
                ConfigError::NotInProfile(PolicySetting::Versions(TLSv1_2))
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
                    $policy::private_with(Exchange::X25519MlKem768, Auth::P384)
                        .hybrid_only()
                        .no_256_bit_key_exchange()
                        .key_exchange_groups(&[X25519MlKem768]),
                    None,
                ),
                (
                    $policy::private_with(Exchange::X25519MlKem768, Auth::P384)
                        .versions(&[TLSv1_2]),
                    beyond(PolicySetting::Versions(TLSv1_2)),
                ),
                (
                    $policy::private_with(Exchange::X25519MlKem768, Auth::P384)
                        .key_exchange_groups(&[Secp384r1MlKem1024]),
                    beyond(PolicySetting::KeyExchangeGroups(Secp384r1MlKem1024)),
                ),
                (
                    private().key_exchange_groups(&[X25519MlKem768]),
                    beyond(PolicySetting::KeyExchangeGroups(X25519MlKem768)),
                ),
                (
                    private().versions(&[TLSv1_3, TLSv1_2]),
                    beyond(PolicySetting::Versions(TLSv1_2)),
                ),
                (
                    private().key_exchange_groups(&[Secp384r1MlKem1024, Secp384r1]),
                    beyond(PolicySetting::KeyExchangeGroups(Secp384r1)),
                ),
                (
                    private().cipher_suites(&[Suite::Aes128GcmSha256, old]),
                    beyond(PolicySetting::CipherSuites(old)),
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
                        .key_exchange_groups(&[X25519MlKem768])
                        .key_exchange_groups(&[Secp384r1]),
                    Some(E::NoUsableGroups),
                ),
                (
                    public().key_exchange_groups(&[Secp384r1]).hybrid_only(),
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

    // P-256 is in no profile of a server. A client without another signature has nothing for TLS 1.2
    // to offer, unless its groups say that there is none on P-256.
    let with_p256 = ServerPolicy::public().key_exchange_groups(&[Secp384r1, Secp256r1]);
    let refused = ServerConfig::builder(with_p256, own()).build().err();
    assert_eq!(refused, beyond(PolicySetting::KeyExchangeGroups(Secp256r1)));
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
    assert_eq!(
        build(
            ClientPolicy::public()
                .key_exchange_groups(&[X25519])
                .no_256_bit_key_exchange()
        ),
        Some(E::NoUsableGroups)
    );
    // Nor does a client share a key for a group that would only invite a worse choice.
    let other = || ClientPolicy::private_with(Exchange::X25519MlKem768, Auth::P384);
    for (policy, permitted, group) in [
        (ClientPolicy::public(), X25519MlKem768, X25519),
        (ClientPolicy::public(), X25519MlKem768, Secp256r1),
        (ClientPolicy::public(), X25519MlKem768, Secp384r1MlKem1024),
        (ClientPolicy::private(), Secp384r1MlKem1024, Secp384r1),
        (ClientPolicy::private(), Secp384r1MlKem1024, X25519MlKem768),
        (other(), X25519MlKem768, Secp384r1),
        (other(), X25519MlKem768, Secp384r1MlKem1024),
    ] {
        assert_eq!(build(policy.clone().first_shares(&[permitted])), None);
        let refused = build(policy.first_shares(&[permitted, group]));
        assert_eq!(refused, beyond(PolicySetting::FirstShares(group)));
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
                beyond(PolicySetting::KeyExchangeGroups(other))
            );
            let key = Party::new("own", kind);
            let s = ServerPolicy::private_with(exchange, auth);
            let check = |policy| ServerConfig::builder(policy, key.under(&key)).build().err();
            assert_eq!(
                check(s.clone().key_exchange_groups(&[other])),
                beyond(PolicySetting::KeyExchangeGroups(other))
            );
            assert_eq!(
                check(s.clone().versions(&[TLSv1_2])),
                beyond(PolicySetting::Versions(TLSv1_2))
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
    let schemes = vec![
        SignatureScheme::numbered(0x0403),
        SignatureScheme::numbered(0x0503),
    ];
    let outside = Identity::new(chain, SigningKey::External { schemes }).unwrap();
    for policy in [NoAuth, NoCurve256, Private] {
        let versions = &[TLSv1_2, TLSv1_3];
        let client = ClientConfig::builder(policy.client(versions), Trust::in_a_stranger())
            .identity(outside.clone());
        let server = ServerConfig::builder(policy.server(versions), outside.clone());
        let none = Some(E::IdentityNotPermitted(if policy != Private {
            crate::tls::IdentityRefusal::Both {
                tls12: crate::tls::IdentityExclusion::SigningMode,
                tls13: crate::tls::IdentityExclusion::NoScheme,
            }
        } else {
            crate::tls::IdentityRefusal::Tls13(crate::tls::IdentityExclusion::NoScheme)
        }));
        assert_eq!(
            (client.build().err(), server.build().err()),
            (none.clone(), none.clone())
        );
        // One that is replaced leaves the policy as it was.
        let server = ServerConfig::builder(policy.server(versions), own());
        let server = server
            .build()
            .unwrap()
            .to_builder()
            .identity(outside.clone());
        assert_eq!(server.build().err(), none);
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

mod groups;
mod mldsa;
mod signatures;
