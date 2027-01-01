//! Configurations of our own TLS for both ends of a connection within one process.
//!
//! Nothing in them is random or depends on the date. Each role has entropy that is always the
//! same and has no state, so every connection of a configuration says the same to the same peer.

use std::sync::{Arc, LazyLock};

use straumr_base::entropy::{EntropyError, EntropySource};
use straumr_crypto::{
    hash::Sha256,
    mldsa::{MlDsaPrivateKey as MlDsaKey, ParameterSet},
    rsa::RsaPrivateKey,
};
use straumr_pki::{
    RootCertStore,
    issue::{Issuer, Profile},
    x509::extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
    x509::{CertSigner, DeclaredRole, DistinguishedName, GeneralName, KeyUsageBits, oid},
};
use straumr_tls::{
    signature_registry::SignatureScheme,
    tls::{
        CertificateMessageLimit, ClientAuth, ClientConfig, ClientPolicy, ClientTarget, Identity,
        KeyLog, NamedGroup, PrivateAuthentication, PrivateExchange, ProtocolVersion,
        RecordSizeLimit, RootTrust, ServerConfig, ServerConfigBuilder, ServerIdentity,
        ServerPolicy, SigningKey, SupportedCipherSuite,
    },
};

use crate::fixtures::{CERTIFICATES, KEYS, now, staples, validity};
use crate::pq::fixture_drbg::FixtureDrbg;
use crate::tls_wire::Key;

/// The speaker of a TLS message, independent of the key it uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endpoint {
    Client,
    Server,
}
impl Endpoint {
    pub fn peer(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
    pub fn from_server_bit(set: bool) -> Self {
        if set { Self::Server } else { Self::Client }
    }
}

/// The server's certificate is for it.
pub const SERVER_NAME: &str = "fuzz.example";
/// Of both ends.
pub const PROTOCOLS: [&[u8]; 2] = [b"one", b"two"];

pub struct Peers {
    pub client: ClientTarget,
    pub server: ServerConfig,
}

/// TLS 1.2 and nothing else, without a certificate of the client.
pub static TLS12: LazyLock<Peers> =
    LazyLock::new(|| Setup::of(&[ProtocolVersion::TLSv1_2]).build());
/// The same for TLS 1.3.
pub static TLS13: LazyLock<Peers> =
    LazyLock::new(|| Setup::of(&[ProtocolVersion::TLSv1_3]).build());

/// One end of a connection, with what it has to show.
pub struct Party {
    pub certificate: Vec<u8>,
    pub key: Key,
}

/// What the keys of both ends are. The CA of the RSA keys is that of the P-256 ones.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Keys {
    P256,
    Rsa,
    /// The CA has such a key as well.
    MlDsa,
}

/// Both ends, and the CA of both. The certificate of the client is for a client alone.
pub struct Parties {
    pub client: Party,
    pub server: Party,
    pub ca: Vec<u8>,
}

impl Parties {
    pub fn of(&self, role: Endpoint) -> &Party {
        if role == Endpoint::Client {
            &self.client
        } else {
            &self.server
        }
    }
}

impl Keys {
    pub fn parties(self) -> &'static Parties {
        match self {
            Self::P256 => &P256,
            Self::Rsa => &RSA,
            Self::MlDsa => &ML_DSA,
        }
    }
}

static P256: LazyLock<Parties> = LazyLock::new(|| Parties {
    client: issued(
        &Issuer::from_certificate(&CERTIFICATES.ca, CertSigner::Ecdsa(&KEYS.ca)).unwrap(),
        Endpoint::Client,
        Key::Ecdsa(KEYS.responder.clone()),
    ),
    server: Party {
        certificate: CERTIFICATES.leaf.to_der().to_vec(),
        key: Key::Ecdsa(KEYS.leaf.clone()),
    },
    ca: CERTIFICATES.ca.to_der().to_vec(),
});

static RSA: LazyLock<Parties> = LazyLock::new(|| {
    let other = include_str!("../../../crates/straumr-crypto/testdata/rsa2048_test_b.pem");
    let other = straumr_crypto::keys::PrivateKeyReadOptions::new()
        .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
        .read_pem_as::<RsaPrivateKey>(other)
        .unwrap();
    let ca = Issuer::from_certificate(&CERTIFICATES.ca, CertSigner::Ecdsa(&KEYS.ca)).unwrap();
    Parties {
        client: issued(&ca, Endpoint::Client, Key::Rsa(Box::new(other))),
        server: issued(
            &ca,
            Endpoint::Server,
            Key::Rsa(Box::new(KEYS.rsa2048.clone())),
        ),
        ca: CERTIFICATES.ca.to_der().to_vec(),
    }
});

static ML_DSA: LazyLock<Parties> = LazyLock::new(|| {
    let ca = MlDsaKey::from_seed(ParameterSet::MlDsa44, &[2; 32]);
    let ca = CertSigner::MlDsa(&ca);
    let key = |set, seed| Key::MlDsa(MlDsaKey::from_seed(set, &[seed; 32]));
    let own = &[
        basic_constraints(DeclaredRole::Ca { path_len: None }),
        key_usage(KeyUsageBits::KEY_CERT_SIGN).unwrap(),
    ];
    let name = CERTIFICATES.ca.subject();
    let root = Issuer::prepare_self_signed(
        &ca,
        Profile::from_extensions(&name, &ca.public_key(), &validity(), 1, own),
    )
    .unwrap()
    .sign_with_rng(&ca, &mut certificate_rng())
    .unwrap();
    let ca = Issuer::from_certificate(&root, ca).unwrap();
    Parties {
        client: issued(&ca, Endpoint::Client, key(ParameterSet::MlDsa44, 3)),
        server: issued(&ca, Endpoint::Server, key(ParameterSet::MlDsa65, 5)),
        ca: root.to_der().to_vec(),
    }
});

/// The subject's certificate by `ca`, whose name is that of the CA of the fixtures.
fn issued(ca: &Issuer<'_>, role: Endpoint, key: Key) -> Party {
    let usage = if role == Endpoint::Client {
        oid::ID_KP_CLIENT_AUTH
    } else {
        oid::ID_KP_SERVER_AUTH
    };
    let mut extensions = vec![
        basic_constraints(DeclaredRole::EndEntity),
        key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
        extended_key_usage(&[usage]).unwrap(),
    ];
    let (name, serial) = if role == Endpoint::Client {
        ("Fuzz client", 6)
    } else {
        extensions.push(subject_alt_name(&[GeneralName::dns(SERVER_NAME).unwrap()]).unwrap());
        (SERVER_NAME, 7)
    };
    let subject = DistinguishedName::common_name(name);
    Party {
        certificate: ca
            .issue_with_rng(
                Profile::from_extensions(&subject, &key.public(), &validity(), serial, &extensions),
                &mut certificate_rng(),
            )
            .unwrap()
            .to_der()
            .to_vec(),
        key,
    }
}

/// ML-DSA takes randomness for each signature, which is always the same here.
fn certificate_rng() -> FixtureDrbg<Sha256> {
    FixtureDrbg::<Sha256>::new(b"fuzz certificates", b"fixture").unwrap()
}

impl Party {
    /// With the key, or with one that somebody else has to sign with.
    fn identity(&self, external: bool) -> Identity {
        let key = if external {
            SigningKey::External {
                schemes: vec![SignatureScheme::ECDSA_SECP256R1_SHA256],
            }
        } else {
            match &self.key {
                Key::Ecdsa(key) => SigningKey::Ecdsa(key.clone()),
                Key::Rsa(key) => SigningKey::Rsa((**key).clone()),
                Key::MlDsa(key) => SigningKey::MlDsa(key.clone()),
            }
        };
        Identity::new(vec![self.certificate.clone()], key).unwrap()
    }
}

fn roots(ca: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::new();
    roots.add_der(ca).unwrap();
    roots
}

struct Fixed(u8);

impl EntropySource for Fixed {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        dest.fill(self.0);
        Ok(())
    }
}

/// Which key exchange both ends agree on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exchange {
    /// P-384, optionally after a retry.
    Curve,
    X25519MlKem768,
    /// In the private profile, as ML-DSA is.
    Secp384r1MlKem1024,
    /// Our client still takes these from the servers of others. No server of ours does, so there
    /// is no configuration of one, and only `tls_handshake` has a server that plays it.
    Short(Short),
}

/// A curve of 256 bits without anything beside it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Short {
    X25519,
    P256,
}

impl Short {
    pub const ALL: [Self; 2] = [Self::X25519, Self::P256];

    fn group(self) -> NamedGroup {
        match self {
            Self::X25519 => NamedGroup::X25519,
            Self::P256 => NamedGroup::Secp256r1,
        }
    }
}

/// What the server has to show for its certificate, if the client asks. Only that for P-256 has any.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Staple {
    Good,
    Revoked,
}

impl Staple {
    pub fn der(self) -> Vec<u8> {
        let name = match self {
            Self::Good => "good",
            Self::Revoked => "revoked",
        };
        let found = staples().into_iter().find(|(known, _)| *known == name);
        found.unwrap().1
    }
}

/// What a pair of configurations is made from.
#[derive(Clone, Copy)]
pub struct Setup {
    /// Those of [`Keys::MlDsa`] go with [`Exchange::Secp384r1MlKem1024`] and with nothing else.
    pub keys: Keys,
    pub exchange: Exchange,
    pub staple: Option<Staple>,
    pub client_versions: &'static [ProtocolVersion],
    pub server_versions: &'static [ProtocolVersion],
    /// That the server takes, best first. The client offers all.
    pub suites: Option<&'static [SupportedCipherSuite]>,
    /// The server takes no group that the client has sent a key share for. With a [`Short`] curve
    /// the client then permits all that it has. Otherwise it permits that curve alone, since it
    /// sends no share for one beside a better group.
    pub retry: bool,
    /// The server asks for a certificate, and whether it insists on one.
    pub client_auth: Option<bool>,
    /// The client has a certificate.
    pub client_shows: bool,
    pub client_signs_elsewhere: bool,
    pub server_signs_elsewhere: bool,
    pub record_size_limit: Option<u16>,
    /// The longest Certificate message that either end takes, if not the default.
    pub certificate_message: Option<usize>,
}

/// Of [`Exchange::Secp384r1MlKem1024`].
const PRIVATE: (PrivateExchange, PrivateAuthentication) = (
    PrivateExchange::Secp384r1MlKem1024,
    PrivateAuthentication::MlDsa,
);

impl Setup {
    pub const fn of(versions: &'static [ProtocolVersion]) -> Self {
        Self {
            keys: Keys::P256,
            exchange: Exchange::Curve,
            staple: None,
            client_versions: versions,
            server_versions: versions,
            suites: None,
            retry: false,
            client_auth: None,
            client_shows: false,
            client_signs_elsewhere: false,
            server_signs_elsewhere: false,
            record_size_limit: None,
            certificate_message: None,
        }
    }

    pub fn build(&self) -> Peers {
        Peers {
            client: self.client(None),
            server: self.server(None).build().unwrap(),
        }
    }

    fn certificate_limit(&self) -> Option<CertificateMessageLimit> {
        let limit = self.certificate_message;
        limit.map(|bytes| CertificateMessageLimit::new(bytes).unwrap())
    }

    fn record_limit(&self) -> Option<RecordSizeLimit> {
        let record = self.record_size_limit;
        record.map(|bytes| RecordSizeLimit::new(bytes).unwrap())
    }

    /// The client, which logs to `keys`.
    pub fn client(&self, keys: Option<&Arc<dyn KeyLog>>) -> ClientTarget {
        use NamedGroup::{Secp256r1, Secp384r1, X25519};
        let parties = self.keys.parties();
        // P-256 is for the curve of the certificates in TLS 1.2. A first hello has a share for
        // P-384 alone, and for a hybrid if there is one.
        let policy = match self.exchange {
            Exchange::Curve => {
                let client =
                    ClientPolicy::public().key_exchange_groups(&[X25519, Secp384r1, Secp256r1]);
                if self.retry {
                    client.first_shares(&[])
                } else {
                    client
                }
            }
            Exchange::X25519MlKem768 => ClientPolicy::public(),
            Exchange::Secp384r1MlKem1024 => ClientPolicy::private_with(PRIVATE.0, PRIVATE.1),
            Exchange::Short(_) if self.retry => ClientPolicy::public(),
            Exchange::Short(curve) => ClientPolicy::public().key_exchange_groups(&[curve.group()]),
        };
        let policy = policy.versions(self.client_versions);
        let trust = RootTrust::new(roots(&parties.ca)).unwrap();
        let trust = trust.verification_time(now());
        let mut client = ClientConfig::builder(policy, trust)
            .server_name(SERVER_NAME)
            .alpn(PROTOCOLS.map(<[u8]>::to_vec).to_vec())
            .rng(Arc::new(Fixed(0x11)));
        if self.client_shows {
            client = client.identity(parties.client.identity(self.client_signs_elsewhere));
        }
        if let Some(limit) = self.certificate_limit() {
            client = client.max_certificate_message(limit);
        }
        if let Some(record) = self.record_limit() {
            client = client.record_size_limit(record);
        }
        if let Some(keys) = keys {
            client = client.key_log(Arc::clone(keys));
        }
        client.build().unwrap()
    }

    /// The server, which logs to `keys`. With a [`Short`] curve it cannot be built.
    pub fn server(&self, keys: Option<&Arc<dyn KeyLog>>) -> ServerConfigBuilder {
        let public = |group| ServerPolicy::public().key_exchange_groups(&[group]);
        let parties = self.keys.parties();
        let policy = match self.exchange {
            Exchange::Curve => public(NamedGroup::Secp384r1),
            Exchange::X25519MlKem768 => public(NamedGroup::X25519MlKem768),
            Exchange::Secp384r1MlKem1024 => ServerPolicy::private_with(PRIVATE.0, PRIVATE.1),
            Exchange::Short(curve) => public(curve.group()),
        };
        let mut policy = policy.versions(self.server_versions);
        if let Some(suites) = self.suites {
            policy = policy.cipher_suites(suites);
        }
        let mut own = ServerIdentity::new(parties.server.identity(self.server_signs_elsewhere));
        if let Some(staple) = self.staple {
            own = own.stapled_ocsp_response(staple.der()).unwrap();
        }
        let mut server = ServerConfig::builder(policy, own)
            .alpn(PROTOCOLS.map(<[u8]>::to_vec).to_vec())
            .rng(Arc::new(Fixed(0x22)));
        if let Some(required) = self.client_auth {
            let mut auth = ClientAuth::new(
                roots(&parties.ca),
                if required {
                    straumr_tls::tls::ClientAuthMode::Required
                } else {
                    straumr_tls::tls::ClientAuthMode::Optional
                },
            )
            .unwrap()
            .verification_time(now());
            if let Some(limit) = self.certificate_limit() {
                auth = auth.max_certificate_message(limit);
            }
            server = server.client_auth(auth);
        }

        if let Some(record) = self.record_limit() {
            server = server.record_size_limit(record);
        }
        if let Some(keys) = keys {
            server = server.key_log(Arc::clone(keys));
        }
        server
    }
}
