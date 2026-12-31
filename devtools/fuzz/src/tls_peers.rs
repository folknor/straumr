//! Configurations of our own TLS for both ends of a connection within one process.
//!
//! Nothing in them is random or depends on the date. Each role has entropy that is always the
//! same and has no state, so every connection of a configuration says the same to the same peer.

use std::sync::{Arc, LazyLock};

use straumr_base::entropy::{EntropyError, EntropySource};
use straumr_crypto::{
    hash::Sha256,
    mldsa::{ParameterSet, PrivateKey as MlDsaKey},
    rsa::RsaPrivateKey,
};
use straumr_pki::{
    RootCertStore,
    x509::extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
    x509::{
        CertSigner, DeclaredRole, DistinguishedName, GeneralName, Issuer, KeyUsageBits, Profile,
        oid,
    },
};
use straumr_tls::{
    signature_registry::SignatureScheme,
    tls::{
        CertificateMessageLimit, ClientAuth, ClientConfig, ClientPolicy, Identity, KeyLog,
        NamedGroup, PrivateAuthentication, PrivateExchange, ProtocolVersion, RecordSizeLimit,
        ServerConfig, ServerIdentity, ServerPolicy, SigningKey, SupportedCipherSuite, Trust,
    },
};

use crate::fixtures::{CERTIFICATES, KEYS, now, staples, validity};
use crate::pq::fixture_drbg::FixtureDrbg;
use crate::tls_wire::Key;

/// The server's certificate is for it.
pub const SERVER_NAME: &str = "fuzz.example";
/// Of both ends.
pub const PROTOCOLS: [&[u8]; 2] = [b"one", b"two"];

pub struct Peers {
    pub client: straumr_tls::tls::ClientTarget,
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
    pub fn of(&self, client: bool) -> &Party {
        if client { &self.client } else { &self.server }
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
        true,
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
        client: issued(&ca, true, Key::Rsa(Box::new(other))),
        server: issued(&ca, false, Key::Rsa(Box::new(KEYS.rsa2048.clone()))),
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
        client: issued(&ca, true, key(ParameterSet::MlDsa44, 3)),
        server: issued(&ca, false, key(ParameterSet::MlDsa65, 5)),
        ca: root.to_der().to_vec(),
    }
});

/// The subject's certificate by `ca`, whose name is that of the CA of the fixtures.
fn issued(ca: &Issuer<'_>, client: bool, key: Key) -> Party {
    let usage = if client {
        oid::ID_KP_CLIENT_AUTH
    } else {
        oid::ID_KP_SERVER_AUTH
    };
    let mut extensions = vec![
        basic_constraints(DeclaredRole::EndEntity),
        key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
        extended_key_usage(&[usage]).unwrap(),
    ];
    let (name, serial) = if client {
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
    /// The server takes no group that the client has sent a key share for.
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
        self.build_with(None)
    }

    /// Both ends log to `keys`.
    pub fn build_with(&self, keys: Option<&Arc<dyn KeyLog>>) -> Peers {
        use NamedGroup::{Secp256r1, Secp384r1, X25519, X25519MlKem768};
        let parties = self.keys.parties();
        let protocols = || PROTOCOLS.map(<[u8]>::to_vec).to_vec();
        let limit = self.certificate_message;
        let limit = limit.map(|bytes| CertificateMessageLimit::new(bytes).unwrap());
        let record = self.record_size_limit;
        let record = record.map(|bytes| RecordSizeLimit::new(bytes).unwrap());

        // P-256 is for the curve of the certificates in TLS 1.2. A first hello has a share for
        // P-384 alone, and for a hybrid if there is one.
        let private = (
            PrivateExchange::Secp384r1MlKem1024,
            PrivateAuthentication::MlDsa,
        );
        let (client_policy, server_policy) = match self.exchange {
            Exchange::Curve => {
                let client =
                    ClientPolicy::public().key_exchange_groups(&[X25519, Secp384r1, Secp256r1]);
                (
                    if self.retry {
                        client.first_shares(&[])
                    } else {
                        client
                    },
                    ServerPolicy::public().key_exchange_groups(&[Secp384r1]),
                )
            }
            Exchange::X25519MlKem768 => (
                ClientPolicy::public(),
                ServerPolicy::public().key_exchange_groups(&[X25519MlKem768]),
            ),
            Exchange::Secp384r1MlKem1024 => (
                ClientPolicy::private_with(private.0, private.1),
                ServerPolicy::private_with(private.0, private.1),
            ),
        };
        let policy = client_policy.versions(self.client_versions);
        let trust = Trust::roots(roots(&parties.ca)).unwrap();
        let mut client = ClientConfig::builder(policy, trust)
            .server_name(SERVER_NAME)
            .alpn(protocols())
            .verification_time(now())
            .rng(Arc::new(Fixed(0x11)));
        if self.client_shows {
            client = client.identity(parties.client.identity(self.client_signs_elsewhere));
        }

        let mut policy = server_policy.versions(self.server_versions);
        if let Some(suites) = self.suites {
            policy = policy.cipher_suites(suites);
        }
        let mut own = ServerIdentity::new(parties.server.identity(self.server_signs_elsewhere));
        if let Some(staple) = self.staple {
            own = own.stapled_ocsp_response(staple.der()).unwrap();
        }
        let mut server = ServerConfig::builder(policy, own)
            .alpn(protocols())
            .verification_time(now())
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
            .unwrap();
            if let Some(limit) = limit {
                auth = auth.max_certificate_message(limit);
            }
            server = server.client_auth(auth);
        }

        if let Some(limit) = limit {
            client = client.max_certificate_message(limit);
        }
        if let Some(record) = record {
            client = client.record_size_limit(record);
            server = server.record_size_limit(record);
        }
        if let Some(keys) = keys {
            client = client.key_log(Arc::clone(keys));
            server = server.key_log(Arc::clone(keys));
        }
        Peers {
            client: client.build().unwrap(),
            server: server.build().unwrap(),
        }
    }
}
