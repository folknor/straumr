//! Configurations of our own TLS for both ends of a connection within one process.
//!
//! Nothing in them is random or depends on the date. Each role has entropy that is always the
//! same and has no state, so every connection of a configuration says the same to the same peer.

use std::sync::{Arc, LazyLock};

use straumr_crypto::{
    ec::EcdsaPrivateKey,
    rng::{EntropySource, RngError},
};
use straumr_tls::{
    signature_registry::SignatureScheme,
    tls::{
        CertificateMessageLimit, ClientAuth, ClientConfig, ClientPolicy, Identity, KeyLog,
        NamedGroup, ProtocolVersion, RecordSizeLimit, RootCertStore, ServerConfig, ServerPolicy,
        SigningKey, SupportedCipherSuite, Trust,
    },
    x509::{
        CertSigner, Certificate, DistinguishedName, KeyUsageBits,
        extension::{basic_constraints, extended_key_usage, key_usage},
        oid,
    },
};

use crate::fixtures::{CERTIFICATES, KEYS, now, public, validity};

/// The server's certificate is for it.
pub const SERVER_NAME: &str = "fuzz.example";
/// Of both ends.
pub const PROTOCOLS: [&[u8]; 2] = [b"one", b"two"];

pub struct Peers {
    pub client: ClientConfig,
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
    pub key: &'static EcdsaPrivateKey,
}

pub static SERVER: LazyLock<Party> = LazyLock::new(|| Party {
    certificate: CERTIFICATES.leaf.to_der().to_vec(),
    key: &KEYS.leaf,
});

/// By the CA of the server as well, and for a client alone.
pub static CLIENT: LazyLock<Party> = LazyLock::new(|| {
    let certificate = Certificate::issue_with_extensions(
        &CertSigner::Ecdsa(&KEYS.ca),
        &CERTIFICATES.ca.subject().unwrap(),
        &DistinguishedName::common_name("Fuzz client"),
        &public(&KEYS.responder),
        &validity(),
        6,
        &[
            basic_constraints(straumr_tls::x509::DeclaredRole::EndEntity),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            extended_key_usage(&[oid::ID_KP_CLIENT_AUTH]).unwrap(),
        ],
    );
    Party {
        certificate: certificate.unwrap().to_der().to_vec(),
        key: &KEYS.responder,
    }
});

impl Party {
    /// With the key, or with one that somebody else has to sign with.
    fn identity(&self, external: bool) -> Identity {
        let key = if external {
            SigningKey::External {
                schemes: vec![SignatureScheme::ECDSA_SECP256R1_SHA256],
            }
        } else {
            SigningKey::Ecdsa(self.key.clone())
        };
        Identity::new(vec![self.certificate.clone()], key).unwrap()
    }
}

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::new();
    roots.add_der(CERTIFICATES.ca.to_der().to_vec()).unwrap();
    roots
}

struct Fixed(u8);

impl EntropySource for Fixed {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), RngError> {
        dest.fill(self.0);
        Ok(())
    }
}

/// What a pair of configurations is made from.
#[derive(Clone, Copy)]
pub struct Setup {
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
        use NamedGroup::{Secp256r1, Secp384r1, X25519};
        let protocols = || PROTOCOLS.map(<[u8]>::to_vec).to_vec();
        let limit = self.certificate_message;
        let limit = limit.map(|bytes| CertificateMessageLimit::new(bytes).unwrap());
        let record = self.record_size_limit;
        let record = record.map(|bytes| RecordSizeLimit::new(bytes).unwrap());

        // P-256 is for the curve of the certificates in TLS 1.2. A first hello has a share for
        // P-384 alone.
        let policy = ClientPolicy::public()
            .versions(self.client_versions)
            .key_exchange_groups(&[X25519, Secp384r1, Secp256r1]);
        let mut client = ClientConfig::builder(policy, Trust::roots(roots()).unwrap())
            .server_name(SERVER_NAME)
            .alpn(protocols())
            .verification_time(now())
            .rng(Arc::new(Fixed(0x11)));
        if self.client_shows {
            client = client.identity(CLIENT.identity(self.client_signs_elsewhere));
        }

        let group = if self.retry { X25519 } else { Secp384r1 };
        let mut policy = ServerPolicy::public()
            .versions(self.server_versions)
            .key_exchange_groups(&[group]);
        if let Some(suites) = self.suites {
            policy = policy.cipher_suites(suites);
        }
        let mut server =
            ServerConfig::builder(policy, SERVER.identity(self.server_signs_elsewhere))
                .alpn(protocols())
                .verification_time(now())
                .rng(Arc::new(Fixed(0x22)));
        if let Some(required) = self.client_auth {
            let mut auth = ClientAuth::new(roots(), required).unwrap();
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
