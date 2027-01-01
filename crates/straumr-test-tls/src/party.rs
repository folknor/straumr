//! Somebody with a name and a key that are the same in every run, the
//! certificates they give each other, and an in-memory handshake.
use crate::validity;
use std::sync::Mutex;
use straumr_base::entropy::{EntropyError, EntropySource, SharedEntropy};
use straumr_crypto::rng::RngCore;

use straumr_crypto::{
    ec::{CurveId, EcdsaPrivateKey},
    hash::{Sha256, sha256},
    mldsa::{MlDsaPrivateKey, ParameterSet},
};
use straumr_pki::{
    RootCertStore,
    x509::{CertSigner, DistinguishedName, Time},
};
use straumr_test_crypto::FixtureDrbg;
use straumr_tls::tls::{
    ClientAuth, ClientConfig, ClientPolicy, ClientTargetBuilder, Connection, Error, Identity,
    RootTrust, ServerConfig, ServerConfigBuilder, ServerPolicy, SigningKey,
};

pub const HOST: &str = "tls.example";

/// Within the validity of every certificate here.
pub fn now() -> Time {
    Time::utc_checked(2030, 6, 1, 0, 0, 0).expect("valid fixture date")
}

pub struct Party {
    name: DistinguishedName,
    key: SigningKey,
}

impl Party {
    pub fn new(name: &str, key: SigningKey) -> Self {
        let name = DistinguishedName::common_name(name);
        Self { name, key }
    }

    /// The name gives the key.
    pub fn p256(name: &str) -> Self {
        let mut rng = FixtureDrbg::<Sha256>::new(name.as_bytes(), b"party").unwrap();
        let key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        Self::new(name, SigningKey::Ecdsa(key))
    }

    /// The name gives the key.
    pub fn mldsa87(name: &str) -> Self {
        let key = MlDsaPrivateKey::from_seed(ParameterSet::MlDsa87, &sha256(name.as_bytes()));
        Self::new(name, SigningKey::MlDsa(key))
    }

    pub fn key(&self) -> SigningKey {
        self.key.clone()
    }

    pub fn signer(&self) -> CertSigner<'_> {
        match &self.key {
            SigningKey::MlDsa(key) => CertSigner::MlDsa(key),
            SigningKey::Ecdsa(key) => CertSigner::Ecdsa(key),
            SigningKey::Rsa(key) => CertSigner::Rsa(key),
            _ => panic!("no key at hand"),
        }
    }

    pub fn authority(&self) -> Issuer<'_> {
        let signer = self.signer();
        let ca = Issuer::self_signed(
            signer,
            Profile::new(
                &self.name,
                &signer.public_key(),
                &validity(),
                1,
                straumr_pki::x509::DeclaredRole::Ca { path_len: None },
            ),
        )
        .unwrap();
        Issuer::from_certificate(&ca, signer).unwrap()
    }
    fn certify(&self, subject: &Self, serial: u64, is_ca: bool, names: &[&str]) -> Vec<u8> {
        self.authority()
            .issue(
                Profile::new(
                    &subject.name,
                    &subject.signer().public_key(),
                    &validity(),
                    serial,
                    if is_ca {
                        straumr_pki::x509::DeclaredRole::Ca { path_len: None }
                    } else {
                        straumr_pki::x509::DeclaredRole::EndEntity
                    },
                )
                .with_names(&straumr_pki::x509::GeneralName::hosts(names).unwrap())
                .unwrap(),
            )
            .unwrap()
            .to_der()
            .to_vec()
    }

    /// Makes an authority of `subject`.
    pub fn ca(&self, subject: &Self) -> Vec<u8> {
        self.certify(subject, 2, true, &[])
    }

    /// Certifies `subject` for [`HOST`].
    pub fn leaf(&self, subject: &Self) -> Vec<u8> {
        self.certify(subject, 7, false, &[HOST])
    }

    /// A store that trusts this one alone.
    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::new();
        roots.add_der(self.ca(self)).unwrap();
        roots
    }

    /// What this one shows if `ca` certified it.
    pub fn under(&self, ca: &Self) -> Identity {
        Identity::new(vec![ca.leaf(self)], self.key()).unwrap()
    }
}

pub fn client(policy: ClientPolicy, roots: &RootCertStore) -> ClientTargetBuilder {
    let trust = RootTrust::new(roots.clone()).unwrap();
    ClientConfig::builder(policy, trust.verification_time(now())).server_name(HOST)
}

pub fn server(policy: ServerPolicy, identity: Identity) -> ServerConfigBuilder {
    ServerConfig::builder(policy, identity)
}

/// A server that wants to see a certificate under `roots`.
pub fn asking(server: ServerConfigBuilder, roots: &RootCertStore) -> ServerConfig {
    let server = server.client_auth(
        ClientAuth::new(roots.clone(), straumr_tls::tls::ClientAuthMode::Required)
            .unwrap()
            .verification_time(now()),
    );
    server.build().unwrap()
}

/// Carries flights until both ends are done and have nothing more to say.
#[track_caller]
pub fn connect(
    client: &straumr_tls::tls::ClientTarget,
    server: &ServerConfig,
) -> (Connection, Connection) {
    let mut client = Connection::client(client).unwrap();
    let mut server = Connection::server(server);
    for _ in 0..64 {
        let sent = [
            flight(&mut client, &mut server).unwrap(),
            flight(&mut server, &mut client).unwrap(),
        ];
        let done = client.is_handshake_complete() && server.is_handshake_complete();
        if done && sent == [0, 0] {
            return (client, server);
        }
    }
    panic!("handshake stalled");
}

fn flight(from: &mut Connection, to: &mut Connection) -> Result<usize, Error> {
    from.drive()?;
    let wire = from.pop();
    if !wire.is_empty() {
        to.feed(&wire)?;
    }
    Ok(wire.len())
}

use straumr_pki::issue::{Issuer, Profile};

struct Draws(Mutex<straumr_test_crypto::FixtureDrbg<Sha256>>);

impl EntropySource for Draws {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), EntropyError> {
        self.0
            .lock()
            .map_err(|_| EntropyError::Unavailable)?
            .try_fill_bytes(dest)
            .map_err(|_| EntropyError::Unavailable)
    }
}

/// Reproducible test draws. Give each role a different nonce.
pub fn entropy(seed: &[u8], nonce: &[u8]) -> SharedEntropy {
    SharedEntropy::new(Draws(Mutex::new(straumr_test_crypto::drbg(seed, nonce))))
}
