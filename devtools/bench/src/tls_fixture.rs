//! TLS identities, public fixture policies and the in-memory handshake.
//! Private profiles set their own issuer rules and never go through these public policies.
use crate::common::{Failure, Outcome};
use crate::manifest::Issuers;
use std::path::Path;
use std::sync::Arc;
use straumr_bench::fixture::Fixture;
use straumr_crypto::keys::{AnyPrivateKey, PrivateKeyReadOptions};
use straumr_pki::{CertificatePolicy, IssuerPolicy, RootCertStore};
use straumr_tls::tls::{
    self, ClientPolicy, Connection, Error, HandshakeSigner, ServerPolicy, SigningKey,
};

/// The load and interoperability fixtures include P-256 issuers. Keep
/// the same offer across identities and changes to the library default.
pub(crate) const LOAD: Issuers = Issuers::Accepted;
pub(crate) const WEB: Issuers = Issuers::Refused;

pub(crate) trait FixturePolicy {
    fn issuers(&self) -> IssuerPolicy;
    fn client_policy(&self) -> ClientPolicy {
        ClientPolicy::public().issuers(self.issuers())
    }
    fn server_policy(&self) -> ServerPolicy {
        ServerPolicy::public().issuers(self.issuers())
    }
    fn verify(&self, policy: CertificatePolicy) -> CertificatePolicy {
        policy
            .with_issuer_policy(self.issuers())
            .expect("public signature policy")
    }
}

impl FixturePolicy for Issuers {
    fn issuers(&self) -> IssuerPolicy {
        match self {
            Self::Accepted => IssuerPolicy::accept_p256(),
            Self::Refused => IssuerPolicy::refuse_p256(),
        }
    }
}

pub(crate) fn load_key(path: &Path) -> Result<AnyPrivateKey, Failure> {
    PrivateKeyReadOptions::new()
        .read_der(&straumr_bench::fixture::Fixture::Object.read(path)?)
        .map(|loaded| loaded.key)
        .map_err(|e| format!("{}: {e:?}", path.display()).into())
}

/// Which keys can sign is independent of which profile will permit them.
pub(crate) fn signer(key: AnyPrivateKey) -> Result<SigningKey, Failure> {
    Ok(match key {
        AnyPrivateKey::Rsa(k) => SigningKey::Rsa(k),
        AnyPrivateKey::Ecdsa(k) => SigningKey::Ecdsa(k),
        AnyPrivateKey::MlDsa(k) => SigningKey::MlDsa(k),
        AnyPrivateKey::X25519(_) => return Err("X25519 cannot sign".to_owned().into()),
    })
}

pub(crate) struct Party {
    pub(crate) chain: Vec<Vec<u8>>,
    pub(crate) key: SigningKey,
    pub(crate) roots: RootCertStore,
}

impl Party {
    pub(crate) fn load(root: &Path, leaf: &Path, key: &Path) -> Result<Self, Failure> {
        let mut roots = RootCertStore::new();
        roots
            .add_der(Fixture::Object.read(root)?)
            .map_err(|e| format!("root certificate: {e:?}"))?;
        Ok(Self {
            chain: vec![Fixture::Object.read(leaf)?],
            key: signer(load_key(key)?)?,
            roots,
        })
    }

    pub(crate) fn identity(&self) -> Result<tls::Identity, Failure> {
        tls::Identity::new(self.chain.clone(), self.key.clone())
            .map_err(|e| format!("identity: {e:?}").into())
    }

    pub(crate) fn with_signer(
        &self,
        signer: Arc<dyn HandshakeSigner>,
    ) -> Result<tls::Identity, Failure> {
        tls::Identity::with_signer(self.chain.clone(), signer)
            .map_err(|e| format!("identity: {e:?}").into())
    }
}

/// Everything until neither end has more to say, alerts included.
#[derive(Default)]
pub(crate) struct Exchange {
    pub(crate) client: Option<Error>,
    pub(crate) server: Option<Error>,
    pub(crate) client_bytes: u64,
    pub(crate) server_bytes: u64,
}

impl Exchange {
    pub(crate) fn run(
        c: &mut Connection,
        s: &mut Connection,
        wire: &mut Vec<u8>,
    ) -> Result<Self, Failure> {
        let mut all = Self::default();
        loop {
            let up = pass(c, s, wire, &mut all.server)?;
            let down = pass(s, c, wire, &mut all.client)?;
            all.client_bytes += up;
            all.server_bytes += down;
            if up == 0 && down == 0 {
                return Ok(all);
            }
        }
    }
}

/// Hands on what `from` has to say. An end that failed is told nothing more.
fn pass(
    from: &mut Connection,
    to: &mut Connection,
    wire: &mut Vec<u8>,
    failed: &mut Option<Error>,
) -> Result<u64, Failure> {
    wire.clear();
    let n = from.pop_into(wire);
    if n > 0 && failed.is_none() {
        match to.feed(wire) {
            Ok(taken) if taken != n => {
                return Err(format!("the peer took {taken} of {n} bytes").into());
            }
            Ok(_) => {}
            Err(error) => *failed = Some(error),
        }
    }
    Ok(n as u64)
}

impl Exchange {
    pub(crate) fn succeeded(&self, c: &Connection, s: &Connection) -> bool {
        self.client.is_none()
            && self.server.is_none()
            && c.is_handshake_complete()
            && s.is_handshake_complete()
    }

    pub(crate) fn complete(self, c: &Connection, s: &Connection) -> Outcome {
        if self.succeeded(c, s) {
            return Ok(());
        }
        match (self.client, self.server) {
            (None, None) => Err("the handshake stalled".to_owned().into()),
            (client, server) => {
                Err(format!("handshake: client {client:?}, server {server:?}").into())
            }
        }
    }
}

pub(crate) fn handshake(c: &mut Connection, s: &mut Connection, wire: &mut Vec<u8>) -> Outcome {
    Exchange::run(c, s, wire)?.complete(c, s)
}
