//! TLS through the stream drivers over a transport, and what an idle connection holds.
//!
//! * `tls-stream` (`data`): application data through two open `TlsStream`s.
//! * `tls-connect` (`connect`): handshakes through the constructors, with signing
//!   devices and certificate checks that take their time.
//! * `tls-idle` (`idle`): the memory of many established connections that do
//!   nothing, with `tls-idle-peer` for their other ends, which is no bench.
//!
//! All configurations accept P-256 issuers explicitly, since the fixtures
//! have one and the default will refuse them.

mod connect;
mod data;
#[cfg(unix)]
mod idle;
mod transport;

use crate::common::{Args, Failure, Markers, Outcome, Report, read_fixture};
use std::path::Path;
use std::sync::Arc;
#[cfg(straumr_bench)]
use straumr_bench::figure::field;
use straumr_crypto::keys::{AnyPrivateKey, PrivateKeyReadOptions};
use straumr_pki::{IssuerPolicy, RootCertStore};
use straumr_tls::{
    tls,
    tls::{
        CertificateVerifier, ClientAuth, ClientConfig, ClientPolicy, ClientTargetBuilder,
        Connection, HandshakeSigner, NamedGroup, ProtocolVersion, RootTrust, ServerConfig,
        ServerConfigBuilder, ServerPolicy, SigningKey, SupportedCipherSuite,
    },
};

#[path = "generated/tls_stream.rs"]
mod commands;

/// This family's subcommands.
pub fn run(name: &str, args: &mut Args, report: &mut Report, markers: &Markers) -> Option<Outcome> {
    commands::run(name, args, report, markers)
}

/// The kernel for AES-GCM, which every payload here goes through.
fn put_kernel(report: &mut Report) {
    #[cfg(straumr_bench)]
    for (name, kernel) in straumr_crypto::kernels() {
        if name == "gcm" {
            report.describe(field::KERNEL_GCM, kernel);
        }
    }
    #[cfg(not(straumr_bench))]
    let _unused = report;
}

/// A chain with its key, and who vouches for it.
struct Party {
    chain: Vec<Vec<u8>>,
    key: SigningKey,
    roots: RootCertStore,
}

impl Party {
    fn load(root: &Path, leaf: &Path, key: &Path) -> Result<Self, Failure> {
        let key_der = read_fixture(key)?;
        let parsed = PrivateKeyReadOptions::new()
            .read_der(&key_der)
            .map(|loaded| loaded.key)
            .map_err(|e| format!("{}: {e:?}", key.display()))?;
        let key = match parsed {
            AnyPrivateKey::Rsa(k) => SigningKey::Rsa(k),
            AnyPrivateKey::Ecdsa(k) => SigningKey::Ecdsa(k),
            other @ (AnyPrivateKey::X25519(_) | AnyPrivateKey::MlDsa(_)) => {
                return Err(format!("{}: {other:?} cannot sign", key.display()));
            }
        };
        let mut roots = RootCertStore::new();
        roots
            .add_der(read_fixture(root)?)
            .map_err(|e| format!("root certificate: {e:?}"))?;
        Ok(Self {
            chain: vec![read_fixture(leaf)?],
            key,
            roots,
        })
    }

    fn identity(&self) -> Result<tls::Identity, Failure> {
        tls::Identity::new(self.chain.clone(), self.key.clone())
            .map_err(|e| format!("identity: {e:?}"))
    }

    fn with_signer(&self, signer: Arc<dyn HandshakeSigner>) -> Result<tls::Identity, Failure> {
        tls::Identity::with_signer(self.chain.clone(), signer)
            .map_err(|e| format!("identity: {e:?}"))
    }
}

/// Who the ends are.
struct Identity {
    server: Party,
    client: Option<Party>,
}

impl Identity {
    /// `--root`, `--leaf` and `--key` are the server's. The client's are optional, as is
    /// `--extra`, a file of certificates that both send after their leaf.
    fn from_args(args: &mut Args) -> Result<Self, Failure> {
        let (root, leaf, key) = (args.path("root")?, args.path("leaf")?, args.path("key")?);
        let mut server = Party::load(&root, &leaf, &key)?;
        let mut client = match args.raw("client-root") {
            None => None,
            Some(root) => {
                let (leaf, key) = (args.path("client-leaf")?, args.path("client-key")?);
                Some(Party::load(Path::new(&root), &leaf, &key)?)
            }
        };
        if let Some(extra) = args.raw("extra") {
            let extra = certificates(&read_fixture(Path::new(&extra))?)?;
            server.chain.extend(extra.iter().cloned());
            if let Some(client) = &mut client {
                client.chain.extend(extra);
            }
        }
        Ok(Self { server, client })
    }
}

/// Splits a concatenation of certificates.
fn certificates(mut der: &[u8]) -> Result<Vec<Vec<u8>>, Failure> {
    let mut all = Vec::new();
    while !der.is_empty() {
        // Each is a SEQUENCE with a length in two bytes.
        let &[0x30, 0x82, high, low, ..] = der else {
            return Err("the extra certificates are not whole DER objects".to_owned());
        };
        let length = 4 + usize::from(u16::from_be_bytes([high, low]));
        let (one, rest) = der
            .split_at_checked(length)
            .ok_or("an extra certificate is cut short")?;
        all.push(one.to_vec());
        der = rest;
    }
    Ok(all)
}

/// What a workload settles for both ends. Empty lists leave the default.
#[derive(Default)]
struct Options<'a> {
    versions: &'a [ProtocolVersion],
    suites: &'a [SupportedCipherSuite],
    group: Option<NamedGroup>,
    client_auth: bool,
    /// Beside the roots by which the end that is configured judges its peer.
    verifier: Option<Arc<dyn CertificateVerifier>>,
}

/// `more` has the last word on the builder.
fn client_config(
    identity: &Identity,
    options: &Options<'_>,
    more: impl FnOnce(ClientTargetBuilder) -> ClientTargetBuilder,
) -> Result<straumr_tls::tls::ClientTarget, Failure> {
    let mut policy = ClientPolicy::public()
        .issuers(IssuerPolicy::accept_p256())
        .versions(options.versions);
    if !options.suites.is_empty() {
        policy = policy.cipher_suites(options.suites);
    }
    if let Some(group) = options.group {
        policy = policy.first_shares(&[group]);
    }
    let mut trust =
        RootTrust::new(identity.server.roots.clone()).map_err(|e| format!("roots: {e:?}"))?;
    if let Some(verifier) = &options.verifier {
        trust = trust.certificate_verifier(Arc::clone(verifier));
    }
    let mut builder = ClientConfig::builder(policy, trust).server_name("localhost");
    if options.client_auth
        && let Some(client) = &identity.client
    {
        builder = builder.identity(client.identity()?);
    }
    more(builder)
        .build()
        .map_err(|e| format!("client config: {e:?}"))
}

fn server_config(
    identity: &Identity,
    options: &Options<'_>,
    more: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> Result<ServerConfig, Failure> {
    let mut policy = ServerPolicy::public()
        .issuers(IssuerPolicy::accept_p256())
        .versions(options.versions);
    if !options.suites.is_empty() {
        policy = policy.cipher_suites(options.suites);
    }
    if let Some(group) = options.group {
        policy = policy.key_exchange_groups(&[group]);
    }
    let mut builder = ServerConfig::builder(policy, identity.server.identity()?);
    if options.client_auth
        && let Some(client) = &identity.client
    {
        let mut auth = ClientAuth::new(
            client.roots.clone(),
            straumr_tls::tls::ClientAuthMode::Required,
        )
        .map_err(|e| format!("roots: {e:?}"))?;
        if let Some(verifier) = &options.verifier {
            auth = auth.certificate_verifier(Arc::clone(verifier));
        }
        builder = builder.client_auth(auth);
    } else if options.verifier.is_some() {
        return Err("a server has nobody to verify without client-auth".to_owned());
    }
    more(builder)
        .build()
        .map_err(|e| format!("server config: {e:?}"))
}

/// An error of a stream or its transport, with the one of TLS behind it.
#[expect(clippy::needless_pass_by_value, reason = "it is what map_err calls")]
fn failed(e: std::io::Error) -> Failure {
    match tls::Error::of(&e) {
        Some(tls) => format!("{e}: {tls:?}"),
        None => e.to_string(),
    }
}

/// Runs the handshake of two sessions without a driver, and whatever follows it.
fn handshake(client: &mut Connection, server: &mut Connection) -> Outcome {
    let mut wire = Vec::new();
    let mut quiet = false;
    while !quiet {
        quiet = true;
        for turn in 0..2 {
            let (from, to) = if turn == 0 {
                (&mut *client, &mut *server)
            } else {
                (&mut *server, &mut *client)
            };
            wire.clear();
            if from.pop_into(&mut wire) > 0 {
                to.feed(&wire).map_err(|e| format!("feed: {e:?}"))?;
                quiet = false;
            }
        }
    }
    if client.is_handshake_complete() && server.is_handshake_complete() {
        Ok(())
    } else {
        Err("the handshake stalled".to_owned())
    }
}
