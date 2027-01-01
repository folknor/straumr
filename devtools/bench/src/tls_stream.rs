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

use crate::common::{Args, Failure, Report};
use crate::tls_fixture::{FixturePolicy, LOAD};
use std::path::Path;
use std::sync::Arc;
#[cfg(straumr_bench)]
use straumr_bench::figure::field;
use straumr_tls::{
    tls,
    tls::{
        CertificateVerifier, ClientAuth, ClientConfig, ClientTargetBuilder, NamedGroup,
        ProtocolVersion, RootTrust, ServerConfig, ServerConfigBuilder, SupportedCipherSuite,
    },
};

#[path = "generated/tls_stream.rs"]
pub(crate) mod commands;

/// The kernel for AES-GCM, which every payload here goes through.
fn put_kernel(report: &mut Report) {
    #[cfg(straumr_bench)]
    report.describe(
        field::KERNEL_GCM,
        straumr_crypto::kernels::Primitive::Gcm.selected(),
    );
    #[cfg(not(straumr_bench))]
    let _unused = report;
}

use crate::tls_fixture::Party;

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
            let extra =
                certificates(&straumr_bench::fixture::Fixture::Object.read(Path::new(&extra))?)?;
            server.chain.extend(extra.iter().cloned());
            if let Some(client) = &mut client {
                client.chain.extend(extra);
            }
        }
        Ok(Self { server, client })
    }
}

/// Splits a concatenation of certificates.
fn certificates(der: &[u8]) -> Result<Vec<Vec<u8>>, Failure> {
    straumr_bench::fixture::split_der(der, "extra certificates")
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
    let mut policy = LOAD.client_policy().versions(options.versions);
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
        .map_err(|e| format!("client config: {e:?}").into())
}

fn server_config(
    identity: &Identity,
    options: &Options<'_>,
    more: impl FnOnce(ServerConfigBuilder) -> ServerConfigBuilder,
) -> Result<ServerConfig, Failure> {
    let mut policy = LOAD.server_policy().versions(options.versions);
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
        return Err("a server has nobody to verify without client-auth"
            .to_owned()
            .into());
    }
    more(builder)
        .build()
        .map_err(|e| format!("server config: {e:?}").into())
}

/// An error of a stream or its transport, with the one of TLS behind it.
#[expect(clippy::needless_pass_by_value, reason = "it is what map_err calls")]
fn failed(e: std::io::Error) -> Failure {
    match tls::Error::of(&e) {
        Some(tls) => format!("{e}: {tls:?}"),
        None => e.to_string(),
    }
    .into()
}
