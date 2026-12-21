//! Unified [`Connection`] enum over the TLS 1.2 and TLS 1.3 engines.
//!
//! All eight per-(version, role) connection types live behind a single
//! state-machine-pump API: [`Connection::drive`], [`feed`](Connection::feed),
//! [`pop`](Connection::pop), [`send`](Connection::send), and
//! [`recv`](Connection::recv). The variants are `pub(crate)` so the public API
//! is the methods only.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::rng::{CryptoRng, RngCore};

use super::config::Versions;
use super::config::{Config, ConfigError, ServerAuth};
use super::conn::ResumptionSessionKind;
use super::error::{AlertDescription, Error};
use super::groups::NamedGroup;
use super::opts::{ClientOpts, CommonOpts, ServerOpts};
use super::version::ProtocolVersion;
use alloc::sync::Arc;

/// Type-erased RNG the public [`Connection`] hands to its engines: the
/// caller-supplied [`EntropySource`](super::config::EntropySource), wrapped so
/// it satisfies the `R: RngCore` bound the per-(version, role) engines are
/// generic over (the public enum itself cannot be generic).
///
/// The protocol engines receive the selected source through their constructors.
struct ConfigRng(alloc::sync::Arc<dyn super::config::EntropySource>);

impl RngCore for ConfigRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), crate::rng::RngError> {
        self.0.try_fill(dest).inspect_err(|_| {
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsEntropyUnavailable);
        })
    }
}

// The configured source is contractually a CSPRNG - the caller promises the
// `EntropySource` is cryptographically secure - so it is valid wherever the
// engines require `CryptoRng`.
impl CryptoRng for ConfigRng {}

/// The engine RNG for `cfg`. Errors with
/// [`ConfigError::MissingEntropySource`] when the caller did not install one:
/// the engine never falls back to a default.
fn config_rng(cfg: &Config) -> Result<ConfigRng, Error> {
    match &cfg.rng {
        Some(src) => Ok(ConfigRng(std::sync::Arc::<_>::clone(src))),
        None => {
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsEntropyUnavailable);
            Err(ConfigError::MissingEntropySource.into())
        }
    }
}

/// What [`Connection::drive`] needs next. The same loop services peer I/O
/// and signing-device readiness regardless of the configured key.
///
/// `#[non_exhaustive]`: future drive reasons can be added without breaking
/// exhaustive matches.
#[non_exhaustive]
pub enum Step {
    /// The engine needs bytes from the peer: read the socket and
    /// [`feed`](Connection::feed) them.
    WantRead,
    /// The engine has wire bytes to send: [`pop`](Connection::pop) and write
    /// them to the peer.
    WantWrite,
    /// The signing device needs servicing. If `Some`, wait on the
    /// [`Readiness`](super::signer::Readiness) (sync: [`wait`][super::signer::Readiness::wait];
    /// async: register its fd with your reactor), then call
    /// [`drive`](Connection::drive) again. `None` means the op has no waitable
    /// descriptor - just call `drive` again. In-process keys never yield this.
    WantSigner(Option<super::signer::Readiness>),
    /// The handshake is complete; application data may flow.
    Complete,
}

/// A request for an external `CertificateVerify` signature, returned by
/// [`Connection::signature_request`]. The caller signs `message` under the
/// algorithm identified by `scheme` (the signature operation applies the
/// scheme's own hashing/padding) and resumes via
/// [`Connection::provide_signature`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignatureRequest {
    /// IANA `SignatureScheme` code point (RFC 8446 §4.2.3) negotiated for this
    /// handshake - the algorithm the returned signature must use.
    pub scheme: u16,
    /// The exact bytes to sign: the TLS 1.3 `CertificateVerify` signature input
    /// (the 64-octet pad, context string, `0x00`, and transcript hash).
    pub message: Vec<u8>,
}

/// An opaque, resumable TLS session captured from a completed
/// client handshake.
///
/// Obtain one with [`Connection::take_session`] after the handshake finishes,
/// persist it, and prime a later connection to the same server by passing it
/// to [`super::ConfigBuilder::resumption_session`]. A (D)TLS 1.3 session
/// resumes via PSK (RFC 8446 §2.2, RFC 9147 §5); a (D)TLS 1.2 session via an
/// RFC 5077 ticket. The contents are protocol- and version-specific (a
/// session only resumes on the protocol that issued it) and deliberately not
/// inspectable.
#[derive(Clone)]
pub struct ResumptionSession(ResumptionSessionKind, Arc<Evidence>);

#[cfg_attr(test, derive(Clone))]
struct Evidence {
    issued: u64,
    verified: bool,
    chain: Vec<Vec<u8>>,
    staple: Option<Vec<u8>>,
}

struct Capture {
    issued: u64,
    verified: bool,
    offered: Option<Arc<Evidence>>,
}

#[cfg(test)]
pub(super) fn clock() -> Option<u64> {
    super::Clock::unix_seconds(&super::SystemClock)
}

impl ResumptionSession {
    fn valid(&self, config: &Config, name: Option<&str>, now: u64, verified: bool) -> bool {
        let evidence = &self.1;
        if evidence.verified != verified || !self.0.evidence_current(evidence.issued, now) {
            return false;
        }
        if !verified {
            return true;
        }
        let Some(name) = name else {
            return false;
        };
        let time = config
            .verification_time
            .clone()
            .unwrap_or_else(|| crate::x509::Time::from_unix(now));
        let policy = &config.signature_policy;
        let chain = &evidence.chain;
        let Some(leaf) = chain
            .first()
            .and_then(|der| crate::x509::Certificate::from_der(der.clone()).ok())
        else {
            return false;
        };
        let Ok(path) = super::pki::verify_chain_with_crls_verified(
            &config.roots,
            &config.crls,
            chain,
            Some(&time),
            policy,
        ) else {
            return false;
        };
        super::pki::verify_hostname(&leaf, name).is_ok()
            && evidence.staple.as_deref().is_none_or(|staple| {
                super::pki::check_stapled_ocsp_for_issuer(
                    &config.roots,
                    &config.crls,
                    &path.leaf_issuer,
                    &leaf,
                    staple,
                    policy,
                    Some(&time),
                )
                .is_ok()
            })
    }
}

/// A platform verifier, with the configuration's signature policy for
/// classifying a refusal.
struct Platform(
    Arc<dyn super::CertificateVerifier>,
    crate::signature_registry::SignaturePolicy,
);
impl super::CertificateVerifier for Platform {
    fn blocks(&self) -> bool {
        self.0.blocks()
    }
    fn verify(&self, peer: &super::PeerCertificates<'_>) -> Result<(), AlertDescription> {
        self.check(peer).map_err(|e| e.alert())
    }
    fn check(&self, peer: &super::PeerCertificates<'_>) -> Result<(), Error> {
        let bad = Error::CertificateRejected(AlertDescription::BadCertificate);
        let Some(leaf) = peer.chain.first() else {
            return Err(bad);
        };
        let Some(name) = peer.server_name else {
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsPlatformNameMissing);
            return Err(bad);
        };
        super::pki::platform_leaf(leaf, name).map_err(|e| match e {
            Error::CertificateNameMismatch => e,
            _ => bad,
        })?;
        self.0.verify(peer).map_err(|alert| {
            // The alert cannot say it, so look at the certificate.
            if alert == AlertDescription::UnknownCa
                && crate::x509::Certificate::from_der(leaf.clone())
                    .is_ok_and(|c| super::pki::is_self_signed(&c, &self.1))
            {
                Error::SelfSignedCertificate
            } else {
                Error::CertificateRejected(alert)
            }
        })
    }
}

/// The verifier a client engine runs: a platform verifier wrapped with the
/// configuration's signature policy, or the configured one.
/// `Config::validate` already refused a platform verifier beside any other
/// trust input.
fn client_verifier(
    cfg: &Config,
    configured: &Option<Arc<dyn super::CertificateVerifier>>,
) -> Option<Arc<dyn super::CertificateVerifier>> {
    match &cfg.server_auth {
        ServerAuth::Platform(verifier) => Some(Arc::new(Platform(
            std::sync::Arc::<_>::clone(verifier),
            cfg.signature_policy.clone(),
        ))),
        _ => configured.clone(),
    }
}

/// What one client connection takes from its configuration beyond the
/// shared engine configurations: the normalised server name, the session
/// it offers (if still usable) and how to capture the next one.
struct PreparedClient {
    name: Option<String>,
    resumption: Option<ResumptionSession>,
    capture: Option<Capture>,
}

fn prepare_client(cfg: &Config) -> Result<PreparedClient, Error> {
    let name = match cfg.server_name.as_deref() {
        Some(name) if !name.is_empty() => Some(super::pki::reference_name(name)?),
        other => other.map(String::from),
    };
    let x509 = cfg.server_cert_type_preference == [0]
        && cfg.expected_raw_public_keys.is_empty()
        && cfg.external_psks.is_empty();
    // A remote server may restore a client identity from a ticket. Never
    // export one from a credentialed configuration or import one into it.
    let anonymous_client = cfg.identity.is_none()
        && cfg.signer.is_none()
        && cfg.raw_public_key_spki.is_none()
        && cfg.client_cert_type_preference == [0];
    // A platform verifier runs as a certificate verifier too.
    let own_verifier =
        cfg.certificate_verifier.is_some() || matches!(cfg.server_auth, ServerAuth::Platform(_));
    let Some(issued) = cfg
        .clock
        .unix_seconds()
        .filter(|_| x509 && anonymous_client && !own_verifier)
    else {
        if cfg.resumption.is_some() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsResumptionDiscarded {
                eligible: false,
            });
        }
        return Ok(PreparedClient {
            name,
            resumption: None,
            capture: None,
        });
    };
    let verified = matches!(cfg.server_auth, ServerAuth::Builtin);
    let mut resumption = cfg.resumption.clone();
    if resumption
        .as_ref()
        .is_some_and(|s| !s.valid(cfg, name.as_deref(), issued, verified))
    {
        resumption = None;
        straumr_diagnostics::report!(straumr_diagnostics::Event::TlsResumptionDiscarded {
            eligible: true,
        });
    }
    let capture = Some(Capture {
        issued,
        verified,
        offered: resumption
            .as_ref()
            .map(|s| std::sync::Arc::<_>::clone(&s.1)),
    });
    Ok(PreparedClient {
        name,
        resumption,
        capture,
    })
}

/// A unified TLS connection (client or server, any supported
/// version).
///
/// Construct via [`Connection::client`] or [`Connection::server`], passing a
/// shared [`super::Config`]. The internal engine is picked from
/// `config.max_version`.
pub struct Connection {
    inner: Engine,
    /// Transparent pluggable signer (from [`Config::signer`]), brokered by
    /// [`Connection::drive`]. `None` when the identity signs in-process.
    signer: Option<alloc::sync::Arc<dyn super::signer::HandshakeSigner>>,
    signer_entropy: Option<Arc<dyn super::EntropySource>>,
    /// The in-flight external signing operation, while [`Connection::drive`] is
    /// waiting on the signer's device.
    active_sign: Option<Box<dyn super::signer::SignOp>>,
    /// Whether the connection still accepts work; see [`Lifecycle`].
    lifecycle: Lifecycle,
    /// Whether anything has been received yet.
    heard: bool,
    capture: Option<Capture>,
    /// A verifier may wait on disk or network inside `feed`.
    blocks: bool,
}

/// Whether a [`Connection`] still accepts work. Handshaking and established
/// are not stored here: the engine owns those facts, and completion stays
/// true across a later failure. A connection that is not `Open` only lets
/// the caller drain what is queued (its fatal alert, if one was queued):
/// [`Connection::feed`], [`send`](Connection::send),
/// [`drive`](Connection::drive) and the other entry points that would
/// advance the engine fail with [`Error::InappropriateState`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lifecycle {
    Open,
    /// An operation failed part way - a feed whose records did not all
    /// process, a signature that could not be produced or applied - so
    /// nothing sound is left to resume. `feed` enters this state before it
    /// processes anything and leaves it only on success, so an error on any
    /// path, however it returns, is never forgotten.
    Failed,
    /// The caller aborted with a fatal alert
    /// ([`Connection::abort_with_alert`]).
    Aborted,
}

#[allow(clippy::large_enum_variant)]
enum Engine {
    /// TLS 1.3 client.
    ClientTls13(Box<super::conn::ClientConnection>),
    /// TLS 1.2 client.
    ClientTls12(Box<super::conn::ClientConnection12>),
    /// TLS 1.3 server.
    ServerTls13(Box<super::conn::ServerConnection<ConfigRng>>),
    /// TLS 1.2 server.
    ServerTls12(Box<super::conn::ServerConnection12<ConfigRng>>),
    /// Deferred TLS server whose concrete version (1.2 or 1.3) is chosen from
    /// the first ClientHello - used when the configured range spans both.
    ServerTlsAuto(Box<ServerConnectionAuto>),
    /// Version-spanning TLS client: starts as a 1.3 client emitting a hybrid
    /// ClientHello and downgrades to a 1.2 client (adopting that ClientHello)
    /// if the server selects TLS 1.2.
    ClientTlsAuto(Box<ClientConnectionAuto>),
}

use super::limits::MAX_HS_PEEK;

/// The single concrete server engine a [`ServerConnectionAuto`] resolves to.
#[allow(clippy::large_enum_variant)]
enum ResolvedServer {
    Tls13(Box<super::conn::ServerConnection<ConfigRng>>),
    Tls12(Box<super::conn::ServerConnection12<ConfigRng>>),
}

/// Deferred TLS server front-end for a config whose version range spans TLS 1.2
/// and 1.3. `Connection::server` runs before any ClientHello exists, so the
/// concrete engine cannot be chosen from config alone. This buffers the opening
/// bytes, peeks the first ClientHello's `supported_versions` (RFC 8446 §4.1.1 /
/// Appendix D.1), then builds the ONE matching engine and replays the buffered
/// bytes into it. Exactly one engine is ever constructed.
/// What a version-spanning server builds its engine from once the
/// ClientHello names the version. A configuration one engine refuses fails
/// only a client that asks for that version.
struct PendingServer {
    tls13: Result<Arc<super::conn::ServerConfig>, Error>,
    tls12: Result<Arc<super::conn::ServerConfig12>, Error>,
    rng: ConfigRng,
}

struct ServerConnectionAuto {
    /// Raw wire bytes received before the version was resolved.
    buffered: Vec<u8>,
    /// Incremental ClientHello reassembly over `buffered`. Keeps a cursor so
    /// each wire byte is parsed once regardless of how the transport segments
    /// them (re-scanning from offset 0 on every `feed` is quadratic in the
    /// record count).
    peeker: super::peek::ClientHelloPeeker,
    /// The shared engine configurations the selected engine is built from,
    /// and its entropy; taken on resolution.
    pending: Option<PendingServer>,
    /// The selected engine, once the version is known.
    resolved: Option<ResolvedServer>,
    /// A fatal alert queued by [`Self::abort`] before any engine existed.
    aborted_out: Vec<u8>,
}

impl ServerConnectionAuto {
    /// Feed wire bytes. Before resolution, buffer and try to decide the
    /// version from the first ClientHello; after resolution, delegate.
    fn feed(&mut self, wire_in: &[u8]) -> Result<(), Error> {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => {
                c.read_tls(wire_in);
                c.process_new_packets()
            }
            Some(ResolvedServer::Tls12(c)) => {
                c.read_tls(wire_in);
                c.process_new_packets()
            }
            None => {
                // Resolve first, bound what is retained afterwards: one
                // `feed` carrying a complete ClientHello followed by a large
                // 0-RTT flight is legitimate and resolves on the spot (the
                // peeker copies no more than the ClientHello itself), so the
                // bound must only apply to bytes still held for a later
                // replay.
                self.buffered.extend_from_slice(wire_in);
                let r = self.try_resolve();
                if r.is_ok() && self.resolved.is_none() && self.buffered.len() > MAX_HS_PEEK {
                    return Err(Error::Decode);
                }
                r
            }
        }
    }

    /// Once enough of the first ClientHello is buffered, select the version,
    /// build the one matching engine, and replay the buffered bytes into it.
    fn try_resolve(&mut self) -> Result<(), Error> {
        let offers13 = match self.peeker.feed(&self.buffered)? {
            None => return Ok(()), // need more bytes; nothing to emit yet
            Some(ch) => super::peek::client_hello_offers_tls13(&ch)?,
        };
        let PendingServer { tls13, tls12, rng } =
            self.pending.take().ok_or(Error::InappropriateState)?;
        let buffered = core::mem::take(&mut self.buffered);
        if offers13 {
            let mut c = Box::new(super::conn::ServerConnection::new(tls13?, rng));
            c.read_tls(&buffered);
            let r = c.process_new_packets();
            self.resolved = Some(ResolvedServer::Tls13(c));
            r
        } else {
            // Client offered no TLS 1.3: build the 1.2 engine. A key that
            // cannot sign TLS 1.2 suites makes the build fail; surface that
            // as `handshake_failure`.
            let config = tls12.map_err(|_| Error::HandshakeFailure)?;
            let mut c = Box::new(super::conn::ServerConnection12::new(config, rng));
            c.read_tls(&buffered);
            let r = c.process_new_packets();
            self.resolved = Some(ResolvedServer::Tls12(c));
            r
        }
    }

    fn write_tls(&mut self) -> Vec<u8> {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.write_tls(),
            Some(ResolvedServer::Tls12(c)) => c.write_tls(),
            None => core::mem::take(&mut self.aborted_out),
        }
    }

    fn write_tls_into(&mut self, out: &mut Vec<u8>) -> usize {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.write_tls_into(out),
            Some(ResolvedServer::Tls12(c)) => c.write_tls_into(out),
            None => super::conn::drain_into(&mut self.aborted_out, out),
        }
    }

    /// Queues a fatal alert and closes. Before the ClientHello resolved the
    /// version there is no engine (and no key): the alert goes out as a
    /// plaintext record, and nothing further is ever processed.
    fn abort(&mut self, description: AlertDescription) {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.abort(description),
            Some(ResolvedServer::Tls12(c)) => c.abort(description),
            None => {
                self.pending = None;
                self.buffered = Vec::new();
                drop(super::codec::write_record(
                    &mut self.aborted_out,
                    super::ContentType::Alert,
                    ProtocolVersion::TLSv1_2,
                    &super::Alert::fatal(description).encode(),
                ));
            }
        }
    }

    fn send_application_data(&mut self, app: &[u8]) -> Result<(), Error> {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.send_application_data(app),
            Some(ResolvedServer::Tls12(c)) => c.send_application_data(app),
            None => Err(Error::InappropriateState),
        }
    }

    fn take_received_plaintext(&mut self) -> Vec<u8> {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.take_received_plaintext(),
            Some(ResolvedServer::Tls12(c)) => c.take_received_plaintext(),
            None => Vec::new(),
        }
    }

    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.take_received_into(out),
            Some(ResolvedServer::Tls12(c)) => c.take_received_into(out),
            None => 0,
        }
    }

    fn take_early_data(&mut self) -> Vec<u8> {
        // Only the resolved TLS 1.3 engine can have accepted 0-RTT.
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.take_early_data(),
            _ => Vec::new(),
        }
    }

    fn tls_exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let ctx12 = if context.is_empty() {
            None
        } else {
            Some(context)
        };
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.tls_exporter(label, context, out),
            Some(ResolvedServer::Tls12(c)) => c.tls_exporter(label, ctx12, out),
            None => Err(Error::InappropriateState),
        }
    }

    fn close(&mut self) -> Result<(), Error> {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.send_close_notify(),
            Some(ResolvedServer::Tls12(c)) => {
                c.send_close_notify();
                c.check_write_error()?;
            }
            // Closed before any ClientHello chose the version: there is no
            // engine to carry on, so none is ever built - the close_notify
            // goes out as a plaintext record and nothing further is
            // processed.
            None => {
                if self.pending.take().is_some() {
                    self.buffered = Vec::new();
                    drop(super::codec::write_record(
                        &mut self.aborted_out,
                        super::ContentType::Alert,
                        ProtocolVersion::TLSv1_2,
                        &super::Alert::warning(AlertDescription::CloseNotify).encode(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// `true` while still handshaking - which includes the pre-resolution
    /// buffering window.
    fn is_handshaking(&self) -> bool {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.is_handshaking(),
            Some(ResolvedServer::Tls12(c)) => c.is_handshaking(),
            None => true,
        }
    }

    /// `true` only once a resolved engine actually completed its handshake.
    fn is_handshake_complete(&self) -> bool {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.is_handshake_complete(),
            Some(ResolvedServer::Tls12(c)) => c.is_handshake_complete(),
            None => false,
        }
    }

    fn received_close_notify(&self) -> bool {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.received_close_notify(),
            Some(ResolvedServer::Tls12(c)) => c.received_close_notify(),
            None => false,
        }
    }

    fn negotiated_version(&self) -> Option<ProtocolVersion> {
        match &self.resolved {
            Some(ResolvedServer::Tls13(_)) => Some(ProtocolVersion::TLSv1_3),
            Some(ResolvedServer::Tls12(c)) => c.negotiated_protocol_version(),
            None => None,
        }
    }

    fn negotiated_cipher_suite(&self) -> Option<u16> {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.negotiated_cipher_suite(),
            Some(ResolvedServer::Tls12(c)) => c.negotiated_cipher_suite(),
            None => None,
        }
    }

    fn alpn_protocol(&self) -> Option<&[u8]> {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.alpn_protocol(),
            Some(ResolvedServer::Tls12(c)) => c.alpn_protocol(),
            None => None,
        }
    }

    fn peer_server_name(&self) -> Option<&str> {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.peer_server_name(),
            Some(ResolvedServer::Tls12(c)) => c.peer_server_name(),
            None => None,
        }
    }

    fn peer_certificates(&self) -> &[Vec<u8>] {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.peer_certificates(),
            Some(ResolvedServer::Tls12(c)) => c.peer_certificates(),
            None => &[],
        }
    }

    fn wants_write(&self) -> bool {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.wants_write(),
            Some(ResolvedServer::Tls12(c)) => c.wants_write(),
            None => !self.aborted_out.is_empty(),
        }
    }

    fn pending_output(&self) -> usize {
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.pending_output(),
            Some(ResolvedServer::Tls12(c)) => c.pending_output(),
            None => self.aborted_out.len(),
        }
    }

    fn pending_signature(&self) -> Option<(u16, Vec<u8>)> {
        // Only the TLS 1.3 server brokers an external CertificateVerify here.
        match &self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.pending_signature(),
            _ => None,
        }
    }

    fn provide_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        match &mut self.resolved {
            Some(ResolvedServer::Tls13(c)) => c.provide_signature(signature),
            _ => Err(Error::InappropriateState),
        }
    }
}

/// The active engine inside a [`ClientConnectionAuto`].
#[allow(clippy::large_enum_variant)]
enum ClientInner {
    Tls13(Box<super::conn::ClientConnection>),
    Tls12(Box<super::conn::ClientConnection12>),
}

/// Version-spanning TLS client front-end. Starts as a TLS 1.3 client that
/// emitted a hybrid ClientHello (offering 1.2 too). If the server's ServerHello
/// selects TLS 1.2, it builds a TLS 1.2 client that ADOPTS the already-sent
/// ClientHello and replays the buffered server flight into it. At most one
/// downgrade happens; once the version is `decided`, every call delegates
/// straight to the chosen engine.
struct ClientConnectionAuto {
    inner: ClientInner,
    /// The 1.2 engine's configuration (or why there is none), until a
    /// downgrade spends it.
    downgrade: Option<Result<Downgrade, Error>>,
    /// The exact ClientHello handshake-message bytes the 1.3 engine emitted -
    /// used to seed the 1.2 engine's transcript on downgrade.
    sent_ch: Vec<u8>,
    /// Server bytes received before the version is decided; replayed into the
    /// 1.2 engine on downgrade so it sees the full flight from offset 0.
    recv_buffer: Vec<u8>,
    /// `true` once the negotiated version is fixed (1.3 kept, or downgraded to
    /// 1.2). Until then only the 1.3 engine is live and bytes are buffered.
    decided: bool,
}

impl ClientConnectionAuto {
    fn feed(&mut self, wire_in: &[u8]) -> Result<(), Error> {
        if self.decided {
            return match &mut self.inner {
                ClientInner::Tls13(c) => {
                    c.read_tls(wire_in);
                    c.process_new_packets()
                }
                ClientInner::Tls12(c) => {
                    c.read_tls(wire_in);
                    c.process_new_packets()
                }
            };
        }
        // Undecided: only the 1.3 engine is live. It sees the bytes first;
        // whatever it has not settled is then retained so it can be replayed
        // into a 1.2 engine if the server downgrades us. Processing before
        // bounding the retained copy matters: a single `feed` carrying a
        // valid TLS 1.3 ServerHello plus a large first flight (a big
        // certificate chain) is legitimate and decides the version by
        // itself, so the peek bound must only ever apply to bytes we would
        // actually keep around.
        let ClientInner::Tls13(c) = &mut self.inner else {
            return Err(Error::InappropriateState);
        };
        c.read_tls(wire_in);
        c.process_new_packets()?;
        if c.downgrade_requested() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsServerSelected12);
            // Server selected TLS 1.2: build a 1.2 engine adopting our sent
            // ClientHello, then replay the full buffered server flight into it.
            let downgrade = self.downgrade.take().ok_or(Error::InappropriateState)??;
            let mut t12 = Box::new(downgrade.adopt(&self.sent_ch, c.signing_seed.take())?);
            let mut buffered = core::mem::take(&mut self.recv_buffer);
            buffered.extend_from_slice(wire_in);
            t12.read_tls(&buffered);
            let r = t12.process_new_packets();
            self.inner = ClientInner::Tls12(t12);
            self.decided = true;
            return r;
        }
        // The 1.3 engine fixed its suite (ServerHello processed) ⇒ committed
        // to 1.3; stop buffering. A HelloRetryRequest commits the server to
        // 1.3 just the same (RFC 8446 §4.1.4 - the engine refuses a 1.2
        // ServerHello after one), so nothing after it can ever be replayed.
        if c.negotiated_cipher_suite().is_some() || c.hello_retry_request_seen() {
            self.decided = true;
            self.recv_buffer = Vec::new();
            return Ok(());
        }
        // Still undecided (a partial ServerHello): retain the bytes for a
        // possible replay, bounded - a server that dribbles without ever
        // completing a ServerHello is cut off rather than buffered forever.
        if self.recv_buffer.len().saturating_add(wire_in.len()) > MAX_HS_PEEK {
            return Err(Error::Decode);
        }
        self.recv_buffer.extend_from_slice(wire_in);
        Ok(())
    }

    fn write_tls(&mut self) -> Vec<u8> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.write_tls(),
            ClientInner::Tls12(c) => c.write_tls(),
        }
    }

    fn write_tls_into(&mut self, out: &mut Vec<u8>) -> usize {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.write_tls_into(out),
            ClientInner::Tls12(c) => c.write_tls_into(out),
        }
    }

    fn send_application_data(&mut self, app: &[u8]) -> Result<(), Error> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.send_application_data(app),
            ClientInner::Tls12(c) => c.send_application_data(app),
        }
    }

    fn take_received_plaintext(&mut self) -> Vec<u8> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.take_received_plaintext(),
            ClientInner::Tls12(c) => c.take_received_plaintext(),
        }
    }

    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.take_received_into(out),
            ClientInner::Tls12(c) => c.take_received_into(out),
        }
    }

    fn tls_exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        let ctx12 = if context.is_empty() {
            None
        } else {
            Some(context)
        };
        match &self.inner {
            ClientInner::Tls13(c) => c.tls_exporter(label, context, out),
            ClientInner::Tls12(c) => c.tls_exporter(label, ctx12, out),
        }
    }

    fn write_early_data(&mut self, data: &[u8]) -> Result<(), Error> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.write_early_data(data),
            ClientInner::Tls12(_) => Err(Error::InappropriateState),
        }
    }

    fn take_session(&mut self) -> Option<ResumptionSessionKind> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.take_session().map(ResumptionSessionKind::Tls13),
            ClientInner::Tls12(c) => c.take_session().map(ResumptionSessionKind::Tls12),
        }
    }

    fn close(&mut self) -> Result<(), Error> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.send_close_notify(),
            ClientInner::Tls12(c) => {
                c.send_close_notify();
                c.check_write_error()?;
            }
        }
        Ok(())
    }

    fn abort(&mut self, description: AlertDescription) {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.abort(description),
            ClientInner::Tls12(c) => c.abort(description),
        }
        // Nothing the server sends afterwards may reach a fresh engine.
        self.decided = true;
        self.recv_buffer = Vec::new();
    }

    fn is_handshaking(&self) -> bool {
        match &self.inner {
            ClientInner::Tls13(c) => c.is_handshaking(),
            ClientInner::Tls12(c) => c.is_handshaking(),
        }
    }

    /// `true` only once the live engine actually completed its handshake.
    fn is_handshake_complete(&self) -> bool {
        match &self.inner {
            ClientInner::Tls13(c) => c.is_handshake_complete(),
            ClientInner::Tls12(c) => c.is_handshake_complete(),
        }
    }

    fn received_close_notify(&self) -> bool {
        match &self.inner {
            ClientInner::Tls13(c) => c.received_close_notify(),
            ClientInner::Tls12(c) => c.received_close_notify(),
        }
    }

    fn negotiated_version(&self) -> Option<ProtocolVersion> {
        // Unknown until the ServerHello fixes the version.
        if !self.decided {
            return None;
        }
        match &self.inner {
            ClientInner::Tls13(_) => Some(ProtocolVersion::TLSv1_3),
            ClientInner::Tls12(c) => c.negotiated_protocol_version(),
        }
    }

    fn negotiated_cipher_suite(&self) -> Option<u16> {
        match &self.inner {
            ClientInner::Tls13(c) => c.negotiated_cipher_suite(),
            ClientInner::Tls12(c) => c.negotiated_cipher_suite(),
        }
    }

    fn alpn_protocol(&self) -> Option<&[u8]> {
        match &self.inner {
            ClientInner::Tls13(c) => c.alpn_protocol(),
            ClientInner::Tls12(c) => c.alpn_protocol(),
        }
    }

    fn peer_certificates(&self) -> &[Vec<u8>] {
        match &self.inner {
            ClientInner::Tls13(c) => c.peer_certificates(),
            ClientInner::Tls12(c) => c.peer_certificates(),
        }
    }

    fn wants_write(&self) -> bool {
        match &self.inner {
            ClientInner::Tls13(c) => c.wants_write(),
            ClientInner::Tls12(c) => c.wants_write(),
        }
    }

    fn pending_output(&self) -> usize {
        match &self.inner {
            ClientInner::Tls13(c) => c.pending_output(),
            ClientInner::Tls12(c) => c.pending_output(),
        }
    }

    fn pending_signature(&self) -> Option<(u16, Vec<u8>)> {
        // Client-side external mTLS signing is a TLS 1.3 path here.
        match &self.inner {
            ClientInner::Tls13(c) => c.pending_signature(),
            ClientInner::Tls12(_) => None,
        }
    }

    fn provide_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        match &mut self.inner {
            ClientInner::Tls13(c) => c.provide_signature(signature),
            ClientInner::Tls12(_) => Err(Error::InappropriateState),
        }
    }
}

impl Connection {
    /// Build a client connection. Picks the engine from `config.max_version`.
    pub fn client(config: &Config) -> Result<Self, Error> {
        let plan = config.plan()?;
        let prepared = prepare_client(config)?;
        let blocks = client_verifier(config, &config.certificate_verifier)
            .as_ref()
            .is_some_and(|v| v.blocks());
        let inner = match plan.admitted {
            // When the range spans TLS 1.2 and 1.3 (e.g. the default
            // `min 1.2 / max 1.3`), the client speaks first and so must offer
            // both versions in one ClientHello and pick the engine from the
            // ServerHello. Start a 1.3 client emitting a hybrid ClientHello;
            // it downgrades to a 1.2 engine if the server selects 1.2.
            Versions::Both => {
                let t13 = build_tls13_client(config, &prepared)?;
                // A configuration the 1.2 engine refuses (a group list with
                // no 1.2 group) fails only if the server does pick 1.2.
                let downgrade = (|| {
                    Ok(Downgrade {
                        config: client12(config, prepared.resumption.as_ref())?,
                        server_name: resolve_server_name(
                            prepared.name.as_deref(),
                            verifies(config),
                        )?
                        .into(),
                        rng: config_rng(config)?,
                    })
                })();
                // The hybrid ClientHello was emitted at construction; capture
                // it to seed the 1.2 engine on downgrade.
                let sent_ch = t13.sent_client_hello().to_vec();
                Engine::ClientTlsAuto(Box::new(ClientConnectionAuto {
                    inner: ClientInner::Tls13(Box::new(t13)),
                    downgrade: Some(downgrade),
                    sent_ch,
                    recv_buffer: Vec::new(),
                    decided: false,
                }))
            }
            Versions::Tls13 => {
                Engine::ClientTls13(Box::new(build_tls13_client(config, &prepared)?))
            }
            Versions::Tls12 => {
                Engine::ClientTls12(Box::new(build_tls12_client(config, &prepared)?))
            }
        };
        Ok(Self::assemble(
            inner,
            config,
            prepared.capture,
            blocks,
            false,
        ))
    }

    /// The one place a `Connection` is built: every constructor picks its
    /// engine and hands it here, so the signer, entropy and state flags are
    /// set by a single rule.
    fn assemble(
        inner: Engine,
        config: &Config,
        capture: Option<Capture>,
        blocks: bool,
        heard: bool,
    ) -> Self {
        Connection {
            inner,
            signer: config.signer.clone(),
            signer_entropy: config.rng.clone(),
            active_sign: None,
            lifecycle: Lifecycle::Open,
            heard,
            capture,
            blocks,
        }
    }

    /// Whether [`feed`](Self::feed) can wait on disk or network during the
    /// handshake, because the configured platform verifier
    /// [blocks](super::CertificateVerifier::blocks). An async driver then
    /// feeds handshake bytes on another thread.
    pub fn verifier_blocks(&self) -> bool {
        self.blocks
    }

    /// Build a server connection. Picks the engine from `config.max_version`.
    /// Requires `config.identity.is_some()` - except for a server pinned to
    /// TLS 1.3 that serves [external PSKs](Config::external_psks) only (RFC
    /// 8446 §2.2: a PSK handshake sends no certificate).
    pub fn server(config: &Config) -> Result<Self, Error> {
        let plan = config.plan()?;
        if config.identity.is_none()
            && (config.external_psks.is_empty() || plan.admitted != Versions::Tls13)
        {
            return Err(ConfigError::MissingIdentity.into());
        }
        // The server serves the versions its suite list leaves usable (see
        // `VersionPlan::usable`). When that is both, the engine cannot be
        // chosen from config alone - a 1.2-only client offers no
        // `supported_versions`, so the version is decided from the first
        // ClientHello. Defer construction: hold both shared engine
        // configurations and let `ServerConnectionAuto` build the ONE
        // matching engine after peeking the ClientHello.
        let inner = match plan.usable {
            Versions::Both => Engine::ServerTlsAuto(Box::new(ServerConnectionAuto {
                buffered: Vec::new(),
                peeker: super::peek::ClientHelloPeeker::default(),
                pending: Some(PendingServer {
                    tls13: server13(config),
                    tls12: server12(config),
                    rng: config_rng(config)?,
                }),
                resolved: None,
                aborted_out: Vec::new(),
            })),
            Versions::Tls13 => Engine::ServerTls13(Box::new(build_tls13_server(config)?)),
            Versions::Tls12 => Engine::ServerTls12(Box::new(build_tls12_server(config)?)),
        };
        Ok(Self::assemble(inner, config, None, false, false))
    }

    /// Drive the handshake forward, transparently brokering the identity
    /// signature through the [`HandshakeSigner`](super::HandshakeSigner) installed via
    /// [`ConfigBuilder::private_key`](super::ConfigBuilder::private_key).
    ///
    /// Service peer I/O on `WantRead` or `WantWrite`. On `WantSigner`, wait
    /// for device readiness when available, then call `drive` again.
    ///
    /// ```no_run
    /// # use straumr_tls::tls::{Connection, Step};
    /// # fn run(conn: &mut Connection, sock: &mut std::net::TcpStream) -> std::io::Result<()> {
    /// use std::io::{Read, Write};
    /// let mut buf = [0u8; 16 * 1024];
    /// loop {
    ///     match conn.drive().map_err(std::io::Error::other)? {
    ///         Step::WantWrite => sock.write_all(&conn.pop().map_err(std::io::Error::other)?)?,
    ///         Step::WantRead => {
    ///             let n = sock.read(&mut buf)?;
    ///             conn.feed(&buf[..n]).map_err(std::io::Error::other)?;
    ///         }
    ///         // Sync: block on the device fd. Async: register
    ///         // `r.as_raw_fd()` with your reactor and `.await` instead.
    ///         Step::WantSigner(Some(r)) => r.wait()?,
    ///         Step::WantSigner(None) => {} // no fd: just loop and re-drive
    ///         Step::Complete => break,
    ///         _ => {} // `Step` is #[non_exhaustive]
    ///     }
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn drive(&mut self) -> Result<Step, Error> {
        // A failed or aborted connection only flushes what it queued.
        if self.lifecycle != Lifecycle::Open {
            return if self.wants_write() {
                Ok(Step::WantWrite)
            } else {
                Err(Error::InappropriateState)
            };
        }
        match self.drive_signer() {
            Ok(Some(step)) => return Ok(step),
            Ok(None) => {}
            // A signature that could not be started, produced or applied
            // leaves no flight to resume.
            Err(e) => {
                self.fail();
                return Err(e);
            }
        }
        // The engine marks the handshake complete when it builds its final
        // flight. Give the caller a chance to send that flight first.
        if self.wants_write() {
            Ok(Step::WantWrite)
        } else if self.is_handshake_complete() {
            Ok(Step::Complete)
        } else if self.handshake_failed() {
            Err(Error::InappropriateState)
        } else {
            Ok(Step::WantRead)
        }
    }

    /// Marks the connection failed and drops any signing operation in
    /// flight; only queued output can still be drained.
    fn fail(&mut self) {
        self.lifecycle = Lifecycle::Failed;
        self.active_sign = None;
    }

    /// Brokers the identity signature the engine is parked on, if any:
    /// `Some(step)` while the signer is still working.
    fn drive_signer(&mut self) -> Result<Option<Step>, Error> {
        // If the engine has parked awaiting the identity signature, broker it
        // through the installed HandshakeSigner rather than asking the caller.
        if self.active_sign.is_none()
            && let Some(req) = self.signature_request()
        {
            let op = {
                let signer = self.signer.as_ref().ok_or(Error::InappropriateState)?;
                let entropy = self
                    .signer_entropy
                    .as_deref()
                    .ok_or(Error::Config(ConfigError::MissingEntropySource))?;
                signer.start_sign(req.scheme, &req.message, entropy)?
            };
            self.active_sign = Some(op);
        }
        if self.active_sign.is_some() {
            let progress = {
                let op = self.active_sign.as_mut().expect("checked is_some");
                op.resume()?
            };
            match progress {
                super::signer::SignProgress::Pending => {
                    let readiness = self
                        .active_sign
                        .as_ref()
                        .expect("still in flight")
                        .readiness();
                    return Ok(Some(Step::WantSigner(readiness)));
                }
                super::signer::SignProgress::Done(sig) => {
                    self.active_sign = None;
                    self.provide_signature(sig)?;
                    // provide_signature drove the engine, so the
                    // CertificateVerify + Finished records are now pending.
                }
            }
        }
        Ok(None)
    }

    /// If the handshake is suspended awaiting an external `CertificateVerify`
    /// signature (an [`SigningKey::External`](super::config::SigningKey::External)
    /// identity), returns the [`SignatureRequest`] describing what to sign;
    /// otherwise `None`.
    ///
    /// Drive loop: after [`feed`](Self::feed) and draining [`pop`](Self::pop),
    /// check this **before** blocking on a peer read. When it is `Some`, sign
    /// `request.message` under `request.scheme` (on a TPM/HSM, synchronously or
    /// `.await`ed) and call [`provide_signature`](Self::provide_signature); the
    /// engine then emits the rest of its flight.
    pub fn signature_request(&self) -> Option<SignatureRequest> {
        if self.lifecycle != Lifecycle::Open {
            return None;
        }
        let pending = match &self.inner {
            Engine::ServerTls13(c) => c.pending_signature(),
            Engine::ClientTls13(c) => c.pending_signature(),
            Engine::ServerTlsAuto(c) => c.pending_signature(),
            Engine::ClientTlsAuto(c) => c.pending_signature(),
            _ => None,
        };
        pending.map(|(scheme, message)| SignatureRequest { scheme, message })
    }

    /// Resumes a handshake suspended by [`signature_request`](Self::signature_request),
    /// supplying the externally-produced `CertificateVerify` signature.
    ///
    /// # Errors
    /// Returns [`Error::InappropriateState`] if the handshake is not currently
    /// awaiting an external signature. Any other error consumed the
    /// suspended flight, and the connection is failed.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "The public signing API takes ownership of the signature supplied by the caller"
    )]
    pub fn provide_signature(&mut self, signature: Vec<u8>) -> Result<(), Error> {
        if self.signature_request().is_none() {
            return Err(Error::InappropriateState);
        }
        let r = match &mut self.inner {
            Engine::ServerTls13(c) => c.provide_signature(&signature),
            Engine::ClientTls13(c) => c.provide_signature(&signature),
            Engine::ServerTlsAuto(c) => c.provide_signature(&signature),
            Engine::ClientTlsAuto(c) => c.provide_signature(&signature),
            _ => Err(Error::InappropriateState),
        };
        if r.is_err() {
            self.fail();
        }
        // A brokered signing operation for this flight has nothing left to
        // deliver.
        self.active_sign = None;
        r
    }

    /// Wire bytes from the peer into the engine. Returns the number of
    /// bytes consumed. An error is terminal even if a prefix was processed.
    /// Do not retry the slice. Drain any pending alert with `pop`.
    pub fn feed(&mut self, wire_in: &[u8]) -> Result<usize, Error> {
        if self.lifecycle != Lifecycle::Open {
            return Err(Error::InappropriateState);
        }
        // Keep a large caller-owned slice out of the record and version
        // selection buffers. Preserve empty feeds used to drive pending work.
        // Latch failure before processing. On a protocol error the caller
        // must still be able to drain any queued alert.
        if !self.heard
            && let Some(first) = wire_in.first()
        {
            // Another protocol's text would be taken for a record header and
            // a length that never arrives.
            if !super::codec::could_start_tls(*first) {
                self.abort_with_alert(Error::NotTls.alert())?;
                return Err(Error::NotTls);
            }
            self.heard = true;
        }
        // Failed until every chunk processed: any early return below leaves
        // the connection drain-only.
        self.lifecycle = Lifecycle::Failed;
        let mut rest = wire_in;
        while rest.len() > 32768 {
            let (chunk, tail) = rest.split_at(32768);
            if let Err(e) = self.feed_chunk(chunk) {
                self.fail();
                return Err(e);
            }
            rest = tail;
        }
        if let Err(e) = self.feed_chunk(rest) {
            self.fail();
            return Err(e);
        }
        self.lifecycle = Lifecycle::Open;
        Ok(wire_in.len())
    }

    fn feed_chunk(&mut self, wire_in: &[u8]) -> Result<(), Error> {
        match &mut self.inner {
            Engine::ClientTls13(c) => {
                c.read_tls(wire_in);
                c.process_new_packets()?;
            }
            Engine::ClientTls12(c) => {
                c.read_tls(wire_in);
                c.process_new_packets()?;
            }
            Engine::ServerTls13(c) => {
                c.read_tls(wire_in);
                c.process_new_packets()?;
            }
            Engine::ServerTls12(c) => {
                c.read_tls(wire_in);
                c.process_new_packets()?;
            }
            Engine::ServerTlsAuto(c) => c.feed(wire_in)?,
            Engine::ClientTlsAuto(c) => c.feed(wire_in)?,
        }
        Ok(())
    }

    /// Wire bytes the engine wants to send to the peer. This is a
    /// contiguous stream slice.
    pub fn pop(&mut self) -> Result<Vec<u8>, Error> {
        let bytes: Vec<u8> = match &mut self.inner {
            Engine::ClientTls13(c) => c.write_tls(),
            Engine::ClientTls12(c) => c.write_tls(),
            Engine::ServerTls13(c) => c.write_tls(),
            Engine::ServerTls12(c) => c.write_tls(),
            Engine::ServerTlsAuto(c) => c.write_tls(),
            Engine::ClientTlsAuto(c) => c.write_tls(),
        };
        Ok(bytes)
    }

    /// App bytes into the engine (post-handshake).
    ///
    /// The sealed records wait in the engine until [`pop`](Self::pop) drains
    /// them. When `app` would take a non-empty queue past 4 MiB, nothing is
    /// queued and [`Error::OutputBufferFull`] is returned;
    /// the connection stays usable, so pop and send again.
    pub fn send(&mut self, app: &[u8]) -> Result<(), Error> {
        if self.lifecycle != Lifecycle::Open {
            return Err(Error::InappropriateState);
        }
        let pending = self.pending_output();
        if pending > 0 && pending.saturating_add(app.len()) > super::limits::MAX_PENDING_OUTPUT {
            return Err(Error::OutputBufferFull);
        }
        match &mut self.inner {
            Engine::ClientTls13(c) => c.send_application_data(app),
            Engine::ClientTls12(c) => c.send_application_data(app),
            Engine::ServerTls13(c) => c.send_application_data(app),
            Engine::ServerTls12(c) => c.send_application_data(app),
            Engine::ServerTlsAuto(c) => c.send_application_data(app),
            Engine::ClientTlsAuto(c) => c.send_application_data(app),
        }
    }

    /// Wire bytes queued for the peer and not yet drained by
    /// [`pop`](Self::pop).
    pub fn pending_output(&self) -> usize {
        match &self.inner {
            Engine::ClientTls13(c) => c.pending_output(),
            Engine::ClientTls12(c) => c.pending_output(),
            Engine::ServerTls13(c) => c.pending_output(),
            Engine::ServerTls12(c) => c.pending_output(),
            Engine::ServerTlsAuto(c) => c.pending_output(),
            Engine::ClientTlsAuto(c) => c.pending_output(),
        }
    }

    /// App bytes out (post-handshake).
    pub fn recv(&mut self) -> Result<Vec<u8>, Error> {
        Ok(match &mut self.inner {
            Engine::ClientTls13(c) => c.take_received_plaintext(),
            Engine::ClientTls12(c) => c.take_received_plaintext(),
            Engine::ServerTls13(c) => c.take_received_plaintext(),
            Engine::ServerTls12(c) => c.take_received_plaintext(),
            Engine::ServerTlsAuto(c) => c.take_received_plaintext(),
            Engine::ClientTlsAuto(c) => c.take_received_plaintext(),
        })
    }

    /// [`recv`](Self::recv) appending to `out` instead of returning a new
    /// buffer; returns the number of bytes appended. Into an empty `out` the
    /// engine's buffer and `out` trade places, so a caller that empties and
    /// reuses one buffer reads records without allocating or freeing.
    pub fn recv_into(&mut self, out: &mut Vec<u8>) -> Result<usize, Error> {
        Ok(match &mut self.inner {
            Engine::ClientTls13(c) => c.take_received_into(out),
            Engine::ClientTls12(c) => c.take_received_into(out),
            Engine::ServerTls13(c) => c.take_received_into(out),
            Engine::ServerTls12(c) => c.take_received_into(out),
            Engine::ServerTlsAuto(c) => c.take_received_into(out),
            Engine::ClientTlsAuto(c) => c.take_received_into(out),
        })
    }

    /// [`pop`](Self::pop) appending to `out` instead of returning a new
    /// buffer, and returning the number of bytes appended (0 when nothing is
    /// pending). Into an empty `out` the buffers trade places, as in
    /// [`recv_into`](Self::recv_into), so the engine keeps an allocation to
    /// seal the next records into.
    pub fn pop_into(&mut self, out: &mut Vec<u8>) -> Result<usize, Error> {
        Ok(match &mut self.inner {
            Engine::ClientTls13(c) => c.write_tls_into(out),
            Engine::ClientTls12(c) => c.write_tls_into(out),
            Engine::ServerTls13(c) => c.write_tls_into(out),
            Engine::ServerTls12(c) => c.write_tls_into(out),
            Engine::ServerTlsAuto(c) => c.write_tls_into(out),
            Engine::ClientTlsAuto(c) => c.write_tls_into(out),
        })
    }

    /// Accepted 0-RTT early-data plaintext out (server side).
    ///
    /// Early data is **replayable by an active attacker** (RFC 8446 §8), so
    /// it is quarantined away from [`recv`](Connection::recv) - `recv` only
    /// ever returns data protected by the completed handshake. Drain the
    /// replayable bytes explicitly here and only act on them when doing so
    /// is idempotent. Returns an empty vector on client engines, on engines
    /// without 0-RTT support, when the server did not accept early data, or
    /// once the buffer has been drained.
    pub fn take_early_data(&mut self) -> Result<Vec<u8>, Error> {
        Ok(match &mut self.inner {
            Engine::ServerTls13(c) => c.take_early_data(),
            Engine::ServerTlsAuto(c) => c.take_early_data(),
            // No other engine accepts 0-RTT early data today.
            _ => Vec::new(),
        })
    }

    /// Exports keying material bound to this connection (RFC 8446 §7.5 for
    /// TLS 1.3, RFC 5705 for TLS 1.2). `label` and `context` namespace
    /// the output; `out` is filled with `out.len()` bytes derived from the
    /// connection's master/exporter secret. Available once the handshake has
    /// completed; an error is returned if called too early.
    pub fn tls_exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        // RFC 5705 (TLS 1.2) distinguishes "no context" from an
        // empty context; RFC 8446 (TLS 1.3) always carries a context value.
        // Unify on `&[u8]` where empty means "no context", matching the 1.3
        // empty-context behaviour across versions.
        let ctx12 = if context.is_empty() {
            None
        } else {
            Some(context)
        };
        match &self.inner {
            Engine::ClientTls13(c) => c.tls_exporter(label, context, out),
            Engine::ClientTls12(c) => c.tls_exporter(label, ctx12, out),
            Engine::ServerTls13(c) => c.tls_exporter(label, context, out),
            Engine::ServerTls12(c) => c.tls_exporter(label, ctx12, out),
            Engine::ServerTlsAuto(c) => c.tls_exporter(label, context, out),
            Engine::ClientTlsAuto(c) => c.tls_exporter(label, context, out),
        }
    }

    /// Client 0-RTT: queue application `data` to be sent under the
    /// early-traffic key before `ServerHello` arrives. Valid only on a TLS 1.3
    /// client whose [`super::ConfigBuilder::resumption_session`] enabled 0-RTT
    /// (the stored session carried a non-zero `max_early_data_size`); any other
    /// engine returns [`Error::InappropriateState`]. See the 0-RTT replay
    /// caveat in the crate docs - early data is replayable.
    pub fn write_early_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.lifecycle != Lifecycle::Open {
            return Err(Error::InappropriateState);
        }
        match &mut self.inner {
            Engine::ClientTls13(c) => c.write_early_data(data),
            Engine::ClientTlsAuto(c) => c.write_early_data(data),
            _ => Err(Error::InappropriateState),
        }
    }

    /// Client only: move out a [`ResumptionSession`] derived from a
    /// `NewSessionTicket` the server sent, for resumption on a later
    /// connection (feed it back via
    /// [`super::ConfigBuilder::resumption_session`]). Returns `None` on a
    /// server engine, or when the server issued no resumable ticket.
    pub fn take_session(&mut self) -> Option<ResumptionSession> {
        let kind = match &mut self.inner {
            Engine::ClientTls13(c) => c.take_session().map(ResumptionSessionKind::Tls13),
            Engine::ClientTls12(c) => c.take_session().map(ResumptionSessionKind::Tls12),
            Engine::ClientTlsAuto(c) => c.take_session(),

            _ => None,
        }?;
        let capture = self.capture.as_ref()?;
        let evidence = if self.resumed() {
            capture.offered.clone()?
        } else {
            Arc::new(Evidence {
                issued: capture.issued,
                verified: capture.verified,
                chain: self.peer_certificates().to_vec(),
                staple: self.peer_ocsp_response().map(<[u8]>::to_vec),
            })
        };
        Some(ResumptionSession(kind, evidence))
    }

    /// Snapshot an established TLS server connection so another process can
    /// carry it on - live handover during a binary upgrade. Pass
    /// [`ExportedState::as_bytes`](super::ExportedState::as_bytes) (plus the
    /// socket itself) to the new process, which rebuilds the connection with
    /// [`import_established`](Self::import_established). See
    /// [`ExportedState`](super::ExportedState) for what is carried, and treat
    /// the blob as the connection's keys.
    ///
    /// Succeeds only on a TLS 1.2 or 1.3 **server** whose handshake has
    /// completed and which is *quiescent*:
    ///
    /// * every byte fed has been processed as whole records (no partial
    ///   record or handshake message buffered);
    /// * everything queued has been taken with [`pop`](Self::pop), and all
    ///   received plaintext with [`recv`](Self::recv);
    /// * no `KeyUpdate` reply, NewSessionTicket, or external
    ///   signature is pending;
    /// * `close_notify` has been neither sent nor received.
    ///
    /// Otherwise [`Error::InappropriateState`]; flush, drain and retry. A
    /// client or aborted connection is also ineligible.
    ///
    /// Exporting does not alter this connection. Once the importer has taken
    /// over, stop using it - and never let both sides write: two writers
    /// would reuse a sequence number, and with it an AEAD nonce.
    pub fn export_established(&self) -> Result<super::ExportedState, Error> {
        if self.lifecycle != Lifecycle::Open || self.active_sign.is_some() {
            return Err(Error::InappropriateState);
        }
        let st = match &self.inner {
            Engine::ServerTls13(c) => c.export_established()?,
            Engine::ServerTls12(c) => c.export_established()?,
            Engine::ServerTlsAuto(a) => match &a.resolved {
                Some(ResolvedServer::Tls13(c)) => c.export_established()?,
                Some(ResolvedServer::Tls12(c)) => c.export_established()?,
                None => return Err(Error::InappropriateState),
            },
            _ => return Err(Error::InappropriateState),
        };
        Ok(st.encode())
    }

    /// Rebuild an established server connection from the state another
    /// process produced with [`export_established`](Self::export_established).
    /// It resumes at the exporter's next record in each direction.
    ///
    /// `config` must be a server configuration equivalent to the exporter's.
    /// It supplies the entropy source and the key log. The versions and
    /// suites it allows are not checked against the imported session.
    ///
    /// Returns [`Error::UnsupportedExportFormat`] for an unknown format
    /// version and [`Error::Decode`] for a truncated or inconsistent blob.
    /// Nothing is imported on error. Close the connection.
    pub fn import_established(state: &[u8], config: &Config) -> Result<Self, Error> {
        config.plan()?;
        let st = super::handover::Established::decode(state)?;
        let inner = match st.version {
            ProtocolVersion::TLSv1_3 => {
                let sc = server13(config)?;
                Engine::ServerTls13(Box::new(super::conn::ServerConnection::import_established(
                    sc,
                    config_rng(config)?,
                    &st,
                )?))
            }
            ProtocolVersion::TLSv1_2 => {
                let sc = server12(config)?;
                Engine::ServerTls12(Box::new(
                    super::conn::ServerConnection12::import_established(
                        sc,
                        config_rng(config)?,
                        &st,
                    )?,
                ))
            }
            _ => return Err(Error::Decode),
        };
        Ok(Self::assemble(inner, config, None, false, true))
    }

    /// Close the connection, emitting a close_notify alert (RFC 8446 §6.1 /
    /// RFC 5246 §7.2.1). The alert is queued for [`pop`](Self::pop);
    /// nothing more can be sent afterwards, but the peer's records - its
    /// answering close_notify above all - are still read. On a failed or
    /// aborted connection there is nothing left to close gracefully: it
    /// queues nothing and succeeds.
    pub fn close(&mut self) -> Result<(), Error> {
        if self.lifecycle != Lifecycle::Open {
            return Ok(());
        }
        match &mut self.inner {
            Engine::ClientTls13(c) => c.send_close_notify(),
            Engine::ClientTls12(c) => {
                c.send_close_notify();
                c.check_write_error()?;
            }
            Engine::ServerTls13(c) => c.send_close_notify(),
            Engine::ServerTls12(c) => {
                c.send_close_notify();
                c.check_write_error()?;
            }
            Engine::ServerTlsAuto(c) => c.close()?,
            Engine::ClientTlsAuto(c) => c.close()?,
        }
        Ok(())
    }

    /// Aborts the connection with a fatal alert of `description` - e.g.
    /// [`AlertDescription::UnknownCa`], [`BadCertificate`] or
    /// [`CertificateExpired`] after the caller's own check of
    /// [`peer_certificates`](Self::peer_certificates) failed, the way an
    /// OpenSSL verify callback makes the peer see `tlsv1 alert unknown ca`
    /// instead of an unexpected EOF.
    ///
    /// Closure codes (0 and 90, including their `Unknown` encodings)
    /// cannot signal failure and are replaced with `internal_error`.
    ///
    /// Works in either role, during the handshake or after it. The alert is
    /// queued in the outgoing buffer - protected under the current write key
    /// once one is installed, in a plaintext record before that - so the
    /// caller must still [`pop`](Self::pop) and send it before closing the
    /// transport ([`drive`](Self::drive) reports
    /// [`Step::WantWrite`] until it is drained). Afterwards the connection
    /// is dead. [`feed`](Self::feed), [`send`](Self::send) and
    /// [`drive`](Self::drive) fail with
    /// [`Error::InappropriateState`]. A second call queues nothing.
    ///
    /// For a graceful shutdown use [`close`](Self::close) (`close_notify`)
    /// instead. To have the alert chosen during the handshake, before the
    /// handshake completes, install a
    /// [`CertificateVerifier`](super::CertificateVerifier).
    ///
    /// [`BadCertificate`]: AlertDescription::BadCertificate
    /// [`CertificateExpired`]: AlertDescription::CertificateExpired
    pub fn abort_with_alert(&mut self, description: AlertDescription) -> Result<(), Error> {
        // A failed connection already queued its fatal alert, if it could;
        // a second one would follow it.
        if self.lifecycle != Lifecycle::Open {
            return Ok(());
        }
        let description = description.for_abort();
        match &mut self.inner {
            Engine::ClientTls13(c) => c.abort(description),
            Engine::ClientTls12(c) => c.abort(description),
            Engine::ServerTls13(c) => c.abort(description),
            Engine::ServerTls12(c) => c.abort(description),
            Engine::ServerTlsAuto(c) => c.abort(description),
            Engine::ClientTlsAuto(c) => c.abort(description),
        }
        self.lifecycle = Lifecycle::Aborted;
        self.active_sign = None;
        Ok(())
    }

    /// True once the handshake has completed.
    pub fn is_handshake_complete(&self) -> bool {
        match &self.inner {
            // NOT `!is_handshaking()`: the engines also park in their closed
            // state when the handshake *fails* (a protocol error, or a peer
            // alert - including an injected pre-handshake `close_notify`).
            // Completion must be reported only for a handshake that really
            // finished, so an attacker cannot make an unauthenticated
            // connection look established.
            Engine::ClientTls13(c) => c.is_handshake_complete(),
            Engine::ClientTls12(c) => c.is_handshake_complete(),
            Engine::ServerTls13(c) => c.is_handshake_complete(),
            Engine::ServerTls12(c) => c.is_handshake_complete(),
            Engine::ServerTlsAuto(c) => c.is_handshake_complete(),
            Engine::ClientTlsAuto(c) => c.is_handshake_complete(),
        }
    }

    /// True when a TLS engine has closed without ever completing its
    /// handshake - i.e. the handshake failed (protocol error, or a peer alert
    /// such as an injected pre-handshake `close_notify`).
    fn handshake_failed(&self) -> bool {
        match &self.inner {
            Engine::ClientTls13(c) => !c.is_handshaking() && !c.is_handshake_complete(),
            Engine::ClientTls12(c) => !c.is_handshaking() && !c.is_handshake_complete(),
            Engine::ServerTls13(c) => !c.is_handshaking() && !c.is_handshake_complete(),
            Engine::ServerTls12(c) => !c.is_handshaking() && !c.is_handshake_complete(),
            Engine::ServerTlsAuto(c) => !c.is_handshaking() && !c.is_handshake_complete(),
            Engine::ClientTlsAuto(c) => !c.is_handshaking() && !c.is_handshake_complete(),
        }
    }

    /// True once the peer's close_notify alert has been processed.
    ///
    /// Distinguishes a graceful TLS shutdown from an abrupt transport
    /// close: after transport EOF, `false` here means the peer (or an
    /// active attacker injecting a TCP FIN/RST) cut the stream without
    /// the RFC 8446 §6.1 / RFC 5246 §7.2.1 closure alert. Callers using
    /// EOF-delimited application framing should treat that as a
    /// truncation attack and reject the data.
    pub fn received_close_notify(&self) -> bool {
        match &self.inner {
            Engine::ClientTls13(c) => c.received_close_notify(),
            Engine::ClientTls12(c) => c.received_close_notify(),
            Engine::ServerTls13(c) => c.received_close_notify(),
            Engine::ServerTls12(c) => c.received_close_notify(),
            Engine::ServerTlsAuto(c) => c.received_close_notify(),
            Engine::ClientTlsAuto(c) => c.received_close_notify(),
        }
    }

    /// The negotiated wire version, if the handshake has progressed enough
    /// to determine it.
    pub fn negotiated_version(&self) -> Option<ProtocolVersion> {
        match &self.inner {
            Engine::ClientTls13(_) | Engine::ServerTls13(_) => Some(ProtocolVersion::TLSv1_3),
            // The TLS 1.2 engine also drives the opt-in legacy versions, so it
            // reports its own negotiated version (TLS 1.0/1.1 when lowered).
            Engine::ClientTls12(c) => c.negotiated_protocol_version(),
            Engine::ServerTls12(c) => c.negotiated_protocol_version(),
            Engine::ServerTlsAuto(c) => c.negotiated_version(),
            Engine::ClientTlsAuto(c) => c.negotiated_version(),
        }
    }

    /// IANA cipher-suite identifier of the negotiated suite. `None`
    /// until the handshake has advanced far enough to fix the suite
    /// (ServerHello processed on the client, ClientHello processed on
    /// the server).
    pub fn negotiated_cipher_suite(&self) -> Option<u16> {
        match &self.inner {
            Engine::ClientTls13(c) => c.negotiated_cipher_suite(),
            Engine::ClientTls12(c) => c.negotiated_cipher_suite(),
            Engine::ServerTls13(c) => {
                // The TLS 1.3 server tracks its suite internally; the
                // existing public surface is `negotiated_suite()`-shaped
                // (Option<CipherSuite>). Defer to the same accessor.
                c.negotiated_cipher_suite()
            }
            Engine::ServerTls12(c) => c.negotiated_cipher_suite(),
            Engine::ServerTlsAuto(c) => c.negotiated_cipher_suite(),
            Engine::ClientTlsAuto(c) => c.negotiated_cipher_suite(),
        }
    }

    /// The IANA name of the negotiated cipher suite, or `None` until the
    /// suite is fixed. Returns the well-known strings for the suites
    /// this crate negotiates (TLS 1.3 trio + the TLS 1.2 ECDHE-AEAD
    /// set); unknown codes resolve to `"UNKNOWN"`.
    pub fn negotiated_cipher_suite_name(&self) -> Option<&'static str> {
        self.negotiated_cipher_suite().map(cipher_suite_name)
    }

    /// The negotiated ALPN protocol, if any.
    pub fn alpn_selected(&self) -> Option<&[u8]> {
        match &self.inner {
            Engine::ClientTls13(c) => c.alpn_protocol(),
            Engine::ClientTls12(c) => c.alpn_protocol(),
            Engine::ServerTls13(c) => c.alpn_protocol(),
            Engine::ServerTls12(c) => c.alpn_protocol(),
            Engine::ServerTlsAuto(c) => c.alpn_protocol(),
            Engine::ClientTlsAuto(c) => c.alpn_protocol(),
        }
    }

    /// Server-side: the SNI host_name the client offered in the ClientHello
    /// `server_name` extension (RFC 6066 §3). `None` for client engines,
    /// or when the peer omitted the extension. Available once the ClientHello has been processed.
    pub fn peer_server_name(&self) -> Option<&str> {
        match &self.inner {
            Engine::ServerTls13(c) => c.peer_server_name(),
            Engine::ServerTls12(c) => c.peer_server_name(),
            Engine::ServerTlsAuto(c) => c.peer_server_name(),
            _ => None,
        }
    }

    /// The peer's certificate chain (leaf first, DER).
    pub fn peer_certificates(&self) -> &[Vec<u8>] {
        if let Some(e) = self.resumed_evidence() {
            return &e.chain;
        }
        match &self.inner {
            Engine::ClientTls13(c) => c.peer_certificates(),
            Engine::ClientTls12(c) => c.peer_certificates(),
            Engine::ServerTls13(c) => c.peer_certificates(),
            Engine::ServerTls12(c) => c.peer_certificates(),
            Engine::ServerTlsAuto(c) => c.peer_certificates(),
            Engine::ClientTlsAuto(c) => c.peer_certificates(),
        }
    }

    /// The TLS 1.3 client engine, when this connection is (still) one.
    fn tls13_client(&self) -> Option<&super::conn::ClientConnection> {
        match &self.inner {
            Engine::ClientTls13(c) => Some(c),
            Engine::ClientTlsAuto(a) => match &a.inner {
                ClientInner::Tls13(c) => Some(c),
                ClientInner::Tls12(_) => None,
            },
            _ => None,
        }
    }

    fn tls13_client_mut(&mut self) -> Option<&mut super::conn::ClientConnection> {
        match &mut self.inner {
            Engine::ClientTls13(c) => Some(c),
            Engine::ClientTlsAuto(a) => match &mut a.inner {
                ClientInner::Tls13(c) => Some(c),
                ClientInner::Tls12(_) => None,
            },
            _ => None,
        }
    }

    /// The TLS 1.3 server engine, once resolved.
    fn tls13_server(&self) -> Option<&super::conn::ServerConnection<ConfigRng>> {
        match &self.inner {
            Engine::ServerTls13(c) => Some(c),
            Engine::ServerTlsAuto(a) => match &a.resolved {
                Some(ResolvedServer::Tls13(c)) => Some(c),
                _ => None,
            },
            _ => None,
        }
    }

    fn tls13_server_mut(&mut self) -> Option<&mut super::conn::ServerConnection<ConfigRng>> {
        match &mut self.inner {
            Engine::ServerTls13(c) => Some(c),
            Engine::ServerTlsAuto(a) => match &mut a.resolved {
                Some(ResolvedServer::Tls13(c)) => Some(c),
                _ => None,
            },
            _ => None,
        }
    }

    fn tls12_client(&self) -> Option<&super::conn::ClientConnection12> {
        match &self.inner {
            Engine::ClientTls12(c) => Some(c),
            Engine::ClientTlsAuto(a) => match &a.inner {
                ClientInner::Tls12(c) => Some(c),
                ClientInner::Tls13(_) => None,
            },
            _ => None,
        }
    }

    fn tls12_server(&self) -> Option<&super::conn::ServerConnection12<ConfigRng>> {
        match &self.inner {
            Engine::ServerTls12(c) => Some(c),
            Engine::ServerTlsAuto(a) => match &a.resolved {
                Some(ResolvedServer::Tls12(c)) => Some(c),
                _ => None,
            },
            _ => None,
        }
    }

    /// The key-exchange group the handshake used: the group of the
    /// ServerHello `key_share` on (D)TLS 1.3, the `ServerKeyExchange` curve
    /// on (D)TLS 1.2. `None` until the handshake has fixed it and on a
    /// resumed TLS 1.2 session (no key exchange).
    pub fn negotiated_group(&self) -> Option<NamedGroup> {
        let wire = if let Some(c) = self.tls13_client() {
            c.negotiated_group()
        } else if let Some(c) = self.tls13_server() {
            c.negotiated_group()
        } else if let Some(c) = self.tls12_client() {
            c.negotiated_group()
        } else if let Some(c) = self.tls12_server() {
            c.negotiated_group()
        } else {
            None
        };
        wire.and_then(NamedGroup::from_wire)
    }

    /// The IANA `SignatureScheme` code point (RFC 8446 §4.2.3; RFC 8422
    /// §5.1.3 for `ed25519` / `ed448` on 1.2) the peer's handshake signature
    /// was verified under: the server's `CertificateVerify` on a (D)TLS 1.3
    /// client, its `ServerKeyExchange` on a (D)TLS 1.2 client, the client's
    /// `CertificateVerify` on a server that requested and received client
    /// authentication. `None` before that signature was verified, on a
    /// resumed session (no signature), and on a server the client did not
    /// authenticate to.
    pub fn peer_signature_scheme(&self) -> Option<u16> {
        if let Some(c) = self.tls13_client() {
            c.peer_signature_scheme()
        } else if let Some(c) = self.tls13_server() {
            c.peer_signature_scheme()
        } else if let Some(c) = self.tls12_client() {
            c.peer_signature_scheme()
        } else if let Some(c) = self.tls12_server() {
            c.peer_signature_scheme()
        } else {
            None
        }
    }

    /// `true` when a TLS 1.3 HelloRetryRequest was part of this handshake
    /// (received, on a client; sent, on a server) - RFC 8446 §4.1.4.
    pub fn hello_retry_request_used(&self) -> bool {
        if let Some(c) = self.tls13_client() {
            c.hello_retry_request_seen()
        } else if let Some(c) = self.tls13_server() {
            c.hello_retry_request_sent()
        } else {
            false
        }
    }

    /// The key-exchange mode of the TLS 1.3 PSK this handshake used (RFC
    /// 8446 §4.2.9) - a resumption ticket or an external PSK - or `None`
    /// when it used no PSK (a full handshake, or TLS 1.2).
    pub fn psk_key_exchange_mode(&self) -> Option<super::psk::PskKeyExchangeMode> {
        if let Some(c) = self.tls13_client() {
            c.psk_key_exchange_mode()
        } else if let Some(c) = self.tls13_server() {
            c.psk_key_exchange_mode()
        } else {
            None
        }
    }

    /// The identity of the [external PSK](Config::external_psks) this TLS
    /// 1.3 handshake was authenticated by, or `None` when it selected none
    /// (a certificate handshake, or a resumption).
    pub fn external_psk_identity(&self) -> Option<&[u8]> {
        if let Some(c) = self.tls13_client() {
            c.external_psk_identity()
        } else if let Some(c) = self.tls13_server() {
            c.external_psk_identity()
        } else {
            None
        }
    }

    /// `true` when the handshake resumed an earlier session: a (D)TLS 1.3
    /// PSK (RFC 8446 §2.2) or a (D)TLS 1.2 session ticket (RFC 5077). A
    /// handshake under an external PSK resumes nothing (see
    /// [`external_psk_identity`](Self::external_psk_identity)).
    pub fn resumed(&self) -> bool {
        if let Some(c) = self.tls13_client() {
            c.psk_accepted()
        } else if let Some(c) = self.tls13_server() {
            c.psk_used()
        } else if let Some(c) = self.tls12_client() {
            c.did_resume()
        } else if let Some(c) = self.tls12_server() {
            c.did_resume()
        } else {
            false
        }
    }

    /// TLS 1.3 0-RTT: `true` when the server accepted the early data this
    /// client offered, or (on a server) when this server accepted the
    /// client's - RFC 8446 §4.2.10. Early data the server rejected was
    /// never delivered; the client must resend it after the handshake.
    pub fn early_data_accepted(&self) -> bool {
        if let Some(c) = self.tls13_client() {
            c.early_data_accepted()
        } else if let Some(c) = self.tls13_server() {
            c.early_data_accepted()
        } else {
            false
        }
    }

    /// TLS 1.3 0-RTT: `true` when early data was offered on this
    /// connection - by this client, or by the peer of this server - whether
    /// or not it was then accepted (see
    /// [`early_data_accepted`](Self::early_data_accepted)).
    pub fn early_data_offered(&self) -> bool {
        if let Some(c) = self.tls13_client() {
            c.early_data_offered()
        } else if let Some(c) = self.tls13_server() {
            c.early_data_offered()
        } else {
            false
        }
    }

    /// TLS 1.3 post-handshake rekey (RFC 8446 §4.6.3): sends
    /// `KeyUpdate(update_requested)`, rolls this side's write key forward
    /// at once, and asks the peer to do the same; the peer's answering
    /// `KeyUpdate` rolls the read key. Errors with
    /// [`Error::InappropriateState`] before the handshake completes, on a
    /// TLS 1.2 connection or after closure.
    pub fn request_key_update(&mut self) -> Result<(), Error> {
        if self.lifecycle != Lifecycle::Open {
            return Err(Error::InappropriateState);
        }
        if let Some(c) = self.tls13_client_mut() {
            c.request_key_update()
        } else if let Some(c) = self.tls13_server_mut() {
            c.request_key_update()
        } else {
            Err(Error::InappropriateState)
        }
    }

    /// Number of (D)TLS 1.3 `KeyUpdate` messages received from the peer so
    /// far.
    pub fn peer_key_updates(&self) -> u32 {
        if let Some(c) = self.tls13_client() {
            c.peer_key_updates()
        } else if let Some(c) = self.tls13_server() {
            c.peer_key_updates()
        } else {
            0
        }
    }

    /// Number of TLS 1.3 `KeyUpdate` messages this side has sent so far:
    /// explicit [`request_key_update`](Self::request_key_update) calls,
    /// replies to the peer's `update_requested`, and the engine's automatic
    /// pre-limit rekeys alike.
    pub fn sent_key_updates(&self) -> u32 {
        if let Some(c) = self.tls13_client() {
            c.sent_key_updates()
        } else if let Some(c) = self.tls13_server() {
            c.sent_key_updates()
        } else {
            0
        }
    }

    /// Whether the completed TLS 1.2 handshake negotiated RFC 7627.
    /// Returns None before completion and for TLS 1.3.
    pub fn extended_master_secret(&self) -> Option<bool> {
        if let Some(c) = self.tls12_client() {
            return c.is_handshake_complete().then(|| c.ems_negotiated());
        }
        let s = self.tls12_server()?;
        s.is_handshake_complete().then(|| s.ems_negotiated())
    }
    /// RFC 7250: `true` when the peer authenticated with a raw public key
    /// (a bare `SubjectPublicKeyInfo`) rather than an X.509 chain - the
    /// negotiated `server_certificate_type` on a client, the negotiated
    /// `client_certificate_type` on a server. `false` when the peer sent
    /// X.509, sent nothing (a resumed handshake, an anonymous client) or
    /// on TLS 1.2.
    pub fn peer_raw_public_key(&self) -> bool {
        const RAW_PUBLIC_KEY: u8 = super::codec::cert_type::RAW_PUBLIC_KEY;
        if let Some(c) = self.tls13_client() {
            c.negotiated_server_cert_type() == RAW_PUBLIC_KEY && !c.peer_certificates().is_empty()
        } else if let Some(c) = self.tls13_server() {
            c.negotiated_client_cert_type() == RAW_PUBLIC_KEY && !c.peer_certificates().is_empty()
        } else {
            false
        }
    }

    /// RFC 7250: `true` when this side's own identity went out as a raw
    /// public key (a client's mTLS identity, a server's identity) rather
    /// than an X.509 chain.
    pub fn own_raw_public_key(&self) -> bool {
        const RAW_PUBLIC_KEY: u8 = super::codec::cert_type::RAW_PUBLIC_KEY;
        if let Some(c) = self.tls13_client() {
            c.negotiated_client_cert_type() == RAW_PUBLIC_KEY
        } else if let Some(c) = self.tls13_server() {
            c.negotiated_server_cert_type() == RAW_PUBLIC_KEY
        } else {
            false
        }
    }

    /// Client: the DER `OCSPResponse` the server stapled (RFC 6066 §8 /
    /// RFC 6960), when it did. Unverified in platform and dangerous modes.
    pub fn peer_ocsp_response(&self) -> Option<&[u8]> {
        if let Some(e) = self.resumed_evidence() {
            return e.staple.as_deref();
        }
        self.tls13_client()
            .and_then(|c| c.peer_ocsp_response())
            .or_else(|| self.tls12_client().and_then(|c| c.peer_ocsp_response()))
    }

    /// RFC 8449: `true` when both sides sent `record_size_limit`, so the
    /// negotiated limits bind this connection. TLS 1.3 only.
    pub fn record_size_limit_negotiated(&self) -> bool {
        if let Some(c) = self.tls13_client() {
            c.record_size_limit_negotiated()
        } else if let Some(c) = self.tls13_server() {
            c.record_size_limit_negotiated()
        } else {
            false
        }
    }

    fn resumed_evidence(&self) -> Option<&Evidence> {
        if self.is_handshake_complete() && self.resumed() {
            self.capture.as_ref()?.offered.as_deref()
        } else {
            None
        }
    }
    fn wants_write(&self) -> bool {
        match &self.inner {
            Engine::ClientTls13(c) => c.wants_write(),
            Engine::ClientTls12(c) => c.wants_write(),
            Engine::ServerTls13(c) => c.wants_write(),
            Engine::ServerTls12(c) => c.wants_write(),
            Engine::ServerTlsAuto(c) => c.wants_write(),
            Engine::ClientTlsAuto(c) => c.wants_write(),
        }
    }
}

/// Maps an IANA cipher-suite wire code to its registered name. Covers
/// every suite this crate negotiates; unknown codes resolve to
/// `"UNKNOWN"` so the function is total.
fn cipher_suite_name(id: u16) -> &'static str {
    match id {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xC02B => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xC02C => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xC02F => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xC030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xCCA9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        // Legacy CBC suites: named for the peer's offer, never negotiated.
        0x000A => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        0x002F => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        0x003C => "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003D => "TLS_RSA_WITH_AES_256_CBC_SHA256",
        0xC012 => "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
        0xC013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xC014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xC027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        0xC028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA256",
        _ => "UNKNOWN",
    }
}

/// Whether a client checks the server's certificate at all.
fn verifies(cfg: &Config) -> bool {
    !matches!(cfg.server_auth, ServerAuth::Dangerous)
}

/// The client's intended server name, used for SNI and (when enabled) hostname
/// verification. A name is **required only when the certificate is checked** -
/// without it there is nothing to check the peer certificate against, so a
/// missing name is a misconfiguration. With verification off (e.g. connecting to
/// a device by IP), the name is optional; an empty string means "no SNI, no
/// hostname check", which the engines honour by omitting the SNI extension.
fn resolve_server_name(
    server_name: Option<&str>,
    verify_certificates: bool,
) -> Result<&str, Error> {
    match server_name {
        Some("") if verify_certificates => Err(Error::MissingServerName),
        Some(name) => Ok(name),
        None if !verify_certificates => Ok(""),
        None => Err(Error::MissingServerName),
    }
}
pub(crate) fn tls13_client_config(cfg: &Config) -> Result<super::conn::ClientConfig, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        clock,
        min_version: _,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ClientOpts {
        server_name,
        verify_certificates,
        key_shares,
        expected_raw_public_keys,
        resumption,
    } = parts.client;
    let _ = (
        max_version,
        require_extended_master_secret,
        rng,
        signer,
        server_name,
    );

    let mut cc = super::conn::ClientConfig::new(roots.clone());
    cc.clock = Arc::clone(clock);
    cc.verify_certificates = verify_certificates;
    cc.certificate_verifier = client_verifier(cfg, certificate_verifier);
    cc.psk_modes = psk_modes.to_vec();
    cc.external_psks = external_psks.to_vec();
    if let Some(groups) = key_shares {
        cc.key_share_groups = groups.iter().map(|g| g.to_wire()).collect();
    }
    if let Some(groups) = key_exchange_groups {
        // Fail closed on an empty restriction (see `Config::key_exchange_groups`).
        if groups.is_empty() {
            return Err(Error::HandshakeFailure);
        }
        cc.groups = groups.iter().map(|g| g.to_wire()).collect();
    }
    cc.cipher_suites = cipher_suites.map(<[u16]>::to_vec);
    // Offer TLS 1.2 alongside 1.3 when the configured range spans down
    // to 1.2 - so a 1.2-only server can negotiate and the engine can
    // downgrade, whatever session is stored. Pinned `min == 1.3` keeps
    // a pure 1.3 ClientHello. A stored 1.3 session rides as a PSK
    // offer next to the 1.2 suites; a stored 1.2 session presents its
    // ticket, and the downgraded engine picks the rest of it up
    // through `tls12_client_config`.
    cc.offer_tls12 = cfg.spans_tls12_and_tls13();
    // The stored session is each connection's own: `client13` adds it.
    let _ = resumption;
    if let Some(rsl) = record_size_limit {
        cc = cc.with_record_size_limit(rsl);
    }
    if !alpn_protocols.is_empty() {
        cc = cc.with_alpn(alpn_protocols.to_vec());
    }
    if !crls.is_empty() {
        cc = cc.with_crls(crls.clone());
    }
    if let Some(t) = verification_time {
        cc.verification_time = Some(t.clone());
    }
    cc = cc.with_signature_policy(signature_policy.clone());
    if let Some(id) = identity {
        cc = cc.with_client_cert(super::conn::ClientCertConfig::from_key(
            id.cert_chain.clone(),
            id.key.clone(),
        ));
    }
    cc = cc.with_server_cert_type_preference(server_cert_type_preference.to_vec());
    cc = cc.with_client_cert_type_preference(client_cert_type_preference.to_vec());
    for spki in expected_raw_public_keys {
        cc = cc.add_expected_raw_public_key(spki.clone());
    }
    if let Some(spki) = raw_public_key_spki {
        cc = cc.with_client_raw_public_key_spki(spki.to_vec());
    }
    cc.key_log = key_log.clone();
    Ok(cc)
}

/// The TLS 1.3 client engine configuration for one connection: the
/// configuration's translation, made once and shared, plus the session
/// this connection offers.
fn client13(
    cfg: &Config,
    resumption: Option<&ResumptionSession>,
) -> Result<super::conn::ClientConfig, Error> {
    let mut cc = cfg
        .engines
        .client13
        .get_or_init(|| tls13_client_config(cfg))
        .clone()?;
    match resumption {
        Some(ResumptionSession(ResumptionSessionKind::Tls13(s), _)) => {
            cc = cc.with_session(s.clone());
        }
        // A stored 1.2 session presents its ticket in the hybrid hello; the
        // downgraded engine picks the rest of it up through `client12`.
        Some(ResumptionSession(ResumptionSessionKind::Tls12(s), _)) if cc.offer_tls12 => {
            cc.tls12_session = Some(s.clone());
        }
        _ => {}
    }
    Ok(cc)
}

fn build_tls13_client(
    cfg: &Config,
    prepared: &PreparedClient,
) -> Result<super::conn::ClientConnection, Error> {
    let cc = client13(cfg, prepared.resumption.as_ref())?;
    let server_name = resolve_server_name(prepared.name.as_deref(), verifies(cfg))?;
    super::conn::ClientConnection::new(cc, server_name, &mut config_rng(cfg)?)
}

fn groups12(groups: Option<&[super::NamedGroup]>) -> Result<Vec<super::codec::NamedGroup>, Error> {
    let Some(groups) = groups else {
        return Ok(super::conn::GROUPS_12.to_vec());
    };
    let wire: Vec<_> = groups
        .iter()
        .map(|g| g.to_wire())
        .filter(|g| super::conn::GROUPS_12.contains(g))
        .collect();
    if wire.is_empty() {
        return Err(Error::HandshakeFailure);
    }
    Ok(wire)
}

/// Assembles the per-engine TLS 1.2 client config from the public `Config`.
/// Shared by [`build_tls12_client`] (fresh handshake) and
/// [`build_tls12_client_adopt`] (version-spanning downgrade).
fn tls12_client_config(cfg: &Config) -> Result<super::conn::ClientConfig12, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        clock,
        min_version,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ClientOpts {
        server_name,
        verify_certificates,
        key_shares,
        expected_raw_public_keys,
        resumption,
    } = parts.client;
    // Inert on the TLS 1.2 engine: RFC 8879 certificate compression and ECH
    // are TLS 1.3 features (see the `Config` field docs); `rng` is drawn
    // through `config_rng`, `signer` through `Connection::drive`, and the
    // caller resolves `server_name`.
    // TLS 1.2 has no key shares (its ECDHE group is picked by the server
    // from `supported_groups`). The PSK key-exchange modes and external
    // PSKs are TLS 1.3 mechanisms (RFC 8446 §4.2.9, §4.2.11): a 1.2
    // handshake is a certificate handshake.
    let _ = (
        rng,
        signer,
        server_name,
        key_shares,
        key_exchange_groups,
        psk_modes,
        external_psks,
    );

    let _ = (min_version, max_version);

    let mut cc = super::conn::ClientConfig12::new(roots.clone());
    cc.groups = groups12(key_exchange_groups)?;
    cc.clock = Arc::clone(clock);
    cc.verify_certificates = verify_certificates;
    cc.certificate_verifier = client_verifier(cfg, certificate_verifier);
    cc.cipher_suites = cipher_suites.map(<[u16]>::to_vec);
    if !alpn_protocols.is_empty() {
        cc = cc.with_alpn(alpn_protocols.to_vec());
    }
    if !crls.is_empty() {
        cc = cc.with_crls(crls.clone());
    }
    if let Some(t) = verification_time {
        cc = cc.with_verification_time(t.clone());
    }
    if let Some(rsl) = record_size_limit {
        cc = cc.with_record_size_limit(rsl);
    }
    cc = cc.with_signature_policy(signature_policy.clone());
    cc = cc.with_require_ems(require_extended_master_secret);
    if let Some(id) = identity {
        cc = cc.with_client_cert(super::conn::ClientCertConfig::from_key(
            id.cert_chain.clone(),
            id.key.clone(),
        ));
    }
    // RFC 7250 raw public keys, forwarded exactly as to the TLS 1.3 engine so
    // a version-spanning handshake authenticates the peer the same way
    // whichever version is negotiated.
    cc = cc.with_server_cert_type_preference(server_cert_type_preference.to_vec());
    cc = cc.with_client_cert_type_preference(client_cert_type_preference.to_vec());
    for spki in expected_raw_public_keys {
        cc = cc.add_expected_raw_public_key(spki.clone());
    }
    if let Some(spki) = raw_public_key_spki {
        cc = cc.with_client_raw_public_key_spki(spki.to_vec());
    }
    cc.key_log = key_log.clone();
    // The stored session is each connection's own: `client12` adds it.
    let _ = resumption;
    Ok(cc)
}

/// The TLS 1.2 client engine configuration for one connection: the shared
/// translation plus the RFC 5077 ticket session this connection offers (a
/// 1.3 session is ignored here - version mismatch).
fn client12(
    cfg: &Config,
    resumption: Option<&ResumptionSession>,
) -> Result<super::conn::ClientConfig12, Error> {
    let mut cc = cfg
        .engines
        .client12
        .get_or_init(|| tls12_client_config(cfg))
        .clone()?;
    if let Some(ResumptionSession(ResumptionSessionKind::Tls12(s), _)) = resumption {
        cc = cc.with_session(s.clone());
    }
    Ok(cc)
}

/// What a version-spanning client keeps to build its TLS 1.2 engine should
/// the server pick 1.2: built when the connection is, so the downgrade needs
/// no configuration.
struct Downgrade {
    config: super::conn::ClientConfig12,
    server_name: String,
    rng: ConfigRng,
}

impl Downgrade {
    /// A TLS 1.2 client that adopts an already-sent (hybrid) ClientHello. No
    /// new ClientHello is emitted; the engine resumes at `WaitServerHello`
    /// with the transcript seeded by `sent_ch`.
    fn adopt(
        self,
        sent_ch: &[u8],
        signing_seed: Option<super::crypto::sign::SigningSeed>,
    ) -> Result<super::conn::ClientConnection12, Error> {
        let Downgrade {
            config,
            server_name,
            mut rng,
        } = self;
        super::conn::ClientConnection12::adopt_sent_client_hello(
            config,
            &server_name,
            sent_ch,
            signing_seed,
            &mut rng,
        )
    }
}

fn build_tls12_client(
    cfg: &Config,
    prepared: &PreparedClient,
) -> Result<super::conn::ClientConnection12, Error> {
    let cc = client12(cfg, prepared.resumption.as_ref())?;
    let server_name = resolve_server_name(prepared.name.as_deref(), verifies(cfg))?;
    super::conn::ClientConnection12::new(cc, server_name, &mut config_rng(cfg)?)
}

pub(crate) fn tls13_server_config(cfg: &Config) -> Result<super::conn::ServerConfig, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        clock,
        min_version,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ServerOpts {
        client_auth,
        prefer_server_cipher_order,
        stapled_crl,
        stapled_ocsp_response,
        ticket_key,
        ticket_lifetime,
        max_early_data_size,
        replay_window,
        expected_client_raw_public_keys,
        preferred_key_exchange_group,
    } = parts.server;
    let _ = (
        min_version,
        max_version,
        require_extended_master_secret,
        roots,
        rng,
        signer,
    );

    let mut sc = match identity {
        Some(id) => super::conn::ServerConfig::from_key(id.cert_chain.clone(), id.key.clone()),
        // RFC 8446 §2.2: a PSK handshake sends no certificate, so a server
        // that only ever serves external PSKs needs none. Without PSKs to
        // serve it could not authenticate itself to anyone.
        None if !external_psks.is_empty() => super::conn::ServerConfig::psk_only(),
        None => return Err(ConfigError::MissingIdentity.into()),
    };
    sc = sc.with_ticket_lifetime(ticket_lifetime);
    sc.psk_modes = psk_modes.to_vec();
    sc.external_psks = external_psks.to_vec();
    sc.clock = Arc::clone(clock);
    sc.certificate_verifier = certificate_verifier.clone();
    if !alpn_protocols.is_empty() {
        sc = sc.with_alpn(alpn_protocols.to_vec());
    }
    if !crls.is_empty() {
        sc = sc.with_crls(crls.clone());
    }
    if let Some(ca) = client_auth {
        sc = sc.with_client_auth(ca.roots.clone(), ca.required);
    }
    if let Some(tk) = ticket_key {
        sc = sc.with_ticket_key(*tk.as_bytes());
    }
    if let Some(rsl) = record_size_limit {
        sc = sc.with_record_size_limit(rsl);
    }
    if max_early_data_size > 0 {
        sc = sc.with_max_early_data(max_early_data_size);
    }
    if let Some(rw) = replay_window {
        sc = sc.with_replay_window(rw.clone());
    }
    if let Some(crl) = stapled_crl {
        sc = sc.with_stapled_crl(crl.to_vec());
    }
    if let Some(ocsp) = stapled_ocsp_response {
        sc = sc.with_stapled_ocsp_response(ocsp.to_vec());
    }
    sc = sc.with_server_cert_type_preference(server_cert_type_preference.to_vec());
    sc = sc.with_client_cert_type_preference(client_cert_type_preference.to_vec());
    if let Some(spki) = raw_public_key_spki {
        sc = sc.with_raw_public_key_spki(spki.to_vec());
    }
    for spki in expected_client_raw_public_keys {
        sc = sc.add_expected_client_raw_public_key(spki.clone());
    }
    sc = sc.with_signature_policy(signature_policy.clone());
    if let Some(g) = preferred_key_exchange_group {
        sc = sc.with_preferred_key_exchange_group(g);
    }
    if let Some(groups) = key_exchange_groups {
        // Fail closed on a restriction naming nothing the engine implements
        // (see `Config::key_exchange_groups`); every public `NamedGroup` is
        // implemented, so only the empty list can trip this.
        if groups.is_empty() {
            return Err(Error::HandshakeFailure);
        }
        sc = sc.with_groups(groups.iter().map(|g| g.to_wire()).collect());
    }
    if let Some(list) = cipher_suites {
        // The server's accept-set and preference order (see
        // `Config::cipher_suites`); fail closed like the client when nothing
        // usable is left, rather than widening back to the full set.
        let supported: Vec<super::codec::CipherSuite> = super::crypto::supported_suites()
            .iter()
            .map(|s| s.suite)
            .collect();
        sc = sc.with_cipher_suites(super::conn::select_offered_suites(
            &Some(list.to_vec()),
            &supported,
        )?);
    }
    sc = sc.with_client_cipher_order(!prefer_server_cipher_order);
    if let Some(t) = verification_time {
        sc = sc.with_verification_time(t.clone());
    }
    sc.key_log = key_log.clone();
    Ok(sc)
}

/// Every cipher suite the TLS 1.2 server engine can negotiate: the AEAD
/// suites.
fn tls12_server_suites() -> Vec<super::codec::CipherSuite> {
    super::conn::SUITES_12.iter().map(|s| s.suite).collect()
}

/// Whether a [`Config::cipher_suites`] restriction leaves the server a
/// TLS 1.3 suite (`None` - no restriction - always does).
pub(super) fn restriction_allows_tls13(list: Option<&[u16]>) -> bool {
    list.is_none_or(|l| {
        super::crypto::supported_suites()
            .iter()
            .any(|s| l.contains(&s.suite.0))
    })
}

/// Whether a [`Config::cipher_suites`] restriction leaves the server a suite
/// the TLS 1.2 engine implements.
pub(super) fn restriction_allows_tls12(list: Option<&[u16]>) -> bool {
    list.is_none_or(|l| tls12_server_suites().iter().any(|s| l.contains(&s.0)))
}

/// The TLS 1.3 server engine configuration, translated once per `Config`
/// and shared by every connection built from it.
fn server13(cfg: &Config) -> Result<Arc<super::conn::ServerConfig>, Error> {
    cfg.engines
        .server13
        .get_or_init(|| tls13_server_config(cfg).map(Arc::new))
        .clone()
}

/// [`server13`] for the TLS 1.2 engine.
fn server12(cfg: &Config) -> Result<Arc<super::conn::ServerConfig12>, Error> {
    cfg.engines
        .server12
        .get_or_init(|| tls12_server_config(cfg).map(Arc::new))
        .clone()
}

fn build_tls13_server(cfg: &Config) -> Result<super::conn::ServerConnection<ConfigRng>, Error> {
    Ok(super::conn::ServerConnection::new(
        server13(cfg)?,
        config_rng(cfg)?,
    ))
}

fn build_tls12_server(cfg: &Config) -> Result<super::conn::ServerConnection12<ConfigRng>, Error> {
    Ok(super::conn::ServerConnection12::new(
        server12(cfg)?,
        config_rng(cfg)?,
    ))
}

/// The TLS 1.2 engine configuration for a server built from `cfg`.
fn tls12_server_config(cfg: &Config) -> Result<super::conn::ServerConfig12, Error> {
    let parts = cfg.parts();
    let CommonOpts {
        clock,
        min_version,
        max_version,
        identity,
        roots,
        crls,
        signature_policy,
        verification_time,
        alpn_protocols,
        record_size_limit,
        cipher_suites,
        key_exchange_groups,
        require_extended_master_secret,
        server_cert_type_preference,
        client_cert_type_preference,
        raw_public_key_spki,
        key_log,
        rng,
        signer,
        psk_modes,
        external_psks,
        certificate_verifier,
    } = parts.common;
    let ServerOpts {
        client_auth,
        prefer_server_cipher_order,
        stapled_crl,
        stapled_ocsp_response,
        ticket_key,
        ticket_lifetime,
        max_early_data_size,
        replay_window,
        expected_client_raw_public_keys,
        preferred_key_exchange_group,
    } = parts.server;
    // Inert on the TLS 1.2 engine (see the `Config` field docs): a server's
    // trust anchors for mTLS come from `client_auth`; there is no per-cert
    // extension slot for a stapled CRL, no 0-RTT, no RFC 8879 compression,
    // no ECH and no HelloRetryRequest group preference (the 1.2 engine
    // negotiates from its own fixed group list). `rng` is drawn through
    // `config_rng`, `signer` through `Connection::drive`.
    // The PSK key-exchange modes and external PSKs are TLS 1.3 mechanisms
    // (RFC 8446 §4.2.9, §4.2.11); RFC 5077 tickets have no such modes.
    let _ = (
        roots,
        stapled_crl,
        max_early_data_size,
        preferred_key_exchange_group,
        key_exchange_groups,
        rng,
        signer,
        psk_modes,
        external_psks,
    );
    let _ = replay_window;

    let _ = min_version;

    let id = identity.ok_or(Error::Config(ConfigError::MissingIdentity))?;
    let chain = id.cert_chain.clone();
    let mut sc = super::conn::ServerConfig12::from_key(chain, id.key.clone());
    // RFC 8446 §4.1.3 downgrade sentinel: only set it when this deployment is
    // actually TLS-1.3-capable (a version-spanning server). A pinned `max=1.2`
    // server must not, or 1.3-capable clients would abort - and neither must
    // a server whose `cipher_suites` leave it no TLS 1.3 suite.
    sc.groups = groups12(key_exchange_groups)?;
    sc = sc.with_ticket_lifetime(ticket_lifetime);
    sc = sc.with_supports_tls13(
        max_version == ProtocolVersion::TLSv1_3 && restriction_allows_tls13(cipher_suites),
    );
    sc.clock = Arc::clone(clock);
    sc.certificate_verifier = certificate_verifier.clone();
    if let Some(list) = cipher_suites {
        // The accept-set and preference order (see `Config::cipher_suites`);
        // fail closed when it names nothing this engine implements.
        sc = sc.with_cipher_suites(super::conn::select_offered_suites(
            &Some(list.to_vec()),
            &tls12_server_suites(),
        )?);
    }
    sc = sc.with_client_cipher_order(!prefer_server_cipher_order);
    if !alpn_protocols.is_empty() {
        sc = sc.with_alpn(alpn_protocols.to_vec());
    }
    if !crls.is_empty() {
        sc = sc.with_crls(crls.clone());
    }
    if let Some(rsl) = record_size_limit {
        sc = sc.with_record_size_limit(rsl);
    }
    if let Some(ca) = client_auth {
        sc = sc.with_client_auth(ca.roots.clone(), ca.required);
    }
    if let Some(tk) = ticket_key {
        sc = sc.with_ticket_key(*tk.as_bytes());
    }
    if let Some(ocsp) = stapled_ocsp_response {
        sc = sc.with_stapled_ocsp_response(ocsp.to_vec());
    }
    sc = sc.with_signature_policy(signature_policy.clone());
    sc = sc.with_require_ems(require_extended_master_secret);
    if let Some(t) = verification_time {
        sc = sc.with_verification_time(t.clone());
    }
    // RFC 7250 raw public keys, forwarded exactly as to the TLS 1.3 engine.
    sc = sc.with_server_cert_type_preference(server_cert_type_preference.to_vec());
    sc = sc.with_client_cert_type_preference(client_cert_type_preference.to_vec());
    if let Some(spki) = raw_public_key_spki {
        sc = sc.with_raw_public_key_spki(spki.to_vec());
    }
    for spki in expected_client_raw_public_keys {
        sc = sc.add_expected_client_raw_public_key(spki.clone());
    }
    sc.key_log = key_log.clone();
    Ok(sc)
}

// The `Connection` loopback harness seeds its configs from `rng::OsRng` and
// the external-signer cases model a device over unix fds, so the suite as a
// whole needs `std`. The engine itself does not.
#[cfg(test)]
mod tests {
    use super::super::config::EntropySource;
    use super::*;
    use crate::ec::{BoxedEcdsaPrivateKey, CurveId};
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use crate::tls::AlertDescription;
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    /// Minimal TLS 1.3 server [`Config`] (P-256 ECDSA self-signed leaf for
    /// `tls.example`). With `with_tickets`, a ticket key is installed so the
    /// server issues `NewSessionTicket` (enabling resumption).
    fn tls13_server_cfg(with_tickets: bool) -> Config {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls13-conn-test", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["tls.example"],
        )
        .unwrap();
        let mut b = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            );
        if with_tickets {
            b = b.ticket_key([0x5a; 32]);
        }
        b.build().unwrap()
    }

    struct TestPlatform(bool);
    impl crate::tls::CertificateVerifier for TestPlatform {
        fn verify(&self, peer: &crate::tls::PeerCertificates<'_>) -> Result<(), AlertDescription> {
            assert!(!peer.verified && peer.peer_is_server);
            assert_eq!(peer.server_name, Some("tls.example"));
            if self.0 {
                Ok(())
            } else {
                Err(AlertDescription::BadCertificate)
            }
        }
    }

    #[test]
    fn pki_platform_requires_a_name_and_runs_before_resumption() {
        for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
            let mut server = tls13_server_cfg(true);
            server.edit(|c| c.min_version = version);
            server.edit(|c| c.max_version = version);
            let cfg = |ok| {
                Config::builder()
                    .os_rng()
                    .versions(version, version)
                    .platform_verifier(Arc::new(TestPlatform(ok)))
            };
            assert!(matches!(
                Connection::client(&cfg(true).build().unwrap()),
                Err(Error::MissingServerName)
            ));
            for (name, ok) in [
                ("tls.example", true),
                ("other.example", true),
                ("tls.example", false),
            ] {
                let mut client =
                    Connection::client(&cfg(ok).server_name(name).build().unwrap()).unwrap();
                let mut peer = Connection::server(&server).unwrap();
                if ok && name == "tls.example" {
                    drive_pair(&mut client, &mut peer);
                    assert!(client.take_session().is_none());
                } else {
                    let expected = if ok {
                        Error::CertificateNameMismatch
                    } else {
                        Error::CertificateRejected(AlertDescription::BadCertificate)
                    };
                    assert_eq!(try_drive_pair(&mut client, &mut peer).err(), Some(expected));
                }
            }
            // A conflicting trust input is refused at `build`, and again at
            // construction for a configuration edited after `build`.
            assert_eq!(
                cfg(true)
                    .server_name("tls.example")
                    .server_cert_type_preference(vec![2, 0])
                    .build()
                    .err(),
                Some(ConfigError::PlatformVerifierConflict)
            );
            let mut conflict = cfg(true).server_name("tls.example").build().unwrap();
            conflict.edit(|c| c.server_cert_type_preference = vec![2, 0]);
            assert!(matches!(
                Connection::client(&conflict),
                Err(Error::Config(ConfigError::PlatformVerifierConflict))
            ));
        }
    }

    #[test]
    fn pki_ticket_revalidates_original_chain() {
        for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
            let mut server = tls13_server_cfg(true);
            server.edit(|c| c.min_version = version);
            server.edit(|c| c.max_version = version);
            let der = server.identity.as_ref().unwrap().cert_chain[0].clone();
            let mut roots = crate::tls::RootCertStore::new();
            roots.add_der(der.clone()).unwrap();
            let mut cfg = Config::builder()
                .os_rng()
                .versions(version, version)
                .server_name("tls.example")
                .roots(roots)
                .build()
                .unwrap();
            let mut client = Connection::client(&cfg).unwrap();
            drive_pair(&mut client, &mut Connection::server(&server).unwrap());
            let ticket = client.take_session().unwrap();
            let name = Some("tls.example");
            assert!(
                ticket.valid(&cfg, name, ticket.1.issued, true),
                "{version:?}"
            );
            assert!(!ticket.valid(&cfg, name, ticket.1.issued + 604800, true));
            assert!(!ticket.valid(&cfg, name, ticket.1.issued, false));
            assert!(!ticket.valid(&cfg, None, ticket.1.issued, true));
            cfg.edit(|c| c.resumption = Some(ticket));
            let mut resumed = Connection::client(&cfg).unwrap();
            drive_pair(&mut resumed, &mut Connection::server(&server).unwrap());
            assert!(resumed.resumed(), "{version:?}");
            if let Some(next) = resumed.take_session() {
                assert!(Arc::ptr_eq(&next.1, &cfg.resumption.as_ref().unwrap().1));
            } else {
                assert_eq!(version, ProtocolVersion::TLSv1_2);
            }
            let crate::tls::SigningKey::Ecdsa(key) = &server.identity.as_ref().unwrap().key else {
                unreachable!()
            };
            let signer = CertSigner::Ecdsa(key);
            let cert = Certificate::parse_der(&der).unwrap();
            let then = Time::utc(2025, 1, 1, 0, 0, 0);
            let mut crl =
                crate::x509::CrlBuilder::new(&cert.subject().unwrap(), then.clone(), None);
            crl.revoke(&[1], then.clone(), None);
            let crl = crl.sign(&signer).unwrap();
            let mut stapled = cfg.resumption.clone().unwrap();
            let staple = crate::x509::OcspResponseBuilder::good(
                &cert,
                &cert,
                then,
                Some(Time::utc(2027, 1, 1, 0, 0, 0)),
            )
            .unwrap()
            .sign(&signer)
            .unwrap();
            Arc::make_mut(&mut stapled.1).staple = Some(staple.to_der().to_vec());
            let mut checked = cfg.clone();
            checked.edit(|c| c.verification_time = Some(Time::utc(2026, 1, 1, 0, 0, 0)));
            assert!(stapled.valid(&checked, name, stapled.1.issued, true));
            checked.edit(|c| c.verification_time = Some(Time::utc(2028, 1, 1, 0, 0, 0)));
            assert!(!stapled.valid(&checked, name, stapled.1.issued, true));
            for change in 0..6 {
                let mut changed = cfg.clone();
                changed.edit(|changed| match change {
                    0 => changed.verification_time = Some(Time::utc(2035, 1, 1, 0, 0, 0)),
                    1 => changed.roots = crate::tls::RootCertStore::new(),
                    2 => changed
                        .roots
                        .distrust_cert_sha256(crate::hash::sha256(&der)),
                    3 => changed.server_name = Some("elsewhere.example".into()),
                    4 => changed.crls.add_der(crl.to_der().to_vec()).unwrap(),
                    _ => changed.certificate_verifier = Some(Arc::new(TestReject)),
                });
                let mut client = Connection::client(&changed).unwrap();
                let mut peer = Connection::server(&server).unwrap();
                assert!(try_drive_pair(&mut client, &mut peer).is_err(), "{change}");
                assert!(!client.resumed());
            }
        }
    }
    #[test]
    fn pki_client_credentials_preclude_tickets() {
        use crate::tls::{ClientAuth, LocalSigner, RootCertStore, SigningKey};
        for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
            let mut server = tls13_server_cfg(true);
            server.edit(|c| c.min_version = version);
            server.edit(|c| c.max_version = version);
            let mut roots = RootCertStore::new();
            roots
                .add_der(server.identity.as_ref().unwrap().cert_chain[0].clone())
                .unwrap();
            let base = || {
                Config::builder()
                    .os_rng()
                    .versions(version, version)
                    .server_name("tls.example")
                    .roots(roots.clone())
            };
            let connect = |client: &Config, server: &Config| {
                let mut client = Connection::client(client).unwrap();
                let mut server = Connection::server(server).unwrap();
                drive_pair(&mut client, &mut server);
                assert!(!client.resumed() && !server.resumed());
                client.take_session()
            };
            let ticket = connect(&base().build().unwrap(), &server).unwrap();
            let mut trust = RootCertStore::new();
            for seed in [b"first", b"other"] {
                let (key, leaf) = ecdsa_identity(seed, "client.example");
                trust.add_der(leaf.clone()).unwrap();
                let client = base()
                    .identity(vec![leaf.clone()], SigningKey::Ecdsa(key.clone()))
                    .resumption_session(ticket.clone())
                    .build()
                    .unwrap();
                assert!(connect(&client, &server).is_none());
                if version == ProtocolVersion::TLSv1_3 {
                    let external = base()
                        .private_key(
                            vec![leaf],
                            Arc::new(LocalSigner::new(SigningKey::Ecdsa(key))),
                        )
                        .resumption_session(ticket.clone())
                        .build()
                        .unwrap();
                    assert!(connect(&external, &server).is_none());
                }
                for required in [false, true] {
                    let mut mtls = server.clone();
                    mtls.edit(|c| c.client_auth = Some(ClientAuth::new(trust.clone(), required)));
                    assert!(connect(&client, &mtls).is_none());
                    if !required {
                        let anonymous = base().resumption_session(ticket.clone()).build().unwrap();
                        assert!(connect(&anonymous, &mtls).is_none());
                    } else {
                        let mut anonymous = Connection::client(
                            &base().resumption_session(ticket.clone()).build().unwrap(),
                        )
                        .unwrap();
                        let mut peer = Connection::server(&mtls).unwrap();
                        assert!(try_drive_pair(&mut anonymous, &mut peer).is_err());
                        assert!(!anonymous.resumed() && !peer.resumed());
                    }
                }
            }
        }
    }

    struct TestReject;
    impl crate::tls::CertificateVerifier for TestReject {
        fn verify(&self, _: &crate::tls::PeerCertificates<'_>) -> Result<(), AlertDescription> {
            Err(AlertDescription::BadCertificate)
        }
    }

    /// Matching TLS 1.3 client `Config` (verification off, SNI `tls.example`),
    /// optionally primed with a resumption session.
    fn tls13_client_cfg(session: Option<ResumptionSession>) -> Config {
        let mut b = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false);
        if let Some(s) = session {
            b = b.resumption_session(s);
        }
        b.build().unwrap()
    }

    /// `Config::cipher_suites` used to be inert on the server, which then
    /// took the first suite of ITS built-in order the client offered - so a
    /// client that cannot narrow its offer (Apple's Network.framework sends
    /// both AES-GCM suites for either) could never be steered to
    /// AES-256-GCM. It is now the server's accept-set in server preference
    /// order (RFC 8446 §4.1.3: the suite is the server's choice among the
    /// client's), and fails closed like the client's.
    #[test]
    fn tls13_server_honours_cipher_suites_preference() {
        const AES_128: u16 = 0x1301;
        const AES_256: u16 = 0x1302;
        const CHACHA20: u16 = 0x1303;
        for (server_list, client_list, expect) in [
            // Server preference wins among what the client offered.
            (&[AES_256, AES_128][..], &[AES_128, AES_256][..], AES_256),
            (&[CHACHA20][..], &[AES_128, AES_256, CHACHA20][..], CHACHA20),
            // A suite the engine lacks is skipped, not a fallback to all.
            (&[0x1304, AES_256][..], &[AES_128, AES_256][..], AES_256),
        ] {
            let server_cfg = tls13_server_builder()
                .cipher_suites(server_list)
                .build()
                .unwrap();
            let client_cfg = tls13_client_builder()
                .cipher_suites(client_list)
                .build()
                .unwrap();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            drive_pair(&mut client, &mut server);
            assert_eq!(
                server.negotiated_cipher_suite(),
                Some(expect),
                "{server_list:?}"
            );
            assert_eq!(client.negotiated_cipher_suite(), Some(expect));
        }

        // No overlap between the server's accept-set and the client's offer:
        // the handshake is refused, not widened.
        let server_cfg = tls13_server_builder()
            .cipher_suites(&[AES_256])
            .build()
            .unwrap();
        let client_cfg = tls13_client_builder()
            .cipher_suites(&[AES_128])
            .build()
            .unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        drop(client.drive());
        let ch = client.pop().unwrap();
        assert!(matches!(server.feed(&ch), Err(Error::HandshakeFailure)));

        // A list naming nothing the engine implements fails at `build`.
        assert_eq!(
            tls13_server_builder()
                .cipher_suites(&[0x1304, 0x0000])
                .build()
                .err(),
            Some(ConfigError::NoUsableCipherSuites)
        );
    }

    /// The builder behind [`tls13_server_cfg`] (no ticket key), for tests
    /// that add options of their own.
    fn tls13_server_builder() -> super::super::ConfigBuilder {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls13-conn-test", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["tls.example"],
        )
        .unwrap();
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
    }

    /// The builder behind [`tls13_client_cfg`] (no session).
    fn tls13_client_builder() -> super::super::ConfigBuilder {
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
    }

    /// Drive two public [`Connection`]s to a completed handshake and then pump
    /// a few extra rounds so post-handshake flights (e.g. NewSessionTicket)
    /// are delivered. Panics if the handshake stalls.
    fn drive_pair(client: &mut Connection, server: &mut Connection) {
        let mut completed = false;
        for _ in 0..64 {
            drop(client.drive());
            let c = client.pop().unwrap();
            if !c.is_empty() {
                server.feed(&c).unwrap();
            }
            drop(server.drive());
            let s = server.pop().unwrap();
            if !s.is_empty() {
                client.feed(&s).unwrap();
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                if completed {
                    return; // one extra round after completion flushed tickets
                }
                completed = true;
            }
        }
        if !completed {
            panic!("TLS 1.3 handshake did not complete");
        }
    }

    /// A caller that sends without ever popping is refused once the sealed
    /// output reaches the cap, without queueing anything or poisoning the
    /// connection; after a pop it sends again, and the peer reads every
    /// accepted byte.
    #[test]
    fn send_without_pop_is_bounded() {
        let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        drive_pair(&mut client, &mut server);
        let chunk = alloc::vec![0x61u8; 64 * 1024];
        let mut accepted = 0usize;
        loop {
            match client.send(&chunk) {
                Ok(()) => accepted += chunk.len(),
                Err(Error::OutputBufferFull) => break,
                Err(e) => panic!("{e:?}"),
            }
            assert!(accepted <= 2 * super::super::limits::MAX_PENDING_OUTPUT);
        }
        let queued = client.pending_output();
        assert!(queued <= super::super::limits::MAX_PENDING_OUTPUT + 4096);
        assert_eq!(client.send(&chunk), Err(Error::OutputBufferFull));
        assert_eq!(client.pending_output(), queued);
        let wire = client.pop().unwrap();
        assert_eq!(client.pending_output(), 0);
        client.send(&chunk).unwrap();
        accepted += chunk.len();
        let mut wire = wire;
        wire.extend_from_slice(&client.pop().unwrap());
        let mut read = 0;
        for piece in wire.chunks(64 * 1024) {
            server.feed(piece).unwrap();
            read += server.recv().unwrap().len();
        }
        assert_eq!(read, accepted);
    }

    /// Server `Config` whose version range spans TLS 1.2 and 1.3 (the
    /// `Config::default` shape): `Connection::server` builds the deferred
    /// `ServerTlsAuto` engine. P-256 ECDSA self-signed leaf for `tls.example`.
    fn auto_server_cfg() -> Config {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-test", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["tls.example"],
        )
        .unwrap();
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
            .build()
            .unwrap()
    }

    /// TLS 1.2-only client `Config` (verification off, SNI `tls.example`).
    fn tls12_client_cfg() -> Config {
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2)
            .server_name("tls.example")
            .verify_certificates(false)
            .build()
            .unwrap()
    }

    #[test]
    fn client_rejects_unencodable_alpn() {
        for (min, max) in [
            (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2),
            (ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3),
            (ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3),
        ] {
            for protocols in [
                alloc::vec![alloc::vec![b'a'; 256]],
                alloc::vec![alloc::vec![b'a'; 255]; 256],
            ] {
                let config = tls13_client_builder()
                    .versions(min, max)
                    .alpn(protocols)
                    .build()
                    .unwrap();
                assert!(matches!(
                    Connection::client(&config),
                    Err(Error::HandshakeFailure)
                ));
            }
        }
    }

    #[test]
    fn tls12_group_policy_covers_exchange_and_signing_curve() {
        use crate::tls::NamedGroup::{Secp256r1, Secp384r1, X25519};
        let mut c = tls12_client_cfg();
        let mut s = tls12_server_cfg();
        for (offer, accept) in [
            (alloc::vec![X25519], X25519),
            (alloc::vec![X25519, Secp256r1], Secp384r1),
        ] {
            c.edit(|c| c.key_exchange_groups = Some(offer));
            s.edit(|c| c.key_exchange_groups = Some(alloc::vec![accept]));
            let mut client = Connection::client(&c).unwrap();
            let mut server = Connection::server(&s).unwrap();
            assert_eq!(
                drive_until_error(&mut client, &mut server),
                Error::HandshakeFailure
            );
        }
        s.edit(|c| c.key_exchange_groups = Some(alloc::vec![X25519]));
        let mut client = Connection::client(&c).unwrap();
        let mut server = Connection::server(&s).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_group(), Some(X25519));
    }

    #[test]
    fn tls12_initial_record_uses_compatibility_version_only_for_client_hello() {
        for minor in [0, 1, 3, 255] {
            let mut client = Connection::client(&tls12_client_cfg()).unwrap();
            let mut server = Connection::server(&tls12_server_cfg()).unwrap();
            let mut ch = client.pop().unwrap();
            ch[2] = minor;
            server.feed(&ch).unwrap();
            drive_pair(&mut client, &mut server);
            client.send(b"x").unwrap();
            let mut record = client.pop().unwrap();
            record[2] = 1;
            assert_eq!(server.feed(&record), Err(Error::UnsupportedVersion));
        }
    }

    #[test]
    fn large_feed_is_terminal_on_error_and_preserves_authenticated_prefix() {
        for (c, s) in [
            (tls12_client_cfg(), tls12_server_cfg()),
            (tls13_client_cfg(None), tls13_server_cfg(false)),
        ] {
            let mut client = Connection::client(&c).unwrap();
            let mut server = Connection::server(&s).unwrap();
            drive_pair(&mut client, &mut server);
            let payload = alloc::vec![0x41;65537];
            client.send(&payload).unwrap();
            let mut wire = client.pop().unwrap();
            wire.extend_from_slice(&[23, 3, 3, 0xff, 0xff]);
            assert_eq!(server.feed(&wire), Err(Error::RecordOverflow));
            assert_eq!(server.feed(&wire), Err(Error::InappropriateState));
            assert_eq!(server.recv().unwrap(), payload);
            assert!(server.recv().unwrap().is_empty());
            assert!(!server.pop().unwrap().is_empty());
        }
    }

    /// `ConfigBuilder::key_shares` narrows the first ClientHello's
    /// `key_share` list without narrowing `supported_groups`, so a server
    /// preferring another offered group gets it through a HelloRetryRequest.
    #[test]
    fn key_shares_limits_the_first_hello_and_hrr_recovers() {
        use crate::tls::NamedGroup;
        use crate::tls::codec::extension as ext;
        use crate::tls::codec::{ClientHello, ExtensionType};
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .key_shares(&[NamedGroup::X25519])
            .build()
            .unwrap();
        let mut server_cfg = tls13_server_cfg(false);
        server_cfg.edit(|c| c.preferred_key_exchange_group = Some(NamedGroup::Secp256r1));
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();

        drop(client.drive());
        let ch1 = client.pop().unwrap();
        // One plaintext handshake record: 5-byte record header, then the
        // 4-byte handshake header, then the ClientHello structure.
        let hello = ClientHello::decode(&ch1[9..]).expect("ClientHello");
        let shares = ext::parse_client_key_shares(
            ext::find(&hello.extensions, ExtensionType::KEY_SHARE).expect("key_share"),
        )
        .expect("key shares");
        let groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
        assert_eq!(groups, [NamedGroup::X25519.to_wire()]);
        let supported = ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS)
            .expect("supported_groups");
        assert!(
            supported
                .windows(2)
                .any(|w| w == NamedGroup::Secp256r1.to_wire().0.to_be_bytes())
        );

        server.feed(&ch1).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }

    /// The negotiated-parameter accessors on a plain TLS 1.3 handshake, and
    /// the client's `psk_key_exchange_modes` advertisement earning a ticket.
    #[test]
    fn negotiated_parameters_of_a_fresh_handshake() {
        use crate::tls::NamedGroup;
        let client_cfg = tls13_client_cfg(None);
        let server_cfg = tls13_server_cfg(true);
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        for c in [&client, &server] {
            assert_eq!(c.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
            // The client shares X25519MLKEM768 and the server prefers it.
            assert_eq!(c.negotiated_group(), Some(NamedGroup::X25519MlKem768));
            assert!(!c.hello_retry_request_used());
            assert!(!c.resumed());
            assert!(!c.early_data_offered());
            assert!(!c.early_data_accepted());
            assert!(!c.peer_raw_public_key());
            assert!(!c.own_raw_public_key());
            assert!(!c.record_size_limit_negotiated());
            assert_eq!((c.sent_key_updates(), c.peer_key_updates()), (0, 0));
        }
        assert!(client.peer_ocsp_response().is_none());
        // A session was issued (the ticket rides on drive_pair's extra round).
        assert!(client.take_session().is_some());
    }

    /// `ConfigBuilder::key_exchange_groups` on the client narrows both the
    /// `supported_groups` offer and the shares to the listed groups, in
    /// order; an empty list fails closed.
    #[test]
    fn key_exchange_groups_restricts_the_client_offer() {
        use crate::tls::NamedGroup;
        use crate::tls::codec::extension as ext;
        use crate::tls::codec::{ClientHello, ExtensionType};
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .key_exchange_groups(&[NamedGroup::Secp384r1, NamedGroup::X25519])
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        drop(client.drive());
        let ch1 = client.pop().unwrap();
        let hello = ClientHello::decode(&ch1[9..]).expect("ClientHello");
        let shares = ext::parse_client_key_shares(
            ext::find(&hello.extensions, ExtensionType::KEY_SHARE).expect("key_share"),
        )
        .expect("key shares");
        let share_groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
        assert_eq!(
            share_groups,
            [
                NamedGroup::Secp384r1.to_wire(),
                NamedGroup::X25519.to_wire()
            ]
        );
        let supported = ext::parse_supported_groups(
            ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS)
                .expect("supported_groups"),
        )
        .expect("supported groups");
        assert_eq!(
            supported,
            [
                NamedGroup::Secp384r1.to_wire(),
                NamedGroup::X25519.to_wire()
            ]
        );
        // The server selects in its own order (X25519 over the client's
        // first share), and both agree.
        let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
        server.feed(&ch1).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_group(), Some(NamedGroup::X25519));
        assert_eq!(server.negotiated_group(), Some(NamedGroup::X25519));

        let empty = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .key_exchange_groups(&[])
            .build();
        assert_eq!(empty.err(), Some(ConfigError::NoGroups));
    }

    /// `ConfigBuilder::key_exchange_groups` on the server selects in the
    /// server's order among the client's shares, and asks for a listed group
    /// the client only advertised through a HelloRetryRequest.
    #[test]
    fn server_key_exchange_groups_selects_and_retries() {
        use crate::tls::NamedGroup;
        // The default client shares X25519MLKEM768, X25519 and P-256; a
        // server preferring P-256 takes it although the client listed it
        // last among its shares.
        let mut server_cfg = tls13_server_cfg(false);
        server_cfg.edit(|c| {
            c.key_exchange_groups = Some(alloc::vec![NamedGroup::Secp256r1, NamedGroup::X25519]);
        });
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_group(), Some(NamedGroup::Secp256r1));
        assert_eq!(server.negotiated_group(), Some(NamedGroup::Secp256r1));
        assert!(!server.hello_retry_request_used());

        // A client sharing only X25519 against a P-256-only server: HRR.
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .key_shares(&[NamedGroup::X25519])
            .build()
            .unwrap();
        let mut server_cfg = tls13_server_cfg(false);
        server_cfg.edit(|c| c.key_exchange_groups = Some(alloc::vec![NamedGroup::Secp256r1]));
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.hello_retry_request_used());
        assert!(server.hello_retry_request_used());
        assert_eq!(client.negotiated_group(), Some(NamedGroup::Secp256r1));
        assert_eq!(server.negotiated_group(), Some(NamedGroup::Secp256r1));

        // A client that neither shares nor advertises the server's group
        // cannot be served.
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .key_exchange_groups(&[NamedGroup::X25519])
            .build()
            .unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drop(client.drive());
        let ch = client.pop().unwrap();
        assert!(server.feed(&ch).is_err() || server.drive().is_err());
    }

    /// The default ClientHello advertises every implemented group but
    /// carries shares only for the usual three (`DEFAULT_SHARE_GROUPS`): a
    /// share for each RFC 10024 NIST-curve hybrid, for secp384r1 and for
    /// secp521r1 would add some 3 kB and a 1.7 ms P-384 scalar
    /// multiplication to every handshake. A server that wants one of the
    /// share-less groups gets it through a HelloRetryRequest.
    #[test]
    fn default_offer_advertises_all_groups_but_shares_three() {
        use crate::tls::NamedGroup;
        use crate::tls::codec::extension as ext;
        use crate::tls::codec::{ClientHello, ExtensionType};
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        drop(client.drive());
        let ch1 = client.pop().unwrap();
        let hello = ClientHello::decode(&ch1[9..]).expect("ClientHello");
        let supported = ext::parse_supported_groups(
            ext::find(&hello.extensions, ExtensionType::SUPPORTED_GROUPS).unwrap(),
        )
        .unwrap();
        let all: Vec<_> = NamedGroup::ALL.iter().map(|g| g.to_wire()).collect();
        assert_eq!(supported, all);
        let shares = ext::parse_client_key_shares(
            ext::find(&hello.extensions, ExtensionType::KEY_SHARE).unwrap(),
        )
        .unwrap();
        let share_groups: Vec<_> = shares.iter().map(|(g, _)| *g).collect();
        assert_eq!(share_groups, all[..3]);

        // Each share-less group is reachable through one HRR, on both the
        // server's preference knobs.
        {
            let g = NamedGroup::Secp384r1;
            let mut server_cfg = tls13_server_cfg(false);
            server_cfg.edit(|c| c.key_exchange_groups = Some(alloc::vec![g]));
            let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
            let mut server = Connection::server(&server_cfg).unwrap();
            drive_pair(&mut client, &mut server);
            assert!(client.hello_retry_request_used());
            assert_eq!(client.negotiated_group(), Some(g));
            assert_eq!(server.negotiated_group(), Some(g));

            let mut server_cfg = tls13_server_cfg(false);
            server_cfg.edit(|c| c.preferred_key_exchange_group = Some(g));
            let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
            let mut server = Connection::server(&server_cfg).unwrap();
            drive_pair(&mut client, &mut server);
            assert!(client.hello_retry_request_used());
            assert_eq!(client.negotiated_group(), Some(g));
            assert_eq!(server.negotiated_group(), Some(g));
        }

        // Listed explicitly, a group gets a share and no HRR is needed.
        {
            let g = NamedGroup::Secp384r1;
            let client_cfg = Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                .server_name("tls.example")
                .verify_certificates(false)
                .key_exchange_groups(&[g])
                .build()
                .unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
            drive_pair(&mut client, &mut server);
            assert!(!client.hello_retry_request_used());
            assert_eq!(client.negotiated_group(), Some(g));
            assert_eq!(server.negotiated_group(), Some(g));
        }
    }

    /// `Connection::request_key_update` rolls both directions and the
    /// counters see the request and the peer's reply.
    #[test]
    fn key_update_round_trips_and_is_counted() {
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
        drive_pair(&mut client, &mut server);
        client.request_key_update().unwrap();
        client.send(b"after rekey").unwrap();
        server.feed(&client.pop().unwrap()).unwrap();
        assert_eq!(server.recv().unwrap(), b"after rekey");
        assert_eq!(server.peer_key_updates(), 1);
        // The server owes a reply, sent with its next write.
        server.send(b"reply").unwrap();
        client.feed(&server.pop().unwrap()).unwrap();
        assert_eq!(client.recv().unwrap(), b"reply");
        assert_eq!(
            (client.sent_key_updates(), client.peer_key_updates()),
            (1, 1)
        );
        assert_eq!(
            (server.sent_key_updates(), server.peer_key_updates()),
            (1, 1)
        );
        // TLS 1.2 has no KeyUpdate.
        let mut c12 = Connection::client(&tls12_client_cfg()).unwrap();
        assert!(matches!(
            c12.request_key_update(),
            Err(Error::InappropriateState)
        ));
    }

    /// `resumed` / `early_data_*` follow a PSK resumption with 0-RTT.
    #[test]
    fn resumption_and_early_data_are_reported() {
        let server_cfg = {
            let mut c = tls13_server_cfg(true);
            c.edit(|c| c.max_early_data_size = 4096);
            c
        };
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        let session = client.take_session().expect("ticket");
        let mut client = Connection::client(&tls13_client_cfg(Some(session))).unwrap();
        client.write_early_data(b"0rtt").unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        for c in [&client, &server] {
            assert!(c.resumed());
            assert!(c.early_data_offered());
            assert!(c.early_data_accepted());
            assert!(!c.hello_retry_request_used());
        }
        assert_eq!(server.take_early_data().unwrap(), b"0rtt");
    }

    /// Drives a client and a server until one of them refuses a flight,
    /// returning that error; panics when both finish or stall instead.
    fn drive_until_error(client: &mut Connection, server: &mut Connection) -> Error {
        for _ in 0..16 {
            drop(client.drive());
            let c = client.pop().unwrap_or_default();
            if !c.is_empty()
                && let Err(e) = server.feed(&c)
            {
                return e;
            }
            drop(server.drive());
            let s = server.pop().unwrap_or_default();
            if !s.is_empty()
                && let Err(e) = client.feed(&s)
            {
                return e;
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                panic!("the handshake completed");
            }
        }
        panic!("the handshake stalled");
    }

    /// A completed handshake, then one application record each way.
    fn drive_and_exchange(client: &mut Connection, server: &mut Connection) {
        drive_pair(client, server);
        client.send(b"ping").unwrap();
        server.feed(&client.pop().unwrap()).unwrap();
        assert_eq!(server.recv().unwrap(), b"ping");
        server.send(b"pong").unwrap();
        client.feed(&server.pop().unwrap()).unwrap();
        assert_eq!(client.recv().unwrap(), b"pong");
    }

    /// RFC 8446 §4.2.9 `psk_ke`: when both sides allow PSK-only key
    /// exchange the resumed handshake carries no `key_share`, the (EC)DHE
    /// input of the key schedule is the zero string (§7.1) and 0-RTT works
    /// as under `psk_dhe_ke`. The mode is the SERVER's preference among
    /// the client's advertised ones, and a client that did not advertise
    /// `psk_ke` is never served it.
    #[test]
    fn psk_ke_resumption_with_early_data() {
        use crate::tls::PskKeyExchangeMode::{self, PskDheKe, PskKe};
        let session_from = |server_cfg: &Config, client_cfg: &Config| {
            let mut client = Connection::client(client_cfg).unwrap();
            let mut server = Connection::server(server_cfg).unwrap();
            drive_pair(&mut client, &mut server);
            client.take_session().expect("ticket")
        };
        let server_cfg = |modes: &[PskKeyExchangeMode]| {
            let mut c = tls13_server_builder()
                .ticket_key([0x5a; 32])
                .psk_modes(modes)
                .build()
                .unwrap();
            c.edit(|c| c.max_early_data_size = 4096);
            c
        };
        let client_cfg = |modes: &[PskKeyExchangeMode], session: Option<ResumptionSession>| {
            let mut b = tls13_client_builder().psk_modes(modes);
            if let Some(s) = session {
                b = b.resumption_session(s);
            }
            b.build().unwrap()
        };
        for (server_modes, client_modes, expect) in [
            // The server prefers psk_ke; the client allows it.
            (&[PskKe, PskDheKe][..], &[PskDheKe, PskKe][..], PskKe),
            // The server allows only psk_ke; the client allows both.
            (&[PskKe][..], &[PskKe, PskDheKe][..], PskKe),
            // The server prefers psk_dhe_ke.
            (&[PskDheKe, PskKe][..], &[PskKe, PskDheKe][..], PskDheKe),
            // The client did not advertise psk_ke: the server may prefer
            // it, but "MUST NOT select a key exchange mode that is not
            // listed by the client".
            (&[PskKe, PskDheKe][..], &[PskDheKe][..], PskDheKe),
        ] {
            let scfg = server_cfg(server_modes);
            let session = session_from(&scfg, &client_cfg(client_modes, None));
            let mut client = Connection::client(&client_cfg(client_modes, Some(session))).unwrap();
            client.write_early_data(b"0rtt").unwrap();
            let mut server = Connection::server(&scfg).unwrap();
            drive_and_exchange(&mut client, &mut server);
            for c in [&client, &server] {
                assert!(c.resumed(), "{server_modes:?} / {client_modes:?}");
                assert!(c.early_data_accepted());
                assert_eq!(c.psk_key_exchange_mode(), Some(expect));
                assert_eq!(c.negotiated_group().is_none(), expect == PskKe);
                assert!(c.external_psk_identity().is_none());
            }
            assert_eq!(server.take_early_data().unwrap(), b"0rtt");
            // The resumed connection is itself resumable (a fresh ticket
            // came with it).
            assert!(client.take_session().is_some());
        }

        // No common mode: the server refuses the PSK and the handshake is a
        // full one - and a client that advertised only psk_ke can use no
        // ticket from a psk_dhe_ke-only server, so it is issued none
        // (§4.2.9). The full handshake itself is unaffected.
        let scfg = server_cfg(&[PskDheKe]);
        let mut client = Connection::client(&client_cfg(&[PskKe], None)).unwrap();
        let mut server = Connection::server(&scfg).unwrap();
        drive_and_exchange(&mut client, &mut server);
        assert!(client.take_session().is_none(), "no usable ticket");
        // With the ticket from a psk_ke-capable server and only psk_ke
        // advertised, a psk_dhe_ke-only server falls back to a full
        // handshake rather than pick a mode the client did not list.
        let session = session_from(&server_cfg(&[PskKe]), &client_cfg(&[PskKe], None));
        let mut client = Connection::client(&client_cfg(&[PskKe], Some(session))).unwrap();
        let mut server = Connection::server(&scfg).unwrap();
        drive_and_exchange(&mut client, &mut server);
        assert!(!client.resumed() && !server.resumed());
        assert_eq!(client.psk_key_exchange_mode(), None);
        // An empty mode list: no PSK offer, no ticket.
        let session = session_from(&server_cfg(&[PskKe]), &client_cfg(&[PskKe], None));
        let mut client = Connection::client(&client_cfg(&[], Some(session))).unwrap();
        let mut server = Connection::server(&server_cfg(&[PskKe, PskDheKe])).unwrap();
        drive_and_exchange(&mut client, &mut server);
        assert!(!client.resumed() && client.take_session().is_none());
    }

    /// A ServerHello without `key_share` is only acceptable when it selects
    /// a PSK the client offered for `psk_ke`: a server that drops the
    /// key_share against a client that only advertised `psk_dhe_ke` is
    /// refused with `illegal_parameter` (RFC 8446 §4.2.9), and one that
    /// does neither key exchange with `missing_extension` (§9.2).
    #[test]
    fn client_refuses_server_hello_without_key_share_unless_psk_ke_offered() {
        use crate::tls::PskKeyExchangeMode::{self, PskDheKe, PskKe};
        use crate::tls::codec::{ExtensionType, ReadCursor, ServerHello, read_handshake};
        // A real resumption ServerHello from a psk_ke server, captured.
        let server_cfg = tls13_server_builder()
            .ticket_key([0x5a; 32])
            .psk_modes(&[PskKe])
            .build()
            .unwrap();
        let client_cfg = |modes: &[PskKeyExchangeMode], s: Option<ResumptionSession>| {
            let mut b = tls13_client_builder().psk_modes(modes);
            if let Some(s) = s {
                b = b.resumption_session(s);
            }
            b.build().unwrap()
        };
        let mut client = Connection::client(&client_cfg(&[PskKe, PskDheKe], None)).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        let session = client.take_session().unwrap();
        // The same session offered under psk_dhe_ke only; the psk_ke server
        // then runs a full handshake (no common mode) - so instead splice a
        // key_share-less ServerHello in front of this client by hand:
        // replay the CH of a psk_ke-capable client to the server, strip
        // the ServerHello's key exchange, and feed it to the strict one.
        let strict_cfg = client_cfg(&[PskDheKe], Some(session.clone()));
        let mut strict = Connection::client(&strict_cfg).unwrap();
        drop(strict.drive());
        let _ch = strict.pop().unwrap();
        let mut lax = Connection::client(&client_cfg(&[PskKe, PskDheKe], Some(session))).unwrap();
        drop(lax.drive());
        let ch = lax.pop().unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        server.feed(&ch).unwrap();
        let flight = server.pop().unwrap();
        // The flight is `ServerHello ‖ CCS ‖ encrypted...`; its first record
        // is the plaintext ServerHello.
        let sh_len = 5 + u16::from_be_bytes([flight[3], flight[4]]) as usize;
        let (sh_record, _rest) = flight.split_at(sh_len);
        let mut c = ReadCursor::new(&sh_record[5..]);
        let (_, body) = read_handshake(&mut c).unwrap();
        let sh = ServerHello::decode(body).unwrap();
        assert!(
            ext_find(&sh, ExtensionType::KEY_SHARE).is_none()
                && ext_find(&sh, ExtensionType::PRE_SHARED_KEY).is_some(),
            "a psk_ke ServerHello: pre_shared_key, no key_share"
        );
        fn ext_find(sh: &ServerHello, t: ExtensionType) -> Option<&[u8]> {
            crate::tls::codec::extension::find(&sh.extensions, t)
        }
        fn record(sh: &ServerHello) -> Vec<u8> {
            let mut out = Vec::new();
            crate::tls::codec::write_record(
                &mut out,
                crate::tls::ContentType::Handshake,
                crate::tls::ProtocolVersion::TLSv1_2,
                &sh.encode(),
            )
            .unwrap();
            out
        }
        // The strict client did not offer psk_ke (its binder differs, but
        // the SH is checked before any key is derived): illegal_parameter.
        // (Its own transcript differs from the captured one; the SH
        // extension check comes first.)
        let strict_sh = ServerHello {
            session_id: Vec::new(),
            ..sh.clone()
        };
        assert!(matches!(
            strict.feed(&record(&strict_sh)),
            Err(Error::IllegalParameter)
        ));
        // Neither PSK nor key_share: missing_extension.
        let mut none = sh.clone();
        none.extensions
            .retain(|(t, _)| *t != ExtensionType::PRE_SHARED_KEY);
        let mut client = Connection::client(&client_cfg(&[PskKe, PskDheKe], None)).unwrap();
        drop(client.drive());
        let _ = client.pop().unwrap();
        assert!(matches!(
            client.feed(&record(&none)),
            Err(Error::MissingExtension)
        ));
        // A selected_identity past the offered list: illegal_parameter.
        let mut out_of_range = sh.clone();
        for (t, body) in &mut out_of_range.extensions {
            if *t == ExtensionType::PRE_SHARED_KEY {
                *body = alloc::vec![0x00, 0x07];
            }
        }
        assert!(matches!(
            lax.feed(&record(&out_of_range)),
            Err(Error::IllegalParameter)
        ));
    }

    /// RFC 8446 §4.2.11 external PSKs: the same key on both sides
    /// authenticates the handshake without any certificate, under
    /// `psk_dhe_ke` or `psk_ke`, on a server with an identity or without
    /// one; the client offers several and the server picks by identity; a
    /// wrong key with a known identity is `decrypt_error`; an unknown
    /// identity falls back to the certificate handshake.
    #[test]
    fn external_psk_handshakes() {
        use crate::tls::PskKeyExchangeMode::{PskDheKe, PskKe};
        use crate::tls::{ExternalPsk, HashAlg};
        let psk_a = ExternalPsk::new(b"client-a".to_vec(), alloc::vec![0xA1; 32]).unwrap();
        let psk_b = ExternalPsk::new(b"client-b".to_vec(), alloc::vec![0xB2; 48])
            .unwrap()
            .with_hash(HashAlg::Sha384);
        let wrong_b = ExternalPsk::new(b"client-b".to_vec(), alloc::vec![0xB3; 48])
            .unwrap()
            .with_hash(HashAlg::Sha384);

        for (server_modes, expect) in [(&[PskDheKe][..], PskDheKe), (&[PskKe][..], PskKe)] {
            // With a certificate, and without one.
            let with_identity = tls13_server_builder()
                .psk_modes(server_modes)
                .external_psk(psk_a.clone())
                .external_psk(psk_b.clone())
                .build()
                .unwrap();
            let psk_only = Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                .psk_modes(server_modes)
                .external_psk(psk_a.clone())
                .external_psk(psk_b.clone())
                .build()
                .unwrap();
            for server_cfg in [&with_identity, &psk_only] {
                for (offer, identity) in [
                    (alloc::vec![psk_a.clone()], &b"client-a"[..]),
                    // Both offered: the first known one is selected.
                    (alloc::vec![psk_b.clone(), psk_a.clone()], &b"client-b"[..]),
                ] {
                    // A client that verifies certificates against NO
                    // roots: the PSK must be what authenticates.
                    let mut b = tls13_client_builder()
                        .verify_certificates(true)
                        .psk_modes(&[PskKe, PskDheKe]);
                    for p in offer {
                        b = b.external_psk(p);
                    }
                    let mut client = Connection::client(&b.build().unwrap()).unwrap();
                    let mut server = Connection::server(server_cfg).unwrap();
                    drive_and_exchange(&mut client, &mut server);
                    for c in [&client, &server] {
                        assert_eq!(c.external_psk_identity(), Some(identity));
                        assert_eq!(c.psk_key_exchange_mode(), Some(expect));
                        assert!(!c.resumed(), "an external PSK resumes nothing");
                        assert!(c.peer_certificates().is_empty());
                        assert_eq!(c.negotiated_group().is_none(), expect == PskKe);
                    }
                    // SHA-384 PSK ⇒ a SHA-384 suite.
                    if identity == b"client-b" {
                        assert_eq!(client.negotiated_cipher_suite(), Some(0x1302));
                    }
                }
            }
            // Known identity, wrong key: the binder does not validate and
            // "the server MUST abort the handshake" (decrypt_error).
            let mut client = Connection::client(
                &tls13_client_builder()
                    .psk_modes(&[PskKe, PskDheKe])
                    .external_psk(wrong_b.clone())
                    .build()
                    .unwrap(),
            )
            .unwrap();
            let mut server = Connection::server(&with_identity).unwrap();
            assert!(matches!(
                drive_until_error(&mut client, &mut server),
                Error::DecryptError
            ));
        }

        // An unknown identity: the server ignores it and the handshake is
        // an ordinary certificate one (here with verification off).
        let unknown = ExternalPsk::new(b"nobody".to_vec(), alloc::vec![0x11; 32]).unwrap();
        let mut client = Connection::client(
            &tls13_client_builder()
                .external_psk(unknown.clone())
                .build()
                .unwrap(),
        )
        .unwrap();
        let mut server = Connection::server(
            &tls13_server_builder()
                .external_psk(psk_a.clone())
                .ticket_key([0x5a; 32])
                .build()
                .unwrap(),
        )
        .unwrap();
        drive_and_exchange(&mut client, &mut server);
        assert!(client.external_psk_identity().is_none());
        assert!(!client.peer_certificates().is_empty());
        // ... but a PSK-only server has nothing else to offer it.
        let mut client = Connection::client(
            &tls13_client_builder()
                .external_psk(unknown)
                .build()
                .unwrap(),
        )
        .unwrap();
        let mut server = Connection::server(
            &Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                .external_psk(psk_a.clone())
                .build()
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            drive_until_error(&mut client, &mut server),
            Error::HandshakeFailure
        ));
        // A PSK-only server needs TLS 1.3 pinned: a version-spanning one
        // could be asked for a TLS 1.2 certificate handshake.
        assert!(matches!(
            Connection::server(
                &Config::builder()
                    .external_psk(psk_a.clone())
                    .build()
                    .unwrap()
            ),
            Err(Error::Config(ConfigError::MissingIdentity))
        ));
        // A server that REQUIRES a client certificate accepts no external
        // PSK (a PSK handshake carries none).
        let mut roots = crate::tls::RootCertStore::new();
        roots
            .add_der(tls13_server_cfg(false).identity.unwrap().cert_chain[0].clone())
            .unwrap();
        let mut client = Connection::client(
            &tls13_client_builder()
                .external_psk(psk_a.clone())
                .build()
                .unwrap(),
        )
        .unwrap();
        let mut server = Connection::server(
            &tls13_server_builder()
                .external_psk(psk_a.clone())
                .client_auth(crate::tls::ClientAuth::new(roots, true))
                .build()
                .unwrap(),
        )
        .unwrap();
        assert!(matches!(
            drive_until_error(&mut client, &mut server),
            Error::CertificateRequired
        ));
        // The key is wiped with the config; it never shows in Debug.
        assert!(!alloc::format!("{psk_a:?}").contains("161"));
    }

    /// A version-spanning (auto) server negotiates TLS 1.3 with a 1.3 client.
    #[test]
    fn auto_server_completes_with_tls13_client() {
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    }

    /// The same auto server negotiates TLS 1.2 with a 1.2-only client - the
    /// case that previously failed with `handshake_failure`.
    #[test]
    fn auto_server_completes_with_tls12_client() {
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        // The auto server reports the 1.2 ECDHE-ECDSA suite it negotiated.
        assert_eq!(
            server.negotiated_cipher_suite(),
            client.negotiated_cipher_suite()
        );
    }

    /// A version-spanning server `Config` whose identity is also offered as
    /// an RFC 7250 raw public key, plus the bare SPKI clients pin.
    fn rpk_auto_server_cfg() -> (Config, Vec<u8>) {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-rpk", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let spki = crate::x509::AnyPublicKey::Ecdsa(key.public_key()).to_spki_der();
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["tls.example"],
        )
        .unwrap();
        let cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
            .raw_public_key_spki(spki.clone())
            .server_cert_type_preference(alloc::vec![2, 0])
            .build()
            .unwrap();
        (cfg, spki)
    }

    /// A client `Config` that accepts only a raw public key pinned to `pin`,
    /// with X.509 verification off (the pin is its whole authentication),
    /// offering TLS 1.2 up to `max`.
    fn pinned_client_cfg(max: ProtocolVersion, pin: Vec<u8>) -> Config {
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, max)
            .server_name("tls.example")
            .verify_certificates(false)
            .server_cert_type_preference(alloc::vec![2])
            .add_expected_raw_public_key(pin)
            .build()
            .unwrap()
    }

    /// Like [`drive_pair`] but surfaces the first failure instead of
    /// panicking, for handshakes that are expected to be refused.
    fn try_drive_pair(client: &mut Connection, server: &mut Connection) -> Result<(), Error> {
        for _ in 0..64 {
            client.drive()?;
            let c = client.pop()?;
            if !c.is_empty() {
                server.feed(&c)?;
            }
            server.drive()?;
            let s = server.pop()?;
            if !s.is_empty() {
                client.feed(&s)?;
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                return Ok(());
            }
        }
        panic!("handshake did not complete");
    }

    /// RFC 7250 through the public `Config`: a client that pins the server's
    /// raw public key with `verify_certificates(false)` and is capped at
    /// TLS 1.2 authenticates the server over TLS 1.2 exactly as it would
    /// over 1.3 - a bare SPKI in the `Certificate`, checked against the pin
    /// - and a wrong pin is refused instead of silently accepted.
    #[test]
    fn pinned_raw_public_key_authenticates_over_tls12() {
        let (server_cfg, spki) = rpk_auto_server_cfg();
        let mut client =
            Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_2, spki.clone())).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        try_drive_pair(&mut client, &mut server).unwrap();
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(client.peer_certificates(), core::slice::from_ref(&spki));

        let mut wrong = spki;
        let last = wrong.len() - 1;
        wrong[last] ^= 0x01;
        let mut client =
            Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_2, wrong)).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        assert!(matches!(
            try_drive_pair(&mut client, &mut server),
            Err(Error::BadCertificate)
        ));
        assert!(!client.is_handshake_complete());
    }

    /// The same pinned client, allowed up to TLS 1.3, still negotiates 1.3
    /// with the same server - wiring RFC 7250 into the 1.2 engine changed
    /// nothing about version selection or the 1.3 raw-key path.
    #[test]
    fn pinned_raw_public_key_still_negotiates_tls13_when_available() {
        let (server_cfg, spki) = rpk_auto_server_cfg();
        let mut client =
            Connection::client(&pinned_client_cfg(ProtocolVersion::TLSv1_3, spki.clone())).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        try_drive_pair(&mut client, &mut server).unwrap();
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(client.peer_certificates(), core::slice::from_ref(&spki));
    }

    /// A server pinned to TLS 1.3 (`min == max == 1.3`) still refuses a
    /// 1.2-only client - the auto path must not weaken the 1.3-only opt-out.
    #[test]
    fn pinned_tls13_server_rejects_tls12_client() {
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
        drop(client.drive());
        let ch = client.pop().unwrap();
        assert!(!ch.is_empty());
        // The pinned 1.3 engine cannot negotiate the 1.2-only ClientHello: it
        // rejects with handshake_failure (and emits a fatal alert) rather than
        // silently downgrading.
        assert!(matches!(server.feed(&ch), Err(Error::HandshakeFailure)));
    }

    /// The auto detector must not resolve on a partial ClientHello: feeding the
    /// 1.2 client's opening flight one byte at a time stays unresolved (no
    /// version, still handshaking) until the full ClientHello arrives, then the
    /// handshake completes normally.
    #[test]
    fn auto_server_resolves_on_fragmented_client_hello() {
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        drop(client.drive());
        let ch = client.pop().unwrap();
        assert!(ch.len() > 8);
        // Feed all but the last byte one at a time: must never resolve early.
        for b in &ch[..ch.len() - 1] {
            server.feed(core::slice::from_ref(b)).unwrap();
            assert!(!server.is_handshake_complete());
            assert_eq!(server.negotiated_version(), None);
            assert!(server.pop().unwrap().is_empty());
        }
        // The final byte completes the ClientHello and resolves to TLS 1.2.
        server.feed(&ch[ch.len() - 1..]).unwrap();
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }

    /// Re-frames the single handshake record `rec` into records carrying
    /// `chunk` payload bytes each.
    fn refragment_handshake_record(rec: &[u8], chunk: usize) -> Vec<u8> {
        let parsed = super::super::codec::read_record(rec).unwrap().unwrap();
        assert_eq!(parsed.len, rec.len(), "expected exactly one record");
        let mut out = Vec::new();
        for frag in parsed.fragment.chunks(chunk) {
            super::super::codec::write_record(
                &mut out,
                crate::tls::ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                frag,
            )
            .unwrap();
        }
        out
    }

    /// TLS-CORE-5 - the deferred server used to re-parse its whole peek
    /// buffer from offset 0 on every `feed`, so a ClientHello chopped into
    /// one-byte-payload records and delivered a byte at a time cost
    /// O(records²) header parses before it resolved. The peeker keeps a
    /// cursor now; this drives that worst case end to end (a real 1.3
    /// ClientHello is ~1.5 KB → ~1,500 records → ~9,000 one-byte feeds) and
    /// checks the handshake still completes.
    #[test]
    fn auto_server_resolves_a_client_hello_in_one_byte_records_fed_bytewise() {
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        drop(client.drive());
        let ch = client.pop().unwrap();
        let wire = refragment_handshake_record(&ch, 1);
        assert!(wire.len() > 6 * 1000, "a fragmented CH of >1,000 records");

        let started = std::time::Instant::now();
        for b in &wire {
            server.feed(core::slice::from_ref(b)).unwrap();
        }
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        // Generous even for a debug build; the quadratic version took
        // multiple seconds here.
        assert!(
            started.elapsed() < core::time::Duration::from_secs(5),
            "ClientHello resolution must be linear in the record count"
        );
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }

    /// TLS-CORE-5 - RFC 8446 §5.1: a zero-length handshake fragment is a
    /// protocol violation; the deferred server refuses it instead of
    /// spending parse budget on records that never advance the message.
    #[test]
    fn auto_server_rejects_zero_length_handshake_fragment() {
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        drop(client.drive());
        let ch = client.pop().unwrap();
        let mut wire = alloc::vec![22u8, 0x03, 0x01, 0x00, 0x00];
        wire.extend_from_slice(&ch);
        assert!(matches!(server.feed(&wire), Err(Error::UnexpectedMessage)));
        assert_eq!(server.negotiated_version(), None);
    }

    /// A version-spanning server `Config` (TLS 1.2..=1.3) with a
    /// self-signed leaf for `tls.example` issued by `signer` over `key`.
    fn auto_server_cfg_with_key(
        signer: &CertSigner<'_>,
        key: super::super::config::SigningKey,
    ) -> Config {
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert =
            Certificate::self_signed_general(signer, &name, &validity, 1, false, &["tls.example"])
                .unwrap();
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .identity(alloc::vec![cert.to_der().to_vec()], key)
            .build()
            .unwrap()
    }

    /// Auto server with an **Ed25519** leaf serves a TLS 1.3 client and a
    /// 1.2-only client alike: RFC 8422 §2.2 puts EdDSA under the
    /// `ECDHE_ECDSA` suites, and the 1.2 engine signs the
    /// `ServerKeyExchange` with `ed25519` (0x0807).
    #[test]
    fn auto_server_eddsa_serves_tls13_and_tls12() {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls-auto-eddsa", b"nonce", &[]);
        let ed25519 = crate::ec::Ed25519PrivateKey::generate(&mut rng);
        let cfgs = [(
            auto_server_cfg_with_key(
                &CertSigner::Ed25519(&ed25519),
                super::super::config::SigningKey::Ed25519(ed25519.clone()),
            ),
            0x0807u16,
        )];
        for (cfg, scheme) in &cfgs {
            let mut c13 = Connection::client(&tls13_client_cfg(None)).unwrap();
            let mut s13 = Connection::server(cfg).unwrap();
            drive_pair(&mut c13, &mut s13);
            assert!(c13.is_handshake_complete() && s13.is_handshake_complete());
            assert_eq!(s13.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(c13.peer_signature_scheme(), Some(*scheme));

            let mut c12 = Connection::client(&tls12_client_cfg()).unwrap();
            let mut s12 = Connection::server(cfg).unwrap();
            drive_pair(&mut c12, &mut s12);
            assert!(c12.is_handshake_complete() && s12.is_handshake_complete());
            assert_eq!(s12.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
            // An ECDHE_ECDSA suite (RFC 8422 §2.2), signed under the key's
            // own scheme.
            assert_eq!(c12.negotiated_cipher_suite(), Some(0xc02b));
            assert_eq!(c12.peer_signature_scheme(), Some(*scheme));
        }
    }

    /// A version-spanning (auto) client `Config`: default min 1.2 / max 1.3,
    /// verification off, SNI `tls.example`. Builds `Engine::ClientTlsAuto`.
    fn auto_client_cfg() -> Config {
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .build()
            .unwrap()
    }

    /// A pinned TLS 1.2-only server `Config` (ECDSA P-256 leaf for `tls.example`).
    fn tls12_server_cfg() -> Config {
        let mut rng = HmacDrbg::<Sha256>::new(b"tls12-server-test", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let name = DistinguishedName::common_name("tls.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["tls.example"],
        )
        .unwrap();
        Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_2)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
            .build()
            .unwrap()
    }

    /// A version-spanning (auto) client negotiates TLS 1.3 with a 1.3 server.
    #[test]
    fn auto_client_completes_with_tls13_server() {
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let mut server = Connection::server(&tls13_server_cfg(false)).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    }

    /// The same auto client completes with a TLS 1.2-only server by downgrading
    /// the engine (adopting the already-sent ClientHello) - the gap this fixes.
    #[test]
    fn auto_client_completes_with_tls12_server() {
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert_eq!(
            client.negotiated_cipher_suite(),
            server.negotiated_cipher_suite()
        );
    }

    /// RFC 5077 §3.1: the auto client's hybrid ClientHello requests a ticket,
    /// so a 1.2 server with tickets enabled issues one and the downgraded
    /// engine hands it back through `take_session`.
    #[test]
    fn auto_client_receives_a_tls12_session_ticket() {
        let mut server_cfg = tls12_server_cfg();
        server_cfg.edit(|c| c.ticket_key = Some([0x5a; 32].into()));
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        let session = client
            .take_session()
            .expect("a 1.2 server with tickets on must issue one");
        assert!(matches!(session.0, ResumptionSessionKind::Tls12(_)));
    }

    /// RFC 5077 §3.4 through the version-spanning client: a stored TLS 1.2
    /// session keeps the 1.2 offer, presents its ticket with a fresh
    /// `session_id`, and the downgraded engine completes an abbreviated
    /// handshake. A 1.3 server handed the same hello ignores the ticket and
    /// runs a full 1.3 handshake.
    #[test]
    fn auto_client_resumes_a_tls12_session() {
        fn resumed(c: &Connection) -> bool {
            match &c.inner {
                Engine::ClientTlsAuto(a) => match &a.inner {
                    ClientInner::Tls12(c12) => c12.did_resume(),
                    ClientInner::Tls13(_) => false,
                },
                _ => panic!("expected the version-spanning client engine"),
            }
        }
        let mut server_cfg = tls12_server_cfg();
        server_cfg.edit(|c| c.ticket_key = Some([0x5a; 32].into()));
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(!resumed(&client));
        let session = client.take_session().expect("1.2 ticket");

        let resumed_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
            .server_name("tls.example")
            .verify_certificates(false)
            .resumption_session(session)
            .build()
            .unwrap();
        let mut client2 = Connection::client(&resumed_cfg).unwrap();
        let mut server2 = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client2, &mut server2);
        assert_eq!(client2.negotiated_version(), Some(ProtocolVersion::TLSv1_2));
        assert!(resumed(&client2), "the 1.2 ticket must be resumed");
        let mut ce = [0u8; 16];
        let mut se = [0u8; 16];
        client2.tls_exporter(b"EXPORTER-r", b"", &mut ce).unwrap();
        server2.tls_exporter(b"EXPORTER-r", b"", &mut se).unwrap();
        assert_eq!(ce, se);

        // The same stored session against a 1.3 server: full 1.3 handshake.
        let mut client3 = Connection::client(&resumed_cfg).unwrap();
        let mut server3 = Connection::server(&tls13_server_cfg(false)).unwrap();
        drive_pair(&mut client3, &mut server3);
        assert_eq!(client3.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    }

    /// A stored TLS 1.3 session no longer pins the version-spanning client to
    /// a pure-1.3 hello: it resumes against a 1.3 server and still reaches a
    /// 1.2-only one (full 1.2 handshake). A session that makes the client
    /// offer 0-RTT fails against 1.2 instead, per RFC 8446 §4.2.10.
    #[test]
    fn auto_client_with_tls13_session_still_offers_tls12() {
        fn psk_accepted(c: &Connection) -> bool {
            match &c.inner {
                Engine::ClientTlsAuto(a) => match &a.inner {
                    ClientInner::Tls13(c13) => c13.psk_accepted(),
                    ClientInner::Tls12(_) => false,
                },
                _ => panic!("expected the version-spanning client engine"),
            }
        }
        let session_from = |server_cfg: &Config| {
            let mut client = Connection::client(&auto_client_cfg()).unwrap();
            let mut server = Connection::server(server_cfg).unwrap();
            drive_pair(&mut client, &mut server);
            assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
            client.take_session().expect("1.3 ticket")
        };
        let resuming = |session: ResumptionSession| {
            Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3)
                .server_name("tls.example")
                .verify_certificates(false)
                .resumption_session(session)
                .build()
                .unwrap()
        };

        let server13 = tls13_server_cfg(true);
        let cfg = resuming(session_from(&server13));
        let mut client = Connection::client(&cfg).unwrap();
        let mut server = Connection::server(&server13).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert!(psk_accepted(&client), "the 1.3 session must resume");

        let mut client = Connection::client(&cfg).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        drive_pair(&mut client, &mut server);
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_2));

        // 0-RTT-capable session: the hello offers early data, so a 1.2
        // ServerHello must fail the connection.
        let mut server13_0rtt = tls13_server_cfg(true);
        server13_0rtt.edit(|c| c.max_early_data_size = 1024);
        let cfg = resuming(session_from(&server13_0rtt));
        let mut client = Connection::client(&cfg).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        drop(client.drive());
        server.feed(&client.pop().unwrap()).unwrap();
        drop(server.drive());
        assert!(matches!(
            client.feed(&server.pop().unwrap()),
            Err(Error::UnsupportedVersion)
        ));
    }

    /// Auto client ↔ auto server: both default configs interoperate, and 1.3 is
    /// preferred (the server picks the 1.3 engine for the hybrid ClientHello).
    #[test]
    fn auto_client_auto_server_prefers_tls13() {
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        assert_eq!(client.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(server.negotiated_version(), Some(ProtocolVersion::TLSv1_3));
    }

    /// A client pinned to TLS 1.3 (`min == max == 1.3`) cannot complete with a
    /// 1.2-only server - it offers no 1.2 suites, so there's no overlap.
    #[test]
    fn pinned_tls13_client_rejects_tls12_server() {
        let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        // The pure-1.3 ClientHello offers no 1.2 suite, so the 1.2-only server
        // (or the client, on the server's alert) MUST error out - they cannot
        // negotiate. Drive a bounded loop and require that a feed fails.
        let mut errored = false;
        for _ in 0..16 {
            drop(client.drive());
            let c = client.pop().unwrap_or_default();
            if !c.is_empty() && server.feed(&c).is_err() {
                errored = true;
                break;
            }
            let s = server.pop().unwrap_or_default();
            if !s.is_empty() && client.feed(&s).is_err() {
                errored = true;
                break;
            }
            if c.is_empty() && s.is_empty() {
                break;
            }
        }
        assert!(
            errored,
            "a pinned TLS 1.3 client and a 1.2-only server must fail to negotiate"
        );
    }

    /// RFC 8446 §4.1.3 downgrade-attack guard: an auto client that offered 1.3
    /// MUST abort if it receives a TLS 1.2 ServerHello bearing the `DOWNGRD`
    /// sentinel. We obtain such a ServerHello from the (1.3-capable) auto server
    /// when it is fed a stripped, 1.2-only ClientHello - exactly what an in-path
    /// downgrade attacker would produce.
    #[test]
    fn auto_client_aborts_on_downgrade_sentinel() {
        // 1.3-capable server forced to 1.2 by a stripped (pure-1.2) ClientHello:
        // it negotiates 1.2 and sets the sentinel.
        let mut server = Connection::server(&auto_server_cfg()).unwrap();
        let mut stripped = Connection::client(&tls12_client_cfg()).unwrap();
        drop(stripped.drive());
        let ch12 = stripped.pop().unwrap();
        server.feed(&ch12).unwrap();
        let sh_flight = server.pop().unwrap();
        assert!(!sh_flight.is_empty());

        // A real auto client (which offered 1.3) must treat the sentinel-bearing
        // 1.2 ServerHello as a downgrade attack and abort.
        let mut client = Connection::client(&auto_client_cfg()).unwrap();
        drop(client.pop()); // drain our ClientHello
        assert!(matches!(
            client.feed(&sh_flight),
            Err(Error::IllegalParameter)
        ));
    }

    /// RFC 8446 §7.5: the exporter is a function of the (shared) master secret,
    /// so both peers MUST derive identical material for the same label/context,
    /// and different material for a different label.
    #[test]
    fn tls_exporter_agrees_across_peers() {
        let server_cfg = tls13_server_cfg(false);
        let client_cfg = tls13_client_cfg(None);
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);

        let mut ce = [0u8; 32];
        let mut se = [0u8; 32];
        client
            .tls_exporter(b"EXPORTER-test", b"ctx", &mut ce)
            .unwrap();
        server
            .tls_exporter(b"EXPORTER-test", b"ctx", &mut se)
            .unwrap();
        assert_eq!(ce, se, "exporter material must match across peers");

        let mut ce2 = [0u8; 32];
        client
            .tls_exporter(b"EXPORTER-other", b"ctx", &mut ce2)
            .unwrap();
        assert_ne!(ce, ce2, "different label must derive different material");
    }

    /// `take_session` yields `None` on a server engine and before any ticket;
    /// `write_early_data` is rejected on a non-(TLS 1.3 client) engine.
    #[test]
    fn session_and_early_data_guards() {
        let server_cfg = tls13_server_cfg(true);
        let mut server = Connection::server(&server_cfg).unwrap();
        assert!(server.take_session().is_none());
        assert!(matches!(
            server.write_early_data(b"x"),
            Err(Error::InappropriateState)
        ));
    }

    /// End-to-end TLS 1.3 PSK resumption through the public API: a first
    /// handshake yields a `ResumptionSession` via `take_session`; feeding it
    /// back through `ConfigBuilder::resumption_session` drives a second
    /// handshake that still completes and still agrees on an exporter.
    #[test]
    fn tls13_resumption_round_trip() {
        let server_cfg = tls13_server_cfg(true);
        let client_cfg = tls13_client_cfg(None);
        let mut client = Connection::client(&client_cfg).unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        let session = client
            .take_session()
            .expect("server should have issued a NewSessionTicket");

        // Second connection, primed with the stored session.
        let resumed_client_cfg = tls13_client_cfg(Some(session));
        let mut client2 = Connection::client(&resumed_client_cfg).unwrap();
        let mut server2 = Connection::server(&server_cfg).unwrap();
        drive_pair(&mut client2, &mut server2);
        assert!(client2.is_handshake_complete() && server2.is_handshake_complete());

        let mut ce = [0u8; 16];
        let mut se = [0u8; 16];
        client2.tls_exporter(b"EXPORTER-r", b"", &mut ce).unwrap();
        server2.tls_exporter(b"EXPORTER-r", b"", &mut se).unwrap();
        assert_eq!(ce, se);
    }

    /// A non-empty `cipher_suites` restriction that excludes every suite the
    /// configured version supports must refuse construction. The old
    /// behaviour silently fell back to the engine's full default set, so a
    /// typo'd suite ID (or a list meant for the other protocol version)
    /// re-enabled everything the caller had deliberately disabled.
    #[test]
    fn cipher_suite_restriction_with_no_match_fails_closed() {
        let client_cfg = |max: ProtocolVersion, suites: &[u16]| {
            Config::builder()
                .rng(alloc::sync::Arc::new(crate::rng::OsRng))
                .versions(max, max)
                .verify_certificates(false)
                .server_name("example.test")
                .cipher_suites(suites)
                .build()
        };

        // A TLS-1.3-only list handed to the TLS 1.2 engine, and vice versa.
        for (v, suites) in [
            (ProtocolVersion::TLSv1_2, &[0x1301u16, 0x1302, 0x1303][..]),
            (ProtocolVersion::TLSv1_3, &[0xC02Fu16, 0xC030][..]),
            // A typo'd / unknown codepoint matching nothing at all.
            (ProtocolVersion::TLSv1_3, &[0x1300u16][..]),
            // Explicitly empty is a vacuous restriction, not "defaults".
            (ProtocolVersion::TLSv1_2, &[][..]),
        ] {
            assert_eq!(
                client_cfg(v, suites).err(),
                Some(ConfigError::NoUsableCipherSuites),
                "{v:?}/{suites:?}: empty intersection must fail closed"
            );
            // The same list written into a built configuration is refused
            // by the constructor.
            let usable: &[u16] = if v == ProtocolVersion::TLSv1_3 {
                &[0x1301]
            } else {
                &[0xC02F]
            };
            let mut edited = client_cfg(v, usable).unwrap();
            edited.edit(|c| c.cipher_suites = Some(suites.to_vec()));
            assert!(
                matches!(
                    Connection::client(&edited),
                    Err(Error::Config(ConfigError::NoUsableCipherSuites))
                ),
                "{v:?}/{suites:?}"
            );
        }
        let client_cfg = |max, suites| client_cfg(max, suites).unwrap();

        // A list that matches at least one suite of the engine's version
        // range still constructs - extra IDs from the other version are
        // simply not offered.
        let cfg = client_cfg(ProtocolVersion::TLSv1_2, &[0x1301, 0xC02F]);
        assert!(Connection::client(&cfg).is_ok(), "partial match must work");
        let cfg = client_cfg(ProtocolVersion::TLSv1_3, &[0x1301, 0xC02F]);
        assert!(Connection::client(&cfg).is_ok(), "partial match must work");

        // Unset (None) keeps meaning "offer the defaults".
        let cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("example.test")
            .build()
            .unwrap();
        assert!(cfg.cipher_suites.is_none());
        assert!(Connection::client(&cfg).is_ok());
    }

    /// `cipher_suite_name` covers every suite the negotiator can pick,
    /// plus the unknown-fallback case.
    #[test]
    fn cipher_suite_name_table() {
        assert_eq!(cipher_suite_name(0x1301), "TLS_AES_128_GCM_SHA256");
        assert_eq!(cipher_suite_name(0x1302), "TLS_AES_256_GCM_SHA384");
        assert_eq!(cipher_suite_name(0x1303), "TLS_CHACHA20_POLY1305_SHA256");
        assert_eq!(
            cipher_suite_name(0xC02B),
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        );
        assert_eq!(
            cipher_suite_name(0xC02C),
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        );
        assert_eq!(
            cipher_suite_name(0xC02F),
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        );
        assert_eq!(
            cipher_suite_name(0xC030),
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        );
        assert_eq!(
            cipher_suite_name(0xCCA8),
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        );
        assert_eq!(
            cipher_suite_name(0xCCA9),
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        );
        assert_eq!(cipher_suite_name(0xFFFF), "UNKNOWN");
    }

    /// Before any wire bytes are exchanged the suite is undetermined on
    /// every engine variant. (Once the handshake progresses far enough
    /// the per-engine loopback tests in `tls::conn` verify the positive
    /// case.)
    #[test]
    fn negotiated_cipher_suite_is_none_before_handshake() {
        let mut rng = HmacDrbg::<Sha256>::new(b"suite-none", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("suite.example"),
            &validity,
            1,
            false,
            &["suite.example"],
        )
        .unwrap();

        // TLS 1.3 client (cipher selected from ServerHello - None
        // before any bytes flow in).
        let cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .tls_only()
            .server_name("suite.example")
            .build()
            .unwrap();
        let client = Connection::client(&cfg).unwrap();
        assert!(client.negotiated_cipher_suite().is_none());
        assert!(client.negotiated_cipher_suite_name().is_none());

        // TLS 1.3 server (cipher selected during ClientHello dispatch).
        let cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .tls_only()
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
            .build()
            .unwrap();
        let server = Connection::server(&cfg).unwrap();
        assert!(server.negotiated_cipher_suite().is_none());
    }

    #[test]
    fn client_reports_entropy_failure_during_key_generation() {
        use crate::rng::RngError;

        struct Unavailable;
        impl EntropySource for Unavailable {
            fn fill(&self, _: &mut [u8]) {
                panic!("handshake called the infallible entropy API");
            }

            fn try_fill(&self, _: &mut [u8]) -> Result<(), RngError> {
                Err(RngError::Unavailable)
            }
        }

        for mut config in [tls13_client_cfg(None), tls12_client_cfg()] {
            config.edit(|c| c.rng = Some(Arc::new(Unavailable)));
            assert!(matches!(
                Connection::client(&config),
                Err(Error::Entropy(RngError::Unavailable))
            ));
        }
    }

    /// A caller-supplied [`EntropySource`] (here an HMAC-DRBG behind a mutex)
    /// must feed every server-side random draw - server random, ephemeral
    /// (EC)DHE key, signature salts - so a full TLS 1.3 handshake completes
    /// with `Config::rng` set instead of the default `OsRng`.
    #[test]
    fn server_drives_handshake_from_injected_entropy_source() {
        struct DrbgSource(std::sync::Mutex<HmacDrbg<Sha256>>);
        impl EntropySource for DrbgSource {
            fn fill(&self, dest: &mut [u8]) {
                self.0.lock().unwrap().fill_bytes(dest);
            }
        }

        let mut kg = HmacDrbg::<Sha256>::new(b"rng-inject-leaf", b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut kg).unwrap();
        let name = DistinguishedName::common_name("rng.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            false,
            &["rng.example"],
        )
        .unwrap();

        let source: alloc::sync::Arc<dyn EntropySource> = alloc::sync::Arc::new(DrbgSource(
            std::sync::Mutex::new(HmacDrbg::<Sha256>::new(b"entropy-source", b"nonce", &[])),
        ));
        let server_cfg = Config::builder()
            .tls_only()
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![cert.to_der().to_vec()],
                super::super::config::SigningKey::Ecdsa(key),
            )
            .rng(source)
            .build()
            .unwrap();
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("rng.example")
            .build()
            .unwrap();

        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        // Pump client <-> server until both sides finish (TLS 1.3 is 1-RTT, so
        // a handful of iterations is plenty).
        for _ in 0..16 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            loop {
                let out = server.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                client.feed(&out).unwrap();
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(
            client.is_handshake_complete() && server.is_handshake_complete(),
            "TLS 1.3 handshake must complete using the injected EntropySource"
        );
    }

    /// A self-signed ECDSA P-256 leaf + its key (seeded for reproducibility),
    /// for external-signing tests. `cn` is used as both the subject CN and the
    /// single DNS SAN.
    fn ecdsa_identity(seed: &[u8], cn: &str) -> (BoxedEcdsaPrivateKey, Vec<u8>) {
        let mut kg = HmacDrbg::<Sha256>::new(seed, b"nonce", &[]);
        let key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut kg).unwrap();
        let name = DistinguishedName::common_name(cn);
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cert = Certificate::self_signed_general(
            &CertSigner::Ecdsa(&key),
            &name,
            &validity,
            1,
            // This fixture uses a CA certificate trusted by exact fingerprint.
            true,
            &[cn],
        )
        .unwrap();
        (key, cert.to_der().to_vec())
    }

    /// A self-signed ECDSA P-256 leaf + its key, for external-signing tests.
    fn ecdsa_p256_identity() -> (BoxedEcdsaPrivateKey, Vec<u8>) {
        ecdsa_identity(b"ext-sign-leaf", "ext.example")
    }

    /// A TLS 1.3 server using `SigningKey::External` completes the handshake
    /// when the caller fulfils the `signature_request` out-of-band (here with
    /// an in-process ECDSA key standing in for an HSM). Completion implies the
    /// client verified the externally-produced CertificateVerify, so the
    /// suspend/resume produces a wire-valid signature.
    #[test]
    fn server_external_signing_round_trips() {
        const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
        let (key, leaf) = ecdsa_p256_identity();

        let server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![leaf],
                super::super::config::SigningKey::External {
                    schemes: alloc::vec![ECDSA_SECP256R1_SHA256],
                },
            )
            .build()
            .unwrap();
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("ext.example")
            .build()
            .unwrap();

        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        let mut signed = false;
        for _ in 0..32 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            // Fulfil a pending external signature: sign exactly as the in-process
            // ECDSA path would (P-256 → ECDSA-SHA256, DER-encoded).
            if let Some(req) = server.signature_request() {
                assert_eq!(req.scheme, ECDSA_SECP256R1_SHA256);
                let sig = key.sign::<Sha256>(&req.message).unwrap().to_der();
                server.provide_signature(sig).unwrap();
                signed = true;
            }
            loop {
                let out = server.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                client.feed(&out).unwrap();
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(
            signed,
            "the server must have requested an external signature"
        );
        assert!(
            client.is_handshake_complete() && server.is_handshake_complete(),
            "external-signed TLS 1.3 handshake must complete and verify"
        );
    }

    /// mTLS with an **external client** key: the client's `CertificateVerify`
    /// is produced out-of-band via the suspend/resume API, and the server (which
    /// requires and verifies client auth) completes the handshake - proving the
    /// externally-produced client signature verified.
    #[test]
    fn client_mtls_external_signing_round_trips() {
        const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
        let (server_key, server_leaf) = ecdsa_identity(b"mtls-server", "srv.example");
        let (client_key, client_leaf) = ecdsa_identity(b"mtls-client", "cli.example");

        // Server: inline identity; requires + verifies client auth against the
        // client's self-signed cert as trust anchor.
        let mut roots = crate::tls::RootCertStore::new();
        roots.add_der(client_leaf.clone()).unwrap();
        let server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![server_leaf],
                super::super::config::SigningKey::Ecdsa(server_key),
            )
            .client_auth(crate::tls::ClientAuth::new(roots, true))
            .build()
            .unwrap();

        // Client: external identity; does not verify the server here.
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("srv.example")
            .identity(
                alloc::vec![client_leaf],
                super::super::config::SigningKey::External {
                    schemes: alloc::vec![ECDSA_SECP256R1_SHA256],
                },
            )
            .build()
            .unwrap();

        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        let mut signed = false;
        for _ in 0..32 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            loop {
                let out = server.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                client.feed(&out).unwrap();
            }
            // The client suspends to sign its own CertificateVerify.
            if let Some(req) = client.signature_request() {
                assert_eq!(req.scheme, ECDSA_SECP256R1_SHA256);
                let sig = client_key.sign::<Sha256>(&req.message).unwrap().to_der();
                client.provide_signature(sig).unwrap();
                signed = true;
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(
            signed,
            "the client must have requested an external signature"
        );
        assert!(
            client.is_handshake_complete() && server.is_handshake_complete(),
            "external-signed client mTLS handshake must complete and verify"
        );
    }

    /// If the client offers no signature scheme the external key advertises,
    /// the server aborts the handshake (handshake_failure) rather than stalling.
    #[test]
    fn server_external_signing_rejects_disjoint_schemes() {
        // The server has a valid P-256 scheme but the client only offers Ed25519.
        const UNOFFERED: u16 = 0x0403;
        let (_key, leaf) = ecdsa_p256_identity();
        let server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .identity(
                alloc::vec![leaf],
                super::super::config::SigningKey::External {
                    schemes: alloc::vec![UNOFFERED],
                },
            )
            .build()
            .unwrap();
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .signature_policy(crate::signature_registry::SignaturePolicy::empty().permit("ed25519"))
            .verify_certificates(false)
            .server_name("ext.example")
            .build()
            .unwrap();
        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        let ch = client.pop().unwrap();
        // The server rejects the ClientHello: no scheme its key can produce was
        // offered. It must error, not suspend awaiting a signature.
        let res = server.feed(&ch);
        assert!(
            res.is_err(),
            "disjoint signature schemes must fail the handshake"
        );
        assert!(server.signature_request().is_none());
    }

    /// `Connection::drive()` brokers an in-process key through the transparent
    /// `HandshakeSigner` path (via `LocalSigner`) without ever yielding `WantSigner`:
    /// the same loop a device key would use also completes a normal handshake.
    #[test]
    fn drive_with_local_signer_completes_without_signer_step() {
        use super::super::signer::LocalSigner;
        use alloc::sync::Arc;

        let (key, leaf) = ecdsa_p256_identity();
        let server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .private_key(
                alloc::vec![leaf],
                Arc::new(LocalSigner::new(super::super::config::SigningKey::Ecdsa(
                    key,
                ))),
            )
            .build()
            .unwrap();
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("ext.example")
            .build()
            .unwrap();

        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        // Drive the server via drive(); the client via the plain loop.
        let mut saw_signer_step = false;
        for _ in 0..32 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            // Pump the server with drive() until it needs peer bytes / is done.
            loop {
                match server.drive().unwrap() {
                    Step::WantWrite => {
                        let out = server.pop().unwrap();
                        if out.is_empty() {
                            break;
                        }
                        client.feed(&out).unwrap();
                    }
                    Step::WantSigner(_) => saw_signer_step = true,
                    Step::WantRead | Step::Complete => break,
                }
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(
            !saw_signer_step,
            "an in-process LocalSigner must never yield WantSigner"
        );
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
    }

    #[test]
    fn local_signer_rejects_wrong_schemes_and_uses_supplied_entropy() {
        use crate::rng::RngError;
        use crate::tls::{HandshakeSigner, LocalSigner, SigningKey};
        struct Unavailable;
        impl EntropySource for Unavailable {
            fn fill(&self, _: &mut [u8]) {
                panic!("unexpected infallible entropy draw")
            }
            fn try_fill(&self, _: &mut [u8]) -> Result<(), RngError> {
                Err(RngError::Unavailable)
            }
        }
        let ec = LocalSigner::new(SigningKey::Ecdsa(ecdsa_p256_identity().0));
        let ed = LocalSigner::new(SigningKey::Ed25519(
            crate::ec::Ed25519PrivateKey::from_bytes([1; 32]),
        ));
        let rsa = LocalSigner::new(SigningKey::Rsa(
            crate::rsa::BoxedRsaPrivateKey::from_pkcs1_der(
                &crate::test_util::rsa_test_key_a().to_pkcs1_der(),
            )
            .unwrap(),
        ));
        for (signer, scheme) in [
            (&ec, 0x0503),
            (&ec, 0x0807),
            (&ed, 0x0403),
            (&rsa, 0x0401),
            (&rsa, 0xffff),
        ] {
            assert_eq!(
                signer.start_sign(scheme, b"message", &Unavailable).err(),
                Some(Error::UnsupportedSignatureScheme(scheme))
            );
        }
        assert_eq!(
            rsa.start_sign(0x0806, b"message", &Unavailable).err(),
            Some(Error::Entropy(RngError::Unavailable))
        );
    }

    /// A `LocalSigner` around an RSA key advertises both RSA-PSS families,
    /// and the server engine narrows them to the one the leaf's SPKI form
    /// permits (RFC 8446 §4.2.3): installed with an `id-RSASSA-PSS` leaf
    /// pinned to SHA-384 the server signs `rsa_pss_pss_sha384`, with an
    /// `rsaEncryption` leaf the client can select any PSS digest. It verifies the
    /// CertificateVerify under the leaf key - which refuses the other
    /// family - so a completed handshake pins the choice.
    #[test]
    fn local_signer_rsa_follows_the_leaf_spki_form() {
        use super::super::signer::{HandshakeSigner, LocalSigner};
        use crate::rsa::BoxedRsaPrivateKey;
        use crate::x509::{CertSigner, Certificate, DistinguishedName, PssHash, Time, Validity};
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicUsize, Ordering};

        struct CountingEntropy(AtomicUsize);
        impl EntropySource for CountingEntropy {
            fn fill(&self, dest: &mut [u8]) {
                self.try_fill(dest).unwrap();
            }

            fn try_fill(&self, dest: &mut [u8]) -> Result<(), crate::rng::RngError> {
                self.0.fetch_add(1, Ordering::Relaxed);
                crate::rng::OsRng.try_fill_bytes(dest)
            }
        }

        let key = crate::test_util::rsa_test_key_a();
        let boxed = BoxedRsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
        let name = DistinguishedName::common_name("ext.example");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let pss_leaf = Certificate::self_signed_general(
            &CertSigner::RsaPss(&boxed, PssHash::Sha384),
            &name,
            &validity,
            1,
            false,
            &["ext.example"],
        )
        .unwrap()
        .to_der()
        .to_vec();
        let rsae_leaf = Certificate::self_signed_general(
            &CertSigner::Rsa(&boxed),
            &name,
            &validity,
            2,
            false,
            &["ext.example"],
        )
        .unwrap()
        .to_der()
        .to_vec();
        let signer: Arc<dyn HandshakeSigner> = Arc::new(LocalSigner::new(
            super::super::config::SigningKey::Rsa(boxed),
        ));
        assert_eq!(
            signer.schemes(),
            [0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B]
        );

        use crate::signature_registry::SignaturePolicy;
        for (leaf, policy, expected) in [
            (pss_leaf, SignaturePolicy::modern(), 0x080a),
            (rsae_leaf.clone(), SignaturePolicy::modern(), 0x0804),
            (
                rsae_leaf.clone(),
                SignaturePolicy::empty().permit("rsa-pss-rsae-sha384"),
                0x0805,
            ),
            (
                rsae_leaf,
                SignaturePolicy::empty().permit("rsa-pss-rsae-sha512"),
                0x0806,
            ),
        ] {
            let entropy = Arc::new(CountingEntropy(AtomicUsize::new(0)));
            let source = Arc::clone(&entropy);
            let server_cfg = Config::builder()
                .rng(source)
                .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                .try_private_key(alloc::vec![leaf], Arc::clone(&signer))
                .unwrap()
                .build()
                .unwrap();
            let client_cfg = Config::builder()
                .rng(Arc::new(crate::rng::OsRng))
                .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
                .signature_policy(policy)
                .verify_certificates(false)
                .server_name("ext.example")
                .build()
                .unwrap();
            let mut server = Connection::server(&server_cfg).unwrap();
            let mut client = Connection::client(&client_cfg).unwrap();
            // The server side goes through `drive()`, which brokers the
            // signer; the client through the plain loop.
            let mut observed_signature = false;
            for _ in 0..32 {
                loop {
                    let out = client.pop().unwrap();
                    if out.is_empty() {
                        break;
                    }
                    server.feed(&out).unwrap();
                }
                loop {
                    let signing = server.signature_request().is_some();
                    let before = entropy.0.load(Ordering::Relaxed);
                    let step = server.drive().unwrap();
                    if signing {
                        observed_signature = true;
                        assert!(entropy.0.load(Ordering::Relaxed) > before);
                    }
                    match step {
                        Step::WantWrite => {
                            let out = server.pop().unwrap();
                            if out.is_empty() {
                                break;
                            }
                            client.feed(&out).unwrap();
                        }
                        Step::WantSigner(_) => panic!("LocalSigner never yields WantSigner"),
                        Step::WantRead | Step::Complete => break,
                    }
                }
                if client.is_handshake_complete() && server.is_handshake_complete() {
                    break;
                }
            }
            assert!(observed_signature);
            assert_eq!(client.peer_signature_scheme(), Some(expected));
            assert!(client.is_handshake_complete() && server.is_handshake_complete());
        }
    }

    /// A device-backed `HandshakeSigner` whose `SignOp` returns `Pending` once
    /// (exposing a real, readable fd) before producing the signature drives a
    /// full handshake through `drive()` - exercising the `WantSigner` path and
    /// `Readiness::wait()`. The "device" is an in-process ECDSA key behind a
    /// `UnixStream` whose peer end is pre-armed so `wait()` returns at once.
    #[cfg(unix)]
    #[test]
    fn drive_with_device_signer_round_trips() {
        use super::super::signer::{HandshakeSigner, Readiness, SignOp, SignProgress};
        use alloc::sync::Arc;
        use std::os::fd::{AsFd, AsRawFd};
        use std::os::unix::net::UnixStream;

        const ECDSA_SECP256R1_SHA256: u16 = 0x0403;

        struct DeviceKey {
            key: BoxedEcdsaPrivateKey,
        }
        struct DeviceOp {
            key: BoxedEcdsaPrivateKey,
            message: Vec<u8>,
            // `near` is the fd we expose; `_far` keeps the peer end (and its
            // pre-written byte) alive so `near` stays readable.
            near: Readiness,
            _far: UnixStream,
            polled: bool,
        }
        impl HandshakeSigner for DeviceKey {
            fn schemes(&self) -> Vec<u16> {
                alloc::vec![ECDSA_SECP256R1_SHA256]
            }
            #[expect(
                clippy::unwrap_in_result,
                reason = "A failing local socket pair indicates a fixture failure rather than a signature verdict"
            )]
            fn start_sign(
                &self,
                _scheme: u16,
                message: &[u8],
                _entropy: &dyn EntropySource,
            ) -> Result<Box<dyn SignOp>, Error> {
                use std::io::Write;
                let (near, mut far) = UnixStream::pair().unwrap();
                // Pre-arm: a byte already waiting makes `near` readable, so the
                // test's wait() returns immediately (no real device latency).
                far.write_all(b"x").unwrap();
                Ok(Box::new(DeviceOp {
                    key: self.key.clone(),
                    message: message.to_vec(),
                    near: Readiness::new(near.into()),
                    _far: far,
                    polled: false,
                }))
            }
        }
        impl SignOp for DeviceOp {
            #[expect(
                clippy::unwrap_in_result,
                reason = "Failure of the fixture signer to produce a signature must fail the test"
            )]
            fn resume(&mut self) -> Result<SignProgress, Error> {
                if !self.polled {
                    // First step: not ready yet - make the caller wait.
                    self.polled = true;
                    return Ok(SignProgress::Pending);
                }
                let sig = self.key.sign::<Sha256>(&self.message).unwrap().to_der();
                Ok(SignProgress::Done(sig))
            }
            fn readiness(&self) -> Option<Readiness> {
                Some(self.near.clone())
            }
        }

        let (key, leaf) = ecdsa_p256_identity();
        // Retain a reactor token past the lifetime of the device operation.
        let device = DeviceKey { key: key.clone() };
        let op = device
            .start_sign(ECDSA_SECP256R1_SHA256, b"test", &crate::rng::OsRng)
            .unwrap();
        let token = op.readiness().unwrap();
        drop(op);
        let mut byte = [0];
        let mut socket = UnixStream::from(token.as_fd().try_clone_to_owned().unwrap());
        std::io::Read::read_exact(&mut socket, &mut byte).unwrap();
        assert_eq!(&byte, b"x");
        let server_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .private_key(alloc::vec![leaf], Arc::new(DeviceKey { key }))
            .build()
            .unwrap();
        let client_cfg = Config::builder()
            .rng(alloc::sync::Arc::new(crate::rng::OsRng))
            .versions(ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_3)
            .verify_certificates(false)
            .server_name("ext.example")
            .build()
            .unwrap();

        let mut server = Connection::server(&server_cfg).unwrap();
        let mut client = Connection::client(&client_cfg).unwrap();

        let mut waited = false;
        for _ in 0..32 {
            loop {
                let out = client.pop().unwrap();
                if out.is_empty() {
                    break;
                }
                server.feed(&out).unwrap();
            }
            loop {
                match server.drive().unwrap() {
                    Step::WantWrite => {
                        let out = server.pop().unwrap();
                        if out.is_empty() {
                            break;
                        }
                        client.feed(&out).unwrap();
                    }
                    Step::WantSigner(r) => {
                        if let Some(r) = r {
                            // Exercise the async-facing seam too: the std fd
                            // traits must yield the same valid descriptor an
                            // `AsyncFd`/`SourceFd` would register.
                            assert!(r.as_raw_fd() >= 0);
                            assert_eq!(r.as_fd().as_raw_fd(), r.as_raw_fd());
                            // Then the sync path: block until readable.
                            r.wait().unwrap();
                            waited = true;
                        }
                    }
                    Step::WantRead | Step::Complete => break,
                }
            }
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        assert!(waited, "the device SignOp must have suspended on its fd");
        assert!(
            client.is_handshake_complete() && server.is_handshake_complete(),
            "device-signed handshake must complete and verify"
        );
    }

    #[test]
    fn malformed_alert_level_sends_decode_error_on_every_engine() {
        let malformed = [21, 3, 3, 0, 2, 7, 90];
        for mut peer in [
            Connection::client(&tls12_client_cfg()).unwrap(),
            Connection::client(&tls13_client_cfg(None)).unwrap(),
            Connection::server(&tls12_server_cfg()).unwrap(),
            Connection::server(&tls13_server_cfg(false)).unwrap(),
        ] {
            // Drain the ClientHello, if any.
            drop(peer.pop());
            assert_eq!(peer.feed(&malformed), Err(Error::Decode));
            let reply = peer.pop().unwrap();
            assert_eq!(reply[0], 21);
            assert_eq!(&reply[3..], &[0, 2, 2, 50]);
            assert!(!peer.received_close_notify());
            assert!(peer.drive().is_err());
        }
    }

    /// A plaintext `close_notify` record injected before the handshake
    /// completes must be a hard error on every engine, and must never make
    /// the connection report a completed (i.e. peer-authenticated) handshake
    /// - not even when the caller ignores the error and drives again.
    #[test]
    fn injected_close_notify_before_handshake_never_completes() {
        // A warning-level close_notify in a TLS 1.2 plaintext record.
        const CLOSE_NOTIFY: &[u8] = &[21, 0x03, 0x03, 0, 2, 1, 0];

        let clients = [
            ("client-1.2", tls12_client_cfg()),
            ("client-1.3", tls13_client_cfg(None)),
            ("client-auto", auto_client_cfg()),
        ];
        for (name, cfg) in clients {
            let mut c = Connection::client(&cfg).unwrap();
            // Drain the ClientHello so `drive` cannot report `WantWrite`.
            let _ = c.pop().unwrap();
            assert!(
                matches!(
                    c.feed(CLOSE_NOTIFY),
                    Err(Error::AlertReceived(AlertDescription::CloseNotify))
                ),
                "{name}: pre-handshake close_notify must be fatal"
            );
            assert!(!c.is_handshake_complete(), "{name}");
            assert!(!c.received_close_notify(), "{name}");
            assert!(c.peer_certificates().is_empty(), "{name}");
            // A caller that ignores the error must not be told all is well.
            assert!(c.drive().is_err(), "{name}");
            assert!(c.send(b"secret").is_err(), "{name}");
        }

        let servers = [
            ("server-1.2", tls12_server_cfg()),
            ("server-1.3", tls13_server_cfg(false)),
        ];
        for (name, cfg) in servers {
            let mut s = Connection::server(&cfg).unwrap();
            assert!(
                matches!(
                    s.feed(CLOSE_NOTIFY),
                    Err(Error::AlertReceived(AlertDescription::CloseNotify))
                ),
                "{name}: pre-handshake close_notify must be fatal"
            );
            assert!(!s.is_handshake_complete(), "{name}");
            assert!(!s.received_close_notify(), "{name}");
            assert!(s.drive().is_err(), "{name}");
            assert!(s.send(b"secret").is_err(), "{name}");
        }

        // The version-spanning server never even resolves an engine: it must
        // report neither completion nor progress.
        let mut auto = Connection::server(&auto_server_cfg()).unwrap();
        drop(auto.feed(CLOSE_NOTIFY));
        assert!(!auto.is_handshake_complete());
        assert!(auto.send(b"secret").is_err());
    }

    /// The same injection *mid-handshake* (after the ServerHello flight, while
    /// the client is still waiting for the server's Finished) is equally fatal.
    #[test]
    fn close_notify_mid_handshake_is_fatal() {
        const CLOSE_NOTIFY: &[u8] = &[21, 0x03, 0x03, 0, 2, 1, 0];
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        drop(client.drive());
        let ch = client.pop().unwrap();
        server.feed(&ch).unwrap();
        let flight = server.pop().unwrap();
        client.feed(&flight).unwrap();
        assert!(!client.is_handshake_complete());
        assert!(matches!(
            client.feed(CLOSE_NOTIFY),
            Err(Error::AlertReceived(AlertDescription::CloseNotify))
        ));
        assert!(!client.is_handshake_complete());
        // `drive` flushes whatever output the failed connection still has
        // buffered (reporting WantWrite, never progress); once drained it
        // must refuse.
        while client.wants_write() {
            assert!(matches!(client.drive(), Ok(Step::WantWrite)));
            drop(client.pop().unwrap());
        }
        assert!(client.drive().is_err());
        assert!(!client.is_handshake_complete());
    }

    /// A close_notify *after* the handshake completed is still the graceful
    /// shutdown it always was.
    #[test]
    fn close_notify_after_handshake_is_graceful() {
        let mut client = Connection::client(&tls12_client_cfg()).unwrap();
        let mut server = Connection::server(&tls12_server_cfg()).unwrap();
        drive_pair(&mut client, &mut server);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        server.close().unwrap();
        let bye = server.pop().unwrap();
        client.feed(&bye).unwrap();
        assert!(client.received_close_notify());
        // Completion reporting is sticky: the handshake really did complete.
        assert!(client.is_handshake_complete());
    }
}
