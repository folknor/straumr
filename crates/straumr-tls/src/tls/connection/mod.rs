//! The public [`Connection`] over the TLS 1.2 and TLS 1.3 engines.
//!
//! Every per-(version, role) engine lives behind one state-machine-pump
//! API: [`Connection::drive`], [`feed`](Connection::feed),
//! [`pop`](Connection::pop), [`send`](Connection::send) and
//! [`recv`](Connection::recv). The facade drives them through one
//! interface (`engine`); a version-spanning connection starts on a version
//! selector (`select`) that hands over the engine the peer's hello decides
//! on. `translate` turns a [`Config`] into the engines' configurations, and
//! `resumption` owns the evidence a resumed session is checked against.

use crate::signature_registry::SignatureScheme;
use crate::tls::SupportedCipherSuite;
use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::rng::{CryptoRng, RngCore};

use super::config::Versions;
use super::config::{Config, ConfigError};
use super::error::{AlertDescription, Error};
use super::groups::NamedGroup;
use super::version::ProtocolVersion;
use alloc::sync::Arc;

mod engine;
pub(crate) mod resumption;
mod select;
#[cfg(test)]
#[path = "../tests/mod.rs"]
mod tests;
pub(crate) mod translate;

use engine::SessionEngine;
pub use resumption::ResumptionSession;
use resumption::{Capture, Evidence};

/// Type-erased RNG the public [`Connection`] hands to its engines: the
/// caller-supplied [`EntropySource`](super::config::EntropySource), wrapped so
/// it satisfies the `R: RngCore + CryptoRng` bound the per-(version, role) engines are
/// generic over (the public enum itself cannot be generic).
///
/// The protocol engines receive the selected source through their constructors.
pub(super) struct ConfigRng(alloc::sync::Arc<dyn super::config::EntropySource>);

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
pub(super) fn config_rng(cfg: &Config) -> Result<ConfigRng, Error> {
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
    pub scheme: SignatureScheme,
    /// The exact bytes to sign: the TLS 1.3 `CertificateVerify` signature input
    /// (the 64-octet pad, context string, `0x00`, and transcript hash).
    pub message: Vec<u8>,
}

#[cfg(test)]
pub(super) fn clock() -> Option<u64> {
    super::Clock::unix_seconds(&super::SystemClock)
}

/// A unified TLS connection (client or server, any supported
/// version).
///
/// Construct via [`Connection::client`] or [`Connection::server`], passing a
/// shared [`super::Config`]. The internal engine is picked from
/// `config.max_version`.
pub struct Connection {
    /// The engine, or the version selector standing in for one.
    engine: Box<dyn SessionEngine>,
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

impl Connection {
    /// Build a client connection for the configured versions and groups.
    pub fn client(config: &Config) -> Result<Self, Error> {
        let plan = config.plan()?;
        if config.server_auth.requires_name() && config.server_name.is_none() {
            return Err(Error::MissingServerName);
        }
        if config.expected_raw_public_keys.is_empty()
            && config
                .server_cert_type_preference
                .as_slice()
                .contains(&super::CertType::RawPublicKey)
        {
            return Err(ConfigError::MissingRawPublicKeyPin.into());
        }
        let prepared = resumption::prepare_client(config);
        let blocks = translate::common(config)
            .client_verifier
            .as_ref()
            .is_some_and(|v| v.blocks());
        let engine: Box<dyn SessionEngine> = match plan.admitted {
            // When the range spans TLS 1.2 and 1.3 (e.g. the default
            // `min 1.2 / max 1.3`), the client speaks first and so must offer
            // both versions in one ClientHello and pick the engine from the
            // ServerHello. Start a 1.3 client emitting a hybrid ClientHello;
            // it downgrades to a 1.2 engine if the server selects 1.2.
            Versions::Both => {
                let t13 = translate::build_tls13_client(config, &prepared)?;
                let downgrade = translate::Downgrade::new(config, &prepared);
                Box::new(select::ClientSelector::new(t13, downgrade))
            }
            Versions::Tls13 => Box::new(translate::build_tls13_client(config, &prepared)?),
            Versions::Tls12 => Box::new(translate::build_tls12_client(config, &prepared)?),
        };
        Ok(Self::assemble(
            engine,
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
        engine: Box<dyn SessionEngine>,
        config: &Config,
        capture: Option<Capture>,
        blocks: bool,
        heard: bool,
    ) -> Self {
        Connection {
            engine,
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

    /// Build a server connection for the versions with usable groups and suites.
    /// Requires `config.identity.is_some()` - except for a server pinned to
    /// TLS 1.3 that serves [external PSKs](Config::external_psks) only (RFC
    /// 8446 §2.2: a PSK handshake sends no certificate).
    pub fn server(config: &Config) -> Result<Self, Error> {
        let plan = config.plan()?;
        if config.identity.is_none()
            && (config.external_psks.is_empty() || config.min_version != ProtocolVersion::TLSv1_3)
        {
            return Err(ConfigError::MissingIdentity.into());
        }
        // The server serves the versions its suite list leaves usable (see
        // `VersionPlan::usable`). When that is both, the engine cannot be
        // chosen from config alone - a 1.2-only client offers no
        // `supported_versions`, so the version is decided from the first
        // ClientHello. Defer construction: hold both shared engine
        // configurations and let the selector build the ONE matching engine
        // after peeking the ClientHello.
        let engine: Box<dyn SessionEngine> = match plan.usable {
            Versions::Both => Box::new(select::ServerSelector::new(select::PendingServer {
                tls13: translate::server13(config),
                tls12: translate::server12(config),
                rng: config_rng(config)?,
            })),
            Versions::Tls13 => Box::new(translate::build_tls13_server(config)?),
            Versions::Tls12 => Box::new(translate::build_tls12_server(config)?),
        };
        Ok(Self::assemble(engine, config, None, false, false))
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
            return if self.engine.wants_write() {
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
        if self.engine.wants_write() {
            Ok(Step::WantWrite)
        } else if self.engine.is_handshake_complete() {
            Ok(Step::Complete)
        } else if !self.engine.is_handshaking() {
            // Closed without ever completing: the handshake failed.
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
        if let Some(op) = self.active_sign.as_mut() {
            match op.resume()? {
                super::signer::SignProgress::Pending => {
                    return Ok(Some(Step::WantSigner(op.readiness())));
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
        self.engine
            .pending_signature()
            .map(|(scheme, message)| SignatureRequest { scheme, message })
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
        let r = self.engine.provide_signature(&signature);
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
        loop {
            let (chunk, tail) = rest.split_at(rest.len().min(super::limits::FEED_CHUNK));
            if let Err(e) = self.feed_chunk(chunk) {
                self.fail();
                return Err(e);
            }
            rest = tail;
            if rest.is_empty() {
                break;
            }
        }
        self.lifecycle = Lifecycle::Open;
        Ok(wire_in.len())
    }

    /// One chunk into the engine. A selector that decided during it hands
    /// over its engine whether or not the chunk processed: that engine owns
    /// the alert it queued and any data it already authenticated.
    fn feed_chunk(&mut self, wire_in: &[u8]) -> Result<(), Error> {
        let r = self.engine.feed(wire_in);
        if let Some(engine) = self.engine.resolve() {
            self.engine = engine;
        }
        r
    }

    /// Wire bytes the engine wants to send to the peer. This is a
    /// contiguous stream slice.
    pub fn pop(&mut self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.engine.write_into(&mut out);
        Ok(out)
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
        self.engine.send(app)
    }

    /// Wire bytes queued for the peer and not yet drained by
    /// [`pop`](Self::pop).
    pub fn pending_output(&self) -> usize {
        self.engine.pending_output()
    }

    /// App bytes out (post-handshake).
    pub fn recv(&mut self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        self.engine.take_received_into(&mut out);
        Ok(out)
    }

    /// [`recv`](Self::recv) appending to `out` instead of returning a new
    /// buffer; returns the number of bytes appended. Into an empty `out` the
    /// engine's buffer and `out` trade places, so a caller that empties and
    /// reuses one buffer reads records without allocating or freeing.
    pub fn recv_into(&mut self, out: &mut Vec<u8>) -> Result<usize, Error> {
        Ok(self.engine.take_received_into(out))
    }

    /// [`pop`](Self::pop) appending to `out` instead of returning a new
    /// buffer, and returning the number of bytes appended (0 when nothing is
    /// pending). Into an empty `out` the buffers trade places, as in
    /// [`recv_into`](Self::recv_into), so the engine keeps an allocation to
    /// seal the next records into.
    pub fn pop_into(&mut self, out: &mut Vec<u8>) -> Result<usize, Error> {
        Ok(self.engine.write_into(out))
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
        Ok(self.engine.take_early_data())
    }

    /// Exports keying material bound to this connection (RFC 8446 §7.5 for
    /// TLS 1.3, RFC 5705 for TLS 1.2). `label` and `context` namespace
    /// the output; `out` is filled with `out.len()` bytes derived from the
    /// connection's master/exporter secret. An empty `context` means no
    /// context on TLS 1.2, matching TLS 1.3, which always carries one.
    /// Available once the handshake has completed; an error is returned if
    /// called too early.
    pub fn tls_exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        self.engine.exporter(label, context, out)
    }

    /// Client 0-RTT: queue application `data` to be sent under the
    /// early-traffic key before `ServerHello` arrives. Valid only on a TLS 1.3
    /// client whose [`super::ConfigBuilder::resumption_session`] enabled 0-RTT
    /// (the stored session carried a non-zero `max_early_data_size`); any other
    /// engine returns [`Error::InappropriateState`]. See the 0-RTT replay
    /// caveat in the crate docs - early data is replayable.
    /// A write exceeding the remaining ticket allowance returns
    /// [`Error::EarlyDataLimit`] without queuing any bytes or spending credit.
    pub fn write_early_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if self.lifecycle != Lifecycle::Open {
            return Err(Error::InappropriateState);
        }
        self.engine.write_early_data(data)
    }

    /// Client only: move out a [`ResumptionSession`] derived from a
    /// `NewSessionTicket` the server sent, for resumption on a later
    /// connection (feed it back via
    /// [`super::ConfigBuilder::resumption_session`]). Returns `None` on a
    /// server engine, or when the server issued no resumable ticket.
    pub fn take_session(&mut self) -> Option<ResumptionSession> {
        let kind = self.engine.take_session()?;
        let capture = self.capture.as_ref()?;
        let evidence = if self.resumed() {
            capture.offered.clone()?
        } else {
            let peer = self.established();
            Arc::new(Evidence {
                issued: capture.issued,
                verified: capture.verified,
                chain: self.peer_certificates().cloned(),
                ocsp: peer
                    .as_ref()
                    .map_or_else(Vec::new, |p| p.peer_ocsp_responses.to_vec()),
                crl: peer.and_then(|p| p.peer_stapled_crl).map(<[u8]>::to_vec),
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
        Ok(self.engine.export_established()?.encode())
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
        let engine: Box<dyn SessionEngine> = match st.version {
            ProtocolVersion::TLSv1_3 => {
                Box::new(super::conn::ServerConnection::import_established(
                    translate::server13(config)?,
                    config_rng(config)?,
                    &st,
                )?)
            }
            ProtocolVersion::TLSv1_2 => {
                Box::new(super::conn::ServerConnection12::import_established(
                    translate::server12(config)?,
                    config_rng(config)?,
                    &st,
                )?)
            }
            _ => return Err(Error::Decode),
        };
        Ok(Self::assemble(engine, config, None, false, true))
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
        self.engine.close_notify()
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
    /// Works in either role, during the handshake or after it, though
    /// `peer_certificates` has nothing to check before the end. The alert is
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
        self.engine.abort(description.for_abort());
        self.lifecycle = Lifecycle::Aborted;
        self.active_sign = None;
        Ok(())
    }

    /// True once the handshake has completed. Not `!is_handshaking`: the
    /// engines also park in their closed state when the handshake *fails*
    /// (a protocol error, or a peer alert - including an injected
    /// pre-handshake `close_notify`). Completion is reported only for a
    /// handshake that really finished, so an attacker cannot make an
    /// unauthenticated connection look established.
    pub fn is_handshake_complete(&self) -> bool {
        self.engine.is_handshake_complete()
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
        self.engine.received_close_notify()
    }

    /// The negotiated wire version, if the handshake has progressed enough
    /// to determine it.
    pub fn negotiated_version(&self) -> Option<ProtocolVersion> {
        self.engine.negotiated().version
    }

    /// IANA cipher-suite identifier of the negotiated suite. `None`
    /// until the handshake has advanced far enough to fix the suite
    /// (ServerHello processed on the client, ClientHello processed on
    /// the server).
    pub fn negotiated_cipher_suite(&self) -> Option<SupportedCipherSuite> {
        self.engine.negotiated().cipher_suite
    }

    /// The IANA name of the negotiated cipher suite, or `None` until the
    /// suite is fixed.
    pub fn negotiated_cipher_suite_name(&self) -> Option<&'static str> {
        self.negotiated_cipher_suite()
            .map(SupportedCipherSuite::name)
    }

    /// The negotiated ALPN protocol, if any.
    pub fn alpn_selected(&self) -> Option<&[u8]> {
        self.engine.negotiated().alpn
    }

    /// Server-side: the SNI host_name the client offered in the ClientHello
    /// `server_name` extension (RFC 6066 §3). `None` for client engines,
    /// or when the peer omitted the extension. Available once the ClientHello has been processed.
    pub fn peer_server_name(&self) -> Option<&str> {
        self.engine.peer_server_name()
    }

    /// The peer's certificate chain (leaf first, DER), or its one raw public
    /// key. A resumed client reports the chain of the session it resumed.
    ///
    /// `None` when the peer presented neither, and until the handshake has
    /// [completed](Self::is_handshake_complete): a chain that is still to be
    /// judged, or that failed, is not reported. To see a certificate chain
    /// during the handshake, install a
    /// [`CertificateVerifier`](super::CertificateVerifier). Completion does
    /// not mean trust where the configuration turned verification off.
    pub fn peer_certificates(&self) -> Option<&crate::tls::CertChain> {
        if let Some(e) = self.resumed_evidence() {
            return e.chain.as_ref();
        }
        self.established()?.peer_certificates
    }

    /// The key-exchange group the handshake used: the group of the
    /// ServerHello `key_share` on (D)TLS 1.3, the `ServerKeyExchange` curve
    /// on (D)TLS 1.2. `None` until the handshake has fixed it and on a
    /// resumed TLS 1.2 session (no key exchange).
    pub fn negotiated_group(&self) -> Option<NamedGroup> {
        self.engine
            .negotiated()
            .group
            .and_then(NamedGroup::from_wire)
    }

    /// The IANA `SignatureScheme` code point (RFC 8446 §4.2.3; RFC 8422
    /// §5.1.3 for `ed25519` / `ed448` on 1.2) the peer's handshake signature
    /// was verified under: the server's `CertificateVerify` on a (D)TLS 1.3
    /// client, its `ServerKeyExchange` on a (D)TLS 1.2 client, the client's
    /// `CertificateVerify` on a server that requested and received client
    /// authentication. `None` before that signature was verified, on a
    /// resumed session (no signature), and on a server the client did not
    /// authenticate to.
    pub fn peer_signature_scheme(&self) -> Option<SignatureScheme> {
        self.engine.negotiated().peer_signature_scheme
    }

    /// `true` when a TLS 1.3 HelloRetryRequest was part of this handshake
    /// (received, on a client; sent, on a server) - RFC 8446 §4.1.4.
    pub fn hello_retry_request_used(&self) -> bool {
        self.engine.negotiated().hello_retry_request
    }

    /// The key-exchange mode of the TLS 1.3 PSK this handshake used (RFC
    /// 8446 §4.2.9) - a resumption ticket or an external PSK - or `None`
    /// when it used no PSK (a full handshake, or TLS 1.2).
    pub fn psk_key_exchange_mode(&self) -> Option<super::psk::PskKeyExchangeMode> {
        self.engine.negotiated().psk_mode
    }

    /// The identity of the [external PSK](Config::external_psks) this TLS
    /// 1.3 handshake was authenticated by, or `None` when it selected none
    /// (a certificate handshake, or a resumption).
    pub fn external_psk_identity(&self) -> Option<&[u8]> {
        self.engine.negotiated().external_psk_identity
    }

    /// `true` when the handshake resumed an earlier session: a (D)TLS 1.3
    /// PSK (RFC 8446 §2.2) or a (D)TLS 1.2 session ticket (RFC 5077). A
    /// handshake under an external PSK resumes nothing (see
    /// [`external_psk_identity`](Self::external_psk_identity)).
    pub fn resumed(&self) -> bool {
        self.engine.negotiated().resumed
    }

    /// TLS 1.3 0-RTT: `true` when the server accepted the early data this
    /// client offered, or (on a server) when this server accepted the
    /// client's - RFC 8446 §4.2.10. Early data the server rejected was
    /// never delivered; the client must resend it after the handshake.
    pub fn early_data_accepted(&self) -> bool {
        self.engine.negotiated().early_data_accepted
    }

    /// TLS 1.3 0-RTT: `true` when early data was offered on this
    /// connection - by this client, or by the peer of this server - whether
    /// or not it was then accepted (see
    /// [`early_data_accepted`](Self::early_data_accepted)).
    pub fn early_data_offered(&self) -> bool {
        self.engine.negotiated().early_data_offered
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
        self.engine.request_key_update()
    }

    /// Number of (D)TLS 1.3 `KeyUpdate` messages received from the peer so
    /// far.
    pub fn peer_key_updates(&self) -> u32 {
        self.engine.negotiated().peer_key_updates
    }

    /// Number of TLS 1.3 `KeyUpdate` messages this side has sent so far:
    /// explicit [`request_key_update`](Self::request_key_update) calls,
    /// replies to the peer's `update_requested`, and the engine's automatic
    /// pre-limit rekeys alike.
    pub fn sent_key_updates(&self) -> u32 {
        self.engine.negotiated().sent_key_updates
    }

    /// Whether the completed TLS 1.2 handshake negotiated RFC 7627.
    /// Returns None before completion and for TLS 1.3.
    pub fn extended_master_secret(&self) -> Option<bool> {
        self.engine.negotiated().extended_master_secret
    }

    /// RFC 7250 server certificate format, defaulting to X.509 before selection.
    pub fn negotiated_server_cert_type(&self) -> super::CertType {
        self.engine.negotiated().server_cert_type
    }

    /// RFC 7250 client certificate format, defaulting to X.509 before selection.
    /// A format does not imply the client presented a certificate, or that the
    /// server asked for one.
    pub fn negotiated_client_cert_type(&self) -> super::CertType {
        self.engine.negotiated().client_cert_type
    }

    /// Client: the DER `OCSPResponse` the server stapled (RFC 6066 §8 / RFC
    /// 6960) on the certificate at `index` of
    /// [`peer_certificates`](Self::peer_certificates), when it did. Index 0 is
    /// the leaf, and TLS 1.2 has no place for others. Unverified in platform
    /// and dangerous modes, and on a certificate the path did not need.
    /// A resumed client reports the staples of the session it resumed. `None`
    /// until the handshake has completed.
    pub fn peer_ocsp_response(&self, index: usize) -> Option<&[u8]> {
        let responses = if let Some(e) = self.resumed_evidence() {
            &e.ocsp
        } else {
            self.established()?.peer_ocsp_responses
        };
        responses.get(index)?.as_deref()
    }

    /// RFC 8449: `true` when both sides sent `record_size_limit`, so the
    /// negotiated limits bind this connection. TLS 1.3 only.
    pub fn record_size_limit_negotiated(&self) -> bool {
        self.engine.negotiated().record_size_limit
    }

    /// The engine's report once the handshake has completed. What the peer
    /// presented is private to the engine before that, since the engine keeps
    /// it from before it is judged and still has it after refusing it.
    fn established(&self) -> Option<engine::Negotiated<'_>> {
        self.is_handshake_complete()
            .then(|| self.engine.negotiated())
    }

    fn resumed_evidence(&self) -> Option<&Evidence> {
        if self.is_handshake_complete() && self.resumed() {
            self.capture.as_ref()?.offered.as_deref()
        } else {
            None
        }
    }
}
