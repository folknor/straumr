//! The public [`Connection`] over the TLS 1.2 and TLS 1.3 engines.
//!
//! Every per-(version, role) engine lives behind one state-machine-pump
//! API: [`Connection::drive`], [`feed`](Connection::feed),
//! [`pop`](Connection::pop), [`send`](Connection::send) and
//! [`recv`](Connection::recv). The facade drives them through one
//! interface. Both roles start in `conn::Start`, and the peer hello
//! chooses the engine that consumes the rest of the flight.

use crate::signature_registry::SignatureScheme;
use crate::tls::SupportedCipherSuite;
use alloc::vec::Vec;

use straumr_base::entropy::EntropySource;
use straumr_crypto::rng::{CryptoRng, RngCore};

#[cfg(test)]
use super::config::ClientConfig;
use super::config::ServerConfig;
use super::error::{AlertDescription, Error, InternalFault};
use super::groups::NamedGroup;
use crate::version::ProtocolVersion;
use alloc::sync::Arc;

/// Disposition of a local fatal alert. Queueing does not imply delivery.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[must_use]
pub enum AlertOutcome {
    /// No local fatal alert was requested.
    #[default]
    None,
    /// The alert was added to the outgoing records.
    Queued(AlertDescription),
    /// Our write side was already closed.
    Suppressed(AlertDescription),
    /// A record write failed here or earlier in the flight.
    Failed(AlertDescription),
}

mod engine;
mod session;
#[cfg(test)]
pub(crate) mod tests;

pub use engine::Negotiation;
use engine::SessionEngine;
use session::Session;

/// Type-erased RNG the public [`Connection`] hands to its engines: the
/// caller-supplied [`EntropySource`], wrapped so
/// it satisfies the `R: CryptoRng` bound the per-(version, role) engines are
/// generic over (the public enum itself cannot be generic).
///
/// The protocol engines receive the selected source through their constructors.
pub(crate) struct ConfigRng(alloc::sync::Arc<dyn EntropySource>);

impl ConfigRng {
    pub(super) fn new(source: &Arc<dyn EntropySource>) -> Self {
        Self(Arc::clone(source))
    }
}

impl RngCore for ConfigRng {
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), straumr_crypto::rng::RngError> {
        EntropySource::try_fill(self, dest).map_err(Into::into)
    }
}

/// For a [`HandshakeSigner`](super::HandshakeSigner), which is given the source itself. The
/// failure is reported where it was asked for bytes: an error that a signer returns need
/// not be about this source, and one that copes without it returns none.
impl EntropySource for ConfigRng {
    fn try_fill(&self, dest: &mut [u8]) -> Result<(), straumr_base::entropy::EntropyError> {
        self.0.try_fill(dest).inspect_err(|_| {
            straumr_diagnostics::report!(straumr_diagnostics::EntropyEvent::EntropyUnavailable);
        })
    }
}

// The configured source is contractually a CSPRNG - the caller promises the
// `EntropySource` is cryptographically secure - so it is valid wherever the
// engines require `CryptoRng`.
impl CryptoRng for ConfigRng {}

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
    /// descriptor: wait for the next pause of the one [`SignerPause`](crate::SignerPause) of
    /// this handshake before you call `drive` again, or the loop costs a core. In-process
    /// keys never yield this.
    WantSigner(Option<super::signer::Readiness>),
    /// The handshake is complete; application data may flow.
    Complete,
}

/// A request for an external `CertificateVerify` signature, returned by
/// [`Connection::signature_request`]. The caller signs `message` under the
/// algorithm identified by `scheme` (the signature operation applies the
/// scheme's own hashing/padding) and resumes via
/// [`Connection::provide_signature`].
#[derive(Clone, PartialEq, Eq)]
pub struct SignatureRequest {
    /// IANA `SignatureScheme` code point (RFC 8446 §4.2.3) negotiated for this
    /// handshake - the algorithm the returned signature must use.
    pub scheme: SignatureScheme,
    /// The exact bytes to sign: the TLS 1.3 `CertificateVerify` signature input
    /// (the 64-octet pad, context string, `0x00`, and transcript hash).
    pub message: Vec<u8>,
}

impl core::fmt::Debug for SignatureRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SignatureRequest")
            .field("scheme", &self.scheme)
            .field("message_bytes", &self.message.len())
            .finish()
    }
}

/// Facts both endpoints agree on when a handshake completes. The version is
/// determined by the cipher suite. This carries no claim about trust.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Negotiated {
    pub cipher_suite: SupportedCipherSuite,
    pub group: NamedGroup,
    pub retried: bool,
}
impl Negotiated {
    pub fn version(self) -> ProtocolVersion {
        self.cipher_suite.version()
    }
}

/// What a completed handshake settled, from [`Connection::handshake_info`].
///
/// It says nothing about trust: a configuration without certificate verification
/// completes its handshakes too.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct HandshakeInfo {
    pub negotiated: Negotiated,
    peer_signature_scheme: Option<SignatureScheme>,
}
impl HandshakeInfo {
    pub(crate) fn settled(
        cipher_suite: SupportedCipherSuite,
        group: NamedGroup,
        retried: bool,
        peer_signature_scheme: Option<SignatureScheme>,
    ) -> Self {
        Self {
            negotiated: Negotiated {
                cipher_suite,
                group,
                retried,
            },
            peer_signature_scheme,
        }
    }
    /// The protocol version of the agreed suite.
    pub fn version(self) -> ProtocolVersion {
        self.negotiated.cipher_suite.version()
    }
    /// The cipher suite negotiated by both peers.
    pub fn cipher_suite(self) -> SupportedCipherSuite {
        self.negotiated.cipher_suite
    }
    /// The group of the key exchange.
    pub fn group(self) -> NamedGroup {
        self.negotiated.group
    }
    /// Whether a HelloRetryRequest cost a round trip.
    pub fn retried(self) -> bool {
        self.negotiated.retried
    }
    /// The peer's handshake signature scheme, absent for an unauthenticated client.
    pub fn peer_signature_scheme(self) -> Option<SignatureScheme> {
        self.peer_signature_scheme
    }
}

/// A unified TLS connection (client or server, any supported
/// version).
///
/// Construct via [`Connection::client`] or [`Connection::server`], passing the shared
/// configuration of that role.
pub struct Connection {
    /// The engine, until the connection fails. Handshaking and established are
    /// facts of the engine, and completion stays true across a later failure.
    session: Session,
    broker: super::identity::Broker,
    signer_entropy: ConfigRng,
    /// Wire bytes received, including the last failing input.
    received: usize,
    /// A verifier may wait on disk or network inside `feed`.
    blocks: bool,
    /// The caller has signed by hand. No handshake needs a second signature.
    signed: bool,
}

impl Connection {
    /// A client that offers what [`super::ClientConfig::offer`] says.
    ///
    /// Only a target bound to its peer can start a connection.
    /// Randomness for the first hello can fail with [`Error::Entropy`].
    pub fn client(config: &super::ClientTarget) -> Result<Self, Error> {
        let engines = &config.engines;
        let start = super::conn::Start::client(config)?;
        Ok(Connection {
            session: Session::new(start),
            broker: engines.broker(),
            signer_entropy: ConfigRng::new(&engines.common.rng),
            received: 0,
            blocks: engines.common.trust.auth().blocks(),
            signed: false,
        })
    }

    /// Whether [`feed`](Self::feed) can wait on disk or network during the
    /// handshake, because the verifier that is asked about the peer
    /// [blocks](super::CertificateVerifier::blocks). An async driver then
    /// feeds handshake bytes on another thread.
    pub fn verifier_blocks(&self) -> bool {
        self.blocks
    }

    /// A server that waits for a client. Everything it could fail for was found when the
    /// configuration was built.
    pub fn server(config: &ServerConfig) -> Self {
        Self::starting_server(config, super::conn::Start::server(config), 0)
    }

    pub(super) fn starting_server(
        config: &ServerConfig,
        start: super::conn::Start,
        received: usize,
    ) -> Self {
        let engines = &config.engines;
        let judge = engines.common.client_auth.as_ref();
        Connection {
            session: Session::new(start),
            broker: engines.broker.clone(),
            signer_entropy: ConfigRng::new(&engines.common.rng),
            received,
            blocks: judge.is_some_and(|auth| auth.anchored.blocks()),
            signed: false,
        }
    }

    /// Drive the handshake forward, transparently brokering the identity
    /// signature through the [`HandshakeSigner`](super::HandshakeSigner) of an
    /// [`Identity::with_signer`](super::Identity::with_signer).
    ///
    /// Service peer I/O on `WantRead` or `WantWrite`. On `WantSigner`, wait
    /// for the readiness of the device, or for a [`SignerPause`](crate::SignerPause) if it has
    /// none, then call `drive` again.
    ///
    /// With a [`SigningKey::External`](super::SigningKey::External) nobody signs in here. This
    /// then fails with [`Error::ManualSignatureRequired`] as often as it is called, until
    /// the caller has answered [`signature_request`](Self::signature_request) with
    /// [`provide_signature`](Self::provide_signature). That error alone leaves the connection
    /// as it was. Output can be waiting for [`pop`](Self::pop) at the same time.
    ///
    /// If the signer fails, or what it signed is no signature by the key of the leaf, the
    /// connection is over. The peer is told `internal_error`, which waits for `pop`. The
    /// certificate of a client goes out only with its signature, so a server does not see
    /// whose it did not get. That of a server goes out before.
    ///
    /// A blocking handshake with automatic signing. On a TLS failure, try
    /// to deliver any queued alert and preserve the original error. The errors of `sock` and of the
    /// signer's descriptor go out as they are: if one of them can be a TLS error of its own, wrap it, or
    /// [`Error::of`] takes it for one of this connection.
    ///
    /// ```
    /// use std::io::{self, ErrorKind, Read, Write};
    /// use straumr_tls::{SignerPause, tls::{Connection, Error, Step}};
    ///
    /// fn handshake(conn: &mut Connection, sock: &mut (impl Read + Write)) -> io::Result<()> {
    ///     let mut buf = [0u8; 16 * 1024];
    ///     let mut signer = SignerPause::default();
    ///     let failure = loop {
    ///         match conn.drive() {
    ///             Ok(Step::WantWrite) => {
    ///                 sock.write_all(&conn.pop())?;
    ///                 sock.flush()?;
    ///             }
    ///             Ok(Step::WantRead) => {
    ///                 let n = sock.read(&mut buf)?;
    ///                 if n == 0 {
    ///                     return Err(Error::Truncated.into_io());
    ///                 }
    ///                 if let Err(error) = conn.feed(&buf[..n]) {
    ///                     break error;
    ///                 }
    ///             }
    ///             Ok(Step::WantSigner(Some(r))) => r.wait()?,
    ///             Ok(Step::WantSigner(None)) => std::thread::sleep(signer.pause()),
    ///             Ok(Step::Complete) => return Ok(()),
    ///             Ok(_) => return Err(ErrorKind::Unsupported.into()),
    ///             Err(Error::ManualSignatureRequired) => {
    ///                 return Err(Error::ManualSignatureRequired.into_io());
    ///             }
    ///             Err(error) => break error,
    ///         }
    ///     };
    ///     let _ = sock.write_all(&conn.pop()).and_then(|_| sock.flush());
    ///     Err(failure.into_io())
    /// }
    /// # use straumr_tls::tls::{ClientConfig, ClientPolicy, Trust};
    /// # let trust = Trust::dangerously_accept_invalid_certificates();
    /// # let config = ClientConfig::builder(ClientPolicy::public(), trust)
    /// #     .server_name("example.org").build().unwrap();
    /// # let mut client = Connection::client(&config).unwrap();
    /// # let mut sock = io::Cursor::new(Vec::new());
    /// # let error = handshake(&mut client, &mut sock).unwrap_err();
    /// # assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    /// # assert_eq!(Error::of(&error), Some(&Error::Truncated));
    /// # let mut client = Connection::client(&config).unwrap();
    /// # client.pop();
    /// # let mut sock = io::Cursor::new(vec![b'H']);
    /// # let error = handshake(&mut client, &mut sock).unwrap_err();
    /// # assert_eq!(Error::of(&error), Some(&Error::NotTls));
    /// # assert_eq!(sock.into_inner()[1], 21);
    /// # assert_eq!(client.pending_output(), 0);
    /// ```
    pub fn drive(&mut self) -> Result<Step, Error> {
        self.step().map_err(|failure| failure.error)
    }

    pub(crate) fn drive_stream(&mut self) -> Result<Step, StreamStop> {
        // An automatic driver has no way to supply a manual signature. Check
        // before asking for any peer input, even for optional client auth.
        if self.session.is_live()
            && !self.session.seen().wants_write()
            && !self.is_handshake_complete()
            && !self.signed
            && self.broker.automatic().is_err()
        {
            return Err(StreamStop::abandon(Error::ManualSignatureRequired));
        }
        self.step()
    }

    fn step(&mut self) -> Result<Step, StreamStop> {
        // A failed or aborted connection only flushes what it queued.
        if !self.session.is_live() {
            return if self.session.seen().wants_write() {
                Ok(Step::WantWrite)
            } else {
                Err(StreamStop::abandon(Error::InappropriateState))
            };
        }
        if let Some(step) = self.drive_signer()? {
            return Ok(step);
        }
        // The engine marks the handshake complete when it builds its final
        // flight. Give the caller a chance to send that flight first.
        let engine = self.session.live().map_err(StreamStop::abandon)?;
        if engine.wants_write() {
            Ok(Step::WantWrite)
        } else if engine.is_handshake_complete() {
            Ok(Step::Complete)
        } else if !engine.is_handshaking() {
            // Closed without ever completing: the handshake failed.
            Err(StreamStop::abandon(Error::InappropriateState))
        } else {
            Ok(Step::WantRead)
        }
    }

    /// Ends the connection with a fatal alert, and drops any signing operation in flight.
    /// Nothing happens if it has ended.
    ///
    /// Here and wherever else an operation is let go of, it leaves the connection first
    /// and is dropped last. Neither a panic of the caller's code in the engine nor one of
    /// the operation's own destructor then leaves the other behind.
    fn abort(&mut self, description: AlertDescription) {
        self.session.abort(description);
    }

    fn drive_signer(&mut self) -> Result<Option<Step>, StreamStop> {
        let start = if !self.session.signing_active() {
            if self
                .session
                .live()
                .map_err(StreamStop::abandon)?
                .pending_signature()
                .is_none()
            {
                return Ok(None);
            };
            use super::identity::Broker;
            let signer = match &self.broker {
                Broker::Device(signer) => signer,
                Broker::Manual => return Err(StreamStop::abandon(Error::ManualSignatureRequired)),
                Broker::Inline => {
                    let error = Error::Internal(InternalFault::SigningMode);
                    self.abort(error.alert());
                    return Err(StreamStop::send(error));
                }
            };
            Some(signer)
        } else {
            None
        };
        self.session
            .signing(|engine, op| {
                if let Some(signer) = start {
                    let (scheme, message) = engine
                        .pending_signature()
                        .ok_or(InternalFault::HandshakeState)?;
                    *op = Some(signer.start_sign(scheme, message, &self.signer_entropy)?);
                }
                let device = op.as_mut().ok_or(InternalFault::HandshakeState)?;
                match device.resume()? {
                    super::signer::SignProgress::Pending => {
                        Ok(Some(Step::WantSigner(device.readiness())))
                    }
                    super::signer::SignProgress::Done(sig) => {
                        engine.provide_signature(&sig)?;
                        Ok(None)
                    }
                }
            })
            .map_err(StreamStop::send)
    }

    /// Returns the [`SignatureRequest`] while the handshake is suspended for
    /// a `CertificateVerify` signature. With [`Identity::with_signer`](super::Identity::with_signer)
    /// this includes requests that [`drive`](Self::drive) handles automatically.
    ///
    /// With a manual [`SigningKey::External`](super::SigningKey::External),
    /// after [`feed`](Self::feed) and draining [`pop`](Self::pop),
    /// check this **before** blocking on a peer read. When it is `Some`, sign
    /// `request.message` under `request.scheme` (on a TPM/HSM, synchronously or
    /// `.await`ed) and call [`provide_signature`](Self::provide_signature); the
    /// engine then emits the rest of its flight. At a client that is all of it, the
    /// certificate included.
    pub fn signature_request(&self) -> Option<SignatureRequest> {
        let engine = self.session.live().ok()?;
        engine
            .pending_signature()
            .map(|(scheme, message)| SignatureRequest {
                scheme,
                message: message.to_vec(),
            })
    }

    /// Resumes a handshake suspended by [`signature_request`](Self::signature_request),
    /// supplying the externally-produced `CertificateVerify` signature.
    ///
    /// # Errors
    /// Returns [`Error::InappropriateState`] if the handshake is not currently
    /// awaiting an external signature, which changes nothing. Any other error consumed the
    /// suspended flight, and the connection is failed. The peer is told `internal_error`,
    /// which waits for [`pop`](Self::pop).
    #[expect(
        clippy::needless_pass_by_value,
        reason = "The public signing API takes ownership of the signature supplied by the caller"
    )]
    pub fn provide_signature(&mut self, signature: Vec<u8>) -> Result<(), Error> {
        if self
            .session
            .live()
            .ok()
            .and_then(SessionEngine::pending_signature)
            .is_none()
        {
            return Err(Error::InappropriateState);
        }
        // A brokered signing operation for this flight has nothing left to
        // deliver.
        self.session
            .signing(|engine, _| engine.provide_signature(&signature))?;
        self.signed = true;
        Ok(())
    }

    /// Wire bytes from the peer into the engine. Returns the number of
    /// bytes consumed. An error is terminal even if a prefix was processed.
    /// Do not retry the slice. Drain any pending alert with `pop`. If it was the peer that
    /// ended the connection with an alert, nothing is pending any more, and what was is lost.
    pub fn feed(&mut self, wire_in: &[u8]) -> Result<usize, Error> {
        self.feed_stream(wire_in).map_err(|failure| failure.error)
    }

    pub(crate) fn feed_stream(&mut self, wire_in: &[u8]) -> Result<usize, StreamStop> {
        self.accept_wire(wire_in).map_err(StreamStop::from_peer)
    }

    fn accept_wire(&mut self, wire_in: &[u8]) -> Result<usize, Error> {
        if !self.session.is_live() {
            return Err(Error::InappropriateState);
        }
        if self.received == 0
            && let Some(first) = wire_in.first()
        {
            // Another protocol's text would be taken for a record header and
            // a length that never arrives.
            if !super::codec::could_start_tls(*first) {
                self.abort_with_alert(Error::NotTls.alert());
                return Err(Error::NotTls);
            }
        }
        self.received = self.received.saturating_add(wire_in.len());
        self.session
            .advance(|engine, _| feed_engine(engine, wire_in))?;
        Ok(wire_in.len())
    }

    /// Wire bytes the engine wants to send to the peer. This is a
    /// contiguous stream slice.
    pub fn pop(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        self.session.seen_mut().write_into(&mut out);
        out
    }

    /// App bytes into the engine (post-handshake).
    ///
    /// The sealed records wait in the engine until [`pop`](Self::pop) drains
    /// them, or the peer ends the connection with an alert. When the records (including framing and any key updates)
    /// would take a non-empty queue past 4 MiB, nothing is
    /// queued and [`Error::OutputBufferFull`] is returned. Drain the queue
    /// and send again. An empty queue can take one larger write.
    pub fn send(&mut self, app: &[u8]) -> Result<(), Error> {
        self.session.write(|engine| engine.send(app))
    }

    /// The wire bytes it was ever fed. Before the handshake is complete nothing
    /// is taken out, so it holds no more than that.
    pub(crate) fn wire_received(&self) -> usize {
        self.received
    }

    /// Wire bytes queued for the peer and not yet drained by
    /// [`pop`](Self::pop).
    pub fn pending_output(&self) -> usize {
        self.session.seen().pending_output()
    }

    #[cfg(feature = "ureq")]
    pub(crate) fn client_input_drained(&self) -> bool {
        self.session
            .live()
            .is_ok_and(SessionEngine::client_input_drained)
    }

    /// App bytes out (post-handshake).
    pub fn recv(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        self.session.seen_mut().take_received_into(&mut out);
        out
    }

    /// [`recv`](Self::recv) appending to `out` instead of returning a new
    /// buffer; returns the number of bytes appended. Into an empty `out` the
    /// engine's buffer and `out` trade places, also if there is nothing to
    /// give. A caller that empties and reuses one buffer so spares an
    /// allocation for each record, and the engine holds its room between them.
    /// One that hands in a `Vec` without capacity leaves the engine with none.
    pub fn recv_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.session.seen_mut().take_received_into(out)
    }

    /// [`pop`](Self::pop) appending to `out` instead of returning a new
    /// buffer, and returning the number of bytes appended (0 when nothing is
    /// pending). Into an empty `out` the buffers trade places, as in
    /// [`recv_into`](Self::recv_into): the engine seals the next records into
    /// the room that `out` had.
    pub fn pop_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.session.seen_mut().write_into(out)
    }

    /// Exports keying material bound to this connection (RFC 8446 §7.5 for
    /// TLS 1.3, RFC 5705 for TLS 1.2). `label` and `context` namespace
    /// the output; `out` is filled with `out.len()` bytes derived from the
    /// connection's master/exporter secret. TLS 1.2 distinguishes `None` from
    /// `Some(&[])`. TLS 1.3 treats both as an empty context.
    /// Returns an error before handshake completion, and once the connection has
    /// failed or was aborted, for its secrets are gone then (RFC 8446 §6). A
    /// [`TlsStream`](crate::TlsStream) that failed and is over gives them up as well. After a
    /// [`close`](Self::close) it still answers. TLS 1.3 requires a
    /// label of 1 to 249 bytes and allows up to 255 times the suite's
    /// hash length in output bytes. TLS 1.2 refuses the labels of its own
    /// handshake, such as `key expansion`, and a context past 65,535 bytes.
    /// [`Error::Exporter`] identifies the invalid argument. It leaves `out`
    /// untouched and the connection usable. Whether anything can be exported is asked first, and
    /// [`crate::tls::ExporterFault`] distinguishes a pending handshake, an ended session and missing EMS.
    pub fn tls_exporter(
        &self,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        self.session
            .live()
            .map_err(|_| Error::Exporter(crate::tls::ExporterFault::Ended))?
            .exporter(label, context, out)
    }

    /// Close the connection, emitting a close_notify alert (RFC 8446 §6.1 /
    /// RFC 5246 §7.2.1). The alert is queued for [`pop`](Self::pop);
    /// nothing more can be sent afterwards, but the peer's records - its
    /// answering close_notify above all - are still read once an engine has started.
    /// Closing before the first peer hello ends the opening for either role. Once its
    /// alert is drained, `drive` and `feed` return [`Error::InappropriateState`].
    /// Closing a failed or aborted connection succeeds without queuing anything.
    ///
    /// A signature that the handshake waits for is not needed any more: the request for it
    /// is withdrawn, and an operation of the signer is dropped.
    ///
    /// # Errors
    /// The alert could not be sealed, because the key has reached its limit of records.
    /// The connection is failed.
    pub fn close(&mut self) -> Result<(), Error> {
        if !self.session.is_live() {
            return Ok(());
        }
        self.session.advance(|mut engine, _| {
            let result = engine.get_mut().close_notify();
            (engine, result)
        })
    }

    pub(crate) fn reply_required(&self) -> bool {
        self.session.seen().close_state().reply_required()
    }

    /// Whether [`close`](Self::close) has queued a close_notify, by whatever driver it was called.
    pub(crate) fn said_goodbye(&self) -> bool {
        self.session.seen().close_state().sent
    }

    /// Forgets the secrets of a connection that its driver knows to be over, although
    /// nothing in here failed: there is no transport any more, say. No alert is queued. What
    /// was queued, received and negotiated stays, as after [`abort`](Self::abort).
    pub(crate) fn forget(&mut self) {
        self.session.forget();
    }

    /// The outcome of the first local fatal alert, retained after draining output.
    pub fn fatal_alert_outcome(&self) -> AlertOutcome {
        self.session.seen().fatal_alert_outcome()
    }

    /// Aborts the connection with a fatal alert of `description` - e.g.
    /// [`AlertDescription::UnknownCa`], [`BadCertificate`] or
    /// [`CertificateExpired`] after the caller's own check of
    /// [`peer_certificates`](Self::peer_certificates) failed, the way an
    /// OpenSSL verify callback makes the peer see `tlsv1 alert unknown ca`
    /// instead of an unexpected EOF.
    ///
    /// Closure codes (0 and 90)
    /// cannot signal failure and are replaced with `internal_error`.
    ///
    /// Works in either role, during the handshake or after it, though
    /// `peer_certificates` has nothing to check before the end. Check
    /// [`fatal_alert_outcome`](Self::fatal_alert_outcome) for failures. On success
    /// the alert is queued in the outgoing buffer - protected under the current write key
    /// once one is installed, in a plaintext record before that - so the
    /// caller must still [`pop`](Self::pop) and send it before closing the
    /// transport ([`drive`](Self::drive) reports
    /// [`Step::WantWrite`] until it is drained). Afterwards the connection
    /// is dead. [`feed`](Self::feed), [`send`](Self::send) and
    /// [`drive`](Self::drive) fail with
    /// [`Error::InappropriateState`]. A second call queues nothing. If
    /// [`close`](Self::close) already closed the write side, the abort still
    /// ends the connection but no alert follows the close_notify.
    ///
    /// For a graceful shutdown use [`close`](Self::close) (`close_notify`)
    /// instead. To have the alert chosen during the handshake, before the
    /// handshake completes, install a
    /// [`CertificateVerifier`](super::CertificateVerifier).
    ///
    /// [`BadCertificate`]: AlertDescription::BadCertificate
    /// [`CertificateExpired`]: AlertDescription::CertificateExpired
    pub fn abort_with_alert(&mut self, description: AlertDescription) {
        // A failed connection already queued its fatal alert, if it could;
        // a second one would follow it.
        self.abort(description.for_abort());
    }

    /// True once the handshake has completed. Not `!is_handshaking`: the
    /// engines also park in their closed state when the handshake *fails*
    /// (a protocol error, or a peer alert - including an injected
    /// pre-handshake `close_notify`). Completion is reported only for a
    /// handshake that really finished, so an attacker cannot make an
    /// unauthenticated connection look established. Once true, it stays true
    /// across later failures, including a panic during a subsequent step.
    /// Such a panic drops the engine and its negotiated details.
    pub fn is_handshake_complete(&self) -> bool {
        self.session.seen().is_handshake_complete()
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
        self.session.seen().close_state().received
    }

    /// The facts observed together, including those preserved after failure.
    /// Only the complete variant carries a settled handshake.
    pub fn negotiation(&self) -> Negotiation {
        self.session.seen().negotiated().negotiation
    }

    /// The wire version once a hello fixes the suite or a HelloRetryRequest
    /// commits both peers to TLS 1.3. Before that even a connection configured
    /// for a single version returns `None`.
    pub fn negotiated_version(&self) -> Option<ProtocolVersion> {
        self.session.seen().negotiated().version()
    }

    /// IANA cipher-suite identifier of the negotiated suite. `None`
    /// until the handshake has advanced far enough to fix the suite
    /// (ServerHello processed on the client, ClientHello processed on
    /// the server).
    pub fn negotiated_cipher_suite(&self) -> Option<SupportedCipherSuite> {
        self.session.seen().negotiated().cipher_suite()
    }

    /// The IANA name of the negotiated cipher suite, or `None` until the
    /// suite is fixed.
    pub fn negotiated_cipher_suite_name(&self) -> Option<&'static str> {
        self.negotiated_cipher_suite()
            .map(SupportedCipherSuite::name)
    }

    /// The negotiated ALPN protocol, if any. Available once the server
    /// queues the selection or the client accepts the message carrying it.
    /// A HelloRetryRequest alone leaves this unset.
    pub fn alpn_selected(&self) -> Option<&[u8]> {
        self.session.seen().negotiated().alpn
    }

    /// Server-side: the SNI host_name the client offered in the ClientHello
    /// `server_name` extension (RFC 6066 §3). `None` for client engines,
    /// or when the peer offered no host name. Available once the ClientHello has been processed.
    pub fn peer_server_name(&self) -> Option<&crate::tls::OfferedName> {
        self.session.seen().peer_server_name()
    }

    /// The peer's certificate chain (leaf first, DER).
    ///
    /// `None` when the peer presented none, and until the handshake has
    /// [completed](Self::is_handshake_complete): a chain that is still to be
    /// judged, or that failed, is not reported. To see a certificate chain
    /// during the handshake, install a
    /// [`CertificateVerifier`](super::CertificateVerifier). Completion does
    /// not mean trust where the configuration turned verification off.
    pub fn peer_certificates(&self) -> Option<&crate::tls::CertChain> {
        self.established()?.peer_certificates
    }

    /// The key-exchange group the handshake used: the group of the
    /// ServerHello `key_share` on TLS 1.3, the `ServerKeyExchange` curve
    /// on TLS 1.2. `None` until the handshake has fixed it.
    pub fn negotiated_group(&self) -> Option<NamedGroup> {
        self.session.seen().negotiated().group()
    }

    /// What the handshake settled, once it has
    /// [completed](Self::is_handshake_complete).
    pub fn handshake_info(&self) -> Option<HandshakeInfo> {
        self.session.seen().negotiated().handshake()
    }

    /// The IANA `SignatureScheme` code point (RFC 8446 §4.2.3) the peer's
    /// handshake signature was verified under: the server's `CertificateVerify`
    /// on a TLS 1.3 client, its `ServerKeyExchange` on a TLS 1.2 client, the
    /// client's `CertificateVerify` on a server that requested and received
    /// client authentication. `None` before that signature was verified, and on
    /// a server the client did not authenticate to.
    pub fn peer_signature_scheme(&self) -> Option<SignatureScheme> {
        self.session.seen().negotiated().peer_signature_scheme()
    }

    /// `true` when a TLS 1.3 HelloRetryRequest was part of this handshake
    /// (received, on a client; sent, on a server) - RFC 8446 §4.1.4.
    pub fn hello_retry_request_used(&self) -> bool {
        self.session.seen().negotiated().retried()
    }

    /// TLS 1.3 post-handshake rekey (RFC 9846 §4.7.3): rolls this side's write key
    /// forward at once and asks the peer to do the same. If it has not
    /// followed an earlier request yet, it may not be asked again, and only this
    /// side's key changes.
    ///
    /// Nothing says when the peer follows. It has to before it sends its next
    /// application data, and one that sends none, like the peers of this crate,
    /// may answer once and then not again. Do not wait for it. With no
    /// application data in between, 65 updates in a row can look like a flood
    /// to the peer.
    ///
    /// Errors with [`Error::InappropriateState`] before the handshake completes,
    /// on a TLS 1.2 connection or after closure.
    pub fn request_key_update(&mut self) -> Result<(), Error> {
        self.session.write(|engine| engine.request_key_update())
    }

    /// Number of TLS 1.3 `KeyUpdate` messages received from the peer so
    /// far.
    pub fn peer_key_updates(&self) -> u64 {
        self.session.seen().negotiated().peer_key_updates
    }

    /// Number of TLS 1.3 `KeyUpdate` messages this side has sent so far:
    /// explicit [`request_key_update`](Self::request_key_update) calls,
    /// replies to the peer's `update_requested`, and the engine's automatic
    /// pre-limit rekeys alike.
    pub fn sent_key_updates(&self) -> u64 {
        self.session.seen().negotiated().sent_key_updates
    }

    /// Whether the completed TLS 1.2 handshake negotiated RFC 7627.
    /// Returns None before completion and for TLS 1.3.
    pub fn extended_master_secret(&self) -> Option<bool> {
        self.session.seen().negotiated().extended_master_secret
    }

    /// Client: the DER `OCSPResponse` the server stapled (RFC 6066 §8 / RFC
    /// 6960) on the certificate at `index` of
    /// [`peer_certificates`](Self::peer_certificates), when it did. Index 0 is
    /// the leaf, and TLS 1.2 has no place for others. Unverified in platform
    /// and dangerous modes, and on a certificate the path did not need.
    /// `None` until the handshake has completed.
    pub fn peer_ocsp_response(&self, index: crate::tls::OcspIndex) -> Option<&[u8]> {
        self.peer_certificates()?.ocsp_response(index)
    }

    /// RFC 8449: `true` when both sides sent `record_size_limit`, so the
    /// negotiated limits bind this connection.
    pub fn record_size_limit_negotiated(&self) -> bool {
        self.session.seen().negotiated().record_size_limit
    }

    /// The engine's report once the handshake has completed. Before that the engine tells of
    /// no certificate either, but of the scheme of a signature that it has verified.
    fn established(&self) -> Option<engine::EngineReport<'_>> {
        self.is_handshake_complete()
            .then(|| self.session.seen().negotiated())
    }
}

/// Wire bytes into the engine, by the chunk: a large slice of the caller stays out of the
/// buffers for records and version selection. An empty one still drives what is pending.
fn feed_engine(
    mut engine: engine::Running,
    wire_in: &[u8],
) -> (engine::Running, Result<(), Error>) {
    let mut rest = wire_in;
    loop {
        let (chunk, tail) = rest.split_at(rest.len().min(super::limits::FEED_CHUNK));
        let (successor, r) = engine.feed(chunk);
        engine = successor;
        if let Err(e) = r {
            // An alert that ends the connection is not answered, nor
            // followed by what was meant for a peer that goes on, such as
            // the flight for a hello in the same chunk. That leaves a gap
            // in the records, behind which nothing is sent any more.
            if matches!(e.disposition(), super::Disposition::Peer(_)) {
                engine.get_mut().write_into(&mut Vec::new());
            }
            return (engine, Err(e));
        }
        rest = tail;
        if rest.is_empty() {
            return (engine, Ok(()));
        }
    }
}

#[test]
fn debug_omits_payloads() {
    let request = SignatureRequest {
        scheme: SignatureScheme::ECDSA_SECP384R1_SHA384,
        message: alloc::vec![219;4096],
    };
    let text = alloc::format!("{request:?} {request:#?}");
    assert!(text.len() < 512 && !text.contains("219"));
}

/// A failure and the disposition of all pending ciphertext, including
/// any suffix the transport has already taken from the engine.
pub(crate) struct StreamStop {
    pub(crate) error: Error,
    pub(crate) send: bool,
}
impl StreamStop {
    pub(crate) fn send(error: Error) -> Self {
        Self { error, send: true }
    }
    pub(crate) fn abandon(error: Error) -> Self {
        Self { error, send: false }
    }
    fn answers(error: &Error) -> bool {
        matches!(error.disposition(), super::Disposition::Failed)
    }
    fn from_peer(error: Error) -> Self {
        Self {
            send: Self::answers(&error),
            error,
        }
    }
}

/// A TLS 1.3 peer that does what [`Connection`] does not, for tests of whoever drives the
/// other end.
#[cfg(test)]
impl Connection {
    /// Asks for a key update again and again, which
    /// [`request_key_update`](Self::request_key_update) does not.
    pub(crate) fn insist_on_key_update(&mut self) -> Result<(), Error> {
        self.records13()?.insist_on_key_update()
    }

    /// Sends a record of data behind its Finished, without waiting for that of the client as
    /// [`send`](Self::send) does.
    pub(crate) fn send_early(&mut self, data: &[u8]) -> Result<(), Error> {
        self.records13()?.send_early(data)
    }

    fn records13(&mut self) -> Result<&mut super::conn::ConnectionCore, Error> {
        use super::conn::Started;
        match self.session.selected()? {
            Started::Client13(engine) => Ok(engine.records_mut()),
            Started::Server13(engine) => Ok(engine.records_mut()),
            Started::Client12(_) | Started::Server12(_) => Err(Error::InappropriateState),
        }
    }
}
