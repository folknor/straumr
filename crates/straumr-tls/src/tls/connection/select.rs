//! The two version selectors: what a version-spanning connection is before
//! the peer's first hello decides between TLS 1.2 and 1.3. Each builds the
//! one matching engine, replays what it buffered into it, and hands it to
//! the facade through [`SessionEngine::resolve`]; from then on the facade
//! drives that engine directly.

use crate::signature_registry::SignatureScheme;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::super::conn::{ClientConnection, ServerConnection, ServerConnection12};
use super::super::error::{AlertDescription, Error};
use super::super::limits::MAX_HS_PEEK;
use super::super::version::ProtocolVersion;
use super::ConfigRng;
use super::engine::{Negotiated, SessionEngine};
use super::translate::Downgrade;

/// What a version-spanning server builds its engine from once the
/// ClientHello names the version.
pub(super) struct PendingServer {
    pub(super) tls13: Arc<super::super::conn::ServerConfig>,
    pub(super) tls12: Arc<super::super::conn::ServerConfig12>,
    pub(super) rng: ConfigRng,
}

/// Deferred server for a configuration whose version range spans TLS 1.2
/// and 1.3. `Connection::server` runs before any ClientHello exists, so the
/// engine cannot be chosen from the configuration alone. This buffers the
/// opening bytes, peeks the first ClientHello's `supported_versions` (RFC
/// 8446 §4.1.1 / Appendix D.1), then builds the ONE matching engine and
/// replays the buffered bytes into it. Exactly one engine is ever built.
pub(super) struct ServerSelector {
    /// Raw wire bytes received before the version was resolved.
    buffered: Vec<u8>,
    /// Incremental ClientHello reassembly over `buffered`. Keeps a cursor so
    /// each wire byte is parsed once regardless of how the transport segments
    /// them (re-scanning from offset 0 on every `feed` is quadratic in the
    /// record count).
    peeker: super::super::peek::ClientHelloPeeker,
    /// The shared engine configurations the selected engine is built from,
    /// and its entropy; taken on resolution, and dropped by a close or an
    /// abort that comes first.
    pending: Option<PendingServer>,
    /// The engine built from the ClientHello, until the facade takes it.
    resolved: Option<Box<dyn SessionEngine>>,
    /// A fatal alert or close_notify queued before any engine existed: a
    /// plaintext record.
    early_out: Vec<u8>,
}

impl ServerSelector {
    pub(super) fn new(pending: PendingServer) -> Self {
        Self {
            buffered: Vec::new(),
            peeker: super::super::peek::ClientHelloPeeker::default(),
            pending: Some(pending),
            resolved: None,
            early_out: Vec::new(),
        }
    }

    /// Whether the client offers TLS 1.3, or `None` as long as its hello is incomplete.
    ///
    /// The bound on what is kept comes after the attempt: one `feed`
    /// carrying a complete ClientHello followed by a lot of early data
    /// is legitimate and decides on the spot (the peeker copies no more
    /// than the ClientHello itself), so it must only apply to
    /// bytes still held for a later replay.
    fn decide(&mut self) -> Result<Option<bool>, Error> {
        match self.peeker.decode(&self.buffered)? {
            Some(ch) => super::super::peek::client_hello_offers_tls13(&ch).map(Some),
            None if self.buffered.len() > MAX_HS_PEEK => Err(Error::Decode),
            None => Ok(None),
        }
    }

    /// Builds the one matching engine and replays the buffered bytes into it.
    /// The engine is installed even when the replay fails: from here on it owns
    /// every failure and the alert it queued.
    fn resolve_to(&mut self, pending: PendingServer, offers13: bool) -> Result<(), Error> {
        let PendingServer { tls13, tls12, rng } = pending;
        let buffered = core::mem::take(&mut self.buffered);
        let mut engine: Box<dyn SessionEngine> = if offers13 {
            Box::new(ServerConnection::new(tls13, rng))
        } else {
            Box::new(ServerConnection12::new(tls12, rng))
        };
        let r = engine.feed(&buffered);
        self.resolved = Some(engine);
        r
    }

    /// Ends the selection: no engine is ever built and nothing further is processed.
    fn end(&mut self) {
        self.pending = None;
        self.buffered = Vec::new();
        self.peeker = super::super::peek::ClientHelloPeeker::default();
    }

    /// The same, with `alert` queued as a plaintext record.
    fn end_with(&mut self, alert: &super::super::Alert) {
        self.end();
        drop(super::super::codec::write_record(
            &mut self.early_out,
            super::super::ContentType::Alert,
            ProtocolVersion::TLSv1_2,
            &alert.encode(),
        ));
    }
}

impl SessionEngine for ServerSelector {
    fn feed(&mut self, wire: &[u8]) -> Result<(), Error> {
        // Ended before, by a goodbye of ours, which nothing may follow.
        if self.pending.is_none() {
            return Err(Error::InappropriateState);
        }
        self.buffered.extend_from_slice(wire);
        match self.decide() {
            Ok(None) => Ok(()),
            Ok(Some(offers13)) => {
                let pending = self.pending.take().ok_or(Error::InappropriateState)?;
                self.resolve_to(pending, offers13)
            }
            // The client has ended it, and an alert is not answered.
            Err(error @ Error::AlertReceived(_)) => {
                self.end();
                Err(error)
            }
            Err(error) => {
                self.abort(error.alert());
                Err(error)
            }
        }
    }
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize {
        super::super::conn::drain_into(&mut self.early_out, out)
    }
    fn take_received_into(&mut self, _out: &mut Vec<u8>) -> usize {
        0
    }
    fn send(&mut self, _app: &[u8]) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
    fn pending_output(&self) -> usize {
        self.early_out.len()
    }
    fn wants_write(&self) -> bool {
        !self.early_out.is_empty()
    }
    /// Closed before any ClientHello chose the version: there is no engine
    /// to carry on, so none is ever built.
    fn close_notify(&mut self) -> Result<(), Error> {
        if self.pending.is_some() {
            self.end_with(&super::super::Alert::warning(AlertDescription::CloseNotify));
        }
        Ok(())
    }
    /// Before the ClientHello resolved the version there is no engine (and
    /// no key): the alert goes out as a plaintext record.
    fn abort(&mut self, description: AlertDescription) {
        // Nothing may follow a goodbye.
        if self.pending.is_none() {
            return;
        }
        self.end_with(&super::super::Alert::fatal(description));
    }
    /// Still handshaking: the buffering window is part of it.
    fn is_handshaking(&self) -> bool {
        true
    }
    fn is_handshake_complete(&self) -> bool {
        false
    }
    fn received_close_notify(&self) -> bool {
        false
    }
    fn exporter(&self, _label: &[u8], _context: &[u8], _out: &mut [u8]) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
    fn negotiated(&self) -> Negotiated<'_> {
        Negotiated::default()
    }
    fn resolve(&mut self) -> Option<Box<dyn SessionEngine>> {
        self.resolved.take()
    }
}

/// Version-spanning client. Starts as a TLS 1.3 client that emitted a hybrid
/// ClientHello (offering 1.2 too). If the ServerHello selects TLS 1.2, it
/// builds a TLS 1.2 client that ADOPTS the already-sent ClientHello and
/// replays the buffered server flight into it. At most one downgrade
/// happens; once the version is decided the engine goes to the facade.
pub(super) struct ClientSelector {
    /// The provisional TLS 1.3 engine, live from the start: it sent the
    /// hello and processes the server's answer.
    tls13: Option<Box<ClientConnection>>,
    /// The engine the decision settled on, until the facade takes it.
    decided: Option<Box<dyn SessionEngine>>,
    /// The 1.2 engine's configuration, until a downgrade spends it.
    downgrade: Option<Downgrade>,
    /// The exact ClientHello handshake-message bytes the 1.3 engine emitted -
    /// used to seed the 1.2 engine's transcript on downgrade.
    sent_ch: Vec<u8>,
    /// Server bytes received before the version is decided; replayed into the
    /// 1.2 engine on downgrade so it sees the full flight from offset 0.
    recv_buffer: Vec<u8>,
}

impl ClientSelector {
    pub(super) fn new(tls13: ClientConnection, downgrade: Downgrade) -> Self {
        // The hybrid ClientHello was emitted at construction; capture it to
        // seed the 1.2 engine on downgrade.
        let sent_ch = tls13.sent_client_hello().to_vec();
        Self {
            tls13: Some(Box::new(tls13)),
            decided: None,
            downgrade: Some(downgrade),
            sent_ch,
            recv_buffer: Vec::new(),
        }
    }

    /// The engine every call goes to: the decided one, else the
    /// provisional TLS 1.3 engine.
    fn live(&self) -> &dyn SessionEngine {
        match (&self.decided, &self.tls13) {
            (Some(engine), _) => engine.as_ref(),
            (None, Some(tls13)) => tls13.as_ref(),
            (None, None) => {
                unreachable!("a client selector holds an engine until it hands it over")
            }
        }
    }
    fn live_mut(&mut self) -> &mut dyn SessionEngine {
        match (&mut self.decided, &mut self.tls13) {
            (Some(engine), _) => engine.as_mut(),
            (None, Some(tls13)) => tls13.as_mut(),
            (None, None) => {
                unreachable!("a client selector holds an engine until it hands it over")
            }
        }
    }

    /// Commits to the provisional TLS 1.3 engine.
    fn keep_tls13(&mut self) {
        if let Some(tls13) = self.tls13.take() {
            self.decided = Some(tls13);
        }
        self.recv_buffer = Vec::new();
    }
}

impl SessionEngine for ClientSelector {
    fn feed(&mut self, wire: &[u8]) -> Result<(), Error> {
        if let Some(engine) = &mut self.decided {
            return engine.feed(wire);
        }
        // Undecided: only the 1.3 engine is live. It sees the bytes first;
        // whatever it has not settled is then retained so it can be replayed
        // into a 1.2 engine if the server downgrades us. Processing before
        // bounding the retained copy matters: a single `feed` carrying a
        // valid TLS 1.3 ServerHello plus a large first flight (a big
        // certificate chain) is legitimate and decides the version by
        // itself, so the peek bound must only ever apply to bytes we would
        // actually keep around.
        let Some(c) = &mut self.tls13 else {
            return Err(Error::InappropriateState);
        };
        c.read_tls(wire);
        if let Err(error) = c.process_new_packets() {
            // One read can have the hello and what came to be refused after it.
            if c.negotiated_cipher_suite().is_some() || c.hello_retry_request_seen() {
                self.keep_tls13();
            }
            return Err(error);
        }
        if c.downgrade_requested() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::TlsServerSelected12);
            // Server selected TLS 1.2: build a 1.2 engine adopting our sent
            // ClientHello, then replay the full buffered server flight into
            // it. It is installed even if the replay fails, with its alert.
            let downgrade = self.downgrade.take().ok_or(Error::InappropriateState)?;
            let adopted = downgrade.adopt(&self.sent_ch, c.signing_seed.take());
            let mut t12 = Box::new(adopted.inspect_err(|error| self.abort(error.alert()))?);
            let mut buffered = core::mem::take(&mut self.recv_buffer);
            buffered.extend_from_slice(wire);
            let r = t12.feed(&buffered);
            self.tls13 = None;
            self.decided = Some(t12);
            return r;
        }
        // The 1.3 engine fixed its suite (ServerHello processed) ⇒ committed
        // to 1.3; stop buffering. A HelloRetryRequest commits the server to
        // 1.3 just the same (RFC 8446 §4.1.4 - the engine refuses a 1.2
        // ServerHello after one), so nothing after it can ever be replayed.
        if c.negotiated_cipher_suite().is_some() || c.hello_retry_request_seen() {
            self.keep_tls13();
            return Ok(());
        }
        // Still undecided (a partial ServerHello): retain the bytes for a
        // possible replay, bounded - a server that dribbles without ever
        // completing a ServerHello is cut off rather than buffered forever.
        if self.recv_buffer.len().saturating_add(wire.len()) > MAX_HS_PEEK {
            self.abort(Error::Decode.alert());
            return Err(Error::Decode);
        }
        self.recv_buffer.extend_from_slice(wire);
        Ok(())
    }
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.live_mut().write_into(out)
    }
    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.live_mut().take_received_into(out)
    }
    fn send(&mut self, app: &[u8]) -> Result<(), Error> {
        self.live_mut().send(app)
    }
    fn pending_output(&self) -> usize {
        self.live().pending_output()
    }
    fn wants_write(&self) -> bool {
        self.live().wants_write()
    }
    fn close_notify(&mut self) -> Result<(), Error> {
        self.live_mut().close_notify()
    }
    fn abort(&mut self, description: AlertDescription) {
        self.live_mut().abort(description);
        // Nothing the server sends afterwards may reach a fresh engine. That ends the
        // selection and decides nothing: no version was agreed on.
        self.downgrade = None;
        self.recv_buffer = Vec::new();
    }
    fn is_handshaking(&self) -> bool {
        self.live().is_handshaking()
    }
    fn is_handshake_complete(&self) -> bool {
        self.live().is_handshake_complete()
    }
    fn received_close_notify(&self) -> bool {
        self.live().received_close_notify()
    }
    fn exporter(&self, label: &[u8], context: &[u8], out: &mut [u8]) -> Result<(), Error> {
        self.live().exporter(label, context, out)
    }
    fn negotiated(&self) -> Negotiated<'_> {
        let mut negotiated = self.live().negotiated();
        // Unknown until the ServerHello fixes the version.
        if self.decided.is_none() {
            negotiated.version = None;
        }
        negotiated
    }
    fn pending_signature(&self) -> Option<(SignatureScheme, Vec<u8>)> {
        self.live().pending_signature()
    }
    fn provide_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        self.live_mut().provide_signature(signature)
    }
    fn request_key_update(&mut self) -> Result<(), Error> {
        self.live_mut().request_key_update()
    }
    fn resolve(&mut self) -> Option<Box<dyn SessionEngine>> {
        self.decided.take()
    }
}
