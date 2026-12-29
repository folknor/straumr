//! The two version selectors: what a version-spanning connection is before
//! the peer's first hello decides between TLS 1.2 and 1.3. Each builds the
//! one matching engine and hands it to the facade through
//! [`SessionEngine::resolve`]; from then on the facade drives that engine
//! directly. A server's engine takes over what was read of the hello, and a
//! client's 1.2 engine has the server's bytes replayed into it.

use crate::signature_registry::SignatureScheme;
use crate::tls::AlertOutcome;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::super::config::AlpnList;
use super::super::conn::{ClientConnection, Opened, Opening, ServerConnection, ServerConnection12};
use super::super::error::{AlertDescription, Error};
use super::super::limits::MAX_HS_PEEK;
use super::super::version::ProtocolVersion;
use super::ConfigRng;
use super::engine::{EngineReport, Observed, SessionEngine};
use super::translate::Downgrade;

/// What a version-spanning server builds its engine from once the
/// ClientHello names the version.
pub(super) struct PendingServer {
    pub(super) tls13: Arc<super::super::conn::ServerConfig>,
    pub(super) tls12: Arc<super::super::conn::ServerConfig12>,
    pub(super) alpn: AlpnList,
    pub(super) rng: ConfigRng,
}

/// Deferred server for a configuration whose version range spans TLS 1.2
/// and 1.3. `Connection::server` runs before any ClientHello exists, so the
/// engine cannot be chosen from the configuration alone. This reads the first
/// ClientHello, looks at its `supported_versions` (RFC 8446 §4.1.1 / Appendix
/// D.1), then builds the ONE matching engine, which goes on where this
/// stopped. Exactly one engine is ever built.
///
/// Whoever connects can leave it waiting here, so it keeps what an engine
/// would: the message, however many records that came in, and the bytes of a
/// record that is not all there.
pub(super) struct ServerSelector {
    /// Received bytes that `opening` has not read: less than a record, once
    /// `feed` is through.
    unread: Vec<u8>,
    opening: Opening,
    /// The shared engine configurations the selected engine is built from,
    /// and its entropy; taken on resolution, and dropped by a close or an
    /// abort that comes first.
    pending: Option<PendingServer>,
    /// The engine built from the ClientHello, until the facade takes it.
    resolved: Option<Box<dyn SessionEngine>>,
    /// A fatal alert or close_notify queued before any engine existed: a
    /// plaintext record.
    early_out: Vec<u8>,
    alert_outcome: AlertOutcome,
    sent_close_notify: bool,
}

impl ServerSelector {
    pub(super) fn new(pending: PendingServer) -> Self {
        Self {
            unread: Vec::new(),
            opening: Opening::default(),
            pending: Some(pending),
            resolved: None,
            early_out: Vec::new(),
            alert_outcome: AlertOutcome::None,
            sent_close_notify: false,
        }
    }

    /// Whether the client offers TLS 1.3, and the buffers for the engine that
    /// it then has, or `None` as long as its hello is incomplete.
    ///
    /// What is behind the hello in its last record is not looked at here. The
    /// engine comes to it once it has handled the hello.
    fn decide(&mut self) -> Result<Option<(bool, Opened)>, Error> {
        let Some(hello) = self.opening.read(&self.unread)? else {
            self.opening.compact(&mut self.unread);
            return Ok(None);
        };
        let offers13 = hello.offers_tls13()?;
        if !offers13 {
            self.opening.check_tls12_records()?;
        }
        let opening = core::mem::take(&mut self.opening);
        let io = opening.into_buffers(core::mem::take(&mut self.unread), hello);
        Ok(Some((offers13, io)))
    }

    /// Builds the one matching engine over what was read and has it go on.
    /// The engine is installed even when that fails: from here on it owns
    /// every failure and the alert it queued.
    fn resolve_to(
        &mut self,
        pending: PendingServer,
        offers13: bool,
        io: Opened,
    ) -> Result<(), Error> {
        let PendingServer {
            tls13,
            tls12,
            alpn,
            rng,
        } = pending;
        let mut engine: Box<dyn SessionEngine> = if offers13 {
            Box::new(ServerConnection::opened(tls13, alpn, rng, io))
        } else {
            Box::new(ServerConnection12::opened(tls12, alpn, rng, io))
        };
        let r = engine.feed(&[]);
        self.resolved = Some(engine);
        r
    }

    /// Ends the selection: no engine is ever built and nothing further is processed.
    fn end(&mut self) {
        self.pending = None;
        self.unread = Vec::new();
        self.opening = Opening::default();
    }

    /// The same, with `alert` queued as a plaintext record.
    fn end_with(&mut self, alert: &super::super::Alert) {
        self.end();
        let payload: [u8; 2] = alert.encode();
        const _: () = assert!(2 <= crate::tls::codec::MAX_PLAINTEXT_FRAGMENT);
        let header = crate::tls::codec::encode_header(
            super::super::ContentType::Alert,
            ProtocolVersion::TLSv1_2,
            2,
        );
        self.early_out.extend_from_slice(&header);
        self.early_out.extend_from_slice(&payload);
    }
}

impl Observed for ServerSelector {
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize {
        super::super::conn::drain_into(&mut self.early_out, out)
    }
    fn take_received_into(&mut self, _out: &mut Vec<u8>) -> usize {
        0
    }
    fn pending_output(&self) -> usize {
        self.early_out.len()
    }
    fn wants_write(&self) -> bool {
        !self.early_out.is_empty()
    }
    fn is_handshake_complete(&self) -> bool {
        false
    }
    fn fatal_alert_outcome(&self) -> AlertOutcome {
        self.alert_outcome
    }
    fn sent_close_notify(&self) -> bool {
        self.sent_close_notify
    }
    fn received_close_notify(&self) -> bool {
        false
    }
    fn negotiated(&self) -> EngineReport<'_> {
        EngineReport::default()
    }
}

impl SessionEngine for ServerSelector {
    fn feed(&mut self, wire: &[u8]) -> Result<(), Error> {
        // Ended before, by a goodbye of ours, which nothing may follow.
        if self.pending.is_none() {
            return Err(Error::InappropriateState);
        }
        self.unread.extend_from_slice(wire);
        match self.decide() {
            Ok(None) => Ok(()),
            Ok(Some((offers13, io))) => {
                let pending = self.pending.take().ok_or(Error::InappropriateState)?;
                self.resolve_to(pending, offers13, io)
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
    fn send(&mut self, _app: &[u8]) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
    /// Closed before any ClientHello chose the version: there is no engine
    /// to carry on, so none is ever built.
    fn close_notify(&mut self) -> Result<(), Error> {
        if self.pending.is_some() {
            self.sent_close_notify = true;
            self.end_with(&super::super::Alert::warning(AlertDescription::CloseNotify));
        }
        Ok(())
    }
    /// Before the ClientHello resolved the version there is no engine (and
    /// no key): the alert goes out as a plaintext record.
    fn abort(&mut self, description: AlertDescription) {
        // Nothing may follow a goodbye.
        if self.pending.is_none() {
            if self.sent_close_notify {
                self.alert_outcome = AlertOutcome::Suppressed;
            }
            return;
        }
        self.alert_outcome = AlertOutcome::Queued;
        self.end_with(&super::super::Alert::fatal(description));
    }
    fn is_handshaking(&self) -> bool {
        // Only a selector that can still build an engine can take input.
        self.pending.is_some()
    }
    fn exporter(
        &self,
        _label: &[u8],
        _context: Option<&[u8]>,
        _out: &mut [u8],
    ) -> Result<(), Error> {
        use crate::tls::ExporterFault;
        Err(Error::Exporter(if self.pending.is_some() {
            ExporterFault::Handshaking
        } else {
            ExporterFault::Ended
        }))
    }
    fn resolve(mut self: Box<Self>) -> Box<dyn SessionEngine> {
        match self.resolved.take() {
            Some(engine) => engine,
            None => self,
        }
    }
}

enum ClientEngine {
    Tls13(Box<ClientConnection>),
    Decided(Box<dyn SessionEngine>),
}

/// Version-spanning client. Starts as a TLS 1.3 client that emitted a hybrid
/// ClientHello (offering 1.2 too). If the ServerHello selects TLS 1.2, it
/// builds a TLS 1.2 client that ADOPTS the already-sent ClientHello and
/// replays the buffered server flight into it. At most one downgrade
/// happens; once the version is decided the engine goes to the facade.
pub(super) struct ClientSelector {
    engine: ClientEngine,
    committed_tls13: bool,
    /// The 1.2 engine's configuration, until a downgrade spends it.
    downgrade: Option<Downgrade>,
    /// Server bytes received before the version is decided; replayed into the
    /// 1.2 engine on downgrade so it sees the full flight from offset 0.
    recv_buffer: Vec<u8>,
}

impl ClientSelector {
    pub(super) fn new(tls13: ClientConnection, downgrade: Downgrade) -> Self {
        Self {
            engine: ClientEngine::Tls13(Box::new(tls13)),
            committed_tls13: false,
            downgrade: Some(downgrade),
            recv_buffer: Vec::new(),
        }
    }

    /// The engine every call goes to: the decided one, else the
    /// provisional TLS 1.3 engine.
    fn live(&self) -> &dyn SessionEngine {
        match &self.engine {
            ClientEngine::Tls13(c) => c.as_ref(),
            ClientEngine::Decided(c) => c.as_ref(),
        }
    }

    fn live_mut(&mut self) -> &mut dyn SessionEngine {
        match &mut self.engine {
            ClientEngine::Tls13(c) => c.as_mut(),
            ClientEngine::Decided(c) => c.as_mut(),
        }
    }

    fn keep_tls13(&mut self) {
        self.committed_tls13 = true;
        self.recv_buffer = Vec::new();
    }
}

impl Observed for ClientSelector {
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.live_mut().write_into(out)
    }
    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.live_mut().take_received_into(out)
    }
    fn pending_output(&self) -> usize {
        self.live().pending_output()
    }
    fn wants_write(&self) -> bool {
        self.live().wants_write()
    }
    fn is_handshake_complete(&self) -> bool {
        self.live().is_handshake_complete()
    }
    fn fatal_alert_outcome(&self) -> AlertOutcome {
        self.live().fatal_alert_outcome()
    }
    fn sent_close_notify(&self) -> bool {
        self.live().sent_close_notify()
    }
    fn received_close_notify(&self) -> bool {
        self.live().received_close_notify()
    }
    fn negotiated(&self) -> EngineReport<'_> {
        self.live().negotiated()
    }
}

impl SessionEngine for ClientSelector {
    fn feed(&mut self, wire: &[u8]) -> Result<(), Error> {
        if self.committed_tls13 {
            return self.live_mut().feed(wire);
        }
        // Undecided: only the 1.3 engine is live. It sees the bytes first;
        // whatever it has not settled is then retained so it can be replayed
        // into a 1.2 engine if the server downgrades us. Processing before
        // bounding the retained copy matters: a single `feed` carrying a
        // valid TLS 1.3 ServerHello plus a large first flight (a big
        // certificate chain) is legitimate and decides the version by
        // itself, so the peek bound must only ever apply to bytes we would
        // actually keep around.
        let c = match &mut self.engine {
            ClientEngine::Tls13(c) => c,
            ClientEngine::Decided(engine) => return engine.feed(wire),
        };
        c.read_tls(wire);
        if let Err(error) = c.process_new_packets() {
            // One read can have the hello and what came to be refused after it.
            if c.observed().committed_to_tls13() {
                self.keep_tls13();
            }
            return Err(error);
        }
        if let Some(hello) = c.take_handoff() {
            // Server selected TLS 1.2: build a 1.2 engine adopting our sent
            // ClientHello, then replay the full buffered server flight into
            // it. It is installed even if the replay fails, with its alert.
            let downgrade = self.downgrade.take().ok_or(Error::InappropriateState)?;
            let adopted = downgrade.adopt(hello);
            let mut t12 = Box::new(adopted.inspect_err(|error| self.abort(error.alert()))?);
            let mut buffered = core::mem::take(&mut self.recv_buffer);
            buffered.extend_from_slice(wire);
            let r = t12.feed(&buffered);
            self.engine = ClientEngine::Decided(t12);
            return r;
        }
        // The 1.3 engine fixed its suite (ServerHello processed) ⇒ committed
        // to 1.3; stop buffering. A HelloRetryRequest commits the server to
        // 1.3 just the same (RFC 8446 §4.1.4 - the engine refuses a 1.2
        // ServerHello after one), so nothing after it can ever be replayed.
        if c.observed().committed_to_tls13() {
            self.keep_tls13();
            return Ok(());
        }
        // Still undecided (a partial ServerHello): retain the bytes for a
        // possible replay, bounded - a server that dribbles without ever
        // completing a ServerHello is cut off rather than buffered forever.
        if let Err(error) = MAX_HS_PEEK.check_add(self.recv_buffer.len(), wire.len()) {
            self.abort(error.alert());
            return Err(error);
        }
        self.recv_buffer.extend_from_slice(wire);
        Ok(())
    }
    fn send(&mut self, app: &[u8]) -> Result<(), Error> {
        self.live_mut().send(app)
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
    fn exporter(&self, label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), Error> {
        self.live().exporter(label, context, out)
    }
    fn pending_signature(&self) -> Option<(SignatureScheme, &[u8])> {
        self.live().pending_signature()
    }
    fn provide_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        self.live_mut().provide_signature(signature)
    }
    fn request_key_update(&mut self) -> Result<(), Error> {
        self.live_mut().request_key_update()
    }
    fn resolve(self: Box<Self>) -> Box<dyn SessionEngine> {
        match self.engine {
            ClientEngine::Decided(engine) => engine,
            ClientEngine::Tls13(c) if self.committed_tls13 => c,
            ClientEngine::Tls13(_) => self,
        }
    }
}
