//! The two version selectors: what a version-spanning connection is before
//! the peer's first hello decides between TLS 1.2 and 1.3. Each builds the
//! one matching engine and hands it to the facade through
//! [`SessionEngine::feed`]; from then on the facade drives that engine
//! directly. A server's engine takes over what was read of the hello, and a
//! client's 1.2 engine has the server's bytes replayed into it.

use crate::signature_registry::SignatureScheme;
use crate::tls::AlertOutcome;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::super::config::AlpnList;
use super::super::conn::{ClientConnection, ServerConnection, ServerConnection12, ServerOpening};
use super::super::error::{AlertDescription, Error, InternalFault};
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
    opening: ServerOpening,
    /// The shared engine configurations the selected engine is built from,
    /// and its entropy; taken on resolution, and dropped by a close or an
    /// abort that comes first.
    pending: Option<PendingServer>,
    /// A fatal alert or close_notify queued before any engine existed: a
    /// plaintext record.
    early_out: Vec<u8>,
    alert_outcome: AlertOutcome,
    sent_close_notify: bool,
}

impl ServerSelector {
    pub(super) fn new(pending: PendingServer) -> Self {
        Self {
            opening: ServerOpening::default(),
            pending: Some(pending),
            early_out: Vec::new(),
            alert_outcome: AlertOutcome::None,
            sent_close_notify: false,
        }
    }

    /// Ends the selection: no engine is ever built and nothing further is processed.
    fn end(&mut self) {
        self.pending = None;
        self.opening = ServerOpening::default();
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
    fn reply_required(&self) -> bool {
        false
    }
    fn received_close_notify(&self) -> bool {
        false
    }
    fn negotiated(&self) -> EngineReport<'_> {
        EngineReport::default()
    }
}

impl SessionEngine for ServerSelector {
    fn feed(mut self: Box<Self>, wire: &[u8]) -> (Box<dyn SessionEngine>, Result<(), Error>) {
        if self.pending.is_none() {
            return (self, Err(Error::InappropriateState));
        }
        match self.opening.feed(wire) {
            Ok(None) => (self, Ok(())),
            Ok(Some((version, io))) => {
                let Some(PendingServer {
                    tls13,
                    tls12,
                    alpn,
                    rng,
                }) = self.pending.take()
                else {
                    return (self, Err(InternalFault::HandshakeState.into()));
                };
                match version {
                    ProtocolVersion::TLSv1_3 => {
                        Box::new(ServerConnection::opened(tls13, alpn, rng, io)).feed(&[])
                    }
                    ProtocolVersion::TLSv1_2 => {
                        Box::new(ServerConnection12::opened(tls12, alpn, rng, io)).feed(&[])
                    }
                }
            }
            Err(error) => {
                if matches!(error, Error::AlertReceived(_)) {
                    self.end();
                } else {
                    self.abort(error.alert());
                }
                (self, Err(error))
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
}

/// Version-spanning client. Starts as a TLS 1.3 client that emitted a hybrid
/// ClientHello (offering 1.2 too). If the ServerHello selects TLS 1.2, it
/// builds a TLS 1.2 client that ADOPTS the already-sent ClientHello and
/// replays the buffered server flight into it. At most one downgrade
/// happens; once the version is decided the engine goes to the facade.
pub(super) struct ClientSelector {
    engine: Box<ClientConnection>,
    downgrade: Downgrade,
    recv_buffer: Vec<u8>,
}

impl ClientSelector {
    pub(super) fn new(tls13: ClientConnection, downgrade: Downgrade) -> Self {
        Self {
            engine: Box::new(tls13),
            downgrade,
            recv_buffer: Vec::new(),
        }
    }
    fn live(&self) -> &dyn SessionEngine {
        self.engine.as_ref()
    }
    fn live_mut(&mut self) -> &mut dyn SessionEngine {
        self.engine.as_mut()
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
    fn reply_required(&self) -> bool {
        self.live().reply_required()
    }
    fn received_close_notify(&self) -> bool {
        self.live().received_close_notify()
    }
    fn negotiated(&self) -> EngineReport<'_> {
        self.live().negotiated()
    }
}

impl SessionEngine for ClientSelector {
    fn feed(mut self: Box<Self>, wire: &[u8]) -> (Box<dyn SessionEngine>, Result<(), Error>) {
        // Process before bounding replay. A single large flight can settle
        // the version and fail on a later record in the same call.
        self.engine.read_tls(wire);
        let result = self.engine.process_new_packets();
        if result.is_err() || self.engine.records().committed_to_tls13() {
            return (self.engine, result);
        }
        if let Some(hello) = self.engine.take_handoff() {
            let Self {
                mut engine,
                downgrade,
                mut recv_buffer,
            } = *self;
            return match downgrade.adopt(hello) {
                Ok(adopted) => {
                    recv_buffer.extend_from_slice(wire);
                    Box::new(adopted).feed(&recv_buffer)
                }
                Err(error) => {
                    engine.abort(error.alert());
                    (engine, Err(error))
                }
            };
        }
        if let Err(error) = MAX_HS_PEEK.check_add(self.recv_buffer.len(), wire.len()) {
            self.abort(error.alert());
            return (self.engine, Err(error));
        }
        self.recv_buffer.extend_from_slice(wire);
        (self, Ok(()))
    }
    fn send(&mut self, app: &[u8]) -> Result<(), Error> {
        self.live_mut().send(app)
    }
    fn close_notify(&mut self) -> Result<(), Error> {
        self.live_mut().close_notify()
    }
    fn abort(&mut self, description: AlertDescription) {
        self.live_mut().abort(description);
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
}
