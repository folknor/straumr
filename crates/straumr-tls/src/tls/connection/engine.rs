//! The one interface [`Connection`](super::Connection) drives every engine
//! through, from the opening to the selected handshake in `conn/`.
//!
//! The facade keeps what is not the engine's: whether there still is one
//! (`session`), and the signing broker.

use crate::signature_registry::SignatureScheme;
use crate::tls::AlertOutcome;
use crate::tls::SupportedCipherSuite;
use crate::tls::conn::Writer;
use alloc::boxed::Box;
use alloc::vec::Vec;

use super::super::conn::{Engine, Established, Observations, RecordLayer, Side};
use super::super::error::{AlertDescription, Error};
use super::super::version::ProtocolVersion;

/// What an engine has negotiated so far. Each field follows its engine's own
/// timing (a suite is known from the hello on, a group from the key
/// exchange), so a snapshot taken mid-handshake reports what is fixed by
/// then and nothing else.
#[derive(Default)]
pub(super) struct EngineReport<'a> {
    pub(super) alpn: Option<&'a [u8]>,
    pub(super) peer_certificates: Option<&'a crate::tls::CertChain>,
    pub(super) settled: Snapshot,
}
impl core::ops::Deref for EngineReport<'_> {
    type Target = Snapshot;
    fn deref(&self) -> &Snapshot {
        &self.settled
    }
}
#[derive(Default, Clone, Copy)]
pub(super) struct Snapshot {
    pub(super) negotiation: Negotiation,
    pub(super) peer_key_updates: u64,
    pub(super) sent_key_updates: u64,
    /// TLS 1.2 only, and only once the handshake completed.
    pub(super) extended_master_secret: Option<bool>,
    pub(super) record_size_limit: bool,
}

/// The final result replaces the provisional fields. A connection
/// that has failed retains the same value it reported while live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Negotiation {
    /// Provisional observations. No handshake has completed.
    #[non_exhaustive]
    Pending {
        suite: Option<SupportedCipherSuite>,
        group: Option<crate::tls::NamedGroup>,
        signature: Option<SignatureScheme>,
        retried: bool,
    },
    /// The final result, retained after subsequent failures.
    Complete(super::HandshakeInfo),
}

impl Default for Negotiation {
    fn default() -> Self {
        Self::Pending {
            suite: None,
            group: None,
            signature: None,
            retried: false,
        }
    }
}

impl Snapshot {
    pub(super) fn handshake(self) -> Option<super::HandshakeInfo> {
        match self.negotiation {
            Negotiation::Complete(info) => Some(info),
            Negotiation::Pending { .. } => None,
        }
    }

    pub(super) fn cipher_suite(self) -> Option<SupportedCipherSuite> {
        match self.negotiation {
            Negotiation::Complete(info) => Some(info.cipher_suite()),
            Negotiation::Pending { suite, .. } => suite,
        }
    }

    pub(super) fn group(self) -> Option<crate::tls::NamedGroup> {
        match self.negotiation {
            Negotiation::Complete(info) => Some(info.group()),
            Negotiation::Pending { group, .. } => group,
        }
    }

    pub(super) fn peer_signature_scheme(self) -> Option<SignatureScheme> {
        match self.negotiation {
            Negotiation::Complete(info) => info.peer_signature_scheme(),
            Negotiation::Pending { signature, .. } => signature,
        }
    }

    pub(super) fn retried(self) -> bool {
        match self.negotiation {
            Negotiation::Complete(info) => info.retried(),
            Negotiation::Pending { retried, .. } => retried,
        }
    }

    /// A retry commits both peers to TLS 1.3 before the final ServerHello.
    pub(super) fn version(self) -> Option<ProtocolVersion> {
        self.cipher_suite()
            .map(SupportedCipherSuite::version)
            .or(self.retried().then_some(ProtocolVersion::TLSv1_3))
    }
}

/// What can be asked of a connection in every state, also when it has failed
/// and there is no engine any more.
pub(super) trait Observed: Send {
    /// Appends what is queued for the peer to `out` (trading buffers into an
    /// empty `out`); returns the number of bytes.
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize;
    /// Appends received application data to `out`, as `write_into` does.
    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize;
    fn pending_output(&self) -> usize;
    fn wants_write(&self) -> bool;
    /// Only a handshake that really finished, never one that closed first.
    fn is_handshake_complete(&self) -> bool;
    fn fatal_alert_outcome(&self) -> AlertOutcome;
    fn sent_close_notify(&self) -> bool;
    /// The peer has closed and this protocol requires our write side to close too.
    fn reply_required(&self) -> bool;
    fn received_close_notify(&self) -> bool;
    fn negotiated(&self) -> EngineReport<'_>;
    fn peer_server_name(&self) -> Option<&crate::tls::OfferedName> {
        None
    }
}

/// One TLS engine as the facade sees it. Methods with a default are those
/// only some versions or roles have; the default is what the others answer.
pub(super) trait SessionEngine: Observed {
    fn send(&mut self, app: &[u8]) -> Result<(), Error>;
    /// Only a client past version selection can go back into a client pool.
    #[cfg(feature = "ureq")]
    fn client_input_drained(&self) -> bool {
        false
    }
    /// Queues close_notify; nothing more is sent afterwards.
    fn close_notify(&mut self) -> Result<(), Error>;
    /// Queues a fatal alert and closes.
    fn abort(&mut self, description: AlertDescription);
    fn is_handshaking(&self) -> bool;
    /// RFC 8446 §7.5 / RFC 5705 keying material. The latter tells no context from an empty one,
    /// and TLS 1.3 treats both as empty.
    fn exporter(&self, label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), Error>;

    /// The external `CertificateVerify` the engine is parked on: scheme and
    /// signature input.
    fn pending_signature(&self) -> Option<(SignatureScheme, &[u8])> {
        None
    }
    fn provide_signature(&mut self, _signature: &[u8]) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
    fn request_key_update(&mut self) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
}

impl<S: Side> Observed for Engine<S>
where
    Self: Send,
{
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.records_mut().io_mut().write_tls_into(out)
    }
    fn take_received_into(&mut self, out: &mut Vec<u8>) -> usize {
        Engine::take_received_into(self, out)
    }
    fn pending_output(&self) -> usize {
        self.records().io().pending_output()
    }
    fn wants_write(&self) -> bool {
        self.records().io().wants_write()
    }
    fn is_handshake_complete(&self) -> bool {
        Engine::is_handshake_complete(self)
    }
    fn fatal_alert_outcome(&self) -> AlertOutcome {
        self.records().fatal_alert_outcome()
    }
    fn sent_close_notify(&self) -> bool {
        self.records().sent_close_notify()
    }
    fn reply_required(&self) -> bool {
        self.records().reply_required()
    }
    fn received_close_notify(&self) -> bool {
        self.records().received_close_notify()
    }
    fn negotiated(&self) -> EngineReport<'_> {
        let Observations {
            suite,
            group,
            alpn,
            server_name: _,
            retried,
            peer_signature_scheme,
        } = self.observed();
        let established = self.established();
        let updates = self.records().key_updates();
        EngineReport {
            alpn: alpn.as_deref(),
            peer_certificates: established.and_then(Established::peer_certificates),
            settled: Snapshot {
                negotiation: match self.handshake_info() {
                    Some(info) => Negotiation::Complete(info),
                    None => Negotiation::Pending {
                        suite: *suite,
                        group: *group,
                        signature: *peer_signature_scheme,
                        retried: *retried,
                    },
                },
                peer_key_updates: updates.received,
                sent_key_updates: updates.sent,
                extended_master_secret: established.and_then(Established::extended_master_secret),
                record_size_limit: self.records().record_size_limit_negotiated(),
            },
        }
    }
    fn peer_server_name(&self) -> Option<&crate::tls::OfferedName> {
        self.observed().server_name.as_ref()
    }
}

impl<S: Side> SessionEngine for Engine<S>
where
    Self: Send + 'static,
{
    fn send(&mut self, app: &[u8]) -> Result<(), Error> {
        self.send_application_data(app)
    }
    #[cfg(feature = "ureq")]
    fn client_input_drained(&self) -> bool {
        S::ROLE == crate::tls::Role::Client && self.records().io().input_drained()
    }
    fn close_notify(&mut self) -> Result<(), Error> {
        self.send_close_notify()
    }
    fn abort(&mut self, description: AlertDescription) {
        Engine::abort(self, description);
    }
    fn is_handshaking(&self) -> bool {
        Engine::is_handshaking(self)
    }
    fn exporter(&self, label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), Error> {
        self.tls_exporter(label, context, out)
    }
    fn pending_signature(&self) -> Option<(SignatureScheme, &[u8])> {
        Engine::pending_signature(self)
    }
    fn provide_signature(&mut self, signature: &[u8]) -> Result<(), Error> {
        Engine::provide_signature(self, signature)
    }
    fn request_key_update(&mut self) -> Result<(), Error> {
        Engine::request_key_update(self)
    }
}

use crate::tls::conn::{Start, Started};
impl Observed for Start {
    fn write_into(&mut self, out: &mut Vec<u8>) -> usize {
        self.io.write_tls_into(out)
    }
    fn take_received_into(&mut self, _out: &mut Vec<u8>) -> usize {
        0
    }
    fn pending_output(&self) -> usize {
        self.io.pending_output()
    }
    fn wants_write(&self) -> bool {
        self.io.wants_write()
    }
    fn is_handshake_complete(&self) -> bool {
        false
    }
    fn fatal_alert_outcome(&self) -> AlertOutcome {
        self.io.fatal_alert_outcome()
    }
    fn sent_close_notify(&self) -> bool {
        self.io.sent_close_notify()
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

impl SessionEngine for Start {
    fn send(&mut self, _: &[u8]) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
    fn close_notify(&mut self) -> Result<(), Error> {
        self.close()
    }
    fn abort(&mut self, description: AlertDescription) {
        Start::abort(self, description);
    }
    fn is_handshaking(&self) -> bool {
        self.active()
    }
    fn exporter(&self, _: &[u8], _: Option<&[u8]>, _: &mut [u8]) -> Result<(), Error> {
        use crate::tls::ExporterFault;
        Err(Error::Exporter(if self.active() {
            ExporterFault::Handshaking
        } else {
            ExporterFault::Ended
        }))
    }
}

/// What a connection runs in: the opening, until the hello of the peer has selected an engine.
pub(super) enum Running {
    Opening(Box<Start>),
    Selected(Started),
}

impl Running {
    pub(super) fn get(&self) -> &dyn SessionEngine {
        match self {
            Self::Opening(start) => start.as_ref(),
            Self::Selected(Started::Client13(engine)) => engine.as_ref(),
            Self::Selected(Started::Client12(engine)) => engine.as_ref(),
            Self::Selected(Started::Server13(engine)) => engine.as_ref(),
            Self::Selected(Started::Server12(engine)) => engine.as_ref(),
        }
    }

    pub(super) fn get_mut(&mut self) -> &mut dyn SessionEngine {
        match self {
            Self::Opening(start) => start.as_mut(),
            Self::Selected(Started::Client13(engine)) => engine.as_mut(),
            Self::Selected(Started::Client12(engine)) => engine.as_mut(),
            Self::Selected(Started::Server13(engine)) => engine.as_mut(),
            Self::Selected(Started::Server12(engine)) => engine.as_mut(),
        }
    }

    /// Takes wire bytes from the peer and processes every complete record.
    /// Return the successor even on failure. Only it owns the authenticated
    /// input and the output queued while processing this chunk.
    pub(super) fn feed(self, wire: &[u8]) -> (Self, Result<(), Error>) {
        let (mut started, wire) = match self {
            Self::Opening(mut start) => match start.advance(wire) {
                Ok(Some(started)) => (started, &[][..]),
                waits => return (Self::Opening(start), waits.map(drop)),
            },
            Self::Selected(started) => (started, wire),
        };
        let result = match &mut started {
            Started::Client13(engine) => read(engine, wire),
            Started::Client12(engine) => read(engine, wire),
            Started::Server13(engine) => read(engine, wire),
            Started::Server12(engine) => read(engine, wire),
        };
        (Self::Selected(started), result)
    }
}

fn read<S: Side>(engine: &mut Engine<S>, wire: &[u8]) -> Result<(), Error> {
    engine.read_tls(wire);
    engine.process_new_packets()
}
