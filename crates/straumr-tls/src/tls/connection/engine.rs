//! The one interface [`Connection`](super::Connection) drives every engine
//! through: that of `conn/`, for each version and role, and the two
//! version selectors that stand in for one until the peer's hello decides.
//!
//! The facade keeps what is not the engine's: whether there still is one
//! (`session`), and the signing broker.

use crate::signature_registry::SignatureScheme;
use crate::tls::AlertOutcome;
use crate::tls::SupportedCipherSuite;
use alloc::boxed::Box;
use alloc::vec::Vec;

use super::super::conn::{Engine, Established, Observations, RecordLayer, Retry, Side};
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
    /// By position in `peer_certificates`.
    pub(super) peer_ocsp_responses: &'a [Option<Vec<u8>>],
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
    pub(super) handshake: Option<super::HandshakeInfo>,
    pub(super) cipher_suite: Option<SupportedCipherSuite>,
    pub(super) group: Option<crate::tls::NamedGroup>,
    pub(super) peer_signature_scheme: Option<SignatureScheme>,
    pub(super) retry: Option<Retry>,
    pub(super) peer_key_updates: u64,
    pub(super) sent_key_updates: u64,
    /// TLS 1.2 only, and only once the handshake completed.
    pub(super) extended_master_secret: Option<bool>,
    pub(super) record_size_limit: bool,
}

impl EngineReport<'_> {
    /// Each suite belongs to a single version. A retry commits both peers
    /// to TLS 1.3 even before the final ServerHello fixes the suite.
    pub(super) fn version(&self) -> Option<ProtocolVersion> {
        self.cipher_suite
            .map(SupportedCipherSuite::version)
            .or(self.retry.is_some().then_some(ProtocolVersion::TLSv1_3))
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
    fn peer_server_name(&self) -> Option<&str> {
        None
    }
}

/// One TLS engine as the facade sees it. Methods with a default are those
/// only some versions or roles have; the default is what the others answer.
pub(super) trait SessionEngine: Observed {
    /// Takes wire bytes from the peer and processes every complete record.
    /// Return the successor even on failure. Only it owns the authenticated
    /// input and the output queued while processing this chunk.
    fn feed(self: Box<Self>, wire: &[u8]) -> (Box<dyn SessionEngine>, Result<(), Error>);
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
    /// Asks for an update whether or not an earlier request was answered.
    #[cfg(test)]
    fn insist_on_key_update(&mut self) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
    #[cfg(test)]
    fn send_early(&mut self, _: &[u8]) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
    /// Whether a TLS 1.3 client could still derive application secrets again.
    #[cfg(test)]
    fn holds_key_schedule(&self) -> bool {
        false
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
        self.alert_outcome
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
            retry,
            peer_signature_scheme,
        } = self.observed();
        let established = self.established();
        let updates = self.records().key_updates();
        EngineReport {
            alpn: alpn.as_deref(),
            peer_certificates: established.and_then(Established::peer_certificates),
            peer_ocsp_responses: established.map_or(&[], Established::peer_ocsp_responses),
            settled: Snapshot {
                handshake: self.handshake_info(),
                cipher_suite: *suite,
                group: *group,
                peer_signature_scheme: *peer_signature_scheme,
                retry: *retry,
                peer_key_updates: updates.received,
                sent_key_updates: updates.sent,
                extended_master_secret: established.and_then(Established::extended_master_secret),
                record_size_limit: self.records().record_size_limit_negotiated(),
            },
        }
    }
    fn peer_server_name(&self) -> Option<&str> {
        self.observed().server_name.as_deref()
    }
}

impl<S: Side> SessionEngine for Engine<S>
where
    Self: Send + 'static,
{
    fn feed(mut self: Box<Self>, wire: &[u8]) -> (Box<dyn SessionEngine>, Result<(), Error>) {
        self.read_tls(wire);
        let result = self.process_new_packets();
        (self, result)
    }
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
    #[cfg(test)]
    fn insist_on_key_update(&mut self) -> Result<(), Error> {
        self.records_mut().insist_on_key_update()
    }
    #[cfg(test)]
    fn send_early(&mut self, data: &[u8]) -> Result<(), Error> {
        self.records_mut().send_early(data)
    }
    #[cfg(test)]
    fn holds_key_schedule(&self) -> bool {
        Engine::holds_key_schedule(self)
    }
}
