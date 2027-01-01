//! What both versions have of a record layer: the messages that come out of it, and what the
//! engine and the handshakes ask of it.

use super::{CloseState, RecordBuffers, Writer};
use crate::tls::codec::AlertAction;
use crate::tls::conn::input::{Inbound, Received};
use crate::tls::crypto::Transcript;
use crate::tls::{Error, HandshakeMessage, ProtocolVersion};
use alloc::vec::Vec;

/// One decoded inbound message.
pub(crate) enum Incoming {
    /// A complete handshake message, including its 4-byte header.
    Handshake(Vec<u8>),
    /// A post-handshake message has been processed under the application keys.
    PostHandshake,
    /// Application data arrived and is buffered for the reader. The read
    /// epoch already decided it was allowed.
    ApplicationData,
    Alerts(AlertAction),
}

/// What an engine needs of the record layer of its version.
pub(crate) trait RecordLayer: Writer {
    fn io(&self) -> &RecordBuffers;
    fn io_mut(&mut self) -> &mut RecordBuffers;
    /// The next message that the peer sent, or `None` if more bytes are needed. After the
    /// `close_notify` of the peer it is not asked again.
    fn next_message(&mut self, at: Inbound) -> Result<Option<Incoming>, Error>;
    /// Whether the peer's Finished was verified and its records are under the key of the
    /// application, so that a handshake message of it is no longer about the handshake.
    fn reads_application(&self) -> bool;
    fn accounts_for_update(&self, _name: HandshakeMessage) -> bool {
        false
    }
    fn post_handshake(&mut self, message: Received<'_>) -> Result<(), Error>;

    /// Reassembly, admission while signing, and the transition to
    /// application traffic have the same order in both versions.
    fn take_message(&mut self, at: Inbound) -> Result<Option<Incoming>, Error> {
        at.admit_beginning(self.io().hs_pending.first_kind())?;
        let Some(raw) = self.io_mut().hs_pending.pop(at.certificate)? else {
            return Ok(None);
        };
        if self.reads_application() {
            let message = Received::read(&raw)?;
            if !self.accounts_for_update(message.name()) {
                self.io_mut().budget.control()?;
            }
            self.post_handshake(message)?;
            return Ok(Some(Incoming::PostHandshake));
        }
        self.io_mut().budget.control()?;
        Ok(Some(Incoming::Handshake(raw)))
    }
    /// What is left to do when there is nothing more to read for now. Reports a record that
    /// could not be built.
    fn end_drain(&mut self) -> Result<(), Error>;
    /// A flight can advance only after queueing the complete handshake message.
    fn emit_handshake(&mut self, message: &[u8]) -> Result<(), Error>;
    fn check_write_error(&self) -> Result<(), Error> {
        self.io().output.check()
    }
    fn application_writable(&self) -> Result<(), Error> {
        self.check_write_error()?;
        self.io().output.writable()?;
        if self.close_state().reply_required() {
            return Err(Error::InappropriateState);
        }
        Ok(())
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<(), Error>;
    const VERSION: ProtocolVersion;

    fn close_state(&self) -> CloseState {
        CloseState {
            sent: self.sent_close_notify(),
            received: self.io().received_close_notify,
            // RFC 5246 section 7.2.1. TLS 1.3 closes each direction by itself (RFC 8446 section
            // 6.1).
            mutual: Self::VERSION == ProtocolVersion::TLSv1_2,
        }
    }
    /// Both ends sent a `record_size_limit` (RFC 8449).
    fn record_size_limit_negotiated(&self) -> bool;
    fn key_updates(&self) -> KeyUpdates {
        KeyUpdates::default()
    }
    fn request_key_update(&mut self) -> Result<(), Error> {
        Err(Error::InappropriateState)
    }
}

/// How many `KeyUpdate`s there were. TLS 1.2 has none.
#[derive(Clone, Copy, Default)]
pub(crate) struct KeyUpdates {
    pub(crate) received: u64,
    pub(crate) sent: u64,
}

/// One of our messages that goes into the transcript and out.
pub(in crate::tls::conn) fn send(
    records: &mut impl RecordLayer,
    transcript: &mut Transcript,
    message: &[u8],
) -> Result<(), Error> {
    records.emit_handshake(message)?;
    transcript.update(message);
    Ok(())
}
