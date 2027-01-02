//! What a transport may do with a session.

use super::{Arrival, OutputLog, Session, SessionError};
use crate::model::OutputBytes;

/// The bytes of a session and their accounting, without its requests. So no driver can ask for
/// something, or give up on a request, behind the back of the client that accounts for it.
pub(crate) struct Link<'a>(&'a mut Session);

/// Only a failed receive can supply the session error of a transport.
pub(crate) struct ReceiveError(SessionError);

impl ReceiveError {
    pub(crate) fn into_error(self) -> SessionError {
        self.0
    }
}

impl Session {
    pub(crate) fn link(&mut self) -> Link<'_> {
        Link(self)
    }
}

impl Link<'_> {
    /// The account of the one writer, which the driver asks for once.
    pub(crate) fn output_log(&mut self) -> OutputLog {
        self.0
            .output_log()
            .expect("one transport has the log of its session")
    }

    pub(crate) fn output(&self) -> &[u8] {
        self.0.output()
    }

    pub(crate) fn consume(&mut self, count: usize) {
        self.0.advance_output(OutputBytes::new(count));
    }

    /// Idempotent, so that whoever finds the writer gone can say so.
    pub(crate) fn end_output(&mut self, log: &mut OutputLog) {
        self.0
            .end_logged_output(log)
            .expect("the log of this session");
    }

    pub(crate) fn receive(
        &mut self,
        bytes: &mut &[u8],
        arrival: &Arrival,
    ) -> Result<(), ReceiveError> {
        self.0.receive_at(bytes, arrival).map_err(ReceiveError)
    }

    #[cfg(any(test, straumr_sftp_peer))]
    pub(crate) fn is_deferred(&self) -> bool {
        self.0.is_deferred()
    }

    #[cfg(any(test, straumr_sftp_peer))]
    pub(crate) fn awaits_reply(&self) -> bool {
        self.0.awaits_reply()
    }

    #[cfg(any(test, straumr_sftp_peer))]
    pub(crate) fn completed(&self) -> crate::model::ReplyCount {
        self.0.completed()
    }
}
