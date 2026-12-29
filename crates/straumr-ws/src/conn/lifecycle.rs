//! Connection phase, EOF and transport completion.

use super::{Connection, Role, State, send::Writer};
use crate::{CallRefusal, CloseCode, WsError};

#[derive(Clone, Copy)]
pub(super) enum InputEnd {
    Reading,
    Eof,
}

#[derive(Clone, Copy)]
pub(super) enum TransportEnd {
    Draining(InputEnd),
    TimedOut,
    Broken,
}

/// What the transport has done with the engine's output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Drain {
    Pending,
    Drained,
    Abandoned,
}

/// Why the driver stopped looking for a Close.
#[derive(Clone, Copy, Debug)]
pub(crate) enum GiveUp {
    CloseTimeout,
    Transport,
}

#[derive(Clone, Copy)]
pub(super) enum ClosedBy {
    PeerClose,
    Failed,
    Wiped,
}

#[derive(Clone, Copy)]
pub(super) enum Phase {
    // EOF is recorded before polling because complete buffered frames still
    // take precedence over an unexpected EOF.
    Open(InputEnd),
    Closing(InputEnd),
    Closed {
        by: ClosedBy,
        transport: TransportEnd,
    },
}

impl Phase {
    pub(super) fn accepts_input(self) -> bool {
        matches!(
            self,
            Self::Open(InputEnd::Reading) | Self::Closing(InputEnd::Reading)
        )
    }

    pub(super) fn sent_close(&mut self) {
        if let Self::Open(input) = *self {
            *self = Self::Closing(input);
        }
    }

    pub(super) fn check_can_send(self) -> Result<(), WsError> {
        match self {
            Phase::Open(_) => Ok(()),
            Phase::Closing(_)
            | Phase::Closed {
                by: ClosedBy::PeerClose,
                ..
            } => Err(WsError::Refused(CallRefusal::CloseAlreadySent)),
            Phase::Closed { .. } => Err(WsError::Refused(CallRefusal::ConnectionFailed)),
        }
    }

    pub(super) fn state(self) -> State {
        match self {
            Self::Open(_) => State::Open,
            Self::Closing(_) => State::Closing,
            Self::Closed { .. } => State::Closed,
        }
    }

    pub(super) fn eof(self) -> bool {
        matches!(
            self,
            Self::Open(InputEnd::Eof)
                | Self::Closing(InputEnd::Eof)
                | Self::Closed {
                    transport: TransportEnd::Draining(InputEnd::Eof),
                    ..
                }
        )
    }

    pub(super) fn feed_eof(&mut self) {
        *self = match *self {
            Self::Open(_) => Self::Open(InputEnd::Eof),
            Self::Closing(_) => Self::Closing(InputEnd::Eof),
            Self::Closed {
                by,
                transport: TransportEnd::Draining(_),
            } => Self::Closed {
                by,
                transport: TransportEnd::Draining(InputEnd::Eof),
            },
            closed => closed,
        };
    }

    pub(super) fn close(&mut self, by: ClosedBy) {
        let transport = match *self {
            Self::Open(input) | Self::Closing(input) => TransportEnd::Draining(input),
            Self::Closed { transport, .. } => transport,
        };
        *self = Self::Closed { by, transport };
    }
}

impl Writer {
    /// Echo only the code, and only if we have not already sent Close.
    pub(super) fn peer_close(&mut self, code: Option<CloseCode>) -> Result<(), WsError> {
        if self.session.phase.state() == State::Open {
            self.queue_close(code.map(|code| crate::CloseFrame { code, reason: "" }))
                .map_err(|error| self.reply_mask_failed(error))?;
        }
        self.end(ClosedBy::PeerClose);
        Ok(())
    }
}

impl Connection {
    /// Expiry waiting for EOF is silent. A final shutdown can still fail at
    /// that deadline, even on a later finish, after the engine has stopped.
    pub(crate) fn close_timeout(&mut self) -> WsError {
        if !self.writer.session.close_timeout_reported {
            self.writer.session.close_timeout_reported = true;
            crate::reports::Report::CloseTimeout.send(self.id());
        }
        WsError::CloseTimeout
    }

    /// No further input will be parsed. Never queue a Close on a broken
    /// stream or past the deadline, and preserve an existing outcome.
    pub(crate) fn give_up(&mut self, why: GiveUp) {
        let by = match self.writer.session.phase {
            Phase::Closed {
                by,
                transport: TransportEnd::Draining(_),
            } => by,
            Phase::Closed { .. } => return,
            Phase::Open(_) | Phase::Closing(_) => ClosedBy::Failed,
        };
        let transport = match why {
            GiveUp::CloseTimeout => {
                self.close_timeout();
                TransportEnd::TimedOut
            }
            GiveUp::Transport => TransportEnd::Broken,
        };
        self.writer.session.phase = Phase::Closed { by, transport };
        self.writer.abandon_output();
        self.output_moved();
    }

    /// Whether the peer's Close is what ended the connection, and no failure.
    pub(crate) fn closed_by_peer(&self) -> bool {
        matches!(
            self.writer.session.phase,
            Phase::Closed {
                by: ClosedBy::PeerClose,
                ..
            }
        )
    }

    /// Whether the transport itself has failed, in either direction.
    pub(crate) fn transport_broken(&self) -> bool {
        matches!(
            self.writer.session.phase,
            Phase::Closed {
                transport: TransportEnd::Broken,
                ..
            }
        )
    }

    /// Expiry alone can end the transport wait only *after* the parser
    /// finished. A driver may still find a buffered Close at the deadline.
    pub(crate) fn expire_transport(&mut self, unflushed: bool) {
        if let Phase::Closed {
            by,
            transport: TransportEnd::Draining(_),
        } = self.writer.session.phase
        {
            // Waiting only for peer EOF after a successful flush is normal.
            if unflushed || self.buffered_output() != 0 {
                self.give_up(GiveUp::CloseTimeout);
                return;
            }
            self.writer.session.phase = Phase::Closed {
                by,
                transport: TransportEnd::TimedOut,
            };
            self.writer.abandon_output();
            self.output_moved();
        }
    }

    /// Whether to close the transport. A server closes first after the
    /// handshake (RFC 6455 section 7.1.1). A client also waits for EOF
    /// unless the connection failed. Expiry ends the wait even with
    /// unwritten output.
    ///
    /// This checks only that the engine handed its bytes to the caller
    /// via [`advance_output`](Self::advance_output). The caller must also
    /// flush any transport buffers before graceful shutdown, or abandon
    /// them on failure or expiry.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{CloseCode, Connection};
    ///
    /// let mut server = Connection::server();
    /// server.close(CloseCode::NORMAL, "")?;
    /// assert_eq!(server.feed(&[0x88, 0x82, 0, 0, 0, 0, 0x03, 0xE8]), 8); // the client's echo
    /// let _ = server.poll()?;
    /// assert!(!server.should_close_transport()); // our Close is not written yet
    /// let n = server.output().len();
    /// server.advance_output(n).unwrap();
    /// assert!(server.should_close_transport());
    /// # Ok::<(), straumr_ws::WsError>(())
    /// ```
    #[must_use]
    pub fn should_close_transport(&self) -> bool {
        let drain = match self.writer.session.phase {
            Phase::Closed {
                transport: TransportEnd::TimedOut | TransportEnd::Broken,
                ..
            } => Drain::Abandoned,
            _ if self.buffered_output() > 0 => Drain::Pending,
            _ => Drain::Drained,
        };
        self.transport_end(drain)
    }

    /// A driver supplies the actual flush state. Abandonment permits
    /// teardown but does not make a flushing shutdown safe.
    pub(crate) fn transport_end(&self, drain: Drain) -> bool {
        let Phase::Closed { by, transport } = self.writer.session.phase else {
            return false;
        };
        match drain {
            Drain::Pending => false,
            Drain::Abandoned => true,
            Drain::Drained => {
                self.role() == Role::Server
                    || !matches!(by, ClosedBy::PeerClose)
                    || !matches!(transport, TransportEnd::Draining(InputEnd::Reading))
            }
        }
    }
}
