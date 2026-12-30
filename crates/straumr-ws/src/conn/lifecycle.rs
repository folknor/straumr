//! Connection phase, EOF and transport completion.

use super::{Connection, Role, State, send::Writer};
use crate::{CloseCode, SendRefusal, WsError};

#[derive(Clone, Copy)]
pub(super) enum InputEnd {
    Reading,
    Eof,
    Departed,
}

/// Next transport operation. A discarded prefix must never be flushed by shutdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportAction {
    /// Await more input.
    Read,
    /// Offer the queued suffix.
    Write,
    /// Flush the accepted prefix.
    Flush,
    /// End the write side.
    Shutdown,
    /// No further writes or flushing shutdown.
    Drop,
}

#[derive(Default)]
pub(super) struct Transport {
    pub(super) loss: Option<OutputLoss>,
    pub(super) dirty: bool,
    pub(super) close_out: bool,
    shutdown: Shutdown,
}

#[derive(Default, PartialEq, Eq)]
enum Shutdown {
    #[default]
    Available,
    Sent,
    Failed,
}

/// Why no more output can be sent.
#[derive(Debug)]
pub enum OutputLoss {
    /// Permanent write or flush error.
    Write(crate::IoFailure),
    /// The write timeout elapsed.
    Stalled,
    /// Closing expired with pending output.
    Deadline,
    /// The stream was abandoned.
    Transport,
}

impl OutputLoss {
    /// Error returned to subsequent senders.
    #[must_use]
    pub fn error(&self) -> crate::Error {
        match self {
            Self::Write(e) => crate::Error::Io(e.clone()),
            Self::Stalled => WsError::WriteTimeout.into(),
            Self::Deadline => WsError::CloseTimeout.into(),
            Self::Transport => crate::Error::Closed,
        }
    }
}

/// Why the driver stopped looking for a Close.
#[derive(Clone, Copy, Debug)]
pub enum GiveUp {
    /// The final search found no Close.
    CloseTimeout,
    /// Transport I/O can no longer continue.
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
    Closed { by: ClosedBy, input: InputEnd },
}

impl Phase {
    pub(super) fn accepts_input(self) -> bool {
        matches!(
            self,
            Self::Open(InputEnd::Reading) | Self::Closing(InputEnd::Reading)
        )
    }

    fn sent_close(&mut self) {
        if let Self::Open(input) = *self {
            *self = Self::Closing(input);
        }
    }

    pub(super) fn check_can_send(self) -> Result<(), SendRefusal> {
        match self {
            Phase::Open(_) => Ok(()),
            Phase::Closing(_)
            | Phase::Closed {
                by: ClosedBy::PeerClose,
                ..
            } => Err(SendRefusal::CloseAlreadySent),
            Phase::Closed { .. } => Err(SendRefusal::ConnectionFailed),
        }
    }

    pub(super) fn state(self) -> State {
        match self {
            Self::Open(_) => State::Open,
            Self::Closing(_) => State::Closing,
            Self::Closed { .. } => State::Closed,
        }
    }

    fn input(&self) -> InputEnd {
        match self {
            Self::Open(input) | Self::Closing(input) | Self::Closed { input, .. } => *input,
        }
    }

    pub(super) fn eof(self) -> bool {
        !matches!(self.input(), InputEnd::Reading)
    }

    fn end_input(&mut self, end: InputEnd) {
        match self {
            Self::Open(input) | Self::Closing(input) | Self::Closed { input, .. } => {
                if matches!(input, InputEnd::Reading) {
                    *input = end;
                }
            }
        }
    }

    pub(super) fn feed_eof(&mut self) {
        self.end_input(InputEnd::Eof);
    }

    fn close(&mut self, by: ClosedBy) {
        let input = self.input();
        *self = Self::Closed { by, input };
    }
}

pub(super) enum Transition {
    SentClose,
    End(ClosedBy),
    Lost(OutputLoss),
}

impl Writer {
    /// One start, whether input, output or the caller ends the exchange first.
    pub(super) fn transition(&mut self, transition: Transition) {
        self.clock.end();
        match transition {
            Transition::SentClose => self.session.phase.sent_close(),
            Transition::End(by) => {
                if matches!(by, ClosedBy::Wiped) {
                    self.transport.shutdown = Shutdown::Failed;
                }
                self.queue.withdraw_pong();
                self.session.phase.close(by);
            }
            Transition::Lost(loss) => {
                self.transport.loss.get_or_insert(loss);
                self.abandon_output();
            }
        }
    }

    /// Echo only the code, and only if we have not already sent Close.
    pub(super) fn peer_close(&mut self, code: Option<CloseCode>) -> Result<(), WsError> {
        if self.session.phase.state() == State::Open && self.transport.loss.is_none() {
            self.queue_close(code.map(|code| crate::CloseFrame { code, reason: "" }))
                .map_err(|error| self.reply_failed(error))?;
        }
        self.end(ClosedBy::PeerClose);
        Ok(())
    }
}

impl Connection {
    /// Expiry waiting for EOF is silent. A final shutdown can still fail at
    /// that deadline, even on a later finish, after the engine has stopped.
    pub fn close_timeout(&mut self) -> WsError {
        if !self.writer.session.close_timeout_reported {
            self.writer.session.close_timeout_reported = true;
            crate::reports::Report::CloseTimeout.send(self.id());
        }
        WsError::CloseTimeout
    }

    /// Stop parsing and discard the remaining output, preserving the first cause.
    pub fn give_up(&mut self, why: GiveUp) {
        if self.state() != State::Closed {
            self.writer.end(ClosedBy::Failed);
        }
        let loss = match why {
            GiveUp::CloseTimeout if self.write_failure().is_some() => return,
            GiveUp::CloseTimeout => {
                self.close_timeout();
                OutputLoss::Deadline
            }
            GiveUp::Transport => OutputLoss::Transport,
        };
        self.abandon(loss);
    }

    /// Give up output while leaving the parser available for the peer's last words.
    pub fn abandon(&mut self, loss: OutputLoss) {
        self.writer.transition(Transition::Lost(loss));
        self.output_moved();
    }

    /// Output loss, including while input is still deliverable.
    #[must_use]
    pub fn output_loss(&self) -> Option<&OutputLoss> {
        self.writer.transport.loss.as_ref()
    }

    /// The first permanent write failure, if any.
    #[must_use]
    pub fn write_failure(&self) -> Option<crate::Error> {
        match self.output_loss() {
            Some(why @ (OutputLoss::Write(_) | OutputLoss::Stalled)) => Some(why.error()),
            _ => None,
        }
    }

    /// Observe the deadline while allowing a final bounded search for Close.
    pub fn watch(&mut self, now: core::time::Duration) -> bool {
        self.at(now);
        if !self.ending_expired(now) {
            return false;
        }
        self.writer.queue.withdraw_pong();
        if self.pending() {
            self.abandon(OutputLoss::Deadline);
        }
        if self.state() == State::Closed && matches!(self.output_loss(), Some(OutputLoss::Deadline))
        {
            self.close_timeout();
        }
        true
    }

    /// Whether a write or flush is owed.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.output_loss().is_none() && (self.unflushed() || self.buffered_output() != 0)
    }

    /// Accepted bytes or an unfinished explicit flush, even after output loss.
    #[must_use]
    pub fn unflushed(&self) -> bool {
        self.writer.transport.dirty
    }

    /// A flush in progress must survive cancellation, even without queued bytes.
    pub(super) fn flushing(&mut self) {
        self.writer.transport.dirty = true;
    }

    /// Whether a blocking reader must first deliver the local Close to avoid deadlock.
    #[must_use]
    pub fn close_pending(&self) -> bool {
        self.state() == State::Closing
            && !self.writer.transport.close_out
            && self.output_loss().is_none()
    }

    /// Both Close frames exchanged and flushed.
    #[must_use]
    pub fn handshake_done(&self) -> bool {
        matches!(
            self.writer.session.phase,
            Phase::Closed {
                by: ClosedBy::PeerClose,
                ..
            }
        ) && self.output_loss().is_none()
            && !self.pending()
    }

    /// Whether a final wait for peer EOF remains possible.
    #[must_use]
    pub fn lingers(&self) -> bool {
        self.output_loss().is_none()
            && !self.writer.session.phase.eof()
            && self.writer.transport.shutdown != Shutdown::Failed
            && !self.writer.clock.expired()
    }

    /// Report EOF without a transport goodbye after the final event.
    pub fn departed(&mut self) {
        self.writer.session.phase.end_input(InputEnd::Departed);
    }

    /// Whether the peer left without a transport goodbye.
    #[must_use]
    pub fn gone(&self) -> bool {
        matches!(self.writer.session.phase.input(), InputEnd::Departed)
    }

    /// Report successful shutdown. A server may still wait for peer EOF.
    pub fn shutdown_complete(&mut self) {
        self.writer.transport.shutdown = Shutdown::Sent;
    }

    /// Report a permanent shutdown failure. This also ends the wait for EOF.
    pub fn shutdown_failed(&mut self) {
        self.writer.transport.shutdown = Shutdown::Failed;
    }

    /// Servers end first. Clients wait for EOF after a clean exchange.
    /// A flushing shutdown is unsafe when accepted bytes were abandoned.
    #[must_use]
    pub fn transport_action(&self) -> TransportAction {
        if self.pending() {
            return if self.buffered_output() == 0 {
                TransportAction::Flush
            } else {
                TransportAction::Write
            };
        }
        if self.state() != State::Closed
            || self.role() == Role::Client && self.handshake_done() && self.lingers()
        {
            return TransportAction::Read;
        }
        if self.unflushed() || self.writer.transport.shutdown != Shutdown::Available {
            TransportAction::Drop
        } else {
            TransportAction::Shutdown
        }
    }

    /// Whether transport teardown may begin. Consult [`Self::transport_action`]
    /// before attempting a shutdown that could flush abandoned bytes.
    #[must_use]
    pub fn should_close_transport(&self) -> bool {
        matches!(
            self.transport_action(),
            TransportAction::Shutdown | TransportAction::Drop
        )
    }
}
