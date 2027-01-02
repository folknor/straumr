//! RFC 4254 connection service after login. One local channel (number zero).
//! Give replies to the connection's bounded FIFO before taking more input.
//! Drain that FIFO before committing further output here. Only call control
//! and send when the transport can immediately take one complete payload.
use crate::{
    limits,
    packet::Marked,
    wire::{self, Writer},
};
use std::{collections::VecDeque, num::NonZeroUsize};
use straumr_base::wipe::Zeroizing;

mod input;
#[cfg(test)]
mod tests;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Wire(wire::Error),
    Unexpected,
    Recipient,
    Window,
    PacketSize,
    OpenFailed { reason: u32, description: Vec<u8> },
    Closed,
    Consumption,
}
type Result<T> = std::result::Result<T, Error>;
impl From<wire::Error> for Error {
    fn from(error: wire::Error) -> Self {
        Self::Wire(error)
    }
}

/// How the remote process ended, if the peer sent an exit request.
/// Channel EOF and close can arrive separately without any exit request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Exit {
    Status(u32),
    Signal {
        name: String,
        core_dumped: bool,
        message: Vec<u8>,
    },
}

#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    None,
    /// Submit once in receipt order. Failure to enqueue ends the connection.
    Reply(Vec<u8>),
    Ready,
    /// Setup failed. A close is due even if the window is empty.
    Refused,
    Data,
    Eof,
    Exit,
    /// Peer close. Finish outstanding output and reciprocate before teardown.
    Close,
}

/// One accepted prefix. Pass its length unchanged to the transport's write ledger.
pub struct Data {
    pub payload: Zeroizing<Vec<u8>>,
    pub accepted: NonZeroUsize,
}

#[derive(PartialEq, Eq)]
enum Phase {
    Start,
    Opening,
    Session(Session),
    Failed,
}

#[derive(PartialEq, Eq)]
struct Session {
    peer: u32,
    credit: u32,
    maximum: u32,
    subsystem: Subsystem,
}

#[derive(PartialEq, Eq)]
enum Subsystem {
    Needed,
    Requested,
    Running,
    Refused,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Pending {
    #[default]
    Idle,
    Open,
    Request,
    Adjust(usize),
    Data,
    Eof,
    Close,
}

#[derive(Default)]
struct Shutdown {
    eof_due: bool,
    close_due: bool,
    sent_eof: bool,
    sent_close: bool,
    peer_eof: bool,
    peer_close: bool,
    exit: Option<Exit>,
}

struct Incoming<M> {
    bytes: Zeroizing<Vec<u8>>,
    offset: usize,
    mark: M,
}

struct Receive<M> {
    remaining: usize,
    consumed: usize,
    data: Option<Incoming<M>>,
    stderr: VecDeque<u8>,
}

impl<M> Receive<M> {
    fn charge(&mut self, count: usize) -> Result<()> {
        if count > limits::CHANNEL_DATA {
            return Err(Error::PacketSize);
        }
        self.remaining = self.remaining.checked_sub(count).ok_or(Error::Window)?;
        Ok(())
    }

    fn extended(&mut self, kind: u32, bytes: &[u8]) -> Result<()> {
        self.charge(bytes.len())?;
        if kind == 1 {
            let tail = &bytes[bytes.len().saturating_sub(limits::STDERR_TAIL)..];
            let remove = (self.stderr.len() + tail.len()).saturating_sub(limits::STDERR_TAIL);
            self.stderr.drain(..remove);
            self.stderr.extend(tail);
        }
        self.consumed += bytes.len();
        Ok(())
    }

    fn adjustment(&self) -> Option<usize> {
        // Measure the deficit, not just the released bytes. Even one byte
        // released from a full window must let the server resume.
        (self.consumed != 0 && limits::WINDOW - self.remaining > 3 * limits::CHANNEL_DATA)
            .then_some(self.consumed)
    }
}

pub struct Channel<M> {
    phase: Phase,
    pending: Pending,
    end: Shutdown,
    receive: Receive<M>,
}

impl<M> Default for Channel<M> {
    fn default() -> Self {
        Self {
            phase: Phase::Start,
            pending: Pending::Idle,
            end: Shutdown::default(),
            receive: Receive {
                remaining: limits::WINDOW,
                consumed: 0,
                data: None,
                stderr: VecDeque::new(),
            },
        }
    }
}

impl<M> Channel<M> {
    pub(crate) fn awaiting(&self) -> Option<(u8, u8)> {
        match &self.phase {
            Phase::Opening => Some((91, 92)),
            Phase::Session(s) if s.subsystem == Subsystem::Requested => Some((99, 100)),
            _ => None,
        }
    }
    /// The server accepted the SFTP subsystem. This can remain true after close.
    pub fn ready(&self) -> bool {
        matches!(&self.phase, Phase::Session(s) if s.subsystem == Subsystem::Running)
    }
    pub(crate) fn refused(&self) -> bool {
        // A close instead of a subsystem answer also ends setup. No
        // further channel reply can arrive once the peer has closed.
        (self.end.peer_close && !self.ready())
            || matches!(&self.phase, Phase::Session(s) if s.subsystem == Subsystem::Refused)
    }
    pub fn exit(&self) -> Option<&Exit> {
        self.end.exit.as_ref()
    }
    /// The last [`limits::STDERR_TAIL`] bytes of remote stderr, in order
    /// across the two slices. Either slice may be empty.
    pub fn stderr(&self) -> (&[u8], &[u8]) {
        self.receive.stderr.as_slices()
    }
    pub fn peer_eof(&self) -> bool {
        self.end.peer_eof
    }
    pub fn peer_closed(&self) -> bool {
        self.end.peer_close
    }
    pub fn sent_eof(&self) -> bool {
        self.end.sent_eof
    }
    pub fn sent_close(&self) -> bool {
        self.end.sent_close
    }
    /// Both closes have crossed and no ordinary data remains. Check the driver
    /// separately for successful setup and the final transport flush.
    pub fn finished(&self) -> bool {
        self.end.peer_close && self.end.sent_close && self.receive.data.is_none()
    }

    /// Drain before decoding another data message. A short consumption never
    /// changes the evidence, even across service suspension.
    pub fn data(&self) -> Option<Marked<'_, M>>
    where
        M: Clone,
    {
        let data = self.receive.data.as_ref()?;
        Marked::new(&data.bytes[data.offset..], data.mark.clone())
    }

    pub fn consume_data(&mut self, count: usize) -> Result<()> {
        let data = self.receive.data.as_mut().ok_or(Error::Consumption)?;
        if count > data.bytes.len() - data.offset {
            return Err(Error::Consumption);
        }
        data.offset += count;
        self.receive.consumed += count;
        if data.offset == data.bytes.len() {
            self.receive.data = None;
        }
        Ok(())
    }

    pub fn send_eof(&mut self) -> Result<()> {
        self.running()?;
        if !self.end.sent_eof {
            self.end.eof_due = true;
        }
        Ok(())
    }

    pub fn close(&mut self) -> Result<()> {
        if !matches!(self.phase, Phase::Session(_)) {
            return Err(Error::Unexpected);
        }
        self.end.close_due = true;
        Ok(())
    }

    fn running(&self) -> Result<&Session> {
        if self.end.close_due || self.phase == Phase::Failed {
            return Err(Error::Closed);
        }
        match &self.phase {
            Phase::Session(s) if s.subsystem == Subsystem::Running => Ok(s),
            _ => Err(Error::Unexpected),
        }
    }

    /// None consumes nothing. A successful send reserves credit exactly once,
    /// including while the transport retries a partially written payload.
    pub fn send(&mut self, bytes: &[u8]) -> Result<Option<Data>> {
        if self.end.eof_due || self.end.sent_eof {
            return Err(Error::Closed);
        }
        let session = self.running()?;
        if self.pending != Pending::Idle {
            return Ok(None);
        }
        let room = usize::try_from(session.credit.min(session.maximum)).unwrap_or(usize::MAX);
        let Some(accepted) = NonZeroUsize::new(room.min(limits::CHANNEL_DATA).min(bytes.len()))
        else {
            return Ok(None);
        };
        let mut w = Writer::new(9 + accepted.get())?;
        w.byte(94)?;
        w.uint32(session.peer)?;
        w.string(&bytes[..accepted.get()])?;
        let Phase::Session(s) = &mut self.phase else {
            return Err(Error::Unexpected);
        };
        s.credit -= small(accepted.get())?;
        self.pending = Pending::Data;
        Ok(Some(Data {
            payload: w.finish(),
            accepted,
        }))
    }

    /// Commit at most one control payload. Never depends on peer send credit.
    pub fn control(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if self.phase == Phase::Failed {
            return Err(Error::Closed);
        }
        if self.pending != Pending::Idle || self.end.sent_close {
            return Ok(None);
        }
        let next = match &self.phase {
            Phase::Start => Pending::Open,
            Phase::Session(_) if self.end.eof_due && !self.end.peer_close => Pending::Eof,
            Phase::Session(_) if self.end.close_due => Pending::Close,
            Phase::Session(s) if s.subsystem == Subsystem::Needed => Pending::Request,
            Phase::Session(_) if !self.end.peer_eof => {
                let Some(n) = self.receive.adjustment() else {
                    return Ok(None);
                };
                Pending::Adjust(n)
            }
            _ => return Ok(None),
        };
        let mut w = Writer::new(32)?;
        if next == Pending::Open {
            w.byte(90)?;
            w.name("session")?;
            w.uint32(0)?;
            w.uint32(small(limits::WINDOW)?)?;
            w.uint32(small(limits::CHANNEL_DATA)?)?;
        } else {
            let Phase::Session(s) = &self.phase else {
                return Err(Error::Unexpected);
            };
            w.byte(match next {
                Pending::Request => 98,
                Pending::Adjust(_) => 93,
                Pending::Eof => 96,
                Pending::Close => 97,
                _ => return Err(Error::Unexpected),
            })?;
            w.uint32(s.peer)?;
            match next {
                Pending::Request => {
                    w.name("subsystem")?;
                    w.boolean(true)?;
                    w.string(b"sftp")?;
                }
                Pending::Adjust(n) => w.uint32(small(n)?)?,
                _ => {}
            }
        }
        self.pending = next;
        Ok(Some(w.finish()))
    }

    /// Call once on completion of a channel control or data payload, never
    /// for a short write or an independently queued Event::Reply.
    pub fn written(&mut self) -> Result<()> {
        if self.phase == Phase::Failed {
            return Err(Error::Closed);
        }
        match std::mem::take(&mut self.pending) {
            Pending::Open => self.phase = Phase::Opening,
            Pending::Request => {
                let Phase::Session(s) = &mut self.phase else {
                    return Err(Error::Unexpected);
                };
                s.subsystem = Subsystem::Requested;
            }
            Pending::Adjust(n) => {
                self.receive.consumed -= n;
                self.receive.remaining += n;
            }
            Pending::Eof => {
                self.end.eof_due = false;
                self.end.sent_eof = true;
            }
            Pending::Close => self.end.sent_close = true,
            Pending::Data => {}
            Pending::Idle => return Err(Error::Unexpected),
        }
        Ok(())
    }
}

fn small(n: usize) -> Result<u32> {
    n.try_into().map_err(|_| Error::PacketSize)
}
