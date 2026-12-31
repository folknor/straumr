//! The request always starts with its head. Only the response can still be due.
use super::*;
use std::collections::btree_map::{Entry, OccupiedEntry};

type Open<'a, R> = OccupiedEntry<'a, ClientId, Stream<R>>;

/// An open stream, for all that a `DATA` frame or a call that sends does to it, so
/// that each looks for it once. The entry borrows the map alone. The rest of the connection can be used beside it, field by field.
pub(super) fn open_stream<R: Role>(
    streams: &mut BTreeMap<ClientId, Stream<R>>,
    stream: StreamId,
) -> Option<Open<'_, R>> {
    match streams.entry(ClientId::new(stream)?) {
        Entry::Occupied(open) => Some(open),
        Entry::Vacant(_) => None,
    }
}

/// Takes the stream out if both sides have ended it, for [`Connection::retire`].
pub(super) fn if_over<R: Role>(open: Open<'_, R>) -> Option<Stream<R>> {
    let s = open.get();
    let over = s.receiving() == Some(Body::Ended) && s.sending() == Some(Body::Ended);
    over.then(|| open.remove())
}

#[derive(Debug)]
pub(super) struct Stream<R: Role> {
    pub(super) role: R::StreamState,
    request: Body,
    response: Option<Body>,
    /// Body bytes the peer may still send, and bytes handed out not yet
    /// released.
    pub(super) recv_window: ReceiveWindow,
    pub(super) credit: ReceiveCredit,
    pub(super) send_window: SendWindow,
    pub(super) wants_write: bool,
    pub(super) wants_section: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Direction {
    Request,
    Response,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Body {
    Content(Option<u64>),
    Tunnel,
    Ended,
}
impl Body {
    pub(super) fn remaining(self) -> Option<u64> {
        match self {
            Self::Content(left) => left,
            Self::Tunnel | Self::Ended => None,
        }
    }
    pub(super) fn check(self, n: usize, end: bool) -> Result<(), StreamError> {
        if let Some(left) = self.remaining() {
            if n as u64 > left {
                return Err(StreamError::LengthExceeded);
            }
            if end && n as u64 != left {
                return Err(StreamError::PrematureEnd);
            }
        }
        Ok(())
    }
    pub(super) fn commit(&mut self, n: usize) {
        if let Self::Content(Some(left)) = self {
            *left -= n as u64;
        }
    }
}
impl<R: Role> Stream<R> {
    pub(super) fn answered(&self) -> bool {
        self.response.is_some()
    }
    pub(super) fn answer(&mut self, framing: ResponseFraming) {
        self.response = Some(if framing == ResponseFraming::Tunnel {
            if self.request != Body::Ended {
                self.request = Body::Tunnel;
            }
            Body::Tunnel
        } else {
            Body::Content(framing.data_length())
        });
    }
    pub(super) fn outgoing(&self) -> Result<Body, SendError> {
        match self.sending() {
            None => Err(SendError::ResponseDue),
            Some(Body::Ended) => Err(SendError::Ended),
            Some(body) => Ok(body),
        }
    }
    pub(super) fn sending(&self) -> Option<Body> {
        match R::LOCAL {
            Direction::Request => Some(self.request),
            Direction::Response => self.response,
        }
    }
    pub(super) fn receiving(&self) -> Option<Body> {
        match R::LOCAL {
            Direction::Request => self.response,
            Direction::Response => Some(self.request),
        }
    }
    pub(super) fn sending_mut(&mut self) -> &mut Body {
        match R::LOCAL {
            Direction::Request => &mut self.request,
            Direction::Response => self.response.as_mut().expect("answered"),
        }
    }
    pub(super) fn receiving_mut(&mut self) -> &mut Body {
        match R::LOCAL {
            Direction::Request => self.response.as_mut().expect("answered"),
            Direction::Response => &mut self.request,
        }
    }
    /// What to add to the stream's window for `n` more bytes that are done with.
    /// Nothing follows the end of the peer's side.
    pub(super) fn release(&mut self, n: u32, window: WindowSize) -> Option<Increment> {
        if self.receiving() == Some(Body::Ended) {
            return None;
        }
        self.recv_window.release(n, window)
    }

    /// Writes a field section on this stream, or has it wait for room.
    pub(super) fn send_section(
        &mut self,
        stream: StreamId,
        section: Section<'_>,
        out: &mut OutputQueue<R::Writes>,
        max_frame_size: FrameSize,
    ) -> Result<bool, SendError> {
        let sent = out.section(stream, section, max_frame_size);
        match sent {
            Ok(_) => self.wants_section = false,
            Err(SendError::OutputFull) => self.wants_section = true,
            // Room would not help it.
            Err(_) => {}
        }
        sent
    }

    /// The peer ended its side of the stream, and nothing was wrong with it.
    pub(super) fn end_receiving(&mut self, ledger: &mut Ledger) {
        *self.receiving_mut() = Body::Ended;
        if R::LOCAL == Direction::Request {
            ledger.completed();
        }
    }

    /// This side ended the stream, with the last frame in the output.
    pub(super) fn end_sending(&mut self, ledger: &mut Ledger) {
        *self.sending_mut() = Body::Ended;
        if R::LOCAL == Direction::Response && !R::charged(&self.role) {
            ledger.completed();
        }
    }

    pub(super) fn capacity(&self, connection: usize, room: usize) -> SendState {
        let stream = self.send_window.available();
        match self.sending() {
            None => SendState::ResponseDue,
            Some(Body::Ended) => SendState::Ended,
            Some(Body::Content(Some(0))) => SendState::NoContent,
            Some(_) if connection == 0 => SendState::ConnectionBlocked,
            Some(_) if stream == 0 => SendState::StreamBlocked,
            Some(_) if room == 0 => SendState::OutputFull,
            Some(body) => {
                let left = body
                    .remaining()
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(usize::MAX);
                SendState::Ready(room.min(stream).min(connection).min(left))
            }
        }
    }
    pub(super) fn take_data_waiter(&mut self, connection: usize, room: usize) -> bool {
        matches!(self.capacity(connection, room), SendState::Ready(_))
            && std::mem::take(&mut self.wants_write)
    }

    pub(super) fn take_writable(&mut self, connection: usize, room: usize) -> bool {
        let body = self.take_data_waiter(connection, room);
        (self.sending() != Some(Body::Ended) && std::mem::take(&mut self.wants_section)) || body
    }
}

impl<R: Role> Connection<R> {
    pub(super) fn opening_stream(
        &self,
        role: R::StreamState,
        length: Option<u64>,
        end_stream: bool,
    ) -> Stream<R> {
        Stream {
            request: if end_stream {
                Body::Ended
            } else {
                Body::Content(length)
            },
            response: None,
            role,
            recv_window: ReceiveWindow::new(self.windows.stream_window),
            credit: ReceiveCredit::default(),
            send_window: SendWindow::new(self.peer.initial_window_size),
            wants_write: false,
            wants_section: false,
        }
    }

    /// What a stream leaves behind if both sides have ended it. A reset, by either
    /// side, leaves something else, so each has steps of its own.
    ///
    /// `freed` is what else the connection gets back in the same step. All of it goes
    /// out as one update. Zero counts as well: an earlier release can be due only now
    /// that the peer has less left.
    pub(super) fn retire(&mut self, stream: StreamId, over: Option<Stream<R>>, freed: u32) {
        let held = over.as_ref().map_or(0, |s| s.credit.retire());
        self.release_connection(freed + held);
        if let Some(at) = over.and_then(|s| R::unpaid_response(&s.role)) {
            self.hold_slot(stream, at);
        }
    }

    /// The peer counts a stream as open until it reads the frame that ends
    /// it, here at `at`. A client that keeps to the cap never notices that
    /// this side counts it too.
    pub(super) fn hold_slot(&mut self, stream: StreamId, at: OutputEnd) {
        if at > self.out.consumed {
            self.side.hold(stream, at);
        }
    }
}
