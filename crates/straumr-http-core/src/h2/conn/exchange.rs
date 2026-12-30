//! The request always starts with its head. Only the response can still be due.
use super::*;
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
    pub(super) fn commit(&mut self, n: usize, end: bool) {
        if end {
            *self = Self::Ended;
        } else if let Self::Content(Some(left)) = self {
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

    /// The peer ended its side of the stream, and nothing was wrong with it.
    pub(super) fn end_peer(&mut self, stream: StreamId) {
        if let Some(s) = self.streams.get_mut(&stream) {
            *s.receiving_mut() = Body::Ended;
        }
        if R::LOCAL == Direction::Request {
            self.ledger.completed();
        }
        self.close_if_done(stream);
    }

    pub(super) fn mark_stream_output(&mut self, stream: StreamId, end: bool) {
        let at = self.written();
        if let Some(s) = self.streams.get_mut(&stream) {
            self.side.mark(&mut s.role, &mut self.out.writes, at, end);
        }
    }

    /// This side ended the stream, with the last frame in the output.
    pub(super) fn end_local(&mut self, stream: StreamId) {
        let mut charged = false;
        if let Some(s) = self.streams.get_mut(&stream) {
            *s.sending_mut() = Body::Ended;
            charged = R::charged(&s.role);
        }
        if R::LOCAL == Direction::Response && !charged {
            self.ledger.completed();
        }
        self.close_if_done(stream);
    }

    fn close_if_done(&mut self, stream: StreamId) {
        if self
            .streams
            .get(&stream)
            .is_some_and(|s| s.receiving() == Some(Body::Ended) && s.sending() == Some(Body::Ended))
            && let Some(s) = self.streams.remove(&stream)
        {
            self.release_connection(s.credit.retire());
            if let Some(at) = R::unpaid_response(&s.role) {
                self.hold_slot(stream, at);
            }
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
