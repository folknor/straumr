//! Sending complete field blocks and flow-controlled DATA.
use super::*;
impl<R: Role> Connection<R> {
    /// Sends body or tunnel bytes up to the flow-control windows and
    /// [`Config::try_max_output`]. Returns how many were taken. After a partial
    /// write, [`Event::Writable`] signals when both windows and the output
    /// buffer have room. [`DataOffer::End`] takes effect once every byte is taken.
    ///
    /// # Errors
    ///
    /// A [`SendError`]; nothing is written.
    pub fn send_data(
        &mut self,
        stream: StreamId,
        offer: DataOffer<'_>,
    ) -> Result<SendProgress, SendError> {
        let (data, end_stream) = match offer {
            DataOffer::More(data) => (data, false),
            DataOffer::End(data) => (data, true),
        };
        if self.state == State::Closed {
            return Err(SendError::Closed);
        }
        let max_frame = self.peer.max_frame_size;
        let payload = self.data_room();
        let conn_window = self.send_window.available();
        let mut open = open_stream(&mut self.streams, stream).ok_or(SendError::UnknownStream)?;
        let s = open.get_mut();
        let body = s.outgoing()?;
        if let Err(fault) = body.check(data.len(), end_stream) {
            return Err(match fault {
                StreamError::PrematureEnd => SendError::PrematureEnd,
                _ if R::forbids_request_content(&s.role) => SendError::BodyForbidden,
                _ => SendError::LengthExceeded,
            });
        }
        let n = match s.capacity(conn_window, payload) {
            SendState::Ready(n) => data.len().min(n),
            SendState::NoContent
            | SendState::StreamBlocked
            | SendState::ConnectionBlocked
            | SendState::OutputFull => 0,
            SendState::ResponseDue | SendState::Ended => unreachable!("checked body"),
        };
        let all = n == data.len();
        let taken = &data[..n];
        s.send_window.debit(n);
        s.sending_mut().commit(n);
        if !data.is_empty() {
            s.wants_write = !all;
        }
        let end = all && end_stream;
        self.send_window.debit(n);
        if taken.is_empty() {
            if end {
                let last = Frame::Data {
                    stream,
                    end_stream: true,
                    data: b"",
                    padding: None,
                };
                self.out.write_frame(&last, max_frame);
            }
        } else {
            let mut chunks = taken.chunks(max_frame.value() as usize).peekable();
            while let Some(chunk) = chunks.next() {
                let last = chunks.peek().is_none();
                self.ledger.sent(chunk.len());
                let frame = Frame::Data {
                    stream,
                    end_stream: end && last,
                    data: chunk,
                    padding: None,
                };
                self.out.write_frame(&frame, max_frame);
            }
        }
        if n > 0 || end {
            let at = self.out.end();
            self.side.mark(&mut s.role, &mut self.out.writes, at, end);
        }
        if end {
            s.end_sending(&mut self.ledger);
            let over = if_over(open);
            self.retire(stream, over, 0);
        }
        Ok(if end {
            SendProgress::Ended(n)
        } else if all {
            SendProgress::Taken(n)
        } else {
            SendProgress::Partial(n)
        })
    }

    /// Ends this side of a stream with trailers. A tunnel can only end
    /// with DATA, and so can a client's `CONNECT` that has no final response:
    /// the one that makes it a tunnel can be on its way. Names are lowercased, and
    /// [`HeaderField::sensitive`] forces never-indexed HPACK encoding.
    /// TRACE request trailers have the same credential restrictions as the head.
    ///
    /// # Errors
    ///
    /// A [`SendError`]; nothing is written.
    pub fn send_trailers(
        &mut self,
        stream: StreamId,
        fields: &[HeaderField<'_>],
    ) -> Result<(), SendError> {
        if self.state == State::Closed {
            return Err(SendError::Closed);
        }
        let mut open = open_stream(&mut self.streams, stream).ok_or(SendError::UnknownStream)?;
        let s = open.get_mut();
        let body = s.outgoing()?;
        if body == Body::Tunnel || R::pending_connect(&s.role) && !s.answered() {
            return Err(SendError::TunnelTrailers);
        }
        if body.check(0, true).is_err() {
            return Err(SendError::PrematureEnd);
        }
        let section = Section::trailers(fields, R::sending_trace(&s.role))?;
        let end = s.send_section(stream, section, &mut self.out, self.peer.max_frame_size)?;
        let at = self.out.end();
        self.side.mark(&mut s.role, &mut self.out.writes, at, end);
        s.end_sending(&mut self.ledger);
        let over = if_over(open);
        self.retire(stream, over, 0);
        Ok(())
    }

    /// Resets a stream from this side (the application gave up on it).
    /// Not counted against the peer. A server whose response has ended calls
    /// [`end_exchange`](ServerConn::end_exchange).
    pub fn reset(&mut self, stream: StreamId, code: ErrorCode) {
        if self.state == State::Closed {
            return;
        }
        if let Some(s) = self.streams.remove(&stream) {
            self.give_up(stream, &s, code);
        }
    }

    /// Resets a stream that is no longer among the open ones.
    pub(super) fn give_up(&mut self, stream: StreamId, s: &Stream<R>, code: ErrorCode) {
        self.write_frame(&Frame::RstStream { stream, code });
        // A reset can finish an early reply while the upload is still open.
        if code == ErrorCode::NO_ERROR && s.sending() == Some(Body::Ended) {
            self.side.end_behind(&s.role, self.out.end());
        }
        self.hold_slot(stream, self.written());
        self.remember(stream, s, false);
        self.release_connection(s.credit.retire());
    }
}
