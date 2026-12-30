//! Sending complete field blocks and flow-controlled DATA.
use super::*;
impl<R: Role> Connection<R> {
    /// Encodes and writes a field section, the one way any goes out.
    /// Returns whether it ended the stream.
    pub(super) fn write_section(
        &mut self,
        stream: StreamId,
        mut section: Section<'_>,
    ) -> Result<bool, SendError> {
        // One bounded section may cross the high water mark. Control frames
        // use their own budget and never have to wait behind this check.
        let limit = tuning::OUTGOING_SECTION;
        if section.size() > limit {
            return Err(SendError::SectionTooLarge { limit });
        }
        let full = self.output_full();
        if let Some(s) = self.streams.get_mut(&stream) {
            s.wants_section = full;
        } else {
            self.side.wait_open(full);
        }
        if full {
            return Err(SendError::OutputFull);
        }
        let end_stream = section.end_stream();
        let mut block = std::mem::take(&mut self.outbound);
        block.clear();
        section.encode(&mut self.encoder, &mut block);
        self.write_block(stream, &block, end_stream);
        self.mark_stream_output(stream, end_stream);
        self.outbound = block;
        Ok(end_stream)
    }

    /// Writes a field block as `HEADERS` and as many `CONTINUATION` frames
    /// as the peer's maximum frame size needs.
    fn write_block(&mut self, stream: StreamId, block: &[u8], end_stream: bool) {
        let max = self.peer.max_frame_size.value() as usize;
        let mut chunks = block.chunks(max);
        let first = chunks.next().unwrap_or_default();
        let mut rest = chunks.peekable();
        self.write_frame(&Frame::Headers {
            stream,
            end_stream,
            end_headers: rest.peek().is_none(),
            priority: None,
            fragment: first,
            padding: None,
        });
        while let Some(chunk) = rest.next() {
            self.write_frame(&Frame::Continuation {
                stream,
                end_headers: rest.peek().is_none(),
                fragment: chunk,
            });
        }
    }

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
        let max_frame = self.peer.max_frame_size.value() as usize;
        let payload = self.data_room();
        let conn_window = self.send_window.available();
        let s = self
            .streams
            .get_mut(&stream)
            .ok_or(SendError::UnknownStream)?;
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
        let taken = data.get(..n).unwrap_or_default();
        s.send_window.debit(n);
        s.sending_mut().commit(n, false);
        if !data.is_empty() {
            s.wants_write = !all;
        }
        let end = all && end_stream;
        self.send_window.debit(n);
        if taken.is_empty() {
            if end {
                self.write_frame(&Frame::Data {
                    stream,
                    end_stream: true,
                    data: b"",
                    padding: None,
                });
            }
        } else {
            let mut chunks = taken.chunks(max_frame).peekable();
            while let Some(chunk) = chunks.next() {
                let last = chunks.peek().is_none();
                self.ledger.sent(chunk.len());
                self.write_frame(&Frame::Data {
                    stream,
                    end_stream: end && last,
                    data: chunk,
                    padding: None,
                });
            }
        }
        if n > 0 || end {
            self.mark_stream_output(stream, end);
        }
        if end {
            self.end_local(stream);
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
        let s = self.streams.get(&stream).ok_or(SendError::UnknownStream)?;
        let body = s.outgoing()?;
        if body == Body::Tunnel || R::pending_connect(&s.role) && !s.answered() {
            return Err(SendError::TunnelTrailers);
        }
        if body.check(0, true).is_err() {
            return Err(SendError::PrematureEnd);
        }
        let section = Section::trailers(fields, R::sending_trace(&s.role))?;
        let _ = self.write_section(stream, section)?;
        self.end_local(stream);
        Ok(())
    }

    /// Resets a stream from this side (the application gave up on it).
    /// Not counted against the peer.
    pub fn reset(&mut self, stream: StreamId, code: ErrorCode) {
        if self.state == State::Closed {
            return;
        }
        if let Some(s) = self.streams.remove(&stream) {
            self.write_frame(&Frame::RstStream { stream, code });
            // A reset can finish an early reply while the upload is still open.
            if code == ErrorCode::NO_ERROR && s.sending() == Some(Body::Ended) {
                self.side.promised(self.written());
            }
            self.hold_slot(stream, self.written());
            self.remember(stream, &s);
            self.release_connection(s.credit.retire());
        }
    }
}
