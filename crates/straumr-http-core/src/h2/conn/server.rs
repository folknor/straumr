//! Server stream state and request processing.
use super::*;

/// What the server may send next on this stream after [`ServerConn::send_headers`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum ResponsePlan {
    /// An informational head went out. A final response is still due.
    Interim,
    /// The head carried `END_STREAM`. Send nothing more, even if the peer
    /// can still send request or tunnel data.
    Ended,
    /// Send the response body and end it with [`ServerConn::send_data`] or
    /// [`ServerConn::send_trailers`]. Even a zero length needs an end.
    Body,
    /// Send tunnel bytes with [`ServerConn::send_data`] after a successful
    /// `CONNECT`. No content length applies.
    Tunnel,
}

#[derive(Debug, Default)]
pub struct ServerStream {
    sent_final: bool,
    priority: PriorityParams,
    /// An extended CONNECT's :protocol.
    protocol: Option<Box<[u8]>>,
}

impl sealed::Sealed for Server {
    type StreamState = ServerStream;
    fn can_receive(_: &ServerStream) -> bool {
        // A server stream opens on its request head.
        true
    }
    fn can_send(state: &ServerStream) -> bool {
        state.sent_final
    }
    fn peer_reset(_: &ServerStream, _: ErrorCode) -> ResetOrigin {
        ResetOrigin::Remote
    }
    fn headers(conn: &mut ServerConn, stream: StreamId, end: bool) -> Result<Step, Fail> {
        conn.request_block(stream, end)
    }
    fn priority_update(
        conn: &mut ServerConn,
        stream: StreamId,
        field: &[u8],
    ) -> Result<Step, Fail> {
        conn.update_priority(stream, field)
    }
}

impl Connection<Server> {
    fn update_priority(&mut self, prioritized: StreamId, field: &[u8]) -> Result<Step, Fail> {
        if !prioritized.is_client_initiated() {
            // A server never pushes, so an even stream is wrong
            // (RFC 9218 section 7.1).
            return Err(ConnErrorKind::Protocol(Violation::BadStreamId {
                stream: prioritized,
            }));
        }
        let Some(priority) = PriorityParams::try_parse(field) else {
            return Ok(Step::Nothing);
        };
        let id = prioritized.value();
        if let Some(s) = self.streams.get_mut(&id) {
            s.role.priority = priority;
            self.events
                .push_back(Queued::Priority(prioritized, priority));
        } else if id > self.last_peer_stream
            && (self.pending_priority.len() < self.config.max_concurrent_streams as usize
                || self.pending_priority.contains_key(&id))
        {
            let _ = self.pending_priority.insert(id, priority);
        }
        Ok(Step::Nothing)
    }
    fn request_block(&mut self, stream: StreamId, end_stream: bool) -> Result<Step, Fail> {
        let id = stream.value();
        if self.streams.contains_key(&id) {
            return self.trailers(stream, end_stream);
        }
        if id <= self.last_peer_stream {
            if self.recent_resets.contains(&id) {
                self.charge_control()?;
                return Ok(Step::Nothing);
            }
            return Err(ConnErrorKind::StreamClosed { stream });
        }
        if !stream.is_client_initiated() {
            return Err(ConnErrorKind::Protocol(Violation::BadStreamId { stream }));
        }
        self.last_peer_stream = id;
        let pending = self.pending_priority.remove(&id);
        if self
            .pending_priority
            .first_key_value()
            .is_some_and(|(k, _)| *k <= id)
        {
            // Updates for streams that can no longer open.
            self.pending_priority = self.pending_priority.split_off(&(id + 1));
        }
        if let State::Draining { last, .. } = self.state
            && id > last
        {
            // After the final GOAWAY: ignored, as RFC 9113 says.
            return Ok(Step::Nothing);
        }
        if self.streams.len() >= self.config.max_concurrent_streams as usize {
            self.events.push_back(Queued::Rejected {
                stream,
                reason: Rejection::TooManyStreams,
            });
            self.reset_for_peer(stream, ErrorCode::REFUSED_STREAM, false)?;
            return Ok(Step::Nothing);
        }
        self.record_work();
        let mut s = Stream {
            peer_ended: end_stream,
            local_ended: false,
            role: ServerStream::default(),
            method: Kind::Other,
            content_length: None,
            received: 0,
            send_length: None,
            sent: 0,
            recv_window: i64::from(self.config.stream_window),
            held: 0,
            unreleased: 0,
            send_window: i64::from(self.peer.initial_window_size),
            wants_write: false,
        };
        if self.list.is_oversized() {
            // Answered here; the application never sees it.
            let _ = self.streams.insert(id, s);
            self.events.push_back(Queued::Rejected {
                stream,
                reason: Rejection::HeadersTooLarge,
            });
            // Nothing here can be refused: the stream is new and the head
            // has no regular fields.
            let sent = self.send_head(
                stream,
                crate::status::REQUEST_HEADER_FIELDS_TOO_LARGE.into(),
                &[],
                true,
            );
            debug_assert_eq!(sent, Ok(ResponsePlan::Ended));
            if !end_stream {
                // Ask the client to stop sending the body (RFC 9113 8.1).
                self.reset_for_peer(stream, ErrorCode::NO_ERROR, false)?;
            } else {
                self.charge_reset()?;
            }
            let _ = self.streams.remove(&id);
            return Ok(Step::Nothing);
        }
        let mapped = match fields::map_request(
            &self.list,
            end_stream,
            self.config.connect_protocol,
            &self.limits,
            &mut self.synth,
            &mut self.slots,
        ) {
            Ok(m) => m,
            Err(reason) => {
                self.events.push_back(Queued::Rejected {
                    stream,
                    reason: Rejection::Malformed(reason),
                });
                self.reset_for_peer(stream, ErrorCode::PROTOCOL_ERROR, false)?;
                return Ok(Step::Nothing);
            }
        };
        s.content_length = mapped.content_length;
        s.method = mapped.method;
        s.role.protocol = mapped.protocol;
        s.role.priority = pending.unwrap_or_else(|| self.field_priority());
        let priority = s.role.priority;
        let _ = self.streams.insert(id, s);
        Ok(Step::Request {
            stream,
            head: mapped.head,
            scheme: mapped.scheme,
            priority,
            end_stream,
        })
    }

    /// The `priority` field of the request just decoded; several fields
    /// are one dictionary, joined with commas (RFC 8941 section 3.2).
    fn field_priority(&self) -> PriorityParams {
        let mut fields = self.list.iter().filter(|f| f.name == b"priority");
        let Some(first) = fields.next() else {
            return PriorityParams::default();
        };
        let Some(second) = fields.next() else {
            return PriorityParams::parse(first.value);
        };
        let mut joined = Vec::with_capacity(first.value.len() + second.value.len() + 16);
        joined.extend_from_slice(first.value);
        for f in core::iter::once(second).chain(fields) {
            joined.push(b',');
            joined.extend_from_slice(f.value);
        }
        PriorityParams::parse(&joined)
    }

    fn trailers(&mut self, stream: StreamId, end_stream: bool) -> Result<Step, Fail> {
        let Some(s) = self.streams.get_mut(&stream.value()) else {
            return Ok(Step::Nothing);
        };
        if s.peer_ended {
            self.reset_for_peer(stream, ErrorCode::STREAM_CLOSED, true)?;
            return Ok(Step::Nothing);
        }
        let problem = if !end_stream {
            Some(Malformed::TrailersWithoutEnd)
        } else if self.list.is_oversized() {
            Some(Malformed::FieldValue)
        } else if s.content_length.is_some_and(|cl| cl != s.received) {
            Some(Malformed::ContentLength)
        } else {
            fields::check_trailers(&self.list).err()
        };
        if problem.is_some() {
            self.reset_for_peer(stream, ErrorCode::PROTOCOL_ERROR, true)?;
            return Ok(Step::Nothing);
        }
        s.peer_ended = true;
        self.close_if_done(stream);
        Ok(Step::Trailers(stream))
    }

    /// The server's response head (`send_headers`, and the connection's
    /// own `431`).
    fn send_head(
        &mut self,
        stream: StreamId,
        status: StatusField,
        fields: &[HeaderField<'_>],
        end_stream: bool,
    ) -> Result<ResponsePlan, SendError> {
        if self.state == State::Closed {
            return Err(SendError::Closed);
        }
        let s = self
            .streams
            .get(&stream.value())
            .ok_or(SendError::UnknownStream)?;
        if s.role.sent_final {
            return Err(SendError::OutOfOrder);
        }
        let (section, framing) = Section::response(s.method, status, fields, end_stream)?;
        // The section may end the stream where the caller did not ask to.
        let end_stream = self.write_section(stream, section);
        if status.status.is_informational() {
            return Ok(ResponsePlan::Interim);
        }
        if let Some(s) = self.streams.get_mut(&stream.value()) {
            s.role.sent_final = true;
            s.send_length = framing.data_length();
            if framing == ResponseFraming::Tunnel {
                s.content_length = None;
            }
            if end_stream {
                s.local_ended = true;
                self.completed = self.completed.saturating_add(1);
            }
        }
        if end_stream {
            self.close_if_done(stream);
            Ok(ResponsePlan::Ended)
        } else if framing == ResponseFraming::Tunnel {
            Ok(ResponsePlan::Tunnel)
        } else {
            Ok(ResponsePlan::Body)
        }
    }

    /// A connection that has accepted a socket (after TLS and ALPN `h2`,
    /// or behind a trusted proxy for cleartext). Its `SETTINGS` are already
    /// in [`output`](Self::output): the server preface needs no wait.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self::with_config(config)
    }

    /// The current priority of an open stream.
    #[must_use]
    pub fn priority(&self, stream: StreamId) -> Option<PriorityParams> {
        self.streams.get(&stream.value()).map(|s| s.role.priority)
    }

    /// An open stream's `:protocol`, when its request was an extended
    /// `CONNECT` (RFC 8441; [`Config::connect_protocol`]).
    #[must_use]
    pub fn protocol(&self, stream: StreamId) -> Option<&[u8]> {
        self.streams.get(&stream.value())?.role.protocol.as_deref()
    }

    /// Sends a response head (or an informational `1xx` head, which may
    /// come more than once before the final one). `fields` are regular
    /// fields. Names are lowercased and forbidden fields rejected.
    /// [`HeaderField::sensitive`] forces never-indexed HPACK encoding, and so
    /// does [`StatusField::sensitive`] for the status.
    ///
    /// Use the returned [`ResponsePlan`] to decide whether to start a body
    /// producer. Setting `end_stream` always gives [`ResponsePlan::Ended`]
    /// on success, even for a tunnel. Final responses to `HEAD` and responses
    /// with status `204`, `205` or `304` end the sending side automatically,
    /// except that every successful `CONNECT` opens a tunnel. A tunnel
    /// carries DATA without a content length. Supplying `content-length`
    /// on a tunnel, `1xx` or `204` is an error, and so is one that is not zero
    /// on a `205`.
    ///
    /// # Errors
    ///
    /// A [`SendError`]; nothing is written.
    pub fn send_headers(
        &mut self,
        stream: StreamId,
        status: impl Into<StatusField>,
        fields: &[HeaderField<'_>],
        end_stream: bool,
    ) -> Result<ResponsePlan, SendError> {
        self.send_head(stream, status.into(), fields, end_stream)
    }
}

#[cfg(test)]
mod tests;
