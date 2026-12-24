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
    priority: PriorityParams,
    /// An extended CONNECT's :protocol.
    protocol: Option<Box<[u8]>>,
}

impl sealed::Sealed for Server {
    type StreamState = ServerStream;
    fn untouched(_: &ServerStream) -> bool {
        false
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
        if self.excluded(prioritized) {
            return Ok(Step::Nothing);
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
        // Whatever came before it: no such stream was ever open or closed.
        if !stream.is_client_initiated() {
            return Err(ConnErrorKind::Protocol(Violation::BadStreamId { stream }));
        }
        if id <= self.last_peer_stream {
            if self.recently_reset(id) {
                self.charge_control()?;
                return Ok(Step::Nothing);
            }
            return Err(ConnErrorKind::StreamClosed { stream });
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
        let held = self.streams.len() + self.closing.len();
        if held >= self.config.max_concurrent_streams as usize {
            self.events.push_back(Queued::Rejected {
                stream,
                reason: Rejection::TooManyStreams,
            });
            self.send_reset(stream, ErrorCode::REFUSED_STREAM, None)?;
            return Ok(Step::Nothing);
        }
        self.record_work();
        let mut s = Stream {
            peer_ended: end_stream,
            local_ended: false,
            role: ServerStream::default(),
            method: Kind::Other,
            response: None,
            received: 0,
            request_length: None,
            sent: 0,
            recv_window: i64::from(self.config.stream_window),
            held: 0,
            unreleased: 0,
            send_window: i64::from(self.peer.initial_window_size),
            wants_write: false,
            ended_at: 0,
        };
        if self.list.is_oversized() {
            // Answered here; the application never sees it.
            let _ = self.streams.insert(id, s);
            self.events.push_back(Queued::Rejected {
                stream,
                reason: Rejection::HeadersTooLarge,
            });
            // It is charged as a reset below. To count it as a response
            // completed too would pay for that charge, several times over.
            let completed = self.completed;
            // Nothing here can be refused: the stream is new and the head
            // has no regular fields.
            let sent = self.send_head(
                stream,
                crate::status::REQUEST_HEADER_FIELDS_TOO_LARGE.into(),
                &[],
                true,
            );
            debug_assert_eq!(sent, Ok(ResponsePlan::Ended));
            self.completed = completed;
            if !end_stream {
                // Ask the client to stop sending the body (RFC 9113 8.1).
                self.send_reset(stream, ErrorCode::NO_ERROR, None)?;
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
                self.send_reset(stream, ErrorCode::PROTOCOL_ERROR, None)?;
                return Ok(Step::Nothing);
            }
        };
        s.request_length = mapped.request_length;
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
        let Some(s) = self.streams.get(&stream.value()) else {
            return Ok(Step::Nothing);
        };
        if s.peer_ended {
            self.reset_for_peer(stream, StreamError::StreamClosed)?;
            return Ok(Step::Nothing);
        }
        let problem = if !end_stream {
            Some(Rejection::Malformed(Malformed::TrailersWithoutEnd))
        } else if self.list.is_oversized() {
            Some(Rejection::HeadersTooLarge)
        } else if s.data_length(true).is_some_and(|cl| cl != s.received) {
            Some(Rejection::Malformed(Malformed::ContentLength))
        } else {
            fields::check_trailers(&self.list)
                .err()
                .map(Rejection::Malformed)
        };
        if let Some(reason) = problem {
            self.reset_for_peer(stream, StreamError::Fields(reason))?;
            return Ok(Step::Nothing);
        }
        self.end_peer(stream);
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
        if s.response.is_some() {
            return Err(SendError::OutOfOrder);
        }
        let (section, framing) = Section::response(s.method, status, fields, end_stream)?;
        // The section may end the stream where the caller did not ask to.
        let end_stream = self.write_section(stream, section);
        if status.status.is_informational() {
            return Ok(ResponsePlan::Interim);
        }
        if let Some(s) = self.streams.get_mut(&stream.value()) {
            s.response = Some(framing);
        }
        if end_stream {
            self.end_local(stream);
            Ok(ResponsePlan::Ended)
        } else if framing == ResponseFraming::Tunnel {
            Ok(ResponsePlan::Tunnel)
        } else {
            Ok(ResponsePlan::Body)
        }
    }

    /// A connection that has accepted a socket (after TLS and ALPN `h2`,
    /// or from a client known to speak HTTP/2). Its `SETTINGS` are already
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
