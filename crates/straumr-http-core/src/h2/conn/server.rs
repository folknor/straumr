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
// The public Sealed trait exposes this associated type through Role.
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
    fn sections_due(_: &ServerStream, _: bool, _: u16) -> u32 {
        // The trailers.
        1
    }
    fn headers(conn: &mut ServerConn, stream: StreamId, end: bool) -> Handled {
        conn.request_block(stream, end)
    }
    fn priority_update(conn: &mut ServerConn, stream: StreamId, field: &[u8]) -> Handled {
        conn.update_priority(stream, field)
    }
}

impl Connection<Server> {
    fn update_priority(&mut self, prioritized: StreamId, field: &[u8]) -> Handled {
        if !prioritized.is_client_initiated() {
            // A server never pushes, so an even stream is wrong
            // (RFC 9218 section 7.1).
            return Err(ConnErrorKind::Protocol(Violation::BadStreamId {
                stream: prioritized,
            }));
        }
        let paid = self.ledger.control()?;
        if self.excluded(prioritized) {
            return Ok((Step::Nothing, paid));
        }
        let Some(priority) = PriorityParams::try_parse(field) else {
            return Ok((Step::Nothing, paid));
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
        Ok((Step::Nothing, paid))
    }

    /// Resets a request that never became a stream here, for the client's fault.
    fn refuse(&mut self, stream: StreamId, code: ErrorCode, end_stream: bool) -> Handled {
        let paid = self.ledger.reset()?;
        self.reset_unopened(stream, code, end_stream)?;
        Ok((Step::Nothing, paid))
    }

    fn reset_unopened(
        &mut self,
        stream: StreamId,
        code: ErrorCode,
        end_stream: bool,
    ) -> Result<(), Fail> {
        self.answer(&Frame::RstStream { stream, code })?;
        let window = self.config.stream_window;
        self.remember_late(Late::unopened(stream, window, end_stream));
        Ok(())
    }

    /// Answers a request that is over a limit. The application never sees it.
    fn refuse_oversized(
        &mut self,
        stream: StreamId,
        reason: Rejection,
        end_stream: bool,
    ) -> Handled {
        self.events.push_back(Queued::Rejected { stream, reason });
        // It is charged as a reset, and is no response completed: that would pay
        // for the charge, several times over.
        let paid = self.ledger.reset()?;
        let error = match reason {
            Rejection::OverLimit(error) => error,
            _ => crate::PeerError::HeadersTooLarge,
        };
        let status = error.status().as_status().into();
        let section = Section::response(Kind::Other, status, &[], true);
        debug_assert!(section.is_ok(), "there are no fields to refuse");
        if let Ok((section, _)) = section {
            let _ = self.write_section(stream, section);
        }
        if end_stream {
            self.hold_slot(stream, self.written());
        } else {
            // Ask the client to stop sending the body (RFC 9113 8.1).
            self.reset_unopened(stream, ErrorCode::NO_ERROR, end_stream)?;
        }
        Ok((Step::Nothing, paid))
    }

    fn request_block(&mut self, stream: StreamId, end_stream: bool) -> Handled {
        let id = stream.value();
        if let Some(s) = self.streams.get(&id) {
            if let Err(error) = Self::receive_trailers(s, &mut self.list, &self.limits, end_stream)
            {
                return self.reset_for_peer(stream, error, end_stream);
            }
            self.end_peer(stream);
            return Ok((Step::Trailers(stream), Paid::by(Bound::Stream)));
        }
        // Whatever came before it: no such stream was ever open or closed.
        if !stream.is_client_initiated() {
            return Err(ConnErrorKind::Protocol(Violation::BadStreamId { stream }));
        }
        if id <= self.last_peer_stream {
            if self.recently_reset(id) {
                return Ok((Step::Nothing, self.late_section(stream, end_stream)?));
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
            return self.refuse(stream, ErrorCode::REFUSED_STREAM, end_stream);
        }
        if self.list.is_oversized() {
            let reason = fields::over_budget(&self.list, &self.limits);
            return self.refuse_oversized(stream, reason, end_stream);
        }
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
            parks: false,
            parked: 0,
            unreleased: 0,
            send_window: i64::from(self.peer.initial_window_size),
            wants_write: false,
            ended_at: 0,
        };
        let mapped = match fields::map_request(
            &self.list,
            end_stream,
            self.config.connect_protocol,
            &self.limits,
            &mut self.synth,
            &mut self.slots,
        ) {
            Ok(m) => m,
            Err(reason @ Rejection::OverLimit(_)) => {
                return self.refuse_oversized(stream, reason, end_stream);
            }
            Err(reason) => {
                self.events.push_back(Queued::Rejected { stream, reason });
                return self.refuse(stream, ErrorCode::PROTOCOL_ERROR, end_stream);
            }
        };
        s.request_length = mapped.request_length;
        s.method = mapped.method;
        s.role.protocol = mapped.protocol;
        s.role.priority = pending.unwrap_or_else(|| self.field_priority());
        let priority = s.role.priority;
        let _ = self.streams.insert(id, s);
        let step = Step::Request {
            stream,
            head: mapped.head,
            scheme: mapped.scheme,
            priority,
            end_stream,
        };
        Ok((step, self.ledger.work()))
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
        for f in std::iter::once(second).chain(fields) {
            joined.push(b',');
            joined.extend_from_slice(f.value);
        }
        PriorityParams::parse(&joined)
    }

    /// Takes a section on an open stream as its trailers, or says what is
    /// wrong with that.
    fn receive_trailers(
        s: &Stream<ServerStream>,
        list: &mut HeaderList,
        limits: &Limits,
        end_stream: bool,
    ) -> Result<(), StreamError> {
        if s.peer_ended {
            return Err(StreamError::StreamClosed);
        }
        let taken = if !end_stream {
            Err(Rejection::Malformed(Malformed::TrailersWithoutEnd))
        } else if list.is_oversized() {
            Err(Rejection::HeadersTooLarge)
        } else if let Err(error) = fields::check_trailer_limits(list, limits) {
            Err(Rejection::OverLimit(error))
        } else if s.data_length(true).is_some_and(|cl| cl != s.received) {
            Err(Rejection::Malformed(Malformed::ContentLength))
        } else {
            fields::receive_trailers(list, fields::check_regular).map_err(Rejection::Malformed)
        };
        taken.map_err(StreamError::Fields)
    }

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
