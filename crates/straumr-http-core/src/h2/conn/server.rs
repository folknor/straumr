//! Server stream state and request processing.
use super::outgoing::Fields;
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

/// A request that [`Event::Request`] reports.
#[derive(Debug)]
pub struct ReceivedRequest<'a> {
    /// The head, as an HTTP/1.1 one. Its framing says whether a body
    /// follows: none, a `content-length`, or chunked (a body of unknown
    /// length; HTTP/2 itself has no chunked encoding). Both forms of
    /// CONNECT have no request body. Their open streams carry tunnel data.
    ///
    /// An extended `CONNECT` reads as the `GET` it replaces here. With
    /// [`Config::connect_protocol`] on, look for `:protocol` in `fields`
    /// before allowing a request by its method.
    pub head: OwnedRequestHead,
    /// The section as received and checked, pseudo-fields first. `head`
    /// is a rendering of it as HTTP/1.1, which joins the `cookie` fields
    /// and puts them after the other fields received, has one `host`
    /// (from `:authority` when there is one), has a `transfer-encoding`
    /// when a body of undeclared length follows, and cannot say which
    /// fields arrived never-indexed.
    ///
    /// A proxy forwards the regular fields from here, since it must keep
    /// that mark ([`HeaderField::sensitive`], RFC 7541 section 6.2.3),
    /// without those meant for one hop only. To send them on with
    /// [`RequestParts`], leave out `host` too: the authority has its own
    /// place there. [`RequestMarks::received`] takes over the marks on
    /// the pseudo-fields `RequestParts` can send.
    ///
    /// Borrowed until the next call; clone the list to keep it.
    pub fields: &'a HeaderList,
    /// `:scheme`, or `None` for `CONNECT` (an extended `CONNECT` has
    /// one; see [`Config::connect_protocol`]).
    pub scheme: Option<Scheme>,
}

/// A request whose head is over a limit, in place of the request in
/// [`Event::Request`]. The limit is judged first, and little else of the head has
/// been looked at.
///
/// Answer it like any other request, with the [`status`](PeerError::status) of
/// [`error`](Self::error), `414` or `431`, or reset it. A status below `400` is
/// refused. The stream has cost the client one reset of its
/// [`reset_budget`](Config::reset_budget) by now. Whatever becomes of it costs
/// no other one, and its answer allows no more of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OversizedHead {
    over: OverLimit,
    method: Option<Method>,
}

impl OversizedHead {
    /// What the `reason` says of the section in the `list`, or the reason if it is
    /// to be reset at once.
    fn new(reason: Rejection, list: &HeaderList) -> Result<Self, Rejection> {
        let Rejection::OverLimit(over) = reason else {
            return Err(reason);
        };
        let method = list.method().and_then(|method| method.bytes);
        let method = method.map(Method::from_bytes).transpose();
        let malformed = Malformed::Http(PeerError::InvalidMethod);
        let method = method.map_err(|_| Rejection::Malformed(malformed))?;
        Ok(Self { over, method })
    }

    /// The limit. It is the one that HTTP/1.1 refuses the request for as well, unless it
    /// is that of [`LimitKind::HeaderListSize`](crate::LimitKind::HeaderListSize), which
    /// that does not have. The [status](OverLimit::status) is the same in any case.
    #[must_use]
    pub const fn over(&self) -> OverLimit {
        self.over
    }

    /// The same as an error of the peer's, whose status is the answer.
    #[must_use]
    pub const fn error(&self) -> PeerError {
        PeerError::OverLimit(self.over)
    }

    /// The same as the reason of a refused section.
    #[must_use]
    pub const fn reason(&self) -> Rejection {
        Rejection::OverLimit(self.over)
    }

    /// The method on the wire, `CONNECT` also if it is an extended one. It is not
    /// known if there was none, or no room for it: then use
    /// [`ResponseHead::without_content`].
    #[must_use]
    pub const fn method(&self) -> Option<&Method> {
        self.method.as_ref()
    }
}

#[derive(Debug, Default)]
// The public Sealed trait exposes this associated type through Role.
pub struct ServerStream {
    priority: PriorityParams,
    /// There is an [`OversizedHead`] in the place of its request.
    oversized: bool,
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
    fn charged(stream: &ServerStream) -> bool {
        stream.oversized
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
        let paid = self.pay_for_reset();
        self.answer(&Frame::RstStream { stream, code })?;
        let window = self.config.stream_window;
        self.remember_late(Late::unopened(stream, window, end_stream));
        Ok((Step::Nothing, paid))
    }

    fn request_block(&mut self, stream: StreamId, end_stream: bool) -> Handled {
        let id = stream.value();
        if let Some(s) = self.streams.get(&id) {
            let most = self.config.get_max_header_list_size();
            if let Err(error) =
                Self::receive_trailers(s, &mut self.list, &self.limits, most, end_stream)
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
        let mapped = if self.list.is_oversized() {
            let most = self.config.get_max_header_list_size();
            Err(fields::over_budget(&self.list, &self.limits, most))
        } else {
            fields::map_request(
                &self.list,
                end_stream,
                self.config.connect_protocol,
                &self.limits,
                &mut self.synth,
                &mut self.slots,
            )
        };
        let mapped = mapped.map_err(|reason| OversizedHead::new(reason, &self.list));
        let (request, paid) = match mapped {
            Ok(mapped) => {
                s.request_length = mapped.request_length;
                s.method = mapped.method;
                s.role.protocol = mapped.protocol;
                (Ok((mapped.head, mapped.scheme)), self.ledger.work())
            }
            Err(Ok(head)) => {
                let paid = self.pay_for_reset();
                s.method = head.method.as_ref().map_or(Kind::Other, Kind::from);
                s.role.oversized = true;
                (Err(head), paid)
            }
            Err(Err(reason)) => {
                self.events.push_back(Queued::Rejected { stream, reason });
                return self.refuse(stream, ErrorCode::PROTOCOL_ERROR, end_stream);
            }
        };
        s.role.priority = pending.unwrap_or_else(|| self.field_priority());
        let priority = s.role.priority;
        let _ = self.streams.insert(id, s);
        let step = Step::Request {
            stream,
            request,
            priority,
            end_stream,
        };
        Ok((step, paid))
    }

    /// The `priority` field of the request just decoded; several fields
    /// are one dictionary, joined with commas (RFC 8941 section 3.2). A list
    /// that is not whole says nothing of it.
    fn field_priority(&self) -> PriorityParams {
        if self.list.is_oversized() {
            return PriorityParams::default();
        }
        let mut fields = self.list.iter().filter(|f| f.name == b"priority");
        let Some(first) = fields.next() else {
            return PriorityParams::default();
        };
        let Some(second) = fields.next() else {
            return PriorityParams::parse(first.value);
        };
        let mut joined = Vec::with_capacity(first.value.len() + 1 + second.value.len());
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
        most: u32,
        end_stream: bool,
    ) -> Result<(), StreamError> {
        if s.peer_ended {
            return Err(StreamError::StreamClosed);
        }
        let taken = if !end_stream {
            Err(Rejection::Malformed(Malformed::TrailersWithoutEnd))
        } else if list.is_oversized() {
            Err(Rejection::OverLimit(OverLimit::header_list(most)))
        } else if let Err(over) = fields::check_trailer_limits(list, limits) {
            Err(over)
        } else if s.data_length(true).is_some_and(|cl| cl != s.received) {
            Err(Rejection::Malformed(Malformed::ContentLength))
        } else {
            fields::receive_trailers(list, fields::check_regular).map_err(Rejection::Malformed)
        };
        taken.map_err(StreamError::Fields)
    }

    pub(super) fn send_head(
        &mut self,
        stream: StreamId,
        status: StatusField,
        fields: Fields<'_>,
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
        // Nobody knows what was asked for, so it is not granted either: no 2xx
        // opens a tunnel, and no 100 asks for the body.
        if s.role.oversized && status.status.as_u16() < 400 {
            return Err(SendError::Status);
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
    /// on a `205`. A request with an [`OversizedHead`] takes no status below `400`.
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
        self.send_head(stream, status.into(), fields.into(), end_stream)
    }
}

#[cfg(test)]
mod tests;
