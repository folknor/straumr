//! Server stream state and request processing.
use super::outgoing::Fields;
use super::sealed::Sealed as _;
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
    /// The request as sent, including extended CONNECT identity.
    pub form: RequestForm<'a>,
    /// The original section, including pseudo-fields and indexing marks.
    /// The application head shares the decoded bytes and exposes all
    /// regular fields in the same order.
    ///
    /// A proxy forwards the regular fields from here, since it must keep
    /// that mark ([`HeaderField::sensitive`], RFC 7541 section 6.2.3),
    /// without those meant for one hop only. To send them on with
    /// [`RequestParts`], leave out `host` too: the authority has its own
    /// place there. [`RequestMarks::received`] takes over the marks on
    /// the pseudo-fields `RequestParts` can send.
    ///
    /// Borrowed until the next call; copy the fields to keep them.
    pub fields: CompleteSection<'a>,
}

/// Request controls specific to HTTP/2. Both CONNECT forms retain their method.
#[derive(Debug)]
pub enum RequestForm<'a> {
    Ordinary {
        head: OwnedRequestHead,
        scheme: Scheme,
    },
    Connect {
        head: OwnedRequestHead,
    },
    ExtendedConnect {
        head: OwnedRequestHead,
        scheme: Scheme,
        protocol: Protocol<'a>,
    },
}
/// A validated extended CONNECT protocol token.
#[derive(Clone, Copy)]
pub struct Protocol<'a>(&'a [u8]);
impl std::fmt::Debug for Protocol<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Hidden(self.0).fmt(f)
    }
}
impl<'a> Protocol<'a> {
    #[must_use]
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }
}
impl<'a> ReceivedRequest<'a> {
    pub(super) fn new(
        head: OwnedRequestHead,
        controls: fields::Controls,
        fields: CompleteSection<'a>,
    ) -> Self {
        let form = match controls {
            fields::Controls::Extended(scheme, protocol) => RequestForm::ExtendedConnect {
                head,
                scheme,
                protocol: Protocol(protocol.of(fields.indexed().0)),
            },
            fields::Controls::Ordinary(scheme) => RequestForm::Ordinary { head, scheme },
            fields::Controls::Connect => RequestForm::Connect { head },
        };
        Self { form, fields }
    }
    /// The checked message, without pseudo-fields.
    #[must_use]
    pub fn head(&self) -> &OwnedRequestHead {
        match &self.form {
            RequestForm::Ordinary { head, .. }
            | RequestForm::Connect { head }
            | RequestForm::ExtendedConnect { head, .. } => head,
        }
    }
    /// Keep the message after processing the HTTP/2 controls.
    #[must_use]
    pub fn into_head(self) -> OwnedRequestHead {
        match self.form {
            RequestForm::Ordinary { head, .. }
            | RequestForm::Connect { head }
            | RequestForm::ExtendedConnect { head, .. } => head,
        }
    }
    /// Translate to an HTTP/1 request for a different hop. Only the writer
    /// generates Host and body framing. RFC 9113 section 8.2.3 requires
    /// cookie crumbs to travel as one field on that hop.
    ///
    /// # Errors
    /// An extended CONNECT needs a protocol-specific handshake. A TRACE
    /// cannot expose any field marked sensitive by the sender.
    #[cfg(feature = "client")]
    pub fn forward_http1(&self) -> Result<crate::Request, crate::UsageError> {
        let head = self.head().view();
        if matches!(self.form, RequestForm::ExtendedConnect { .. }) {
            return Err(crate::UsageError::InvalidState(
                crate::InvalidState::UpgradeNotForwardable,
            ));
        }
        if head.method() == Method::TRACE
            && let Some(index) = self.fields.regular().position(|f| f.sensitive)
        {
            return Err(
                crate::FieldRule::TraceCredential.at(crate::FieldSection::Request.field(index))
            );
        }
        let mut values = head.header_all("cookie");
        let cookies = values.next().map(|first| {
            let mut joined = first.to_vec();
            for value in values {
                joined.extend_from_slice(b"; ");
                joined.extend_from_slice(value);
            }
            joined
        });
        let request =
            crate::Request::new(head.method(), head.target()).forward_message(&head, cookies);
        request.validate()?;
        Ok(request)
    }

    /// Prepare an onward request with original never-indexed marks, in
    /// order. The authority subsumes host. As in `forward_http1`, with the
    /// `client` feature, `te`, `trailer` and
    /// `proxy-authorization` apply only to the current hop, and a
    /// `100-continue` on a request without content goes no further (RFC 9110
    /// section 10.1.1). Any other expectation beside it stays, each in a
    /// field of its own.
    ///
    /// # Errors
    ///
    /// Extended CONNECT cannot be sent by this client. The authority must
    /// also be an [`Authority`](crate::Authority), but for that of a `CONNECT`, which
    /// goes on as it came.
    pub fn forward<'b>(
        &'b self,
        regular: &'b mut Vec<HeaderField<'a>>,
    ) -> Result<RequestParts<'b>, SendError> {
        let view = self.head().view();
        let target = match self.form {
            RequestForm::ExtendedConnect { .. } => {
                return Err(SendError::Control(Malformed::Protocol));
            }
            RequestForm::Connect { .. } => RequestTarget::onward(&view)?,
            RequestForm::Ordinary { scheme, .. } => RequestTarget::origin(
                view.method(),
                scheme,
                view.authority()
                    .ok_or(SendError::Control(Malformed::Authority))?,
                crate::OriginForm::parse(view.target())
                    .ok_or(SendError::Control(Malformed::Path))?,
            )?,
        };
        regular.clear();
        for field in self.fields.regular() {
            if !crate::fields::goes_onward(field.name) {
                continue;
            }
            if !view.expects_continue() && crate::fields::expects_continue(field.name, field.value)
            {
                let others = crate::grammar::list_elements(field.value)
                    .filter(|element| !crate::fields::is_continue(element));
                regular.extend(others.map(|value| HeaderField { value, ..field }));
            } else {
                regular.push(field);
            }
        }
        Ok(RequestParts {
            target,
            fields: regular,
            marks: RequestMarks::received(self.fields),
        })
    }
}

/// A request whose head or declared body is over a limit. This takes the
/// place of the request in [`Event::Request`]. A head that exceeds a section
/// limit may have been only partly checked.
///
/// Answer it like any other request, with the [`status`](crate::RefusalStatus::for_request) of
/// [`error`](Self::error), `413`, `414` or `431`, or reset it. A status below `400` is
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
    fn new(
        reason: Rejection,
        list: &HeaderList,
        overflow: &crate::h2::request_meta::Summary,
    ) -> Result<Self, Rejection> {
        let Rejection::OverLimit(over) = reason else {
            return Err(reason);
        };
        let method = overflow.method(list).and_then(|method| method.bytes);
        let method = method.map(Method::from_bytes).transpose();
        let malformed = Malformed::Http(HttpRule::InvalidMethod);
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
    pub const fn error(&self) -> HttpRule {
        HttpRule::OverLimit(self.over)
    }

    /// The same as the reason of a refused section.
    #[must_use]
    pub const fn reason(&self) -> Rejection {
        Rejection::OverLimit(self.over)
    }

    /// The method on the wire, when retained.
    #[must_use]
    pub const fn method(&self) -> Option<&Method> {
        self.method.as_ref()
    }
}

#[derive(Debug)]
// The public Sealed trait exposes this associated type through Role.
pub struct ServerStream {
    last_output_end: OutputEnd,
    /// What the body may still have. None once it had more, for good: what is
    /// left out makes it no body, however it ends.
    body_left: Option<u64>,
    timeout: Option<straumr_base::time::Timeout>,
    priority: PriorityParams,
    request: RequestState,
}

#[derive(Debug)]
enum RequestState {
    Accepted { method: Kind },
    Oversized { method: Option<Kind>, _paid: Paid },
}

impl ServerStream {
    fn method(&self) -> Option<Kind> {
        match self.request {
            RequestState::Accepted { method, .. } => Some(method),
            RequestState::Oversized { method, .. } => method,
        }
    }
}

enum Admission {
    Accept(fields::Mapped),
    Answer(OversizedHead),
    Reject(Rejection),
}
impl sealed::Sealed for Server {
    type Writes = ();
    const LOCAL: Direction = Direction::Response;
    type Magic = ();
    const PREFACE: Preface<Self::Magic> = Preface::Magic(());
    fn settings_ack(&mut self) {
        self.initial_settings_acked = true;
    }
    const MAGIC: &'static [u8] = &[];
    fn initial() -> Self {
        Self {
            initial_settings_acked: false,
            closing: Ordered::new(),
            last_peer_stream: None,
            pending_priority: BTreeMap::new(),
            reserved: Vec::new(),
            replies: output::Replies::default(),
            shutdown: None,
            excluded_window: ReceiveWindow::new(WindowSize::new(0).unwrap()),
        }
    }
    fn parameters(c: &ServerConfig, params: &mut Vec<Parameter>) {
        params.push(Parameter::MaxConcurrentStreams(
            c.get_max_concurrent_streams(),
        ));
        if c.options.connect_protocol {
            params.push(Parameter::EnableConnectProtocol(true));
        }
    }
    fn limits(limits: Limits) -> Limits {
        limits
    }
    fn idle(&self, id: StreamId) -> bool {
        self.last_peer_stream.is_none_or(|last| id > last.0)
    }
    fn last_peer(&self) -> Option<StreamId> {
        self.last_peer_stream.map(ClientId::wire)
    }
    fn cutoff(&mut self, window: ReceiveWindow) {
        self.excluded_window = window;
    }
    fn excluded(&self, state: State, stream: StreamId) -> bool {
        state == State::Draining && Some(stream) > self.last_peer_stream.map(ClientId::wire)
    }
    fn excluded_data(&mut self, flow: u32) -> bool {
        self.excluded_window.receive(flow).is_ok()
    }
    fn hold(&mut self, stream: StreamId, at: OutputEnd) {
        self.closing.insert(ClientId::checked(stream), at, ());
    }
    fn release_slot(&mut self, stream: StreamId) -> Option<OutputEnd> {
        self.closing.remove(stream)
    }
    fn consume(&mut self, through: OutputEnd) {
        while self.closing.pop_through(through).is_some() {}
        self.replies.consumed(through);
    }
    fn shrink(&mut self, limit: usize) {
        if self.pending_priority.is_empty() && ordered::release_roots(limit) {
            self.pending_priority = BTreeMap::new();
        }
        self.closing.shrink_idle_above(limit);
        self.replies.shrink(limit);
        if self.reserved.is_empty() && self.reserved.capacity() * size_of::<StreamId>() > limit {
            self.reserved = Vec::new();
        }
    }
    fn can_probe(_: &ServerConn) -> bool {
        true
    }
    fn promised(&mut self, end: OutputEnd) {
        self.replies.owed = end;
    }
    fn end_behind(&mut self, state: &ServerStream, at: OutputEnd) {
        self.replies.mark(at, state.timeout);
    }
    fn mark(&mut self, state: &mut ServerStream, _: &mut (), at: OutputEnd, _: bool) {
        state.last_output_end = at;
        self.replies.mark(at, state.timeout);
    }
    fn unpaid_response(state: &ServerStream) -> Option<OutputEnd> {
        Some(state.last_output_end)
    }
    fn collect(open: bool) -> crate::h2::request_meta::Summary {
        if open {
            crate::h2::request_meta::Summary::empty()
        } else {
            crate::h2::request_meta::Summary::request()
        }
    }
    fn over_body(state: &mut ServerStream, n: usize) -> bool {
        state.body_left = state.body_left.and_then(|left| left.checked_sub(n as u64));
        state.body_left.is_none()
    }
    fn accepts_push() -> bool {
        true
    }
    fn shutdown(conn: &mut ServerConn) {
        conn.write_frame(&Frame::GoAway {
            last_stream: Some(StreamId::MAX),
            code: ErrorCode::NO_ERROR,
            debug: b"",
        });
        conn.write_frame(&Frame::Ping {
            ack: false,
            payload: SHUTDOWN_PING,
        });
        conn.side.shutdown = Some(conn.written());
    }
    fn announcing(&self) -> bool {
        self.shutdown.is_some()
    }
    fn shutdown_ack(&mut self, through: OutputEnd) -> Option<OutputEnd> {
        self.shutdown.take_if(|end| *end <= through)
    }

    type Options = ServerOptions;
    type StreamState = ServerStream;
    fn forbids_request_content(state: &ServerStream) -> bool {
        state.method().and_then(Kind::content_refusal).is_some()
    }
    fn sending_trace(_: &ServerStream) -> bool {
        false
    }
    fn untouched(_: &ServerStream) -> bool {
        false
    }
    fn sections_due(_: &ServerStream, _: bool, _: &ServerOptions) -> u32 {
        // The trailers.
        1
    }
    fn charged(stream: &ServerStream) -> bool {
        matches!(stream.request, RequestState::Oversized { .. })
    }
    fn headers(
        conn: &mut ServerConn,
        overflow: crate::h2::request_meta::Summary,
        stream: StreamId,
        end: bool,
    ) -> Handled {
        conn.request_block(stream, end, &overflow)
    }
    fn priority_update(conn: &mut ServerConn, stream: StreamId, field: &[u8]) -> Handled {
        conn.update_priority(stream, field)
    }
}

impl Connection<Server> {
    /// Work retained after a stream ended. Count a closing stream only
    /// once even when both its last write and its handler are outstanding.
    /// Supply the distinct stream IDs before polling for more requests.
    pub fn reserve_work(&mut self, streams: impl IntoIterator<Item = StreamId>) {
        self.side.reserved.clear();
        self.side.reserved.extend(streams);
    }
    /// The end of what the peer must read: the last response with the reset behind it,
    /// or the GOAWAY of a spent reset budget.
    pub fn reply_end(&self) -> OutputEnd {
        self.side.replies.owed
    }
    /// Whether any reply still needs a write or a flush.
    pub fn reply_pending(&self) -> bool {
        self.side.replies.flushed < self.side.replies.owed
    }
    /// The transport took bytes since the last flush.
    pub fn flush_pending(&self) -> bool {
        self.side.replies.flushed < self.consumed()
    }
    /// The transport flushed all bytes taken through consume_output.
    pub fn flushed(&mut self) {
        self.side.replies.flush(self.consumed());
    }
    /// Associate subsequent writes of this reply with the driver's timeout.
    /// The policy follows the bytes even after the stream has closed.
    pub fn set_reply_timeout(&mut self, stream: StreamId, limit: straumr_base::time::Timeout) {
        if let Some(s) = self.streams.get_mut(&stream) {
            s.role.timeout = Some(limit);
        }
    }
    /// Write policies still in force, with adjacent equal policies combined.
    pub fn reply_timeouts(&self) -> impl Iterator<Item = straumr_base::time::Timeout> + '_ {
        self.side.replies.timeouts()
    }
    /// Whether the client has read all that it is [owed](Self::reply_end), going by
    /// what it has [acknowledged](Self::acknowledged). This compares positions, so
    /// another reply makes it false again. It does not say that there will be none:
    /// [`is_done`](Self::is_done) does. The announcement of a
    /// [`shutdown`](Self::shutdown) is no reply, and does not count here.
    ///
    /// How long to wait for either is the driver's to decide, since that depends on
    /// what else the connection waits for.
    pub fn replies_confirmed(&self) -> bool {
        self.side.replies.owed <= self.acknowledged()
    }
    /// Ends what is left of an exchange once its response has ended. A client that
    /// still sends the request need not send the rest, and is told so with a
    /// `RST_STREAM(NO_ERROR)` behind the response (RFC 9113 section 8.1). The client
    /// is owed that as much as the response, or it might go on sending.
    ///
    /// Without this the request can still be read after the response. Nothing is
    /// left to do if the stream is not open, such as when the request has ended as
    /// well.
    ///
    /// # Errors
    ///
    /// [`SendError::Unfinished`] if the response has not ended. Nothing has changed
    /// then.
    pub fn end_exchange(&mut self, stream: StreamId) -> Result<(), SendError> {
        let Some(open) = open_stream(&mut self.streams, stream) else {
            return Ok(());
        };
        if open.get().sending() != Some(Body::Ended) {
            return Err(SendError::Unfinished);
        }
        let s = open.remove();
        self.give_up(stream, &s, ErrorCode::NO_ERROR);
        Ok(())
    }
    /// The identity needed to prepare a response while this stream is open.
    #[must_use]
    pub fn reply_to(&self, stream: StreamId) -> Option<ReplyTo> {
        self.streams.get(&stream).map(|s| ReplyTo {
            stream,
            method: s.role.method(),
        })
    }

    fn update_priority(&mut self, prioritized: StreamId, field: &[u8]) -> Handled {
        if !self.streams.contains_key(&prioritized)
            && let Some(paid) = self.absent(prioritized, OnStream::Priority)?
        {
            return Ok((Step::Nothing, paid));
        }
        let paid = self.ledger.control()?;
        let Some(priority) = PriorityParams::try_parse(field) else {
            return Ok((Step::Nothing, paid));
        };
        let id = ClientId::checked(prioritized);
        if let Some(s) = self.streams.get_mut(&id) {
            s.role.priority = priority;
            self.events.push_back(Step::Priority(prioritized, priority));
        } else if self.side.pending_priority.len()
            < self.config.get_max_concurrent_streams() as usize
            || self.side.pending_priority.contains_key(&id)
        {
            let _ = self.side.pending_priority.insert(id, priority);
        }
        Ok((Step::Nothing, paid))
    }

    /// Resets a request that never became a stream here, for the client's fault.
    fn refuse(&mut self, stream: StreamId, reason: Rejection, end_stream: bool) -> Handled {
        let code = StreamError::Fields(reason).code();
        // Only the first ACK proves the client knows the cap. Later window
        // increases cannot restore this allowance. A withheld ACK must
        // still leave a bound on the work of refusing requests.
        let paid = if reason == Rejection::TooManyStreams && !self.side.initial_settings_acked {
            self.ledger.control()?
        } else {
            self.pay_for_reset()
        };
        self.events.push_back(Step::Rejected { stream, reason });
        self.answer(&Frame::RstStream { stream, code })?;
        let window = self.windows.stream_window;
        self.remember_late(Late::unopened(stream, window, end_stream));
        Ok((Step::Nothing, paid))
    }

    fn request_block(
        &mut self,
        stream: StreamId,
        end_stream: bool,
        overflow: &crate::h2::request_meta::Summary,
    ) -> Handled {
        let id = stream;
        if let Some(mut open) = open_stream(&mut self.streams, stream) {
            let s = open.get_mut();
            let most = self.config.get_max_header_list_size();
            if let Err(error) =
                Self::receive_trailers(s, &mut self.list, &self.limits, most, end_stream)
            {
                let s = open.remove();
                return self.reset_for_peer(stream, &s, error, end_stream, 0);
            }
            // Trailers say that the body is complete, and this one is not.
            let step = if s.role.body_left.is_some() {
                Step::Trailers(stream)
            } else {
                Step::BodyTooLarge(stream, end_stream)
            };
            s.end_receiving(&mut self.ledger);
            let over = if_over(open);
            self.retire(stream, over, 0);
            return Ok((step, Paid::by(Bound::Stream)));
        }
        self.side.last_peer_stream = Some(ClientId::checked(stream));
        let pending = self.side.pending_priority.remove(&id);
        if self
            .side
            .pending_priority
            .first_key_value()
            .is_some_and(|(k, _)| k.wire() <= id)
        {
            // Updates for streams that can no longer open.
            self.side.pending_priority = self.side.pending_priority.split_off(&id);
        }
        // A late reset can release a closing slot in the same poll.
        let extra = self
            .side
            .reserved
            .iter()
            .filter(|id| !self.side.closing.contains(**id) && !self.streams.contains_key(*id))
            .count();
        let held = self.streams.len() + self.side.closing.len() + extra;
        if held >= self.config.get_max_concurrent_streams() as usize {
            return self.refuse(stream, Rejection::TooManyStreams, end_stream);
        }
        let mapped = match self.list.complete() {
            None => {
                let most = self.config.get_max_header_list_size();
                Err(fields::over_budget(
                    &self.list,
                    overflow,
                    &self.limits,
                    most,
                ))
            }
            Some(section) => fields::map_request(
                section,
                end_stream,
                self.config.options.connect_protocol,
                // Finish checking END_STREAM and CONNECT before a declared
                // excess can turn a malformed request into an answerable one.
                &self.limits.with_max_body(crate::BodyLimit(u64::MAX)),
            ),
        };
        let declared = mapped.as_ref().ok().and_then(|m| m.request_length);
        let mapped = match mapped {
            Ok(request) if declared.is_some_and(|n| n > self.limits.max_body().0) => {
                let HttpRule::OverLimit(over) = self.limits.max_body().exceeded() else {
                    unreachable!()
                };
                Admission::Answer(OversizedHead {
                    over,
                    method: Some(request.head.view().method()),
                })
            }
            Ok(request) => Admission::Accept(request),
            Err(reason) => match OversizedHead::new(reason, &self.list, overflow) {
                Ok(head) => Admission::Answer(head),
                Err(reason) => Admission::Reject(reason),
            },
        };
        let (state, receive, request, paid) = match mapped {
            Admission::Accept(mapped) => (
                RequestState::Accepted {
                    method: mapped.method,
                },
                mapped.request_length,
                Ok((mapped.head, mapped.form)),
                self.ledger.work(),
            ),
            Admission::Answer(head) => (
                RequestState::Oversized {
                    method: head.method.as_ref().map(Kind::from),
                    _paid: self.pay_for_reset(),
                },
                declared,
                Err(head),
                Paid::by(Bound::Stream),
            ),
            Admission::Reject(reason) => return self.refuse(stream, reason, end_stream),
        };
        let priority = pending.unwrap_or_else(|| self.field_priority());
        let s = self.opening_stream(
            ServerStream {
                last_output_end: OutputEnd::default(),
                body_left: Some(self.limits.max_body().0),
                timeout: None,
                priority,
                request: state,
            },
            receive,
            end_stream,
        );
        let reply_to = ReplyTo {
            stream,
            method: s.role.method(),
        };
        let _ = self.streams.insert(ClientId::checked(stream), s);
        let step = Step::Request {
            reply_to,
            request,
            priority,
            end_stream,
        };
        Ok((step, paid))
    }

    /// The `priority` field of the request just decoded; several fields
    /// are one dictionary, joined with commas (RFC 9651 section 3.2). A list
    /// that is not whole says nothing of it.
    fn field_priority(&self) -> PriorityParams {
        let Some(section) = self.list.complete() else {
            return PriorityParams::default();
        };
        let mut fields = section.iter().filter(|f| f.name == b"priority");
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
        s: &Stream<Server>,
        list: &mut HeaderList,
        limits: &Limits,
        most: u32,
        end_stream: bool,
    ) -> Result<(), StreamError> {
        if s.receiving() == Some(Body::Ended) {
            return Err(StreamError::StreamClosed);
        }
        fields::finish_trailers(
            list,
            end_stream,
            most,
            fields::Trailers::Request(limits),
            s.receiving().and_then(Body::remaining),
        )
        .map_err(StreamError::Fields)
    }

    /// `reply_to` is the request that the head was made for, if it was for one.
    pub(super) fn send_head(
        &mut self,
        stream: StreamId,
        reply_to: Option<ReplyTo>,
        status: StatusField,
        fields: Fields<'_>,
        end_stream: bool,
    ) -> Result<ResponsePlan, SendError> {
        if self.state == State::Closed {
            return Err(SendError::Closed);
        }
        let mut open = open_stream(&mut self.streams, stream).ok_or(SendError::UnknownStream)?;
        let s = open.get_mut();
        let method = s.role.method();
        // A token from another connection must never override the method.
        if reply_to.is_some_and(|made_for| made_for != ReplyTo { stream, method }) {
            return Err(SendError::WrongRequest);
        }
        if s.answered() {
            return Err(SendError::AlreadyAnswered);
        }
        // Nobody knows what was asked for, so it is not granted either: no 2xx
        // opens a tunnel, and no 100 asks for the body.
        if matches!(s.role.request, RequestState::Oversized { .. }) && status.status.as_u16() < 400
        {
            return Err(SendError::RefusalRequired);
        }
        if method.is_none() && !end_stream {
            return Err(SendError::UnknownMethodBody);
        }
        let (section, framing) =
            Section::response(method.unwrap_or(Kind::Other), status, fields, end_stream)?;
        // The section may end the stream where the caller did not ask to.
        let end_stream =
            s.send_section(stream, section, &mut self.out, self.peer.max_frame_size)?;
        let at = self.out.end();
        self.side
            .mark(&mut s.role, &mut self.out.writes, at, end_stream);
        if framing == ResponseFraming::Interim {
            return Ok(ResponsePlan::Interim);
        }
        s.answer(framing);
        if end_stream {
            s.end_sending(&mut self.ledger);
            let over = if_over(open);
            self.retire(stream, over, 0);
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
        self.streams.get(&stream).map(|s| s.role.priority)
    }

    /// Sends a response head (or an informational `1xx` head, which may
    /// come more than once before the final one). `fields` are regular
    /// fields. Names are lowercased and forbidden fields rejected.
    /// [`HeaderField::sensitive`] forces never-indexed HPACK encoding, and so
    /// does [`StatusField::sensitive`] for the status.
    ///
    /// Use the returned [`ResponsePlan`] to decide whether to start a body
    /// producer. Choosing [`AfterHeaders::End`] always gives [`ResponsePlan::Ended`]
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
        after: AfterHeaders,
    ) -> Result<ResponsePlan, SendError> {
        self.send_head(
            stream,
            None,
            status.into(),
            fields.into(),
            after == AfterHeaders::End,
        )
    }
}

#[cfg(test)]
mod tests;
