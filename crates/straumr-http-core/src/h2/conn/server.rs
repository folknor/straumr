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
    /// The request as sent, including extended CONNECT identity.
    pub form: RequestForm<'a>,
    /// The section as received and checked, pseudo-fields first. The projection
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
}

/// Wire identity, separate from the application projection. An extended
/// CONNECT projects to GET, but still needs authorization as CONNECT.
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
        projection: OwnedRequestHead,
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
        scheme: Option<Scheme>,
        fields: &'a HeaderList,
    ) -> Self {
        let form = match (scheme, fields.get(":protocol")) {
            (Some(scheme), Some(protocol)) => RequestForm::ExtendedConnect {
                projection: head,
                scheme,
                protocol: Protocol(protocol),
            },
            (Some(scheme), None) => RequestForm::Ordinary { head, scheme },
            (None, _) => RequestForm::Connect { head },
        };
        Self { form, fields }
    }
    /// HTTP/1 projection, with joined cookies and synthesized framing.
    #[must_use]
    pub fn projection(&self) -> &OwnedRequestHead {
        match &self.form {
            RequestForm::Ordinary { head, .. }
            | RequestForm::Connect { head }
            | RequestForm::ExtendedConnect {
                projection: head, ..
            } => head,
        }
    }
    /// Take the HTTP/1 projection after deciding how to handle the wire form.
    #[must_use]
    pub fn into_projection(self) -> OwnedRequestHead {
        match self.form {
            RequestForm::Ordinary { head, .. }
            | RequestForm::Connect { head }
            | RequestForm::ExtendedConnect {
                projection: head, ..
            } => head,
        }
    }
    /// Prepare an onward request with original never-indexed marks, in
    /// order. The authority subsumes host. TE applies only to the current hop.
    ///
    /// # Errors
    ///
    /// Extended CONNECT cannot be sent by this client. The authority must
    /// also name a concrete endpoint.
    pub fn forward<'b>(
        &'b self,
        regular: &'b mut Vec<HeaderField<'a>>,
    ) -> Result<RequestParts<'b>, SendError> {
        let view = self.projection().view();
        let authority = view
            .authority()
            .ok_or(SendError::Field(Malformed::Authority))?;
        let target = match self.form {
            RequestForm::ExtendedConnect { .. } => {
                return Err(SendError::Field(Malformed::Protocol));
            }
            RequestForm::Connect { .. } => RequestTarget::connect(authority)?,
            RequestForm::Ordinary { scheme, .. } => RequestTarget::origin(
                scheme,
                authority,
                crate::OriginForm::parse(view.target()).ok_or(SendError::Field(Malformed::Path))?,
            ),
        };
        regular.clear();
        regular.extend(
            self.fields
                .iter()
                .filter(|f| !f.name.starts_with(b":") && !matches!(f.name, b"host" | b"te")),
        );
        Ok(RequestParts {
            method: view.method(),
            target,
            fields: regular,
            marks: RequestMarks::received(self.fields),
        })
    }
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
    refusal: Option<Refusal>,
    /// An extended CONNECT's :protocol.
    protocol: Option<Box<[u8]>>,
}

#[derive(Debug)]
struct Refusal {
    head: OversizedHead,
    _debit: Paid,
}
impl ServerStream {
    pub(super) fn unknown_method(&self) -> bool {
        self.refusal
            .as_ref()
            .is_some_and(|r| r.head.method().is_none())
    }
}
enum Admission {
    Accept(fields::Mapped),
    Answer(OversizedHead),
    Reject(Rejection),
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
        stream.refusal.is_some()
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
        let identity = self.identity(prioritized);
        if identity == Identity::Excluded {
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
        } else if identity == Identity::Idle
            && (self.pending_priority.len() < self.config.max_concurrent_streams as usize
                || self.pending_priority.contains_key(&id))
        {
            let _ = self.pending_priority.insert(id, priority);
        }
        Ok((Step::Nothing, paid))
    }

    /// Resets a request that never became a stream here, for the client's fault.
    fn refuse(&mut self, stream: StreamId, reason: Rejection, end_stream: bool) -> Handled {
        self.events.push_back(Queued::Rejected { stream, reason });
        let code = StreamError::Fields(reason).code();
        // Only the first ACK proves the client knows the cap. Later window
        // increases cannot restore this allowance. A withheld ACK must
        // still leave a bound on the work of refusing requests.
        let paid = if reason == Rejection::TooManyStreams && !self.initial_settings_acked {
            self.ledger.control()?
        } else {
            self.pay_for_reset()
        };
        self.answer(&Frame::RstStream { stream, code })?;
        let window = self.windows.stream_window;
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
        let identity = self.identity(stream);
        if identity != Identity::Idle {
            if identity == Identity::Reset {
                return Ok((Step::Nothing, self.late_section(stream, end_stream)?));
            }
            return Err(ConnErrorKind::StreamClosed { stream });
        }
        self.last_peer_stream = Some(ClientId::checked(stream));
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
            return self.refuse(stream, Rejection::TooManyStreams, end_stream);
        }
        let mut s = self.opening_stream(ServerStream::default(), end_stream);
        let mapped = match self.list.complete() {
            None => {
                let most = self.config.get_max_header_list_size();
                Err(fields::over_budget(&self.list, &self.limits, most))
            }
            Some(section) => fields::map_request(
                section,
                end_stream,
                self.config.connect_protocol,
                &self.limits,
            ),
        };
        let mapped = match mapped {
            Ok(request) => Admission::Accept(request),
            Err(reason) => match OversizedHead::new(reason, &self.list) {
                Ok(head) => Admission::Answer(head),
                Err(reason) => Admission::Reject(reason),
            },
        };
        let (request, paid) = match mapped {
            Admission::Accept(mapped) => {
                s.method = mapped.method;
                if !end_stream {
                    s.receive = Half::request(s.method, mapped.request_length);
                }
                s.role.protocol = mapped.protocol;
                (Ok((mapped.head, mapped.scheme)), self.ledger.work())
            }
            Admission::Answer(head) => {
                if !end_stream {
                    s.receive = Half::Content(None);
                }
                let paid = self.pay_for_reset();
                s.method = head.method.as_ref().map_or(Kind::Other, Kind::from);
                s.role.refusal = Some(Refusal {
                    head: head.clone(),
                    _debit: paid,
                });
                (Err(head), Paid::by(Bound::Stream))
            }
            Admission::Reject(reason) => {
                return self.refuse(stream, reason, end_stream);
            }
        };
        s.role.priority = pending.unwrap_or_else(|| self.field_priority());
        let priority = s.role.priority;
        let _ = self.streams.insert(ClientId::checked(stream), s);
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
        s: &Stream<ServerStream>,
        list: &mut HeaderList,
        limits: &Limits,
        most: u32,
        end_stream: bool,
    ) -> Result<(), StreamError> {
        if s.receive == Half::Ended {
            return Err(StreamError::StreamClosed);
        }
        fields::finish_trailers(
            list,
            end_stream,
            most,
            Some(limits),
            s.receive.remaining(),
            0,
        )
        .map_err(StreamError::Fields)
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
        if s.answered() {
            return Err(SendError::OutOfOrder);
        }
        // Nobody knows what was asked for, so it is not granted either: no 2xx
        // opens a tunnel, and no 100 asks for the body.
        if s.role.refusal.is_some() && status.status.as_u16() < 400 {
            return Err(SendError::Status);
        }
        if s.role.unknown_method() && !end_stream {
            return Err(SendError::Body);
        }
        let (section, framing) = Section::response(s.method, status, fields, end_stream)?;
        // The section may end the stream where the caller did not ask to.
        let end_stream = self.write_section(stream, section)?;
        if status.status.is_informational() {
            return Ok(ResponsePlan::Interim);
        }
        if let Some(s) = self.streams.get_mut(&stream.value()) {
            s.answer(framing);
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
