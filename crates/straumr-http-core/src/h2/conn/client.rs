//! Client stream state and response processing.
use super::*;

#[derive(Debug)]
// The public Sealed trait exposes this associated type through Role.
pub struct ClientStream {
    output: RequestOutput,
    method: Kind,
    interim: u16,
    /// What those have taken, counted as `SETTINGS_MAX_HEADER_LIST_SIZE` does.
    interim_size: usize,
}

impl sealed::Sealed for Client {
    type Writes = output::Requests;
    const LOCAL: Direction = Direction::Request;
    type Magic = std::convert::Infallible;
    const PREFACE: Preface<Self::Magic> = Preface::FirstSettings;
    const MAGIC: &'static [u8] = crate::H2_PREFACE;
    fn initial() -> Self {
        Self {
            forgotten: None,
            next_stream: Some(ClientId::FIRST),
            wants_open: false,
        }
    }
    fn parameters(_: &ClientConfig, params: &mut Vec<Parameter>) {
        params.push(Parameter::EnablePush(false));
    }
    fn limits(limits: Limits) -> Limits {
        limits.response_sections()
    }
    fn idle(&self, id: StreamId) -> bool {
        self.next_stream.is_some_and(|next| id >= next.0)
    }
    fn forgotten(&self, id: StreamId) -> bool {
        self.forgotten.is_some_and(|last| id <= last.0)
    }
    fn forget(&mut self, id: ClientId) {
        self.forgotten = self.forgotten.max(Some(id));
    }
    fn retry_open(conn: &mut ClientConn) -> Option<StreamId> {
        if std::mem::take(&mut conn.side.wants_open) {
            conn.next_open().ok()
        } else {
            None
        }
    }
    fn shutdown(conn: &mut ClientConn) {
        conn.cut_off("");
    }
    fn can_probe(conn: &ClientConn) -> bool {
        !conn.is_done()
    }
    fn collect(_: bool) -> crate::h2::request_meta::Summary {
        crate::h2::request_meta::Summary::empty()
    }
    fn accepts_push() -> bool {
        false
    }
    fn mark(&mut self, state: &mut ClientStream, out: &mut Self::Writes, _: OutputEnd, end: bool) {
        out.request(&state.output, end);
    }
    fn left_out(conn: &mut ClientConn, code: ErrorCode, last_stream: Option<StreamId>) {
        let left_out: Vec<ClientId> = conn
            .streams
            .range((
                last_stream.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded),
                std::ops::Bound::Unbounded,
            ))
            .map(|(id, _)| *id)
            .collect();
        for id in left_out {
            if let Some(s) = conn.streams.remove(&id) {
                // A server that had begun to answer it may go on.
                conn.remember(id.wire(), &s, false);
                conn.release_connection(s.credit.retire());
                conn.events.push_back(Step::Reset {
                    stream: id.wire(),
                    outcome: ClientConn::peer_outcome(&s, ResetCause::GoAway { code, last_stream }),
                });
            }
        }
    }
    type Options = ClientOptions;
    type StreamState = ClientStream;
    fn forbids_request_content(state: &ClientStream) -> bool {
        state.method.content_refusal().is_some()
    }
    fn pending_connect(state: &ClientStream) -> bool {
        state.method == Kind::Connect
    }
    fn sending_trace(state: &ClientStream) -> bool {
        state.method == Kind::Trace
    }
    fn untouched(state: &ClientStream) -> bool {
        state.interim == 0
    }
    fn sections_due(state: &ClientStream, answered: bool, options: &ClientOptions) -> u32 {
        if answered {
            // The trailers.
            1
        } else {
            u32::from(options.max_interim.saturating_sub(state.interim)) + 2
        }
    }
    fn charged(_: &ClientStream) -> bool {
        false
    }
    fn headers(
        conn: &mut ClientConn,
        _: crate::h2::request_meta::Summary,
        stream: StreamId,
        end: bool,
    ) -> Handled {
        conn.response_block(stream, end)
    }
    fn priority_update(_: &mut ClientConn, _: StreamId, _: &[u8]) -> Handled {
        // RFC 9218 section 7.1 allows only clients to send PRIORITY_UPDATE.
        Err(ConnErrorKind::Protocol(Violation::PriorityUpdate))
    }
}

impl Connection<Client> {
    fn next_open(&self) -> Result<StreamId, SendError> {
        match self.state {
            State::Closed => Err(SendError::Closed),
            State::Draining => Err(SendError::GoingAway),
            _ if self.peer_goaway.is_some() => Err(SendError::GoingAway),
            _ => self
                .side
                .next_stream
                .map(ClientId::wire)
                .ok_or(SendError::GoingAway),
        }
    }

    /// Client: a field block on one of this side's streams: a response
    /// head (informational or final) or trailers.
    fn response_block(&mut self, stream: StreamId, end_stream: bool) -> Handled {
        let mut open = open_stream(&mut self.streams, stream).expect("open response");
        let s = open.get_mut();
        if s.receiving() == Some(Body::Ended) {
            let s = open.remove();
            return self.reset_for_peer(stream, &s, StreamError::StreamClosed, end_stream, 0);
        }
        let reject = |this: &mut Self, s: &Stream<Client>, reason: Rejection| -> Handled {
            this.reset_for_peer(stream, s, StreamError::Fields(reason), end_stream, 0)
        };
        let most = self.config.get_max_header_list_size();
        if s.answered() {
            if let Err(reason) = fields::finish_trailers(
                &mut self.list,
                end_stream,
                most,
                fields::Trailers::Response(&self.limits),
                s.receiving().and_then(Body::remaining),
            ) {
                let s = open.remove();
                return reject(self, &s, reason);
            }
            s.end_receiving(&mut self.ledger);
            let over = if_over(open);
            self.retire(stream, over, 0);
            return Ok((Step::Trailers(stream), Paid::by(Bound::Stream)));
        }
        let Some(section) = self.list.complete() else {
            let s = open.remove();
            return reject(self, &s, Rejection::OverLimit(OverLimit::header_list(most)));
        };
        if let Err(over) = fields::response_budget(section, &self.limits) {
            let s = open.remove();
            return reject(self, &s, Rejection::OverLimit(over));
        }
        let (status, kind, framing, length) = match fields::check_response(section, s.role.method) {
            Ok(v) => v,
            Err(m) => {
                let s = open.remove();
                return reject(self, &s, Rejection::Malformed(m));
            }
        };
        if let Err(reason) =
            ResponseFraming::status(kind, end_stream).and_then(|()| framing.check_end(end_stream))
        {
            let s = open.remove();
            return reject(self, &s, Rejection::Malformed(reason));
        }
        if kind.is_interim() {
            if s.role.interim == self.config.options.max_interim {
                let reason =
                    Rejection::OverLimit(OverLimit::interim(self.config.options.max_interim));
                let s = open.remove();
                return reject(self, &s, reason);
            }
            let size = s.role.interim_size.saturating_add(self.list.size());
            if size > most as usize {
                let s = open.remove();
                return reject(
                    self,
                    &s,
                    Rejection::OverLimit(OverLimit::interim_lists(most)),
                );
            }
            s.role.interim += 1;
            s.role.interim_size = size;
            let step = Step::Informational {
                stream,
                status,
                kind,
            };
            return Ok((step, Paid::by(Bound::Stream)));
        }
        s.answer(framing);
        if end_stream {
            s.end_receiving(&mut self.ledger);
            let over = if_over(open);
            self.retire(stream, over, 0);
        }
        let step = Step::Response {
            stream,
            kind,
            length,
            status,
            end_stream,
        };
        Ok((step, Paid::by(Bound::Stream)))
    }

    /// A connection that has just connected (after TLS and ALPN `h2`). The
    /// client preface and its `SETTINGS` (server push refused) are already
    /// in [`output`](Self::output): requests can follow at once.
    #[must_use]
    pub fn new(config: ClientConfig) -> Self {
        Self::with_config(config)
    }

    /// Follow a request through writes, stream retirement and connection failure.
    pub fn request_output(&self, stream: StreamId) -> Option<RequestOutput> {
        self.streams.get(&stream).map(|s| s.role.output.clone())
    }

    /// Current minimum of the local and peer limits, also used for pool admission.
    pub fn stream_limit(&self) -> u32 {
        self.peer
            .max_concurrent_streams
            .unwrap_or(u32::MAX)
            .min(self.config.get_max_concurrent_streams())
    }

    /// Whether another request can ever be opened here. False is for good:
    /// the connection was closed, there was a `GOAWAY` either way, or every
    /// stream identifier has been used. The peer's limit on concurrent streams
    /// does not count, since that passes ([`SendError::Busy`]). No event reports the last of these, so ask
    /// after each [`send_request`](Self::send_request).
    #[must_use]
    pub fn can_open(&self) -> bool {
        self.next_open().is_ok()
    }

    /// Opens a stream with a request head; returns its identifier. Names
    /// are lowercased. Host and connection-specific fields are rejected.
    /// [`AfterHeaders::End`] means
    /// no body follows; otherwise send it with
    /// [`send_data`](Connection::send_data), whose total must match a
    /// `content-length` given here. CONNECT and TRACE have no content.
    /// Empty POST, PUT and PATCH requests get a zero length if omitted.
    /// CONNECT refuses any declared length. Wait for its 2xx response
    /// before sending tunnel bytes. An open TRACE requires an explicit zero.
    /// An empty DATA frame can still end the request. TRACE refuses a field
    /// that is marked sensitive or whose name says that it carries credentials,
    /// see [`trace_credential`](crate::fields::trace_credential). Leave out any
    /// other sensitive fields too. A 100-continue expectation requires a body.
    ///
    /// # Errors
    ///
    /// A [`SendError`]; nothing is written. [`SendError::Busy`] at the
    /// effective stream limit, [`SendError::GoingAway`] after a `GOAWAY` or once
    /// every stream identifier has been used.
    pub fn send_request(
        &mut self,
        request: &RequestParts<'_>,
        after: AfterHeaders,
    ) -> Result<StreamId, SendError> {
        let end_stream = after == AfterHeaders::End;
        let stream = self.next_open()?;
        let limit = self.stream_limit() as usize;
        if self.streams.len() >= limit {
            return Err(SendError::Busy);
        }
        let (section, request_length) = Section::request(request, end_stream)?;
        let sent = self.out.section(stream, section, self.peer.max_frame_size);
        // Nothing of the stream is there yet, so the connection waits for it.
        match sent {
            Ok(_) => self.side.wants_open = false,
            Err(SendError::OutputFull) => self.side.wants_open = true,
            Err(_) => {}
        }
        let end_stream = sent?;
        self.side.next_stream = ClientId::checked(stream).next();
        let method = Kind::from(request.target.method());
        let output = RequestOutput::new();
        self.out.writes.request(&output, end_stream);
        let s = self.opening_stream(
            ClientStream {
                output,
                method,
                interim: 0,
                interim_size: 0,
            },
            if method == Kind::Connect {
                Some(0)
            } else {
                request_length
            },
            end_stream,
        );
        let _ = self.streams.insert(ClientId::checked(stream), s);
        // It pays for the control frames that come of it, even if it is given up
        // before the server answers.
        let _paid = self.ledger.work();
        Ok(stream)
    }
}

/// A checked target. Classic CONNECT has a port and no scheme or path.
#[derive(Clone)]
// An outbound extended CONNECT would need to wait for negotiated support
// and carry the protocol through admission and tunnel handoff. Never turn
// a received extended request into an ordinary CONNECT by losing :protocol.
pub struct RequestTarget<'a>(Target<'a>);
#[derive(Clone)]
enum Target<'a> {
    Origin {
        method: Method,
        scheme: Scheme,
        authority: crate::Authority<'a>,
        path: crate::OriginForm<'a>,
    },
    /// The target of a request that was checked as one.
    Connect(&'a str),
}
/// Shows the lengths: an authority or a path can hold a secret.
impl std::fmt::Debug for RequestTarget<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RequestTarget")
            .field("method", &crate::redact::Method(self.method()))
            .field("authority", &Hidden(self.authority().as_bytes()))
            .field("origin", &self.scheme_path())
            .finish()
    }
}
impl<'a> RequestTarget<'a> {
    #[must_use]
    pub fn method(&self) -> &Method {
        match &self.0 {
            Target::Origin { method, .. } => method,
            Target::Connect(_) => &Method::CONNECT,
        }
    }
    pub(super) fn authority(&self) -> &'a str {
        match self.0 {
            Target::Origin { authority, .. } => authority.as_str(),
            Target::Connect(authority) => authority,
        }
    }
    pub(super) fn scheme_path(&self) -> Option<(Scheme, crate::OriginForm<'a>)> {
        match self.0 {
            Target::Origin { scheme, path, .. } => Some((scheme, path)),
            Target::Connect(_) => None,
        }
    }
    /// An origin request. CONNECT requires an authority alone.
    ///
    /// # Errors
    /// Rejects CONNECT and a path that the method does not allow.
    pub fn origin(
        method: Method,
        scheme: Scheme,
        authority: crate::Authority<'a>,
        path: crate::OriginForm<'a>,
    ) -> Result<Self, SendError> {
        if method == Method::CONNECT {
            return Err(SendError::Control(Malformed::MissingPseudo));
        }
        if !crate::TargetForm::allows_path(Kind::from(&method), path.as_str().as_bytes()) {
            return Err(SendError::Control(Malformed::Path));
        }
        Ok(Self(Target::Origin {
            method,
            scheme,
            authority,
            path,
        }))
    }
    /// Asks for a tunnel to there.
    #[must_use]
    pub fn connect(authority: crate::grammar::TunnelAuthority<&'a str>) -> Self {
        Self(Target::Connect(authority.as_str()))
    }
    /// The target of a received `CONNECT`, whose host the next hop has to judge. Nothing is opened
    /// here, so it need not be a [`TunnelAuthority`](crate::grammar::TunnelAuthority).
    pub(super) fn onward(head: &crate::RequestMessage<'a>) -> Result<Self, SendError> {
        // A caller can put another head into the form of a received request. Only a head that
        // was checked as a CONNECT has a target of this form.
        if head.target_form() != crate::TargetForm::Authority {
            return Err(SendError::Control(Malformed::Authority));
        }
        Ok(Self(Target::Connect(head.target())))
    }
}

/// A request head for [`ClientConn::send_request`].
///
/// # Examples
///
/// ```
/// use straumr_http_core::{Authority, HeaderField, Method, OriginForm, Scheme};
/// use straumr_http_core::h2::conn::{RequestMarks, RequestParts, RequestTarget};
///
/// let target = RequestTarget::origin(
///     Method::GET, Scheme::Https,
///     Authority::parse("example.com").unwrap(),
///     OriginForm::parse("/index.html").unwrap(),
/// ).unwrap();
/// let head = RequestParts {
///     target,
///     fields: &[HeaderField::new(b"accept", b"text/html")],
///     marks: RequestMarks::default(),
/// };
/// assert_eq!(head.target.method(), &Method::GET);
/// ```
#[derive(Clone)]
pub struct RequestParts<'a> {
    /// The target with its authority and form.
    pub target: RequestTarget<'a>,
    /// Regular fields. [`HeaderField::sensitive`] forces never-indexed HPACK encoding.
    pub fields: &'a [HeaderField<'a>],
    /// Which of the pseudo-fields to send never-indexed.
    pub marks: RequestMarks,
}

/// Shows the method, the scheme, the names of the fields and the marks. The
/// authority and the path are the target, of which only the lengths are shown.
impl std::fmt::Debug for RequestParts<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            target,
            fields,
            marks,
        } = self;
        f.debug_struct("RequestParts")
            .field("target", target)
            .field(
                "fields",
                &std::fmt::from_fn(|f| crate::redact::preview(f, fields.iter())),
            )
            .field("marks", marks)
            .finish()
    }
}

/// Which of a request's pseudo-fields are sent as never-indexed literals
/// (RFC 7541 section 6.2.3), as [`HeaderField::sensitive`] does for a regular
/// field. None are by default.
///
/// Without a mark this side's encoder still never adds `:path` to its dynamic
/// table, but may add `:authority`. A mark also tells every proxy on the way
/// not to add the field to its own table.
///
/// A mark on a field the request does not have, such as the path of a
/// `CONNECT`, has no effect.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestMarks {
    /// `:method`.
    pub method: bool,
    /// `:scheme`.
    pub scheme: bool,
    /// `:authority`.
    pub authority: bool,
    /// `:path`, which includes the query.
    pub path: bool,
}

impl RequestMarks {
    /// The marks of a received request, which a proxy has to keep: `fields`
    /// is the section [`ReceivedRequest`] lends. A mark on `host` counts for
    /// the authority, since both go on as the one `:authority`.
    ///
    /// Check for `:protocol` in that section before forwarding. [`RequestParts`]
    /// cannot send an extended `CONNECT`, so its `:protocol` mark lives only
    /// on the received field.
    #[must_use]
    pub fn received(fields: CompleteSection<'_>) -> Self {
        let mut marks = Self::default();
        for field in fields.iter().filter(|field| field.sensitive) {
            match field.name {
                b":method" => marks.method = true,
                b":scheme" => marks.scheme = true,
                b":authority" | b"host" => marks.authority = true,
                b":path" => marks.path = true,
                _ => {}
            }
        }
        marks
    }
}

#[cfg(test)]
mod tests;
