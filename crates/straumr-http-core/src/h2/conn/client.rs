//! Client stream state and response processing.
use super::*;

#[derive(Debug, Default)]
// The public Sealed trait exposes this associated type through Role.
pub struct ClientStream {
    interim: u16,
    /// What those have taken, counted as `SETTINGS_MAX_HEADER_LIST_SIZE` does.
    interim_size: usize,
}

impl sealed::Sealed for Client {
    type StreamState = ClientStream;
    fn untouched(state: &ClientStream) -> bool {
        state.interim == 0
    }
    fn sections_due(state: &ClientStream, answered: bool, max_interim: u16) -> u32 {
        if answered {
            // The trailers.
            1
        } else {
            u32::from(max_interim.saturating_sub(state.interim)) + 2
        }
    }
    fn charged(_: &ClientStream) -> bool {
        false
    }
    fn headers(conn: &mut ClientConn, stream: StreamId, end: bool) -> Handled {
        conn.response_block(stream, end)
    }
    fn priority_update(_: &mut ClientConn, _: StreamId, _: &[u8]) -> Handled {
        // RFC 9218 section 7.1 allows only clients to send PRIORITY_UPDATE.
        Err(ConnErrorKind::Protocol(Violation::PriorityUpdate))
    }
}

impl Connection<Client> {
    /// Client: a field block on one of this side's streams: a response
    /// head (informational or final) or trailers.
    fn response_block(&mut self, stream: StreamId, end_stream: bool) -> Handled {
        let id = stream.value();
        let Some(s) = self.streams.get_mut(&id) else {
            if self.is_idle(id) {
                return Err(ConnErrorKind::Protocol(Violation::IdleStream {
                    kind: frame::FrameType::HEADERS,
                    stream,
                }));
            }
            if self.recently_reset(id) || self.maybe_forgotten(id) {
                return Ok((Step::Nothing, self.late_section(stream, end_stream)?));
            }
            return Err(ConnErrorKind::StreamClosed { stream });
        };
        if s.peer_ended {
            return self.reset_for_peer(stream, StreamError::StreamClosed, end_stream);
        }
        let reject = |this: &mut Self, reason: Rejection| -> Handled {
            this.events.push_back(Queued::Rejected { stream, reason });
            this.reset_for_peer(stream, StreamError::Fields(reason), end_stream)
        };
        let most = self.config.get_max_header_list_size();
        if s.response.is_some() {
            if let Err(reason) = fields::finish_trailers(
                &mut self.list,
                end_stream,
                most,
                None,
                s.data_length(false),
                s.received,
            ) {
                return reject(self, reason);
            }
            self.end_peer(stream);
            return Ok((Step::Trailers(stream), Paid::by(Bound::Stream)));
        }
        if self.list.is_oversized() {
            return reject(self, Rejection::OverLimit(OverLimit::header_list(most)));
        }
        let (status, framing) = match fields::check_response(&self.list, s.method) {
            Ok(v) => v,
            Err(m) => return reject(self, Rejection::Malformed(m)),
        };
        if let Err(reason) = ResponseFraming::status(status.status, end_stream)
            .and_then(|()| framing.check_end(end_stream))
        {
            return reject(self, Rejection::Malformed(reason));
        }
        if status.status.is_informational() {
            if s.role.interim == self.config.max_interim {
                self.events.push_back(Queued::Rejected {
                    stream,
                    reason: Rejection::OverLimit(OverLimit::interim(self.config.max_interim)),
                });
                return self.give_up(stream, ErrorCode::CANCEL, None, false);
            }
            let size = s.role.interim_size.saturating_add(self.list.size());
            if size > most as usize {
                return reject(self, Rejection::OverLimit(OverLimit::interim_lists(most)));
            }
            s.role.interim += 1;
            s.role.interim_size = size;
            let step = Step::Informational { stream, status };
            return Ok((step, Paid::by(Bound::Stream)));
        }
        if let Some(s) = self.streams.get_mut(&id) {
            s.response = Some(framing);
        }
        if end_stream {
            self.end_peer(stream);
        }
        let step = Step::Response {
            stream,
            status,
            end_stream,
        };
        Ok((step, Paid::by(Bound::Stream)))
    }

    /// A connection that has just connected (after TLS and ALPN `h2`). The
    /// client preface and its `SETTINGS` (server push refused) are already
    /// in [`output`](Self::output): requests can follow at once.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self::with_config(config)
    }

    /// Current minimum of the local and peer limits, also used for pool admission.
    pub fn stream_limit(&self) -> u32 {
        self.peer
            .max_concurrent_streams
            .unwrap_or(u32::MAX)
            .min(self.config.client_stream_limit)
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

    fn next_open(&self) -> Result<StreamId, SendError> {
        match self.state {
            State::Closed => Err(SendError::Closed),
            State::Draining { .. } => Err(SendError::GoingAway),
            _ if self.peer_goaway.is_some() => Err(SendError::GoingAway),
            _ => StreamId::new(self.next_stream).ok_or(SendError::GoingAway),
        }
    }

    /// Opens a stream with a request head; returns its identifier. Names
    /// are lowercased. Host and connection-specific fields are rejected.
    /// `end_stream` means
    /// no body follows; otherwise send it with
    /// [`send_data`](Connection::send_data), whose total must match a
    /// `content-length` given here. CONNECT and TRACE have no content.
    /// Wait for a 2xx response to CONNECT before sending tunnel bytes.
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
        end_stream: bool,
    ) -> Result<StreamId, SendError> {
        let stream = self.next_open()?;
        let limit = self.stream_limit() as usize;
        if self.streams.len() >= limit {
            return Err(SendError::Busy);
        }
        let (section, request_length) = Section::request(request, end_stream)?;
        let end_stream = self.write_section(stream, section)?;
        self.next_stream = self.next_stream.saturating_add(2);
        let mut s = self.opening_stream(ClientStream::default(), end_stream);
        s.method = Kind::from(&request.method);
        s.request_length = request_length;
        let _ = self.streams.insert(stream.value(), s);
        // It pays for the control frames that come of it, even if it is given up
        // before the server answers.
        let _paid = self.ledger.work();
        Ok(stream)
    }
}

/// A checked target. Classic CONNECT has a port and no scheme or path.
#[derive(Clone, Copy, Debug)]
pub struct RequestTarget<'a> {
    pub(super) authority: crate::Authority<'a>,
    pub(super) origin: Option<(Scheme, crate::OriginForm<'a>)>,
}
impl<'a> RequestTarget<'a> {
    #[must_use]
    pub fn origin(
        scheme: Scheme,
        authority: crate::Authority<'a>,
        path: crate::OriginForm<'a>,
    ) -> Self {
        Self {
            authority,
            origin: Some((scheme, path)),
        }
    }
    /// # Errors
    /// An authority without a port cannot open a tunnel.
    pub fn connect(authority: crate::Authority<'a>) -> Result<Self, SendError> {
        authority
            .endpoint()
            .port()
            .ok_or(SendError::Field(Malformed::Authority))?;
        Ok(Self {
            authority,
            origin: None,
        })
    }
}

/// A request head for [`ClientConn::send_request`].
///
/// # Examples
///
/// ```
/// use straumr_http_core::h2::{conn::{RequestMarks, RequestParts, Scheme}, hpack::HeaderField};
///
/// let head = RequestParts {
///     method: straumr_http_core::Method::GET,
///     target:straumr_http_core::h2::conn::RequestTarget::origin(Scheme::Https,straumr_http_core::Authority::parse("example.com").unwrap(),straumr_http_core::OriginForm::parse("/index.html").unwrap()),
///     fields: &[HeaderField::new(b"accept", b"text/html")],
///     marks: RequestMarks::default(),
/// };
/// assert_eq!(head.method, straumr_http_core::Method::GET);
/// ```
#[derive(Clone)]
pub struct RequestParts<'a> {
    /// The method (`CONNECT` sends no `:scheme` or `:path`).
    pub method: crate::Method,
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
            method,
            target,
            fields,
            marks,
        } = self;
        f.debug_struct("RequestParts")
            .field("method", &crate::redact::Method(method))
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
    pub fn received(fields: &HeaderList) -> Self {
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
