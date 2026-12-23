//! Client stream state and response processing.
use super::*;

/// What became of a [`ping`](Connection::ping).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Probe {
    /// It is in the output: its ACK can be waited for from now on.
    Queued,
    /// An earlier probe still waits for its ACK. Its deadline stands.
    Outstanding,
    /// The connection is over, so there is nothing left to probe.
    Finished,
}

#[derive(Debug, Default)]
pub struct ClientStream {
    interim: u16,
    received_final: bool,
}

impl sealed::Sealed for Client {
    type StreamState = ClientStream;
    fn can_receive(state: &ClientStream) -> bool {
        state.received_final
    }
    fn can_send(_: &ClientStream) -> bool {
        // A client stream opens when its request head is queued.
        true
    }
    fn untouched(state: &ClientStream) -> bool {
        !state.received_final && state.interim == 0
    }
    fn headers(conn: &mut ClientConn, stream: StreamId, end: bool) -> Result<Step, Fail> {
        conn.response_block(stream, end)
    }
    fn priority_update(_: &mut ClientConn, _: StreamId, _: &[u8]) -> Result<Step, Fail> {
        // RFC 9218 section 7.1 allows only clients to send PRIORITY_UPDATE.
        Err(ConnErrorKind::Protocol(Violation::PriorityUpdate))
    }
}

impl Connection<Client> {
    /// Client: a field block on one of this side's streams: a response
    /// head (informational or final) or trailers.
    fn response_block(&mut self, stream: StreamId, end_stream: bool) -> Result<Step, Fail> {
        let id = stream.value();
        let Some(s) = self.streams.get_mut(&id) else {
            if self.recent_resets.contains(&id) {
                self.charge_control()?;
                return Ok(Step::Nothing);
            }
            if self.is_idle(id) {
                return Err(ConnErrorKind::Protocol(Violation::IdleStream {
                    kind: frame::FrameType::HEADERS,
                    stream,
                }));
            }
            return Err(ConnErrorKind::StreamClosed { stream });
        };
        if s.peer_ended {
            self.reset_for_peer(stream, ErrorCode::STREAM_CLOSED, true)?;
            return Ok(Step::Nothing);
        }
        let reject = |this: &mut Self, reason: Rejection| -> Result<Step, Fail> {
            this.events.push_back(Queued::Rejected { stream, reason });
            this.reset_for_peer(stream, ErrorCode::PROTOCOL_ERROR, true)?;
            Ok(Step::Nothing)
        };
        if self.list.is_oversized() {
            return reject(self, Rejection::HeadersTooLarge);
        }
        if s.role.received_final {
            // Trailers: they end the stream.
            if !end_stream {
                return reject(self, Rejection::Malformed(Malformed::TrailersWithoutEnd));
            }
            if s.content_length.is_some_and(|cl| cl != s.received) {
                return reject(self, Rejection::Malformed(Malformed::ContentLength));
            }
            if let Err(m) = fields::check_trailers(&self.list) {
                return reject(self, Rejection::Malformed(m));
            }
            if let Some(s) = self.streams.get_mut(&id) {
                s.peer_ended = true;
            }
            self.close_if_done(stream);
            return Ok(Step::Trailers(stream));
        }
        let (status, framing) = match fields::check_response(&self.list, s.method) {
            Ok(v) => v,
            Err(m) => return reject(self, Rejection::Malformed(m)),
        };
        if status.status.is_informational() {
            if end_stream {
                return reject(self, Rejection::Malformed(Malformed::Status));
            }
            if s.role.interim == self.config.max_interim {
                self.events.push_back(Queued::Rejected {
                    stream,
                    reason: Rejection::TooManyInterim,
                });
                self.reset(stream, ErrorCode::CANCEL);
                return Ok(Step::Nothing);
            }
            s.role.interim += 1;
            return Ok(Step::Informational { stream, status });
        }
        let content_length = framing.data_length();
        if end_stream && content_length.is_some_and(|n| n > 0) {
            return reject(self, Rejection::Malformed(Malformed::ContentLength));
        }
        self.record_work();
        if let Some(s) = self.streams.get_mut(&id) {
            s.role.received_final = true;
            s.content_length = content_length;
            if framing == ResponseFraming::Tunnel {
                // Both directions now carry tunnel bytes.
                s.send_length = None;
            }
            s.peer_ended = end_stream;
        }
        self.close_if_done(stream);
        Ok(Step::Response {
            stream,
            status,
            end_stream,
        })
    }

    /// A connection that has just connected (after TLS and ALPN `h2`). The
    /// client preface and its `SETTINGS` (server push refused) are already
    /// in [`output`](Self::output): requests can follow at once.
    #[must_use]
    pub fn new(config: Config) -> Self {
        Self::with_config(config)
    }

    /// Queue one probe, unless one is outstanding or the connection is over.
    /// A matching ACK discharges this probe exactly once.
    pub fn ping(&mut self) -> Probe {
        if self.is_done() {
            return Probe::Finished;
        }
        if self.probe.is_some() {
            return Probe::Outstanding;
        }
        // The top byte stays zero, which none of this connection's other
        // pings has: an ACK always finds the ping it answers.
        self.probes = (self.probes + 1) & (u64::MAX >> 8);
        let payload = self.probes.to_be_bytes();
        self.probe = Some(payload);
        self.write_frame(&Frame::Ping {
            ack: false,
            payload,
        });
        Probe::Queued
    }

    /// Whether the outstanding probe still needs its matching ACK.
    pub fn awaiting_ping(&self) -> bool {
        self.probe.is_some()
    }

    /// Current peer limit, also used for pool admission.
    pub fn stream_limit(&self) -> u32 {
        self.peer.max_concurrent_streams.unwrap_or(u32::MAX)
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
    /// A successful CONNECT opens the stream for tunnel data. For TRACE
    /// omit sensitive fields. Authorization, Proxy-Authorization and Cookie
    /// are refused. A 100-continue expectation requires a body.
    ///
    /// # Errors
    ///
    /// A [`SendError`]; nothing is written. [`SendError::Busy`] at the
    /// peer's stream limit, [`SendError::GoingAway`] after a `GOAWAY` or once
    /// every stream identifier has been used.
    pub fn send_request(
        &mut self,
        request: &RequestParts<'_>,
        end_stream: bool,
    ) -> Result<StreamId, SendError> {
        let stream = self.next_open()?;
        let limit = self
            .peer
            .max_concurrent_streams
            .map_or(usize::MAX, |n| n as usize);
        if self.streams.len() >= limit {
            return Err(SendError::Busy);
        }
        let (section, send_length) = Section::request(request, end_stream)?;
        let end_stream = self.write_section(stream, section);
        self.next_stream = self.next_stream.saturating_add(2);
        let s = Stream {
            peer_ended: false,
            local_ended: end_stream,
            role: ClientStream::default(),
            method: Kind::from(&request.method),
            content_length: None,
            received: 0,
            send_length,
            sent: 0,
            recv_window: i64::from(self.config.stream_window),
            held: 0,
            unreleased: 0,
            send_window: i64::from(self.peer.initial_window_size),
            wants_write: false,
        };
        let _ = self.streams.insert(stream.value(), s);
        Ok(stream)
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
///     scheme: Scheme::Https,
///     authority: straumr_http_core::Authority::parse("example.com").unwrap(),
///     path: straumr_http_core::OriginForm::parse("/index.html"),
///     fields: &[HeaderField::new(b"accept", b"text/html")],
///     marks: RequestMarks::default(),
/// };
/// assert_eq!(head.path.unwrap().as_str(), "/index.html");
/// ```
#[derive(Clone)]
pub struct RequestParts<'a> {
    /// The method (`CONNECT` sends no `:scheme` or `:path`).
    pub method: crate::Method,
    /// The scheme.
    pub scheme: Scheme,
    /// The authority (`host[:port]`, no userinfo).
    pub authority: crate::Authority<'a>,
    /// The path and query, starting with `/` (`*` for `OPTIONS`).
    pub path: Option<crate::OriginForm<'a>>,
    /// Regular fields. [`HeaderField::sensitive`] forces never-indexed HPACK encoding.
    pub fields: &'a [HeaderField<'a>],
    /// Which of the pseudo-fields to send never-indexed.
    pub marks: RequestMarks,
}

/// Shows the method, the scheme, the names of the fields and the marks. The
/// authority and the path are the target, of which only the lengths are shown.
impl core::fmt::Debug for RequestParts<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Self {
            method,
            scheme,
            authority,
            path,
            fields,
            marks,
        } = self;
        f.debug_struct("RequestParts")
            .field("method", method)
            .field("scheme", scheme)
            .field("authority", &Hidden(authority.as_str().as_bytes()))
            .field("path", path)
            .field("fields", fields)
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
    /// is the section [`Event::Request`] lends. A mark on `host` counts for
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
