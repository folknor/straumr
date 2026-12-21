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
    fn peer_reset(state: &ClientStream, code: ErrorCode) -> ResetOrigin {
        if code == ErrorCode::REFUSED_STREAM && !state.received_final && state.interim == 0 {
            ResetOrigin::Refused
        } else {
            ResetOrigin::Remote
        }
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
        if status.is_informational() {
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

    /// Opens a stream with a request head; returns its identifier. Names
    /// are lowercased. Host and connection-specific fields are rejected.
    /// `end_stream` means
    /// no body follows; otherwise send it with
    /// [`send_data`](Connection::send_data), whose total must match a
    /// `content-length` given here.
    ///
    /// # Errors
    ///
    /// A [`SendError`]; nothing is written. [`SendError::Busy`] at the
    /// peer's stream limit, [`SendError::GoingAway`] after a `GOAWAY`.
    pub fn send_request(
        &mut self,
        request: &RequestParts<'_>,
        end_stream: bool,
    ) -> Result<StreamId, SendError> {
        match self.state {
            State::Closed => return Err(SendError::Closed),
            State::Draining { .. } => return Err(SendError::GoingAway),
            _ if self.peer_goaway => return Err(SendError::GoingAway),
            _ => {}
        }
        let Some(stream) = StreamId::new(self.next_stream) else {
            return Err(SendError::GoingAway);
        };
        let limit = self
            .peer
            .max_concurrent_streams
            .map_or(usize::MAX, |n| n as usize);
        if self.streams.len() >= limit {
            return Err(SendError::Busy);
        }
        let method = request.method.as_str().as_bytes();
        let request_method = Kind::from(&request.method);
        let connect = request_method == Kind::Connect;
        let authority = request.authority.as_str().as_bytes();
        if connect && request.authority.endpoint().port.is_none() {
            return Err(SendError::Field(Malformed::Authority));
        }
        let path = match (request_method, request.path) {
            (Kind::Connect, None) => b"".as_slice(),
            (Kind::Connect, Some(_)) | (_, None) => return Err(SendError::Field(Malformed::Path)),
            (kind, Some(path)) if path.as_str() == "*" && kind != Kind::Options => {
                return Err(SendError::Field(Malformed::Path));
            }
            (_, Some(path)) => path.as_str().as_bytes(),
        };

        let mut names = core::mem::take(&mut self.scratch_fields);
        names.clear();
        let mut spans = core::mem::take(&mut self.scratch_spans);
        spans.clear();
        let mut send_length = None;
        for (i, field) in request.fields.iter().enumerate() {
            let HeaderField { name, value, .. } = *field;
            let start = names.len();
            names.extend(name.iter().map(u8::to_ascii_lowercase));
            let lower = names.get(start..).unwrap_or_default();
            if let Err(e) = fields::check_regular(&HeaderField::new(lower, value)) {
                self.scratch_fields = names;
                self.scratch_spans = spans;
                return Err(SendError::Field(e));
            }
            if lower == b"host" {
                self.scratch_fields = names;
                self.scratch_spans = spans;
                return Err(SendError::Field(Malformed::Authority));
            }
            if lower == b"content-length" {
                let length = crate::grammar::parse_decimal(value);
                if send_length.is_some() || length.is_none() {
                    self.scratch_fields = names;
                    self.scratch_spans = spans;
                    return Err(SendError::Field(Malformed::ContentLength));
                }
                send_length = length;
            }
            spans.push((start, names.len(), i));
        }
        if end_stream && send_length.is_some_and(|n| n > 0) {
            self.scratch_fields = names;
            self.scratch_spans = spans;
            return Err(SendError::Body);
        }
        let scheme = request.scheme.as_str().as_bytes();
        let mut pseudo: Vec<HeaderField<'_>> = Vec::with_capacity(4);
        pseudo.push(HeaderField::new(b":method", method));
        if !connect {
            pseudo.push(HeaderField::new(b":scheme", scheme));
        }
        pseudo.push(HeaderField::new(b":authority", authority));
        if !connect {
            pseudo.push(HeaderField::new(b":path", path));
        }
        let mut block = core::mem::take(&mut self.outbound);
        block.clear();
        self.encoder.encode(
            pseudo.into_iter().chain(spans.iter().map(|&(a, b, i)| {
                let name = names.get(a..b).unwrap_or_default();
                HeaderField {
                    name,
                    ..request.fields[i]
                }
            })),
            &mut block,
        );
        self.write_block(stream, &block, end_stream);
        self.outbound = block;
        self.scratch_fields = names;
        self.scratch_spans = spans;
        self.next_stream = self.next_stream.saturating_add(2);
        let s = Stream {
            peer_ended: false,
            local_ended: end_stream,
            role: ClientStream::default(),
            method: request_method,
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
/// use straumr_http_core::h2::{conn::{RequestParts, Scheme}, hpack::HeaderField};
///
/// let head = RequestParts {
///     method: straumr_http_core::Method::GET,
///     scheme: Scheme::Https,
///     authority: straumr_http_core::Authority::parse("example.com").unwrap(),
///     path: straumr_http_core::OriginForm::parse("/index.html"),
///     fields: &[HeaderField::new(b"accept", b"text/html")],
/// };
/// assert_eq!(head.path.unwrap().as_str(), "/index.html");
/// ```
#[derive(Clone, Debug)]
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
}

#[cfg(test)]
mod tests;
