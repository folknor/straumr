//! Multiplexed HTTP/2 adapter. The connection owns framing and flow control.
use super::*;
use straumr_base::time::Reading;
use straumr_http_core::HeaderField;
use straumr_http_core::h2::{
    ErrorCode,
    conn::{self, Event, Receiving, ResetCause},
};

pub(super) struct H2Engine {
    conn: conn::ClientConn,
    quiet: Reading,
    ping_timeout: straumr_base::time::Timeout<NonZeroDuration>,
    ping_interval: straumr_base::time::Timeout<NonZeroDuration>,
    /// Of the last probe. It means nothing once that is answered, which the core
    /// alone knows: ask [`probe_end`](Self::probe_end). It is here because the core
    /// keeps no timeouts, which would need the time with every call.
    ping_end: Deadline,
    /// The peer raised the last stream ID. The core keeps the last valid
    /// `GOAWAY`. Stop forwarding it after the protocol error so it cannot
    /// appear as a fresh observation. The pipe keeps any it already saw.
    raised: bool,
    /// For the diagnostics.
    connection: ClientConnection,
}

impl H2Engine {
    pub(super) fn new(cfg: &SessionConfig, connection: ClientConnection, now: Reading) -> Self {
        Self {
            conn: conn::ClientConn::new(cfg.h2),
            quiet: now,
            ping_timeout: cfg.ping_timeout,
            ping_interval: cfg.ping_interval,
            ping_end: Deadline::Never,
            raised: false,
            connection,
        }
    }

    /// Until when the peer has time to answer the probe there is, if there is one.
    /// It can have forever.
    fn probe_end(&self) -> Option<Deadline> {
        self.conn.pending_ping().map(|_| self.ping_end)
    }
}

#[cfg(test)]
impl H2Engine {
    /// No request can be opened from here on, and no event says so.
    pub(super) fn use_up(&mut self) {
        self.conn.shutdown();
    }
    pub(super) fn goaway_connection(&self) -> ClientConnection {
        self.connection
    }
    fn tick_at(&mut self, now: Reading) -> Result<Deadline> {
        self.tick(now, now)
    }
}

impl Engine for H2Engine {
    type Key = StreamId;
    type Upload = StreamId;
    const PROTOCOL: HttpProtocol = HttpProtocol::Http2;
    const RESET: Option<Retirement> = None;

    fn limit(&self) -> usize {
        self.conn.stream_limit() as usize
    }
    fn feed(&mut self, bytes: &[u8], _: bool, now: Reading) -> Result<usize> {
        self.quiet = now;
        Ok(self.conn.feed(bytes))
    }

    fn goaway(&self) -> Option<PeerGoAway> {
        self.conn.peer_goaway().filter(|_| !self.raised)
    }

    fn receiving(&self) -> Option<StreamId> {
        match self.conn.receiving()? {
            Receiving::Fields { stream, .. } => stream,
            Receiving::Data { stream } => Some(stream),
        }
    }

    fn transmission(&self, key: StreamId, _: bool) -> Transmission {
        Transmission::Multiplexed(self.conn.request_output(key).expect("just opened"))
    }
    fn output_full(&self) -> bool {
        self.conn.output_full()
    }
    fn feed_eof(&mut self) -> Result<()> {
        Err(Error::new(crate::Reason::Truncated))
    }
    fn output(&self) -> &[u8] {
        self.conn.output()
    }
    fn consume(&mut self, n: usize, now: Reading) {
        // A partial write toward a queued probe is still progress.
        let toward_probe = self.conn.ping_waits_for_write();
        self.conn
            .consume_output(n)
            .expect("the count of the transport was checked");
        if toward_probe {
            self.ping_end = Deadline::after(now, self.ping_timeout.get());
        }
    }
    fn reset(&mut self, key: StreamId) {
        self.conn.reset(key, ErrorCode::CANCEL);
    }
    fn can_begin(&self) -> bool {
        self.conn.can_open()
    }
    fn release(&mut self, key: StreamId, n: usize) {
        self.conn.release(key, n);
    }

    fn stream(key: StreamId) -> Option<StreamId> {
        Some(key)
    }

    fn begin_prepared(&mut self, _: JobId, r: &Prepared) -> Result<(StreamId, Option<StreamId>)> {
        let host = &r.host;
        let empty = r.upload.is_none();
        let length = r.upload.and_then(|plan| plan.length);

        // The core reads the fields twice, to check them all before the HPACK
        // table changes and then to encode them, so it takes a slice. The Vec
        // borrows from this request and cannot be kept for the next one. It
        // is cheap: repeated in place on an x86-64 desktop, building it took
        // about 40 ns with 8 fields and 150 ns with 32, in loopback requests
        // of 14 and 20 us.
        let mut fields = Vec::with_capacity(r.headers.len() + 2);
        let len;
        if let Some(n) = length {
            len = n.to_string();
            fields.push(HeaderField::new(b"content-length", len.as_bytes()));
        }
        if r.upload
            .is_some_and(|plan| plan.expect == ContinueState::Waiting)
        {
            fields.push(HeaderField::new(
                b"expect",
                straumr_http_core::fields::CONTINUE_EXPECTATION,
            ));
        }
        fields.extend(r.headers.iter().map(HeaderField::from));
        let key = self
            .conn
            .send_request(
                &conn::RequestParts {
                    target: straumr_http_core::h2::conn::RequestTarget::origin(
                        r.method.clone(),
                        host.scheme(),
                        host.authority().into(),
                        host.target(),
                    )
                    .map_err(Error::invariant_from)?,
                    fields: &fields,
                    marks: conn::RequestMarks {
                        authority: r.never_index_target,
                        path: r.never_index_target,
                        ..conn::RequestMarks::default()
                    },
                },
                if empty {
                    conn::AfterHeaders::End
                } else {
                    conn::AfterHeaders::More
                },
            )
            .map_err(|e| {
                match e {
                    conn::SendError::Busy
                    | conn::SendError::GoingAway
                    | conn::SendError::Closed
                    | conn::SendError::Field(..)
                    | conn::SendError::Control(_)
                    | conn::SendError::SectionTooLarge { .. } => {}
                    conn::SendError::OutputFull
                    | conn::SendError::UnknownStream
                    | conn::SendError::ResponseDue
                    | conn::SendError::AlreadyAnswered
                    | conn::SendError::TunnelTrailers
                    | conn::SendError::Ended
                    | conn::SendError::Upgrade
                    | conn::SendError::InterimEnd
                    | conn::SendError::WrongRequest
                    | conn::SendError::RefusalRequired
                    | conn::SendError::BodyForbidden
                    | conn::SendError::UnknownMethodBody
                    | conn::SendError::ContinueNeedsBody
                    | conn::SendError::LengthExceeded
                    | conn::SendError::PrematureEnd
                    | conn::SendError::Unfinished => return Error::invariant_from(e),
                };
                Error::wire(WireFailure::Request2(e))
            })?;

        Ok((key, (!empty).then_some(key)))
    }

    fn send(&mut self, stream: StreamId, bytes: &[u8], last: bool) -> Result<usize> {
        self.conn
            .send_data(
                stream,
                if last {
                    straumr_http_core::h2::conn::DataOffer::End(bytes)
                } else {
                    straumr_http_core::h2::conn::DataOffer::More(bytes)
                },
            )
            .map(conn::SendProgress::accepted)
            .map_err(|e| {
                match e {
                    conn::SendError::Closed | conn::SendError::UnknownStream => {}
                    // The reader is held to the length.
                    conn::SendError::OutputFull
                    | conn::SendError::GoingAway
                    | conn::SendError::Busy
                    | conn::SendError::SectionTooLarge { .. }
                    | conn::SendError::Field(..)
                    | conn::SendError::Control(_)
                    | conn::SendError::ResponseDue
                    | conn::SendError::AlreadyAnswered
                    | conn::SendError::TunnelTrailers
                    | conn::SendError::Ended
                    | conn::SendError::Upgrade
                    | conn::SendError::InterimEnd
                    | conn::SendError::WrongRequest
                    | conn::SendError::RefusalRequired
                    | conn::SendError::BodyForbidden
                    | conn::SendError::UnknownMethodBody
                    | conn::SendError::ContinueNeedsBody
                    | conn::SendError::LengthExceeded
                    | conn::SendError::PrematureEnd
                    | conn::SendError::Unfinished => return Error::invariant_from(e),
                };
                Error::wire(WireFailure::Upload2(e))
            })
    }

    fn farewell(&mut self, error: &Error) -> bool {
        // If the core has found the error itself, its GOAWAY is there already.
        match error.kind() {
            ErrorKind::PingTimeout => self.conn.close_with(ErrorCode::NO_ERROR, "ping timeout"),
            _ => self.conn.close(ErrorCode::INTERNAL_ERROR),
        }
        true
    }

    fn poll<'a>(
        &'a mut self,
        _: bool,
        now: Reading,
        seen: &mut dyn FnMut(StreamId),
    ) -> Result<Step<'a, StreamId>> {
        let Some(event) = self.conn.poll_at(now).map_err(|e| {
            if matches!(
                e.kind(),
                conn::ConnErrorKind::Protocol(conn::Violation::GoAwayRaised)
            ) {
                self.raised = true;
            }
            Error::wire(WireFailure::Connection2(e))
        })?
        else {
            return Ok(Step::NeedInput);
        };
        Ok(match event {
            Event::Response {
                stream,
                head,
                fields,
                end_stream,
                ..
            } => {
                seen(stream);
                Step::Exchange(
                    stream,
                    match HeaderMap::try_from(fields) {
                        Ok(headers) => ExchangeEvent::Head {
                            status: head.status(),
                            headers,
                            drain: None,
                            end: end_stream,
                        },
                        // The core took it, so the connection is in order. A map
                        // has limits of its own, on the length of a name and the
                        // number of them.
                        Err(e) => ExchangeEvent::Rejected(header_error(e)),
                    },
                )
            }
            Event::Informational { stream, status, .. } => {
                seen(stream);
                Step::Exchange(stream, ExchangeEvent::Interim(status.status))
            }
            Event::Data {
                stream,
                data,
                end_stream,
            } => Step::Exchange(
                stream,
                ExchangeEvent::Data {
                    bytes: data,
                    end: end_stream,
                },
            ),
            Event::Trailers { stream, .. } => Step::Exchange(stream, ExchangeEvent::End),
            Event::Reset {
                stream,
                outcome:
                    conn::ResetOutcome::Other(ResetCause::Local(conn::StreamError::Fields(reason))),
            } => {
                // A refused section is a response too.
                seen(stream);
                Step::Exchange(
                    stream,
                    ExchangeEvent::Rejected(Error::wire(WireFailure::Fields2(reason))),
                )
            }
            Event::Reset { stream, outcome } => {
                let cause = outcome.cause();
                let error = Error::wire(WireFailure::Reset2(cause));
                Step::Exchange(
                    stream,
                    match outcome {
                        conn::ResetOutcome::Refused | conn::ResetOutcome::Excluded { .. } => {
                            ExchangeEvent::Unprocessed(error)
                        }
                        conn::ResetOutcome::Other(_) => ExchangeEvent::Reset(error),
                    },
                )
            }
            Event::GoAway { code } => {
                straumr_diagnostics::report!(crate::telemetry::Event::HttpGoAway {
                    connection: self.connection,
                    code: crate::model::H2ErrorCode(code.value()),
                });
                Step::Retire(Retirement::GoAway)
            }
            // The server has got too many responses wrong. The requests that are
            // open go on. If there are none, the connection closes at once, perhaps
            // before the GOAWAY is out, which says nothing that a server needs.
            Event::ResetsSpent => Step::Retire(Retirement::ResetsSpent),
            Event::Writable { .. } => Step::Control,
            Event::BodyTooLarge { .. }
            | Event::Rejected { .. }
            | Event::Request { .. }
            | Event::Priority { .. } => {
                return Err(Error::invariant());
            }
        })
    }

    fn overdue(&self, now: Reading) -> bool {
        self.probe_end()
            .is_some_and(|end| end.passed(now).expect("one request clock"))
    }

    fn tick(&mut self, asked: Reading, now: Reading) -> Result<Deadline> {
        if let Some(end) = self.probe_end() {
            if end.passed(asked).expect("one request clock") {
                return Err(Error::new(crate::Reason::PingTimeout));
            }
            return Ok(end);
        }
        let due = Deadline::after(self.quiet, self.ping_interval.get());
        if !due.passed(asked).expect("one request clock") {
            return Ok(due);
        }
        // `due` has passed, so no arm may return it: the pump would find its
        // timer ready every time it armed it.
        match self.conn.ping() {
            conn::Probe::Queued => {
                self.ping_end = Deadline::after(now, self.ping_timeout.get());
                Ok(self.ping_end)
            }
            conn::Probe::Finished => Ok(Deadline::Never),
            // A probe is only ever sent above, with its deadline.
            conn::Probe::Outstanding => Err(Error::invariant()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{PING, SETTINGS};
    use super::*;
    use straumr_http_core::h2::{
        frame::{self, DEFAULT_MAX_FRAME_SIZE, Decoded, Frame, INITIAL_HEADER_TABLE_SIZE},
        hpack::{Decoder, Encoder, HeaderList},
    };

    // Room for the decoded request fields, independent of the HPACK dynamic table.
    const REQUEST_LIST_BUDGET: usize = 4096;

    #[test]
    fn client_window_limits_drive_the_initial_frames() {
        let mut cfg = Config::default();
        assert!(
            cfg.limits
                .h2_stream_window(crate::StreamWindow(65_534))
                .is_err()
        );
        cfg.limits
            .h2_stream_window(crate::StreamWindow(123_456))
            .unwrap();
        assert!(
            cfg.limits
                .h2_connection_window(crate::ConnectionWindow(frame::MAX_WINDOW + 1))
                .is_err()
        );
        cfg.limits
            .h2_connection_window(crate::ConnectionWindow(654_321))
            .unwrap();
        let settings = SessionConfig::from(&cfg);
        assert_eq!(
            settings.h2.get_max_output() as usize,
            crate::tuning::session::H2_OUTPUT_HIGH_WATER
        );
        let engine = H2Engine::new(&settings, connection(), Reading::system());
        let output = &engine.output()[straumr_http_core::H2_PREFACE.len()..];
        let Decoded::Frame {
            frame: Frame::Settings(settings),
            len,
        } = frame::decode(output, DEFAULT_MAX_FRAME_SIZE).unwrap()
        else {
            panic!("missing initial settings")
        };
        assert!(
            settings
                .iter()
                .any(|pair| pair.wire() == (frame::SettingId::INITIAL_WINDOW_SIZE, 123_456))
        );
        assert!(
            matches!(frame::decode(&output[len..], DEFAULT_MAX_FRAME_SIZE).unwrap(),
            Decoded::Frame {frame: Frame::WindowUpdate { stream: frame::FlowTarget::Connection, increment }, ..}
                if increment.value() == 654_321 - frame::INITIAL_WINDOW_SIZE)
        );
    }

    /// A deadline already past would make the pump spin on a ready timer.
    #[test]
    fn a_ping_deadline_is_never_in_the_past() {
        let cfg = SessionConfig::from(&Config::default());
        let interval = cfg.ping_interval.get().expect("finite test budget");
        let start = Reading::system();
        let mut engine = H2Engine::new(&cfg, connection(), start);
        let due = start + interval;
        assert_eq!(engine.tick_at(start).unwrap(), due.into());
        let end = due + cfg.ping_timeout.get().expect("finite test budget");
        assert_eq!(engine.tick_at(due).unwrap(), end.into());
        assert_eq!(engine.tick_at(due).unwrap(), end.into());
        assert_eq!(
            engine.tick_at(end).unwrap_err().kind(),
            ErrorKind::PingTimeout
        );

        let mut engine = H2Engine::new(&cfg, connection(), start);
        engine.conn.close(ErrorCode::NO_ERROR);
        assert_eq!(engine.tick_at(due).unwrap(), Deadline::Never);

        // With forever to answer in, one probe is sent and none after it.
        let patient = Config {
            ping_timeout: straumr_base::time::Timeout::Off,
            ..Config::default()
        };
        let patient = SessionConfig::from(&patient);
        let mut engine = H2Engine::new(&patient, connection(), start);
        let quiet = engine.output().len();
        assert_eq!(engine.tick_at(due).unwrap(), Deadline::Never);
        let probe = engine.output()[quiet..].to_vec();
        assert_eq!((probe.len(), probe[3]), (17, 6), "one PING");
        assert_eq!(engine.tick_at(due + interval).unwrap(), Deadline::Never);
        assert_eq!(engine.output().len(), quiet + probe.len());
        // Its answer, after the peer's SETTINGS, lets the next one go.
        engine.consume(quiet + probe.len(), due);
        let mut answer = SETTINGS.to_vec();
        answer.extend_from_slice(&probe);
        answer[SETTINGS.len() + 4] = 1;
        let answered = due + interval;
        assert_eq!(engine.feed(&answer, false, answered).unwrap(), answer.len());
        while !matches!(
            engine.poll(false, answered, &mut |_| {}).unwrap(),
            Step::NeedInput
        ) {}
        let next = answered + interval;
        assert_eq!(engine.tick_at(answered).unwrap(), next.into());
        let quiet = engine.output().len();
        assert_eq!(engine.tick_at(next).unwrap(), Deadline::Never);
        assert_eq!(engine.output()[quiet + 3], 6);

        // An interval that is off sends no probe.
        let off = Config {
            ping_interval: straumr_base::time::Timeout::Off,
            ..Config::default()
        };
        let off = SessionConfig::from(&off);
        let mut engine = H2Engine::new(&off, connection(), start);
        let quiet = engine.output().len();
        assert_eq!(engine.tick_at(end).unwrap(), Deadline::Never);
        assert_eq!(engine.output().len(), quiet);
    }

    /// Each write that brings the probe closer to the peer gives it its whole time
    /// again, the one that completes it included. Nothing behind it does, nor what
    /// the peer sends meanwhile.
    #[test]
    fn only_writes_toward_a_probe_give_it_more_time() {
        let cfg = SessionConfig::from(&Config::default());
        let timeout = cfg.ping_timeout.get().expect("finite test budget");
        let start = Reading::system();
        let mut engine = H2Engine::new(&cfg, connection(), start);
        let mut now = start + cfg.ping_interval.get().expect("finite test budget");
        engine.tick_at(now).unwrap();
        let queued = engine.output().len();
        engine
            .begin(
                &Request::get("https://example.com/").build().unwrap(),
                &OriginHost::from_url("https://example.com/".parse().unwrap()).unwrap(),
            )
            .unwrap();
        let step = timeout / 4;
        for (written, renews) in [(queued - 1, true), (2, true), (1, false)] {
            let before = engine.tick_at(now).unwrap();
            now += step;
            engine.consume(written, now);
            let end = if renews {
                (now + timeout).into()
            } else {
                before
            };
            assert_eq!(engine.tick_at(now).unwrap(), end);
        }
        let end = engine.tick_at(now).unwrap();
        assert_eq!(engine.feed(&SETTINGS, false, now).unwrap(), SETTINGS.len());
        while !matches!(
            engine.poll(false, now, &mut |_| {}).unwrap(),
            Step::NeedInput
        ) {}
        assert_eq!(engine.tick_at(now).unwrap(), end);
        let late = end.expect("finite test budget");
        assert!(!engine.overdue(now) && engine.overdue(late));
    }

    #[test]
    fn sensitivity_follows_each_value_past_generated_fields() {
        let now = Reading::system();
        let mut engine = H2Engine::new(&SessionConfig::from(&Config::default()), connection(), now);
        engine.consume(engine.output().len(), now);
        let mut request = Request::builder(Method::POST, "https://example.com/")
            .body(Body::bytes("abc"))
            .expect_continue()
            .build()
            .unwrap();
        let mut secret = HeaderValue::from_static("private");
        secret.set_sensitive(true);
        request.headers.append("x-custom", secret);
        request
            .headers
            .append("x-custom", HeaderValue::from_static("public"));
        engine
            .begin(
                &request,
                &OriginHost::from_url(request.url.clone()).unwrap(),
            )
            .unwrap();

        let Decoded::Frame {
            frame: Frame::Headers { fragment, .. },
            ..
        } = frame::decode(engine.output(), DEFAULT_MAX_FRAME_SIZE).unwrap()
        else {
            panic!("expected HEADERS");
        };
        let mut list = HeaderList::new(REQUEST_LIST_BUDGET);
        Decoder::new(
            straumr_http_core::h2::hpack::TableSize::new(INITIAL_HEADER_TABLE_SIZE as usize)
                .expect("valid HPACK table size"),
        )
        .decode(fragment, &mut list)
        .unwrap();
        let fields: Vec<_> = list.complete().unwrap().regular().collect();
        assert_eq!(
            fields,
            [
                HeaderField::new(b"content-length", b"3"),
                HeaderField::new(b"expect", b"100-continue"),
                HeaderField::sensitive(b"x-custom", b"private"),
                HeaderField::new(b"x-custom", b"public"),
            ]
        );
    }

    #[test]
    fn a_request_larger_than_the_engine_section_limit_keeps_the_limit_error() {
        let mut cfg = Config::default();
        cfg.limits.request_field_bytes = crate::RequestFieldBytes(1 << 20);
        let mut engine = H2Engine::new(&SessionConfig::from(&cfg), connection(), Reading::system());
        let request = Request::builder(Method::GET, "https://example.com/")
            .header("x", vec![b'a'; 300 * 1024])
            .build()
            .unwrap();
        let host = OriginHost::from_url(request.url.clone()).unwrap();
        let error = engine.begin(&request, &host).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Limit(LimitKind::RequestFieldBytes));
        assert!(matches!(
            std::error::Error::source(&error)
                .unwrap()
                .downcast_ref::<conn::SendError>(),
            Some(conn::SendError::SectionTooLarge { limit: 262_144 })
        ));
        assert_eq!(engine.conn.open_streams(), 0);
    }

    #[test]
    fn what_send_refuses_is_never_the_readers_fault() {
        let engine = || {
            let mut engine = H2Engine::new(
                &SessionConfig::from(&Config::default()),
                connection(),
                Reading::system(),
            );
            let request = Request::builder(Method::POST, "https://example.com/")
                .build()
                .unwrap();
            let request = request
                .into_builder()
                .body(Body::bytes("abc"))
                .build()
                .unwrap();
            let host = OriginHost::from_url(request.url.clone()).unwrap();
            let upload = engine.begin(&request, &host).unwrap().1.unwrap();
            (engine, upload)
        };
        let invariant = ErrorKind::Local(LocalKind::Invariant);
        let (mut long, upload) = engine();
        let error = long.send(upload, b"abcd", true).unwrap_err();
        assert_eq!(error.kind(), invariant);
        assert!(
            std::error::Error::source(&error)
                .unwrap()
                .is::<conn::SendError>()
        );
        long.send(upload, b"abc", true).unwrap();
        assert_eq!(long.send(upload, b"", true).unwrap_err().kind(), invariant);
        let (mut reset, upload) = engine();
        reset.reset(upload);
        let gone = reset.send(upload, b"abc", true).unwrap_err();
        assert_eq!(gone.kind(), ErrorKind::Transport);
        let (mut closed, upload) = engine();
        closed.conn.close(ErrorCode::NO_ERROR);
        let gone = closed.send(upload, b"abc", true).unwrap_err();
        assert_eq!(gone.kind(), ErrorKind::Transport);
    }

    /// A response that cannot be used fails its own stream only, and what its
    /// head put into the compression table is there for the next one.
    #[test]
    fn an_unusable_head_fails_one_stream() {
        // Longer than a name can be in `HeaderMap`. With Huffman coding, in
        // which an `a` takes five bits, it is smaller on the wire.
        let long = vec![b'a'; 1 << 16];
        let limit = ErrorKind::Limit(LimitKind::HeaderMap);
        for (name, value, kind, bytes) in [
            (&b"b"[..], &b"x\x01y"[..], ErrorKind::Protocol, 1 << 20),
            (&b"b"[..], b"\x7f", ErrorKind::Protocol, 1 << 20),
            (&long, b"", limit, 1 << 20),
            (
                &long,
                b"",
                ErrorKind::Limit(LimitKind::ResponseHeadBytes),
                1 << 16,
            ),
        ] {
            let now = Reading::system();
            let mut cfg = Config::default();
            cfg.limits
                .response_head_bytes(crate::ResponseHeadBytes(bytes))
                .unwrap();
            cfg.limits
                .h2_response_header_list_size(crate::H2ResponseHeaderListSize(1 << 20))
                .unwrap();
            let mut engine = H2Engine::new(&SessionConfig::from(&cfg), connection(), now);
            for _ in 0..2 {
                let request = Request::get("https://example.com/").build().unwrap();
                let host = OriginHost::from_url(request.url.clone()).unwrap();
                engine.begin(&request, &host).unwrap();
            }
            let mut wire = Vec::new();
            frame::settings_frame(&[], DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
            let mut encoder = Encoder::new(
                straumr_http_core::h2::hpack::TableSize::new(INITIAL_HEADER_TABLE_SIZE as usize)
                    .expect("valid HPACK table size"),
            );
            let kept = HeaderField::new(b"a", b"kept");
            let status = HeaderField::new(b":status", b"200");
            let mut sizes = Vec::new();
            for (stream, last) in [(1, Some(HeaderField::sensitive(name, value))), (3, None)] {
                let mut block = Vec::new();
                encoder
                    .encode(
                        &[status, kept].into_iter().chain(last).collect::<Vec<_>>(),
                        &mut block,
                    )
                    .unwrap();
                sizes.push(block.len());
                let parts: Vec<_> = block.chunks(DEFAULT_MAX_FRAME_SIZE as usize).collect();
                for (at, fragment) in parts.iter().enumerate() {
                    let end_headers = at + 1 == parts.len();
                    let stream = StreamId::new(stream).unwrap();
                    let frame = if at == 0 {
                        Frame::Headers {
                            stream,
                            end_stream: true,
                            end_headers,
                            priority: None,
                            fragment,
                            padding: None,
                        }
                    } else {
                        Frame::Continuation {
                            stream,
                            end_headers,
                            fragment,
                        }
                    };
                    frame::encode(&frame, DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
                }
            }
            assert_eq!(sizes[1], 2, "an index for each field");
            let mut seen = Vec::new();
            let mut rest = &wire[..];
            while !rest.is_empty() {
                let n = engine.feed(rest, false, now).unwrap();
                rest = &rest[n..];
                loop {
                    match engine.poll(false, now, &mut |_| {}).unwrap() {
                        Step::NeedInput => break,
                        // The core's own reset, of an exchange that is over.
                        Step::Exchange(key, _) if seen.iter().any(|(k, _)| *k == key.value()) => {}
                        Step::Exchange(
                            key,
                            ExchangeEvent::Rejected(error)
                            | ExchangeEvent::Reset(error)
                            | ExchangeEvent::Unprocessed(error),
                        ) => {
                            assert_eq!(error.kind(), kind, "{error:?}");
                            seen.push((key.value(), None));
                        }
                        Step::Exchange(key, ExchangeEvent::Head { headers, .. }) => {
                            seen.push((key.value(), Some(headers["a"].clone())));
                        }
                        _ => {}
                    }
                }
            }
            let kept = HeaderValue::from_static("kept");
            assert_eq!(seen, [(1, None), (3, Some(kept))]);
        }
    }

    /// The word of it comes before that of the response that was one too many. The
    /// other request goes on.
    #[test]
    fn too_many_bad_responses_retire_the_connection() {
        let now = Reading::system();
        let cfg = SessionConfig::from(&Config::default());
        let burst = cfg.h2.get_reset_budget().burst;
        let mut engine = H2Engine::new(&cfg, connection(), now);
        let mut wire = Vec::new();
        frame::settings_frame(&[], DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
        let mut encoder = Encoder::new(
            straumr_http_core::h2::hpack::TableSize::new(INITIAL_HEADER_TABLE_SIZE as usize)
                .expect("valid HPACK table size"),
        );
        let mut respond = |stream: StreamId, status: &[u8], wire: &mut Vec<u8>| {
            let mut fragment = Vec::new();
            encoder
                .encode(&[HeaderField::new(b":status", status)], &mut fragment)
                .unwrap();
            let frame = Frame::Headers {
                stream,
                end_stream: true,
                end_headers: true,
                priority: None,
                fragment: &fragment,
                padding: None,
            };
            frame::encode(&frame, DEFAULT_MAX_FRAME_SIZE, wire).unwrap();
        };
        let begin = |engine: &mut H2Engine| {
            let request = Request::get("https://example.com/").build().unwrap();
            let host = OriginHost::from_url(request.url.clone()).unwrap();
            engine.begin(&request, &host).unwrap().0
        };
        let other = begin(&mut engine);
        for prior in 0..=burst {
            let mut retired = false;
            let key = begin(&mut engine);
            respond(key, b"20", &mut wire);
            assert_eq!(engine.feed(&wire, false, now).unwrap(), wire.len());
            wire.clear();
            let mut failed = false;
            loop {
                match engine.poll(false, now, &mut |_| {}).unwrap() {
                    Step::NeedInput => break,
                    Step::Retire(reason) => {
                        assert_eq!(reason, Retirement::ResetsSpent);
                        assert!(!failed && !engine.can_begin());
                        retired = true;
                    }
                    Step::Exchange(
                        of,
                        ExchangeEvent::Rejected(_)
                        | ExchangeEvent::Reset(_)
                        | ExchangeEvent::Unprocessed(_),
                    ) => {
                        assert_eq!(of, key);
                        failed = true;
                    }
                    _ => {}
                }
            }
            assert!(failed);
            assert_eq!(retired, prior == burst, "after {prior} earlier resets");
        }
        respond(other, b"204", &mut wire);
        assert_eq!(engine.feed(&wire, false, now).unwrap(), wire.len());
        let step = engine.poll(false, now, &mut |_| {}).unwrap();
        assert!(matches!(
            step,
            Step::Exchange(of, ExchangeEvent::Head { end: true, .. }) if of == other
        ));
    }

    /// The server asks for answers and takes none.
    #[test]
    fn answers_that_nobody_takes_are_over_a_limit() {
        let now = Reading::system();
        let cfg = SessionConfig::from(&Config::default());
        let limit = cfg.h2.get_max_unread_answers();
        let mut engine = H2Engine::new(&cfg, connection(), now);
        let mut answer = |frame: &[u8]| -> Result<()> {
            assert_eq!(engine.feed(frame, false, now)?, frame.len());
            while !matches!(engine.poll(false, now, &mut |_| {})?, Step::NeedInput) {}
            Ok(())
        };
        // The SETTINGS acknowledgement occupies the first place.
        answer(&SETTINGS).unwrap();
        for _ in 1..limit {
            answer(&PING).unwrap();
        }
        let error = answer(&PING).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Limit(LimitKind::H2UnreadAnswers));
    }

    /// Larger section and list budgets allow a long block split at the default frame size.
    #[test]
    fn a_long_head_within_its_limit_is_taken() {
        let now = Reading::system();
        let mut cfg = Config::default();
        cfg.limits
            .response_head_bytes(crate::ResponseHeadBytes(1 << 20))
            .unwrap();
        cfg.limits
            .h2_response_header_list_size(crate::H2ResponseHeaderListSize(1 << 20))
            .unwrap();
        let mut engine = H2Engine::new(&SessionConfig::from(&cfg), connection(), now);
        let request = Request::get("https://example.com/").build().unwrap();
        let host = OriginHost::from_url(request.url.clone()).unwrap();
        engine.begin(&request, &host).unwrap();

        // Huffman coding would make this longer, so it goes out as it is.
        let value = vec![b'~'; 900_000];
        let mut block = Vec::new();
        Encoder::new(
            straumr_http_core::h2::hpack::TableSize::new(INITIAL_HEADER_TABLE_SIZE as usize)
                .expect("valid HPACK table size"),
        )
        .encode(
            &[
                HeaderField::new(b":status", b"200"),
                HeaderField::new(b"a", &value),
            ],
            &mut block,
        )
        .unwrap();
        let mut wire = Vec::new();
        frame::settings_frame(&[], DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
        let stream = StreamId::new(1).unwrap();
        let parts: Vec<_> = block.chunks(DEFAULT_MAX_FRAME_SIZE as usize).collect();
        assert!(parts.len() > 50);
        for (at, fragment) in parts.iter().enumerate() {
            let end_headers = at + 1 == parts.len();
            let frame = if at == 0 {
                Frame::Headers {
                    stream,
                    end_stream: true,
                    end_headers,
                    priority: None,
                    fragment,
                    padding: None,
                }
            } else {
                Frame::Continuation {
                    stream,
                    end_headers,
                    fragment,
                }
            };
            frame::encode(&frame, DEFAULT_MAX_FRAME_SIZE, &mut wire).unwrap();
        }
        let mut length = None;
        let mut rest = &wire[..];
        while !rest.is_empty() {
            let n = engine.feed(rest, false, now).unwrap();
            rest = &rest[n..];
            loop {
                match engine.poll(false, now, &mut |_| {}).unwrap() {
                    Step::NeedInput => break,
                    Step::Exchange(_, ExchangeEvent::Head { headers, .. }) => {
                        length = Some(headers["a"].len());
                    }
                    Step::Exchange(
                        _,
                        ExchangeEvent::Rejected(error)
                        | ExchangeEvent::Reset(error)
                        | ExchangeEvent::Unprocessed(error),
                    ) => panic!("{error:?}"),
                    _ => {}
                }
            }
        }
        assert_eq!(length, Some(value.len()));
    }

    #[test]
    fn a_url_is_sent_never_indexed_when_asked() {
        let now = Reading::system();
        for never in [false, true] {
            let mut engine =
                H2Engine::new(&SessionConfig::from(&Config::default()), connection(), now);
            engine.consume(engine.output().len(), now);
            let mut request = Request::get("https://example.com/a?signature=b")
                .build()
                .unwrap();
            request.never_index_target = never;
            let host = OriginHost::from_url(request.url.clone()).unwrap();
            engine.begin(&request, &host).unwrap();
            let Decoded::Frame {
                frame: Frame::Headers { fragment, .. },
                ..
            } = frame::decode(engine.output(), DEFAULT_MAX_FRAME_SIZE).unwrap()
            else {
                panic!("expected HEADERS");
            };
            let mut list = HeaderList::new(REQUEST_LIST_BUDGET);
            Decoder::new(
                straumr_http_core::h2::hpack::TableSize::new(INITIAL_HEADER_TABLE_SIZE as usize)
                    .expect("valid HPACK table size"),
            )
            .decode(fragment, &mut list)
            .unwrap();
            let target = |name, value| HeaderField {
                name,
                value,
                sensitive: never,
            };
            assert_eq!(
                list.complete().unwrap().iter().collect::<Vec<_>>(),
                [
                    HeaderField::new(b":method", b"GET"),
                    HeaderField::new(b":scheme", b"https"),
                    target(b":authority", b"example.com"),
                    target(b":path", b"/a?signature=b"),
                ]
            );
        }
    }
}
