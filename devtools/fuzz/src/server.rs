//! A whole connection of straumr-server, HTTP/1.1 and HTTP/2, over a scripted [`Wire`]: the
//! driver of Tokio with an application of its own, on this thread, in virtual time.
//!
//! The input is a [`Setup`] and then one of two things.
//!
//! - The bytes of a client, whatever they are. What the application saw and what the server
//!   answered is held to a second reading of the same bytes: that of the reference parser of
//!   straumr-http-core's tests for HTTP/1.1 ([`h1`]), and of an observer of frames that knows
//!   nothing of the server's state for HTTP/2 ([`h2`]).
//! - What a sound client asks for ([`talk`]). It takes part in the connection, and every one of
//!   its requests has an answer that must come.
//!
//! Each input is run three times: whole, cut as the setup says, and cut with an end that it also
//! chooses, where reads, writes and a stop fail together or apart. The connection is only
//! polled when it was woken, so a lost wake is a hang, and a hang is found at once.
//!
//! Three things are out of reach here, whatever the input, and are for the tests of the crate:
//!
//! - A connection that loses its place to another peer, and the tasks that a listener gives the
//!   requests of HTTP/2. A connection that somebody drives by itself has a place that nobody waits
//!   for, and no such tasks. Behind a listener they depend on real sockets and on the scheduler, so
//!   that an input would not decide what happens.
//! - What the connection of HTTP/2 makes of an operation that was interrupted. The wire interrupts
//!   them, but the driver of Tokio makes such a call again by itself and passes none on.

mod h1;
mod h2;
mod talk;

use std::{
    cell::RefCell,
    collections::VecDeque,
    io,
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use futures_lite::{AsyncReadExt as _, Stream};
use straumr_fuzz_engine::{
    Marks, Rng, Seed, Target, edit,
    wire::{Answer, Break, End, Found, Full, Side, Wire},
};
use straumr_http_core::{H2_PREFACE, grammar::is_protocol};
use straumr_server::{
    BodyLimit, Cancelled, EventSink, FailureCause, FinalStatus, HeadErrors, ListenerEvent, Method,
    Response, StopSource,
    web::{
        App, Body, Config, ContextInfo, Http2, OnDisconnect, Reply, Request, Trailers,
        runtime::{Opening, serve_connection},
    },
};
use straumr_test_support::HandClock;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The most of a request body, which the reference parser has as well.
const MAX_BODY: u64 = h1::MAX_BODY as u64;
/// More than the window that a client of HTTP/2 begins with.
const LONG: usize = 70_000;
const SECOND: Duration = Duration::from_secs(1);
/// Every limit of the server is far below this, however many of them follow one another.
const PATIENCE: Duration = Duration::from_secs(48 * 3600);
/// After so many polls the stream does all that it is asked for. A long answer in pieces of one byte is
/// no hang, but takes too long.
const HELD_OFF: usize = 20_000;
/// Neither is one that the server or the application makes itself, or takes for a departure.
const READ_FAILS: io::ErrorKind = io::ErrorKind::HostUnreachable;
const WRITE_FAILS: io::ErrorKind = io::ErrorKind::StorageFull;

const OVER: FailureCause = FailureCause::Cancelled(Cancelled::ConnectionDeadline);

const SETUP: usize = 20;

/// The first bytes of an input: how the server is set, how the bytes are cut, and what goes
/// wrong in the last run.
struct Setup([u8; SETUP]);

impl Setup {
    fn flag(&self, bit: u8) -> bool {
        self.0[0] & (1 << bit) != 0
    }
    /// The input is what a client asks for, and not its bytes.
    fn talks(&self) -> bool {
        self.flag(0)
    }
    fn http2(&self) -> bool {
        self.flag(1)
    }
    /// The client of a conversation ends its side once it has said everything, and not only once
    /// it has its answers.
    fn leaves(&self) -> bool {
        self.flag(4)
    }
    /// Only for bytes: in a conversation every request is to be served.
    fn policy(&self) -> OnDisconnect {
        match self.0[0] >> 6 {
            2 if !self.talks() => OnDisconnect::EndReply,
            3 if !self.talks() => OnDisconnect::EndRequest,
            _ => OnDisconnect::Ignore,
        }
    }
    /// Before which pieces of a body the application has nothing to wait for, by bits that go round.
    /// Not every pattern of the highest three can be had.
    fn ready(&self) -> u8 {
        self.0[1] / 3
    }
    /// How long the connection may go on in the last run.
    fn time(&self) -> straumr_base::time::Timeout {
        match self.0[2] / 8 {
            0 => straumr_base::time::Timeout::Off,
            n @ 1..16 => (Duration::from_millis(125) * u32::from(n)).into(),
            n => (SECOND * 5 * u32::from(n - 15)).into(),
        }
    }
    fn answers(&self) -> &[u8] {
        &self.0[14..]
    }
    fn config(&self, clock: &Arc<HandClock>) -> Config {
        let mut config = Config::default();
        config.transport.clocks.monotonic = Some(clock.handle());
        config.transport.clocks.wall = Arc::<HandClock>::clone(clock);
        let limits = config.exchange.limits;
        config.exchange.limits = limits.with_max_body(BodyLimit(MAX_BODY));
        if self.flag(3) {
            config.exchange.head_errors = HeadErrors::Empty;
        }
        config.exchange.keep_alive = self.talks() || !self.flag(4);
        config.on_disconnect = self.policy();
        let mut http2 = Http2::default()
            .with_prior_knowledge(true)
            .adaptive_window(self.flag(2));
        if self.talks() {
            // An upload of a conversation can fill it.
            http2 = http2.try_stream_window(65_535).expect("the least");
            http2 = http2.try_connection_window(65_535).expect("the least");
        } else if self.flag(5) {
            http2 = http2.try_max_concurrent_streams(2).expect("a few");
            http2 = http2.reset_budget(3, 1).control_budget(8, 2);
        }
        config.http2 = Some(http2);
        config
    }

    /// All of it at once, and then the end.
    fn whole(input: &[u8]) -> Script {
        let mut wire = Wire::new(&[]);
        wire.push(Duration::ZERO, input);
        Script::of(wire)
    }

    /// The input in parts, `gap` apart. Returns when the last one is there.
    fn cut(&self, input: &[u8], gap: Duration) -> (Script, Duration) {
        let mut wire = Wire::new(self.answers());
        let mut cuts: Vec<_> = self.0[9..13]
            .iter()
            .take(usize::from(self.0[8] % 5))
            .map(|&at| input.len() * usize::from(at) / 256)
            .collect();
        cuts.push(input.len());
        cuts.sort_unstable();
        let (mut from, mut at) = (0, Duration::ZERO);
        for cut in cuts {
            wire.push(at, &input[from..cut]);
            at += gap;
            from = cut;
        }
        (Script::of(wire), at)
    }

    /// Cut, and with an end of each direction and a stop that have nothing to do with one
    /// another. They can meet.
    fn rough(&self, input: &[u8]) -> Script {
        let ms = |byte: u8| Duration::from_millis(u64::from(byte) * 4);
        let gap = match self.0[13] % 6 {
            0..=2 => Duration::from_millis(1),
            3 => SECOND * 10,
            4 => SECOND * 30 - Duration::from_millis(1),
            _ => SECOND * 30,
        };
        let (mut script, last) = self.cut(input, gap);
        // From the last part on.
        let end = last - gap + ms(self.0[7]);
        match self.0[1] % 3 {
            0 => script.wire.end(end, End::Eof),
            1 => {
                script
                    .wire
                    .end(end, End::Fails(|| io::Error::from(READ_FAILS)));
            }
            _ => {}
        }
        let scale = if self.0[4] & 1 == 0 { 1 } else { 64 };
        let after = usize::from(self.0[3]) * scale;
        let at = ms(self.0[5]);
        let fails = |after, found| Break {
            after,
            found,
            kind: WRITE_FAILS,
        };
        match self.0[2] % 8 {
            2 => script.wire.breaks = Some(fails(after, Found::Writing)),
            3 => script.wire.breaks = Some(fails(after, Found::Flushing)),
            4 => {
                script.wire.breaks = Some(fails(after, Found::Writing));
                script.zero = true;
            }
            5 => {
                script.wire.full = Some(Full {
                    after,
                    until: at.into(),
                });
            }
            6 => {
                script.wire.full = Some(Full {
                    after,
                    until: straumr_base::time::Timeout::Off,
                });
            }
            7 => {
                // It waits for room, and fails when that would come.
                script.wire.full = Some(Full {
                    after,
                    until: at.into(),
                });
                script.arm = Some((at, fails(0, Found::Writing)));
            }
            _ => {}
        }
        if self.0[6] & 1 == 1 {
            script.stop = Some(ms(self.0[6] - 1));
        }
        script.time = self.time();
        script
    }
}

struct Script {
    wire: Wire,
    /// A write that fails takes nothing instead.
    zero: bool,
    /// What the output fails with from then on.
    arm: Option<(Duration, Break)>,
    stop: Option<Duration>,
    /// All that the connection may take.
    time: straumr_base::time::Timeout,
}
impl Script {
    fn of(wire: Wire) -> Self {
        Self {
            wire,
            zero: false,
            arm: None,
            stop: None,
            time: straumr_base::time::Timeout::Off,
        }
    }
}

/// Whoever is at the other end of the wire, for as long as the connection goes on.
trait Peer {
    /// Called whenever there may be news: with all that the server has flushed, and whether
    /// nothing else happens without this or the time.
    fn look(&mut self, output: &[u8], log: &[Entry], quiet: bool) -> Vec<Act>;
}
enum Act {
    Say(Vec<u8>),
    End,
}
/// Everything it has to say is on the wire already.
struct Mute;
impl Peer for Mute {
    fn look(&mut self, _: &[u8], _: &[Entry], _: bool) -> Vec<Act> {
        Vec::new()
    }
}

type Fields = Vec<(String, Vec<u8>)>;

/// A request as the application saw it, and what it made of it.
#[derive(Clone, Debug, Default)]
struct Entry {
    authority: Option<String>,
    method: String,
    target: String,
    fields: Fields,
    /// How much of the input the server had by then.
    at: usize,
    /// The server had been stopped.
    stopped: bool,
    /// The letter of its path, which says what the handler does.
    letter: u8,
    read: Vec<u8>,
    read_at: usize,
    /// Its body has ended, as the application was told.
    ended: bool,
    failed: bool,
    /// What is to be sent, as intended.
    status: u16,
    body: Vec<u8>,
    trailers: bool,
    /// The source fails before its end.
    fails: bool,
    /// The body is that of the request.
    echo: bool,
    /// The connection is to go on with this.
    protocol: Option<String>,
}
impl Entry {
    /// No content goes with the answer, and its source is never asked.
    fn bare(&self) -> bool {
        self.method == "HEAD" || self.status == 204 || self.status == 101
    }
}

/// An answer as the client reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Got {
    status: u16,
    mark: Option<RequestNumber>,
    body: Vec<u8>,
    /// There is room for trailers behind such a body.
    chunked: bool,
    trailers: Fields,
    complete: bool,
    /// Nothing comes after it on the connection.
    closes: bool,
    /// Only the end of the connection says that it is whole.
    until_close: bool,
    /// The code with which the server has reset the stream.
    reset: Option<u32>,
}
impl Got {
    fn field(&mut self, name: &str, value: &[u8]) {
        if name.eq_ignore_ascii_case("x-n") {
            let text = std::str::from_utf8(value).expect("a mark");
            assert_eq!(
                self.mark
                    .replace(RequestNumber(text.parse().expect("a number"))),
                None
            );
        }
    }

    /// The answer is the one that the application gave to this request, whose body on the wire
    /// was `sent`.
    fn check(&self, entry: &Entry, sent: &[u8]) {
        assert_eq!(self.status, entry.status, "{entry:?}");
        if entry.bare() {
            assert!(self.body.is_empty() && self.trailers.is_empty());
            return;
        }
        let intended = if entry.echo { sent } else { &entry.body };
        assert!(
            intended.starts_with(&self.body),
            "another body than intended for {entry:?}"
        );
        if !self.complete {
            return;
        }
        assert!(!entry.fails, "whole, though its source failed: {entry:?}");
        assert_eq!(self.body.len(), intended.len(), "too short for {entry:?}");
        let expected: Fields = if entry.trailers && self.chunked {
            vec![("x-t".to_owned(), b"1".to_vec())]
        } else {
            Vec::new()
        };
        assert_eq!(self.trailers, expected);
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct RequestNumber(usize);
/// The number of the request that a connection was handed over with, and the bytes behind it.
type Handoff = (RequestNumber, Vec<u8>);

/// What one run came to.
struct Outcome {
    /// What the server has read.
    input: Vec<u8>,
    output: Vec<u8>,
    /// How much of it a flush or a close has passed on.
    flushed: usize,
    /// How much of it was there when the server read the end of the input.
    eof: Option<usize>,
    /// How much had been read when so much was written.
    trace: Vec<(usize, usize)>,
    log: Vec<Entry>,
    /// Whether it was handed over, or what it ended with.
    result: Result<Option<Handoff>, (FailureCause, io::ErrorKind)>,
    /// What was told beside that.
    told: Vec<FailureCause>,
    /// The first failure that a call of the stream gave.
    first: Option<io::ErrorKind>,
    read_failed: bool,
    write_failed: bool,
}
impl Outcome {
    /// How much of the input can have led to the output up to there.
    fn read_by(&self, written: usize) -> usize {
        let after = self.trace.partition_point(|&(to, _)| to < written);
        self.trace[after].1
    }
}

type Log = Arc<Mutex<Vec<Entry>>>;
fn locked(log: &Log) -> MutexGuard<'_, Vec<Entry>> {
    log.lock().expect("nobody panicked")
}

/// Pieces of a body, with a wait before each one and before the end, but for those that are
/// `ready` right behind the one before.
struct Pieces {
    parts: VecDeque<io::Result<Vec<u8>>>,
    ready: u8,
    waited: bool,
}
impl Pieces {
    fn of(parts: impl IntoIterator<Item = io::Result<Vec<u8>>>, ready: u8) -> Self {
        Self {
            parts: parts.into_iter().collect(),
            ready,
            waited: false,
        }
    }
}
impl Stream for Pieces {
    type Item = io::Result<Vec<u8>>;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.ready & 1 == 0 && !self.waited {
            self.waited = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        self.waited = false;
        self.ready = self.ready.rotate_right(1);
        Poll::Ready(self.parts.pop_front())
    }
}

/// The application reads up to `most` bytes.
async fn take(body: &mut Body, most: usize, own: &Own) -> io::Result<()> {
    let mut buf = vec![0; 2048];
    let mut left = most;
    while left > 0 {
        straumr_fuzz_engine::turn();
        let size = left.min(buf.len());
        let read = body.read(&mut buf[..size]).await;
        let at = own.delivered.load(Ordering::Relaxed);
        let mut log = locked(&own.log);
        let entry = &mut log[own.number.0];
        entry.read_at = at;
        match read {
            Ok(0) => {
                entry.ended = true;
                return Ok(());
            }
            Ok(n) => {
                entry.read.extend_from_slice(&buf[..n]);
                left -= n;
            }
            Err(error) => {
                entry.failed = true;
                return Err(error);
            }
        }
    }
    Ok(())
}

/// The place of a request in the log.
struct Own {
    log: Log,
    delivered: Arc<AtomicUsize>,
    number: RequestNumber,
    ready: u8,
}
impl Own {
    fn intend(&self, change: impl FnOnce(&mut Entry)) {
        change(&mut locked(&self.log)[self.number.0]);
    }
}

fn long() -> Vec<u8> {
    (0..LONG)
        .map(|i| u8::try_from(i % 251).expect("a byte"))
        .collect()
}

const UPGRADE: u8 = b'h';

/// What the handler does with a request is in the first letter of its path.
async fn handle(req: Request, own: Own) -> io::Result<Reply> {
    let ok = || Response::new(FinalStatus::OK);
    let letter = locked(&own.log)[own.number.0].letter;
    let clock = Arc::clone(req.info().clocks.clock());
    let protocol = upgrade(&req);
    let mut body = req.body();
    if matches!(letter, b'a' | b'd' | b'e' | b'f' | b'j' | b'l' | b'm') {
        take(&mut body, usize::MAX, &own).await?;
    }
    Ok(match letter {
        b'a' => {
            let read = locked(&own.log)[own.number.0].read.clone();
            ok().body(read).into()
        }
        b'b' => ok().body("early").into(),
        b'c' => {
            take(&mut body, 5, &own).await?;
            drop(body);
            let read = locked(&own.log)[own.number.0].read.clone();
            ok().body(read).into()
        }
        b'd' => {
            own.intend(|entry| {
                entry.body = b"onetwothree".to_vec();
                entry.trailers = true;
            });
            let parts = ["one", "two", "three"].map(|part| Ok(part.as_bytes().to_vec()));
            Reply::chunks(FinalStatus::OK, None, Pieces::of(parts, own.ready))
                .trailers(async { Ok(Trailers::new().field("x-t", "1")) })
        }
        b'e' => {
            let long = long();
            own.intend(|entry| entry.body.clone_from(&long));
            let parts: Vec<_> = long.chunks(9000).map(|part| Ok(part.to_vec())).collect();
            Reply::chunks(
                FinalStatus::OK,
                Some(LONG as u64),
                Pieces::of(parts, own.ready),
            )
        }
        b'f' => {
            let end = clock.now() + SECOND;
            clock.sleep_until(end).await;
            ok().body("slept").into()
        }
        b'g' => ok().body("last").close().into(),
        UPGRADE => {
            // Also where nobody has offered it, which the server has to refuse.
            let head = Response::switching_protocols(protocol.as_deref().unwrap_or("y"));
            own.intend(|entry| entry.protocol = protocol);
            Reply::upgrade(head, own.number)
        }
        b'i' => FinalStatus::NO_CONTENT.into(),
        // In the middle, and where the end should be.
        b'j' | b'l' => {
            own.intend(|entry| {
                entry.body = b"half".to_vec();
                entry.fails = true;
            });
            let parts = [Ok(b"half".to_vec()), Err(io::Error::other("the source"))];
            let length = (letter == b'l').then_some(4);
            Reply::chunks(FinalStatus::OK, length, Pieces::of(parts, own.ready))
        }
        b'k' => {
            own.intend(|entry| entry.echo = true);
            Reply::stream(FinalStatus::OK, None, body)
        }
        _ => ok().body("hello").into(),
    })
}

/// The first protocol that a 101 can name.
fn upgrade(req: &Request) -> Option<String> {
    let head = req.http1()?;
    if !head.is_upgrade() {
        return None;
    }
    let mut offered = head.upgrade_protocols();
    let protocol = offered.find(|name| is_protocol(name))?;
    Some(String::from_utf8(protocol.to_vec()).expect("a token"))
}

fn app(log: &Log, delivered: &Arc<AtomicUsize>, stop: &StopSource, ready: u8) -> App {
    let mut app = App::default();
    let (records, seen, token) = (Arc::clone(log), Arc::clone(delivered), stop.token());
    app.layer(move |mut req: Request, next| {
        let head = req.head();
        let connect = head.method_str() == "CONNECT";
        let entry = Entry {
            authority: head.host().map(str::to_owned),
            method: head.method_str().to_owned(),
            target: head.target().to_owned(),
            fields: head
                .headers()
                .map(|(name, value)| (name.to_owned(), value.to_vec()))
                .collect(),
            at: seen.load(Ordering::Relaxed),
            stopped: token.stopping(),
            letter: if connect {
                UPGRADE
            } else {
                head.path().as_bytes().get(1).copied().unwrap_or(0)
            },
            ..Entry::default()
        };
        let log = Arc::clone(&records);
        let number = {
            let mut log = locked(&log);
            log.push(entry);
            RequestNumber(log.len() - 1)
        };
        let _none = req.values.insert(number);
        async move {
            let reply = if connect {
                drop(req);
                Reply::upgrade(Response::tunnel(), number)
            } else {
                next.run(req).await
            };
            let mut log = locked(&log);
            let entry = &mut log[number.0];
            entry.status = reply.response().status().as_u16();
            if let Some(body) = reply.body_bytes() {
                // Of the handler, or in the place of what it has made.
                entry.body = body.to_vec();
                (entry.trailers, entry.fails, entry.echo) = (false, false, false);
            }
            reply.header("x-n", number.0.to_string())
        }
    });
    for method in [Method::GET, Method::POST] {
        for path in ["/", "/*rest"] {
            let (log, delivered) = (Arc::clone(log), Arc::clone(delivered));
            let _route = app.route(method.clone(), path, BodyLimit(MAX_BODY), move |req| {
                let own = Own {
                    log: Arc::clone(&log),
                    delivered: Arc::clone(&delivered),
                    number: *req.values.get().expect("the layer has numbered it"),
                    ready,
                };
                handle(req, own)
            });
        }
    }
    app
}

/// The scripted wire as the server has it.
struct Line {
    wire: Wire,
    zero: bool,
    clock: Arc<HandClock>,
    start: straumr_base::time::Reading,
    reader: Option<Waker>,
    writer: Option<Waker>,
    flushed: usize,
    eof: Option<usize>,
    /// The input has come to its end, or a read has failed.
    over: bool,
    write_failed: bool,
    read_failed: bool,
    first: Option<io::ErrorKind>,
    input: Vec<u8>,
    delivered: Arc<AtomicUsize>,
    trace: Vec<(usize, usize)>,
}
impl Line {
    fn now(&self) -> Duration {
        (self.clock.time() - self.start).unwrap()
    }
    fn output<T>(
        &mut self,
        cx: &Context<'_>,
        call: impl FnOnce(&mut Wire, Duration) -> Answer<T>,
    ) -> Poll<io::Result<T>> {
        assert!(!self.write_failed, "the output is used after it has failed");
        let now = self.now();
        let answer = call(&mut self.wire, now);
        if matches!(answer, Answer::Nothing) {
            self.writer = Some(cx.waker().clone());
        }
        if let Answer::Failed(error) = &answer {
            self.write_failed = true;
            self.first.get_or_insert(error.kind());
        }
        answer.poll(cx)
    }
    /// For what gives the peer all that was written.
    fn pass_on(
        &mut self,
        cx: &Context<'_>,
        call: impl FnOnce(&mut Wire, Duration) -> Answer<()>,
    ) -> Poll<io::Result<()>> {
        let done = self.output(cx, call);
        if matches!(done, Poll::Ready(Ok(()))) {
            self.flushed = self.wire.output().len();
        }
        done
    }
}
struct Link(Rc<RefCell<Line>>);
impl AsyncRead for Link {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let line = &mut *self.0.borrow_mut();
        assert!(!line.over, "a read behind the end of the input");
        let now = line.now();
        let room = buf.initialize_unfilled();
        assert!(!room.is_empty(), "a read without room");
        let answer = line.wire.read(now, room);
        match &answer {
            Answer::Nothing => line.reader = Some(cx.waker().clone()),
            Answer::Ready(0) => {
                line.over = true;
                line.eof = Some(line.wire.output().len());
            }
            Answer::Ready(n) => {
                line.input.extend_from_slice(&room[..*n]);
                line.delivered.store(line.input.len(), Ordering::Relaxed);
            }
            Answer::Failed(error) => {
                (line.over, line.read_failed) = (true, true);
                line.first.get_or_insert(error.kind());
            }
            _ => {}
        }
        answer.poll(cx).map_ok(|n| buf.advance(n))
    }
}
impl AsyncWrite for Link {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let line = &mut *self.0.borrow_mut();
        let done = line.output(cx, |wire, now| wire.write(now, bytes));
        if line.write_failed && line.zero {
            if line.first == Some(WRITE_FAILS) {
                line.first = Some(io::ErrorKind::WriteZero);
            }
            return Poll::Ready(Ok(0));
        }
        if matches!(done, Poll::Ready(Ok(_))) {
            let at = (line.wire.output().len(), line.input.len());
            line.trace.push(at);
        }
        done
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.borrow_mut().pass_on(cx, Wire::flush)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.borrow_mut().pass_on(cx, Wire::close)
    }
}

#[derive(Default)]
pub struct Woken(pub AtomicBool);
impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Serve one connection to its end.
fn run(setup: &Setup, script: Script, peer: &mut dyn Peer) -> Outcome {
    let Script {
        wire,
        zero,
        mut arm,
        stop: mut stop_at,
        time,
    } = script;
    let clock = HandClock::dated(straumr_base::time::UnixSecond::new(1_800_000_000));
    let mut config = setup.config(&clock);
    config.transport.connection_timeout = time;
    let stop = StopSource::new();
    let delivered = Arc::<AtomicUsize>::default();
    let log = Log::default();
    let app = app(&log, &delivered, &stop, setup.ready());
    let start = clock.time();
    let line = Rc::new(RefCell::new(Line {
        wire,
        zero,
        clock: Arc::clone(&clock),
        start,
        reader: None,
        writer: None,
        flushed: 0,
        eof: None,
        over: false,
        write_failed: false,
        read_failed: false,
        first: None,
        input: Vec::new(),
        delivered,
        trace: Vec::new(),
    }));
    let (tx, events) = mpsc::sync_channel(4 * straumr_test_http1::REFERENCE_BYTES);
    let info = ContextInfo {
        stop: stop.token(),
        ..ContextInfo::default()
    };
    let woken = Arc::new(Woken(AtomicBool::new(true)));
    let waker = Waker::from(Arc::clone(&woken));
    let mut polls = 0;
    let mut heard = 0;
    let served = {
        let stream = Link(Rc::clone(&line));
        let serve = serve_connection(
            Opening::new(config).cleartext(stream),
            &app,
            info,
            EventSink::new(tx).into(),
        );
        let mut serve = pin!(serve);
        loop {
            straumr_fuzz_engine::turn();
            let polled = woken.0.swap(false, Ordering::Relaxed);
            if polled {
                polls += 1;
                if polls == HELD_OFF {
                    for side in [Side::Input, Side::Output] {
                        line.borrow_mut().wire.script(side, []);
                    }
                }
                if let Poll::Ready(done) = serve.as_mut().poll(&mut Context::from_waker(&waker)) {
                    break done;
                }
            }
            let quiet = !woken.0.load(Ordering::Relaxed);
            let mut line = line.borrow_mut();
            let now = line.now();
            let flushed = line.flushed;
            if quiet || flushed > heard {
                heard = flushed;
                let acts = peer.look(&line.wire.output()[..flushed], &locked(&log), quiet);
                let any = !acts.is_empty();
                for act in acts {
                    match act {
                        Act::Say(bytes) => line.wire.push(now, &bytes),
                        Act::End => line.wire.end(now, End::Eof),
                    }
                }
                if any {
                    line.reader.take().into_iter().for_each(Waker::wake);
                    continue;
                }
            }
            if !quiet {
                continue;
            }
            // Nothing happens at this moment any more.
            let scripted = [
                line.wire.next(now),
                arm.map(|(at, _)| at.max(now)),
                stop_at.map(|at| at.max(now)),
            ];
            let sleeps = clock
                .pending()
                .into_iter()
                .map(|end| (end - start).unwrap());
            let sleeps = sleeps.filter(|&at| at > now);
            let next = sleeps.chain(scripted.into_iter().flatten()).min();
            let next = next.unwrap_or_else(|| {
                panic!("nobody wakes the connection any more: {:?}", locked(&log))
            });
            assert!(next < PATIENCE, "it goes on for ever: {:?}", locked(&log));
            // Whatever comes at that time is there before anybody looks. Only the wire wakes
            // whoever waits for the wire, or a wake that is lost elsewhere would not show.
            let mut room = line.wire.full.is_some_and(|full| full.until == next.into());
            if let Some((_, breaks)) = arm.take_if(|(at, _)| *at <= next) {
                line.wire.breaks = Some(breaks);
                room = true;
            }
            let input = line.wire.waiting(next);
            let wakers = [
                line.reader.take_if(|_| input),
                line.writer.take_if(|_| room),
            ];
            drop(line);
            clock.advance(next - now);
            if stop_at.take_if(|at| *at <= next).is_some() {
                stop.stop();
            }
            wakers.into_iter().flatten().for_each(Waker::wake);
        }
    };
    let took = (clock.time() - start).unwrap();
    assert!(
        straumr_base::time::Timeout::After(took) <= time,
        "{took:?} is more than {time:?}"
    );
    if served
        .as_ref()
        .is_err_and(|ended| matches!(ended.cause, OVER))
    {
        assert_eq!(took, time.expect("expired deadline"), "its time was not up");
    }
    let result = match served {
        Ok(None) => Ok(None),
        Ok(Some((up, state))) => {
            let number = state.downcast().expect("the number of the request");
            Ok(Some((*number, up.leftover)))
        }
        Err(ended) => Err((ended.cause, ended.error.kind())),
    };
    let told = events
        .try_iter()
        .filter_map(|event| match event {
            ListenerEvent::Failure { cause, .. } => Some(cause),
            ListenerEvent::Panicked { .. } => panic!("a panic was caught"),
            _ => None,
        })
        .collect();
    let log = std::mem::take(&mut *locked(&log));
    let line = &mut *line.borrow_mut();
    let outcome = Outcome {
        input: std::mem::take(&mut line.input),
        output: line.wire.output().to_vec(),
        flushed: line.flushed,
        eof: line.eof,
        trace: std::mem::take(&mut line.trace),
        log,
        result,
        told,
        first: line.first,
        read_failed: line.read_failed,
        write_failed: line.write_failed,
    };
    outcome.check();
    outcome
}

impl Outcome {
    /// What holds for every connection, whatever it speaks.
    fn check(&self) {
        let causes = self.told.iter();
        let ended = self.result.as_ref().err().map(|(cause, _)| cause);
        for cause in causes.chain(ended) {
            assert!(
                !matches!(cause, FailureCause::Internal),
                "a fault of its own"
            );
        }
        // What was found first counts, also if both were found in one turn.
        let scripted = [READ_FAILS, WRITE_FAILS, io::ErrorKind::WriteZero];
        if let Err((_, kind)) = self.result
            && scripted.contains(&kind)
        {
            assert_eq!(Some(kind), self.first);
        }
    }

    /// Hold it to a second reading of what the server has read, and return the answers.
    fn judge(&self) -> Vec<Got> {
        // It is HTTP/1.1 until all of the preface is there.
        if self.input.starts_with(H2_PREFACE) {
            h2::check(self).into_values().collect()
        } else {
            h1::check(self)
        }
    }

    fn marks(&self, marks: &mut Marks) {
        if self.read_failed && self.write_failed && matches!(self.result, Err((_, READ_FAILS))) {
            marks.reached("read before write");
        }
        if matches!(self.result, Ok(Some(_))) {
            marks.reached("handoff");
        }
        if self.log.iter().any(|entry| entry.failed) {
            marks.reached("failed upload");
        }
        if matches!(self.result, Err((OVER, _))) {
            marks.reached("out of time");
        }
        if !self.input.starts_with(H2_PREFACE) && h1::joined(&self.output, &self.log) {
            marks.reached("joined pieces");
        }
    }
}

/// Bytes from a client, of whom nothing is known.
fn raw(setup: &Setup, content: &[u8], marks: &mut Marks) {
    let mut input = Vec::new();
    if setup.http2() {
        input.extend_from_slice(H2_PREFACE);
    }
    input.extend_from_slice(content);
    let http2 = input.starts_with(H2_PREFACE);
    let mut whole = Setup::whole(&input);
    whole.wire.end(Duration::ZERO, End::Eof);
    let whole = run(setup, whole, &mut Mute);
    let answers = whole.judge();
    let (mut cut, last) = setup.cut(&input, Duration::from_millis(1));
    cut.wire.end(last, End::Eof);
    let cut = run(setup, cut, &mut Mute);
    let again = cut.judge();
    if !http2 && setup.policy() == OnDisconnect::Ignore {
        // Nothing of HTTP/1.1 depends on how its bytes arrive.
        assert_eq!(answers, again, "cut");
        h1::check_clean(&whole, &answers);
        h1::check_clean(&cut, &again);
        assert_eq!(whole.result.is_ok(), cut.result.is_ok());
        let seen = |run: &Outcome| -> Vec<_> {
            let of = |e: &Entry| (e.target.clone(), e.read.clone(), e.ended, e.failed);
            run.log.iter().map(of).collect()
        };
        assert_eq!(seen(&whole), seen(&cut));
    }
    if answers.iter().any(|got| got.mark.is_some() && got.complete) {
        marks.reached(if http2 { "HTTP/2" } else { "HTTP/1.1" });
    }
    if answers.iter().any(|got| got.mark.is_none()) {
        marks.reached("refused");
    }
    whole.marks(marks);
    let rough = run(setup, setup.rough(&input), &mut Mute);
    let _answers = rough.judge();
    rough.marks(marks);
}

fn connection(data: &[u8], marks: &mut Marks) {
    let data = straumr_test_http1::reference_input(data);
    let Some((setup, content)) = data.split_first_chunk() else {
        return;
    };
    let setup = Setup(*setup);
    if setup.talks() {
        talk::check(&setup, content, marks);
    } else {
        raw(&setup, content, marks);
    }
}

/// Changes a frame of HTTP/2 as one, so that the others can still be read, or the setup alone.
fn mutate(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    let Some((setup, content)) = input.split_first_chunk::<SETUP>() else {
        return edit(input, other, WORDS, rng);
    };
    let mut setup = *setup;
    let mut content = content.to_vec();
    if rng.below(3) == 0 {
        setup[rng.below(SETUP)] = rng.byte();
    } else if Setup(setup).http2() && !Setup(setup).talks() {
        let mut frames = straumr_test_support::http2::frames(&content);
        let at = rng.below(frames.len());
        let from = rng.below(frames.len());
        match rng.below(6) {
            0 if !frames.is_empty() => drop(frames.remove(at)),
            1 if !frames.is_empty() => frames.insert(at, frames[from].clone()),
            2 if !frames.is_empty() => frames.swap(at, from),
            3 if !frames.is_empty() => {
                let mut payload = frames[at].split_off(9);
                edit(&mut payload, other, h2::WORDS, rng);
                straumr_test_support::http2::resize(&mut frames[at], payload.len());
                frames[at].extend(payload);
            }
            4 if !frames.is_empty() => {
                // Its type, its flags or its stream.
                let byte = [3, 4, 8][rng.below(3)];
                frames[at][byte] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 13][rng.below(11)];
            }
            _ => frames.insert(at, h2::FRAMES[rng.below(h2::FRAMES.len())].to_vec()),
        }
        content = frames.concat();
    } else {
        edit(&mut content, other, WORDS, rng);
    }
    *input = [&setup[..], &content].concat();
}

const WORDS: &[&[u8]] = &[
    b"GET /a HTTP/1.1\r\nHost: a\r\n\r\n",
    b"GET /d HTTP/1.1\r\nHost: a\r\n\r\n",
    b"HEAD /e HTTP/1.1\r\nHost: a\r\n\r\n",
    b"GET /e HTTP/1.0\r\n\r\n",
    b"GET /d HTTP/1.0\r\n\r\n",
    b"GET /f HTTP/1.1\r\nHost: a\r\n\r\n",
    b"GET /j HTTP/1.1\r\nHost: a\r\n\r\n",
    b"POST /b HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc",
    b"POST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n",
    b"POST /k HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc",
    b"GET /h HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\nrest",
    b"CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\nrest",
    b"Expect: 100-continue\r\n",
    b"Expect: x\r\n",
    b"Connection: close\r\n",
    b"Content-Length: 5\r\n",
    b"Transfer-Encoding: chunked\r\n\r\n",
    b"3\r\nabc\r\n",
    b"0\r\n\r\n",
    b"\r\n",
    H2_PREFACE,
];

fn seeds() -> Vec<Seed> {
    let mut all = h1::seeds();
    all.extend(h2::seeds());
    all.extend(talk::seeds());
    all
}

pub const TARGETS: &[Target] = &[Target {
    name: "server_connection",
    run: connection,
    words: WORDS,
    seeds,
    mutate: Some(mutate),
}];
