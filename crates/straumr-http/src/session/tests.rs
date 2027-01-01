use super::{
    admission::{Pipe, Place, Stage},
    *,
};
use crate::{
    ForwardExchange, ForwardProxy, ForwardRequest, PreparedForward,
    error::Evidence,
    testing::{forwards, forwards_one},
};
use std::time::Instant;
use straumr_base::time::{Reading, Timeout};
use straumr_tls::tls::{AlertDescription, Error as TlsError};

mod deadlines;
mod dispatch;
mod evidence;
mod exchanges;
mod failures;
mod forwarding;
mod losses;
mod responses;
mod retirement;
mod shutdown;
mod turns;
mod uploads;

#[derive(Default)]
struct Woken(AtomicBool);
impl std::task::Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, SeqCst);
    }
}

type Sending = Pin<Box<dyn Future<Output = Result<(Head, Reader)>> + Send>>;

/// A connection without a socket, with room for one exchange.
struct Wired<E: Engine> {
    entry: Entry,
    work: Pump<E>,
    slots: Arc<Slots>,
    now: Reading,
}
fn wired<E: Engine>(
    engine: impl FnOnce(&SessionConfig, ClientConnection, Reading) -> E,
) -> (Wired<E>, Reservation) {
    wired_with(engine, |_| {})
}
fn wired_with<E: Engine>(
    engine: impl FnOnce(&SessionConfig, ClientConnection, Reading) -> E,
    configure: impl FnOnce(&mut Config),
) -> (Wired<E>, Reservation) {
    let now = straumr_base::time::TimeSource::new(())
        .base()
        .reading(Instant::now());
    let slots = Slots::new(
        crate::ConnectionCount::new(1).unwrap(),
        ClientPurpose::Application,
    );
    let slot = slots.claim().unwrap();
    let connection = slot.connection();
    let mut cfg = Config {
        head_timeout: Timeout::After(HEAD),
        idle_timeout: Timeout::After(IDLE),
        continue_timeout: Timeout::After(CONTINUE),
        #[cfg(feature = "h2")]
        ping_interval: Timeout::After(NonZeroDuration::new(PING_INTERVAL).unwrap()),
        #[cfg(feature = "h2")]
        ping_timeout: Timeout::After(NonZeroDuration::new(PING_TIMEOUT).unwrap()),
        ..Config::default()
    };
    #[cfg(feature = "h2")]
    cfg.limits.h2_streams(crate::StreamCount(1)).unwrap();
    configure(&mut cfg);
    let cfg = SessionConfig::from(&cfg);
    let wire = engine(&cfg, connection, now);
    let (entry, first, line) = Entry::open(connection, E::PROTOCOL, wire.limit(), None, E::RESET);
    let session = Session::new(
        wire,
        Arc::new(cfg),
        entry.capacity(),
        Security::Origin(None),
    );
    let slot = slot.grant().unwrap().serve(entry.capacity());
    let io = Box::new(futures_lite::io::Cursor::new(Vec::new()));
    let work = Pump::new(line, session, io, slot);
    let wired = Wired {
        entry,
        work,
        slots,
        now,
    };
    (wired, first)
}
fn h1(cfg: &SessionConfig, _: ClientConnection, _: Reading) -> http1::H1Engine {
    http1::H1Engine::new(cfg, None)
}
#[cfg(feature = "h2")]
fn h2(cfg: &SessionConfig, connection: ClientConnection, now: Reading) -> http2::H2Engine {
    http2::H2Engine::new(cfg, connection, now)
}
fn poll(sending: &mut Sending) -> Poll<Result<(Head, Reader)>> {
    sending
        .as_mut()
        .poll(&mut Context::from_waker(std::task::Waker::noop()))
}
/// The caller's side of one exchange.
struct Call {
    pipe: Arc<Pipe>,
    sending: Sending,
    place: Arc<Place>,
}
impl Call {
    fn answer(&mut self) -> Result<(Head, Reader)> {
        let Poll::Ready(answer) = poll(&mut self.sending) else {
            panic!("no answer")
        };
        self.sending = Box::pin(std::future::pending());
        answer
    }
    fn refusal(&mut self) -> ErrorKind {
        self.answer().err().expect("an error").kind()
    }
}
fn body_bomb() -> Body {
    struct Bomb;
    impl AsyncRead for Bomb {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }
    impl Drop for Bomb {
        fn drop(&mut self) {
            std::panic::panic_any(straumr_test_wait::hostile::Payload::depth(2));
        }
    }
    Body::stream(Bomb, None)
}
fn read(mut reader: Reader) -> (Vec<u8>, Result<usize>) {
    let mut out = Vec::new();
    let end = futures_lite::future::block_on(reader.read_to_end(&mut out));
    (out, end)
}
fn queued(r: Reservation, end: Deadline, body: Body) -> Call {
    queued_as(r, end, body, false)
}
fn queued_as(r: Reservation, end: Deadline, body: Body, expect: bool) -> Call {
    let url = "http://example.test/";
    let mut request = Request::builder(Method::POST, url)
        .body(body)
        .build()
        .unwrap();
    request.expect_continue = expect;
    let host = OriginHost::from_url(Url::parse(url).unwrap()).unwrap();
    let (pipe, place) = (r.pipe(), r.place());
    let mut sending: Sending = Box::pin(r.start(
        request,
        host,
        Deadlines {
            connect: end,
            total: end,
        },
    ));
    assert!(poll(&mut sending).is_pending());
    Call {
        pipe,
        sending,
        place,
    }
}
impl<E: Engine> Wired<E> {
    fn queue(&self, r: Reservation, end: Deadline, body: Body) -> Call {
        queued(r, end, body)
    }
    /// One step of the pump, without the reading.
    fn step(&mut self) {
        let s = &mut self.work.session;
        let now = self.now;
        let mut cx = Context::from_waker(Waker::noop());
        let Action::Read(round, room) = s.start(now).unwrap() else {
            panic!()
        };
        let mut action = s
            .read_result(
                round,
                ((room > 0).then_some(Asked::Nothing), None),
                &[],
                now,
            )
            .unwrap();
        loop {
            action = match action {
                Action::Source(round, source) => s
                    .poll_source(
                        round,
                        source,
                        &mut cx,
                        straumr_host::SystemClock::shared(),
                        &|| now,
                    )
                    .unwrap(),
                Action::Write(round) => {
                    s.write_result(round, Poll::Ready(Ok(s.wire.output().len())), now)
                }
                Action::Flush(round) => s.flush_result(round, Poll::Ready(Ok(())), now),
                Action::Judge(round) => s.verdict(&round, now).unwrap(),
                Action::Again | Action::Wait(_) => break,
                _ => panic!(),
            }
        }
    }
    fn sent(&mut self, r: Reservation, body: Body) -> Call {
        let call = self.queue(r, Deadline::Never, body);
        self.step();
        call
    }
    fn received(&mut self, bytes: &[u8]) -> Result<()> {
        self.work.session.received(bytes, self.now)
    }
    /// Runs `act`, in which the pump ends the exchange, and requires that it had
    /// let go of its place, and told the caller nothing, by the time the
    /// lease went. Returns whether the connection was retired by then.
    fn released_first(&mut self, call: &mut Call, act: impl FnOnce(&mut Self)) -> bool {
        struct Seen {
            told: bool,
            stage: Stage,
            retired: bool,
        }
        struct Witness {
            call: std::sync::Mutex<Call>,
            cap: Arc<Capacity>,
            seen: std::sync::OnceLock<Seen>,
        }
        impl std::task::Wake for Witness {
            fn wake(self: Arc<Self>) {
                let mut call = self.call.lock().unwrap();
                let seen = Seen {
                    told: call.pipe.finished() || poll(&mut call.sending).is_ready(),
                    stage: call.place.stage(),
                    retired: self.cap.drained(),
                };
                assert!(self.seen.set(seen).is_ok(), "released twice");
            }
        }
        let away = Call {
            pipe: Arc::clone(&call.pipe),
            sending: Box::pin(std::future::pending()),
            place: Arc::clone(&call.place),
        };
        let witness = Arc::new(Witness {
            call: std::sync::Mutex::new(std::mem::replace(call, away)),
            cap: self.entry.capacity(),
            seen: std::sync::OnceLock::new(),
        });
        witness.cap.wake.register(&Arc::clone(&witness).into());
        act(self);
        std::mem::swap(call, &mut witness.call.lock().unwrap());
        let seen = witness.seen.get().expect("the lease is still held");
        assert!(!seen.told, "told before the release");
        assert_eq!(seen.stage, Stage::Read, "only the caller holds the place");
        assert!(call.pipe.finished());
        seen.retired
    }
}

/// A socket and a clock moved by hand, for a whole pump on this thread.
#[derive(Clone)]
struct Script(Arc<std::sync::Mutex<Scripted>>);
#[derive(Debug, Default, PartialEq, Eq)]
struct Interruptions {
    read: usize,
    write: usize,
    flush: usize,
    close: usize,
}

struct Scripted {
    now: Reading,
    /// Each is one read, or more if it is larger than that.
    input: std::collections::VecDeque<Vec<u8>>,
    output: Vec<u8>,
    /// How long the next read holds the pump up.
    stall: Duration,
    /// The same for the next write.
    stall_write: Duration,
    writes: bool,
    /// How many bytes the writes take in all.
    room: usize,
    flushes: bool,
    /// How often it was asked to close, and how many of those are too early.
    closes: usize,
    early: usize,
    /// What happens while it is asked the first time.
    at_close: Option<Box<dyn FnOnce() + Send>>,
    /// Becomes input with the next flush.
    behind_flush: Option<Vec<u8>>,
    /// The next write or flush fails for good, and these are input by then.
    breaks: Option<Vec<Vec<u8>>>,
    /// What it fails with, if not with a broken pipe.
    breaks_with: Option<TlsError>,
    /// The same, of the socket.
    breaks_as: io::ErrorKind,
    /// Writes take nothing and say so.
    refuses: bool,
    excess: Option<bool>,
    broke: bool,
    /// What a read gives behind the input, and after the failure above if there
    /// is to be one.
    ends: Option<TlsError>,
    /// The same, of the socket.
    fails: Option<io::ErrorKind>,
    /// How many of the next reads, writes, flushes and closes are interrupted, and how
    /// many were.
    interrupts: Interruptions,
    interrupted: Interruptions,
    /// Those errors panic when they are dropped.
    bombs: bool,
    /// How many of the next reads are put off, once none is interrupted any more.
    puts_off: usize,
    /// After this many reads one is put off, and from then on flushes wait.
    put_off_after: Option<usize>,
    /// Every read says that the output is lost, with this.
    loses: Option<io::ErrorKind>,
    /// The end of the last sleep that was asked for.
    sleeps: Option<Reading>,
}
impl Scripted {
    fn interrupt(&mut self, way: fn(&mut Interruptions) -> &mut usize) -> io::Result<()> {
        if *way(&mut self.interrupts) == 0 {
            return Ok(());
        }
        *way(&mut self.interrupts) -= 1;
        *way(&mut self.interrupted) += 1;
        assert!(*way(&mut self.interrupted) < 100_000, "one poll never ends");
        Err(if self.bombs {
            io::Error::new(
                io::ErrorKind::Interrupted,
                straumr_test_wait::hostile::Payload::depth(2),
            )
        } else {
            io::ErrorKind::Interrupted.into()
        })
    }
    fn broken(&mut self) -> io::Result<()> {
        assert!(!self.broke, "written to after a failure");
        let Some(parts) = self.breaks.take() else {
            return Ok(());
        };
        self.input.extend(parts);
        self.broke = true;
        Err(match self.breaks_with.take() {
            Some(error) => io::Error::new(io::ErrorKind::InvalidData, error),
            None => self.breaks_as.into(),
        })
    }
}
impl Script {
    fn time(&self) -> Reading {
        self.0.lock().unwrap().now
    }
}
// own clock: its time is part of the script, under one lock with the stream.
impl Clock for Script {
    fn base(&self) -> straumr_base::time::TimeBase {
        self.time().base()
    }
    fn now(&self) -> Instant {
        let now = self.time();
        now.on(now.base()).unwrap()
    }
    /// Wakes nobody: the test runs the pump when the time has moved.
    fn sleep_until(&self, at: Instant) -> Sleep {
        let script = self.clone();
        let target = self.base().reading(at);
        script.0.lock().unwrap().sleeps = Some(target);
        Box::pin(std::future::poll_fn(move |_| {
            if script.now() < at {
                return Poll::Pending;
            }
            Poll::Ready(())
        }))
    }
}
impl AsyncRead for Script {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut s = self.0.lock().unwrap();
        let stall = std::mem::take(&mut s.stall);
        s.now += stall;
        if let Some(kind) = s.loses {
            s.broke = true;
            straumr_host::stream::say_loss(|| kind.into());
        }
        s.interrupt(|calls| &mut calls.read)?;
        if s.excess == Some(false) {
            return Poll::Ready(Ok(out.len() + 1));
        }
        if let Some(left) = s.put_off_after.take() {
            match left.checked_sub(1) {
                None => (s.puts_off, s.flushes) = (s.puts_off + 1, false),
                left => s.put_off_after = left,
            }
        }
        if s.puts_off > 0 {
            s.puts_off -= 1;
            return straumr_host::stream::come_again(cx);
        }
        let Some(mut part) = s.input.pop_front() else {
            let broken = s.breaks.is_none();
            if let Some(kind) = s.fails.take_if(|_| broken) {
                return Poll::Ready(Err(kind.into()));
            }
            return match s.ends.take_if(|_| broken) {
                Some(error) => Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, error))),
                None => Poll::Pending,
            };
        };
        let n = part.len().min(out.len());
        out[..n].copy_from_slice(&part[..n]);
        part.drain(..n);
        if !part.is_empty() {
            s.input.push_front(part);
        }
        Poll::Ready(Ok(n))
    }
}
impl AsyncWrite for Script {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut s = self.0.lock().unwrap();
        let stall = std::mem::take(&mut s.stall_write);
        s.now += stall;
        if s.excess == Some(true) {
            return Poll::Ready(Ok(usize::MAX));
        }
        if s.refuses {
            return Poll::Ready(Ok(0));
        }
        if !s.writes || s.room == 0 {
            return Poll::Pending;
        }
        s.interrupt(|calls| &mut calls.write)?;
        s.broken()?;
        let n = bytes.len().min(s.room);
        s.room -= n;
        s.output.extend_from_slice(&bytes[..n]);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.0.lock().unwrap();
        if !s.flushes {
            return Poll::Pending;
        }
        s.interrupt(|calls| &mut calls.flush)?;
        s.broken()?;
        let behind = s.behind_flush.take();
        s.input.extend(behind);
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut s = self.0.lock().unwrap();
        assert!(!s.broke, "closed after a failure");
        if let Some(act) = s.at_close.take() {
            drop(s);
            act();
            s = self.0.lock().unwrap();
        }
        s.interrupt(|calls| &mut calls.close)?;
        s.closes += 1;
        if s.closes <= s.early {
            return Poll::Pending;
        }
        Poll::Ready(Ok(()))
    }
}
struct Pumped {
    entry: Entry,
    pump: Pin<Box<dyn Future<Output = ()> + Send>>,
    script: Script,
    slots: Arc<Slots>,
    done: bool,
    /// Whether anything has woken the pump since its last turn began.
    woken: Arc<Woken>,
}
impl Pumped {
    /// One poll. Returns whether the pump asked for another by itself.
    fn turn(&mut self) -> bool {
        if self.done {
            return false;
        }
        self.woken = Arc::default();
        let waker = Arc::clone(&self.woken).into();
        let pump = self.pump.as_mut();
        self.done = pump.poll(&mut Context::from_waker(&waker)).is_ready();
        !self.done && self.woken.0.load(SeqCst)
    }
    fn run(&mut self) {
        while self.turn() {}
    }
    fn push(&self, part: &[u8]) {
        self.script.0.lock().unwrap().input.push_back(part.to_vec());
    }
    fn pass(&self, by: Duration) {
        self.script.0.lock().unwrap().now += by;
    }
    /// Runs, and once more when nothing has come for as long as an answer is waited for
    /// after a failed write.
    fn search(&mut self) {
        self.run();
        self.pass(LAST_ANSWER_TIME);
        self.run();
    }
    fn output(&self) -> Vec<u8> {
        self.script.0.lock().unwrap().output.clone()
    }
    fn closes(&self) -> usize {
        self.script.0.lock().unwrap().closes
    }
    fn interrupt(&self, interrupts: Interruptions) {
        self.script.0.lock().unwrap().interrupts = interrupts;
    }
    fn put_off(&self, reads: usize) {
        self.script.0.lock().unwrap().puts_off = reads;
    }
    /// How many calls were interrupted since the last time.
    fn interrupted(&self) -> Interruptions {
        std::mem::take(&mut self.script.0.lock().unwrap().interrupted)
    }
}
/// A pump that has not run yet, with one request in its queue.
fn pumped<E: Engine>(
    engine: impl FnOnce(&SessionConfig, ClientConnection, Reading) -> E,
    total: impl Into<Timeout>,
    body: Body,
) -> (Pumped, Call) {
    pumped_with(engine, total, body, |_| {})
}
fn pumped_with<E: Engine>(
    engine: impl FnOnce(&SessionConfig, ClientConnection, Reading) -> E,
    total: impl Into<Timeout>,
    body: Body,
    configure: impl FnOnce(&mut Config),
) -> (Pumped, Call) {
    let (w, first) = wired_with(engine, configure);
    let call = w.queue(first, Deadline::after(w.now, total), body);
    (pump_of(w), call)
}
fn pump_of<E: Engine>(w: Wired<E>) -> Pumped {
    let Wired {
        entry,
        mut work,
        slots,
        now,
    } = w;
    let script = Script(Arc::new(std::sync::Mutex::new(Scripted {
        now,
        input: std::collections::VecDeque::new(),
        output: Vec::new(),
        stall: Duration::ZERO,
        stall_write: Duration::ZERO,
        writes: true,
        room: usize::MAX,
        flushes: true,
        closes: 0,
        early: 0,
        at_close: None,
        behind_flush: None,
        breaks: None,
        breaks_with: None,
        breaks_as: io::ErrorKind::BrokenPipe,
        refuses: false,
        excess: None,
        broke: false,
        ends: None,
        fails: None,
        interrupts: Interruptions::default(),
        interrupted: Interruptions::default(),
        bombs: false,
        puts_off: 0,
        put_off_after: None,
        loses: None,
        sleeps: None,
    })));
    work.io = Contained::new(Box::new(script.clone()));
    let pump = Box::pin(pump(
        work,
        straumr_base::Shared::new(Arc::new(script.clone())),
    ));
    Pumped {
        entry,
        pump,
        script,
        slots,
        done: false,
        woken: Arc::default(),
    }
}
// Give each deadline its own instant, including on clocks with subsecond precision.
const HEAD: Duration = Duration::from_secs(121);
const IDLE: Duration = Duration::from_millis(30_250);
#[cfg(feature = "h2")]
const PING_INTERVAL: Duration = Duration::from_millis(31_500);
#[cfg(feature = "h2")]
const PING_TIMEOUT: Duration = Duration::from_millis(750);
const CONTINUE: Duration = Duration::from_millis(375);
#[cfg(feature = "h2")]
pub(super) const PING: [u8; 17] = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
#[cfg(feature = "h2")]
pub(super) const SETTINGS: [u8; 9] = [0, 0, 0, 4, 0, 0, 0, 0, 0];
#[cfg(feature = "h2")]
const GOAWAY: [u8; 17] = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
#[cfg(feature = "h2")]
const H2_HEAD: [u8; 10] = [0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88];
fn take(reader: &mut Reader, n: usize) -> Result<Vec<u8>> {
    let mut out = vec![0; n];
    let mut len = 0;
    while len < n {
        match futures_lite::future::block_on(reader.read(&mut out[len..]))? {
            0 => panic!("the body ended after {len} of {n} bytes"),
            read => len += read,
        }
    }
    Ok(out)
}

fn evidence(call: &Call) -> Evidence {
    call.pipe.progress.snapshot()
}

fn source(error: &Error) -> Option<&Error> {
    std::error::Error::source(error)?.downcast_ref()
}
/// The type, flags and payload of every frame in the output behind the preface.
#[cfg(feature = "h2")]
fn frames(output: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
    let mut rest = output.strip_prefix(straumr_http_core::H2_PREFACE).unwrap();
    let mut frames = Vec::new();
    while let Some((&[a, b, c, kind, flags, ..], behind)) = rest.split_first_chunk::<9>() {
        let len = u32::from_be_bytes([0, a, b, c]) as usize;
        let (payload, next) = behind.split_at(len);
        frames.push((kind, flags, payload.to_vec()));
        rest = next;
    }
    assert!(rest.is_empty(), "a frame is cut off");
    frames
}
/// PING with a payload of one byte.
#[cfg(feature = "h2")]
const BAD: [u8; 10] = [0, 0, 1, 6, 0, 0, 0, 0, 0, 0];

/// Gives its bytes once it is told to.
struct Gated(Arc<AtomicBool>, &'static [u8]);
impl AsyncRead for Gated {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if !self.0.load(SeqCst) {
            return Poll::Pending;
        }
        Poll::Ready(io::Read::read(&mut self.1, out))
    }
}

#[test]
fn impossible_transport_counts_end_both_session_pumps() {
    for writing in [false, true] {
        let pumps = [
            pumped(h1, Timeout::Off, Body::empty()),
            #[cfg(feature = "h2")]
            pumped(h2, Timeout::Off, Body::empty()),
        ];
        for (mut pump, mut call) in pumps {
            pump.script.0.lock().unwrap().excess = Some(writing);
            pump.search();
            assert!(call.answer().is_err());
            assert_ne!(call.pipe.progress.dispatch(), Dispatch::Sent);
        }
    }
}

impl<E: Engine> Session<E> {
    fn take(&mut self, now: Reading) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        let (ready, _) = self.poll_next(&mut cx, straumr_host::SystemClock::shared());
        self.begin_next(now, ready)
    }
}

impl Reservation {
    pub(crate) async fn start(
        self,
        request: Request,
        host: OriginHost,
        times: Deadlines,
    ) -> Result<(Head, Reader)> {
        let (head, content) = Prepared::prepare(request.into_hop(|_| Ok(host)).unwrap()).await?;
        self.submit(Submission::new(head, content), times).await
    }
}
