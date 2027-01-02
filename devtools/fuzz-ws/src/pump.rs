//! The connections of the HTTP client over a transport that is put off, interrupted, without room,
//! fails for good and says a loss beside a read. The input describes answers of HTTP/1.1 and HTTP/2
//! and when their parts come, so that what the caller has to hear, and at which time, follows from it
//! without a second parser.

use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::{Duration, Instant},
};
use straumr_fuzz_engine::wire::{Cue, code};
use straumr_test_wire::http2 as h2;

use futures_lite::future;
use straumr_base::time::{Clock, Sleep};
use straumr_dial::{Connect, Connector, HttpProtocol, Target, Transport};
use straumr_fuzz_engine::{Marks, Seed, wire::Way, wire::Wire};
use straumr_http::{
    Body, Client, ClientLimits, Config, ErrorKind, Method, ProtocolPolicy, Request,
};

use crate::line::{
    ANSWER, At, Boundary, ByteCount, Call, Came, Faults, Gate, Header, Input, Last, Line, Parts,
    Said, Story, Time, Virtual, Written, loss_of, ms, read_by, read_of,
};

const HEAD: u64 = 6_000;
const IDLE: u64 = 3_000;
const TOTAL: At = At(20_000);
const CONTINUE: u64 = 500;
/// So many calls that cost time can go by before the pump judges a limit that is over: the step in
/// which that happened and 32 more, with a read and either a write or a flush in each. As many again
/// can follow in the same poll before the caller has its turn.
const STEPS: u64 = 70;
const UPLOAD: usize = 8;
/// The room of a slow reader.
const READ_AHEAD: usize = 16;

/// What the input asks for.
#[derive(Clone, Copy, Debug)]
struct Plan {
    h2: bool,
    interim: bool,
    refused: bool,
    framing: Framing,
    /// Over HTTP/2 a second request at the same time, and over HTTP/1.1 an answer that nobody
    /// has asked for.
    second: bool,
    /// The reader of the body waits first, with little room for what comes meanwhile.
    slow: bool,
    /// The request has a body, which waits to be asked for.
    expects: bool,
    pause: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Length,
    Chunked,
    /// Until the end of the connection.
    End,
}

impl Plan {
    fn read(input: &mut Input<'_>) -> Self {
        let byte = input.byte();
        let bit = |n: u8| byte & 1 << n != 0;
        let h2 = bit(0);
        Self {
            h2,
            interim: bit(1),
            refused: bit(2),
            framing: [
                Framing::Length,
                Framing::Chunked,
                Framing::End,
                Framing::Length,
            ][usize::from(byte >> 3 & 3)],
            second: bit(5) && (h2 || !bit(6)),
            slow: bit(6) && !h2,
            expects: bit(7) && !bit(6) && !h2,
            pause: input.time(),
        }
    }
    /// The two exchanges of a connection never have the same.
    fn status(self, x: usize) -> u16 {
        if self.refused == (x == 0) { 413 } else { 200 }
    }
}

/// What the server sends, and what of it belongs to which exchange.
#[derive(Default, Debug)]
struct Script {
    bytes: Vec<u8>,
    /// For each byte. What belongs to none keeps none going.
    owner: Vec<Option<usize>>,
    exchanges: Vec<Answer>,
}

/// Position after removing the HTTP/2 SETTINGS prefix from the wire.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ScriptBytes(usize);

#[derive(Clone, Default, Debug)]
struct Answer {
    /// The first so many bytes of the script hold the final head.
    head: ScriptBytes,
    /// The same for each piece of the body: from where to where, and its bytes.
    pieces: Vec<(ScriptBytes, Vec<u8>)>,
    complete: Option<ScriptBytes>,
}

impl Script {
    fn push(&mut self, owner: Option<usize>, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        self.owner.resize(self.bytes.len(), owner);
    }

    fn piece(&mut self, x: usize, bytes: &[u8]) {
        self.exchanges[x]
            .pieces
            .push((ScriptBytes(self.bytes.len()), bytes.to_vec()));
        self.push(Some(x), bytes);
    }

    fn http1(plan: Plan, sizes: &[usize]) -> Self {
        let mut script = Self {
            exchanges: vec![Answer::default()],
            ..Self::default()
        };
        if plan.interim {
            script.push(Some(0), b"HTTP/1.1 103 Early Hints\r\n\r\n");
        }
        let length: usize = sizes.iter().sum();
        let framing = match plan.framing {
            Framing::Length => format!("Content-Length: {length}\r\n"),
            Framing::Chunked => "Transfer-Encoding: chunked\r\n".to_owned(),
            Framing::End => String::new(),
        };
        let head = format!("HTTP/1.1 {} X\r\n{framing}\r\n", plan.status(0));
        script.push(Some(0), head.as_bytes());
        script.exchanges[0].head = ScriptBytes(script.bytes.len());
        for (n, &size) in sizes.iter().enumerate() {
            if plan.framing == Framing::Chunked {
                script.push(Some(0), format!("{size:x}\r\n").as_bytes());
            }
            script.piece(0, &filled(0, n, size));
            if plan.framing == Framing::Chunked {
                script.push(Some(0), b"\r\n");
            }
        }
        if plan.framing == Framing::Chunked {
            script.push(Some(0), b"0\r\n\r\n");
        }
        if plan.framing != Framing::End {
            script.exchanges[0].complete = Some(ScriptBytes(script.bytes.len()));
            if plan.second {
                script.push(None, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nwrong");
            }
        }
        script
    }

    fn http2(plan: Plan, sizes: &[usize]) -> Self {
        let count = 1 + usize::from(plan.second);
        let mut script = Self {
            exchanges: vec![Answer::default(); count],
            ..Self::default()
        };
        let ping = h2::built(h2::PING, 0, 0, &[1, 2, 3, 4, 5, 6, 7, 8]);
        for x in 0..count {
            if plan.interim {
                script.push(None, &ping);
                script.frame(
                    x,
                    h2::HEADERS,
                    h2::END_HEADERS,
                    &[0x08, 3, b'1', b'0', b'3'],
                );
            }
            let head: &[u8] = if plan.status(x) == 413 {
                &[0x08, 3, b'4', b'1', b'3']
            } else {
                &[0x88]
            };
            script.frame(x, h2::HEADERS, h2::END_HEADERS, head);
            script.exchanges[x].head = ScriptBytes(script.bytes.len());
        }
        for (n, &size) in sizes.iter().enumerate() {
            for x in 0..count {
                script.frame(x, h2::DATA, 0, &filled(x, n, size));
            }
        }
        for x in 0..count {
            script.frame(x, h2::DATA, h2::END_STREAM, &[]);
            script.exchanges[x].complete = Some(ScriptBytes(script.bytes.len()));
        }
        script
    }

    fn frame(&mut self, x: usize, kind: u8, flags: u8, payload: &[u8]) {
        let stream = u8::try_from(2 * x + 1).unwrap();
        let header = h2::header(payload.len(), kind, flags, u32::from(stream));
        // It is known whose frame it is once all of its header is there.
        self.push(None, &header[..8]);
        self.push((kind == h2::DATA).then_some(x), &header[8..]);
        if kind == h2::DATA {
            self.piece(x, payload);
        } else {
            self.push(Some(x), payload);
        }
    }
}

/// What a call takes that is held off.
fn held(faults: &Faults) -> u64 {
    u64::try_from(faults.step().as_millis()).unwrap()
}

/// What a server of HTTP/2 sends unasked.
const SETTINGS: &[u8] = &h2::header(0, h2::SETTINGS, 0, 0);

/// Whether there is a request, or as much of it as there will ever be.
fn asked(output: &[u8], lost: bool) -> bool {
    lost || output.ends_with(b"\r\n\r\n")
}

/// Bytes past the first HTTP/1.1 request head, before any second request.
/// A short write can stop on a body-like byte inside the head.
fn request_body(output: &[u8]) -> &[u8] {
    let Some(end) = output.windows(4).position(|part| part == b"\r\n\r\n") else {
        return &[];
    };
    &output[end + 4..]
}

/// The number of HEADERS behind the preface of HTTP/2.
fn streams(output: &[u8]) -> usize {
    let mut rest = output.get(24..).unwrap_or_default();
    let mut count = 0;
    while rest.len() >= 4 {
        straumr_fuzz_engine::turn();
        let Some(frame) = h2::frame(rest) else {
            break;
        };
        count += usize::from(frame.kind == h2::HEADERS);
        rest = &rest[frame.len..];
    }
    count
}

/// Whether a read has brought the end of the input.
fn ended(calls: &[Call]) -> bool {
    calls
        .iter()
        .any(|call| call.way == Way::Read && matches!(call.came, Came::Bytes(0) | Came::Failed(_)))
}

fn filled(x: usize, n: usize, size: usize) -> Vec<u8> {
    vec![b'a' + u8::try_from(8 * x + n).unwrap(); size]
}

impl Answer {
    /// The body in the first `n` bytes of the script: what has to be given on, and what can be.
    fn body(&self, ScriptBytes(n): ScriptBytes) -> (Vec<u8>, Vec<u8>) {
        let (mut whole, mut all) = (Vec::new(), Vec::new());
        for (from, bytes) in &self.pieces {
            let there = n.saturating_sub(from.0).min(bytes.len());
            if there == bytes.len() {
                whole.extend_from_slice(bytes);
            }
            all.extend_from_slice(&bytes[..there]);
        }
        (whole, all)
    }
}

/// How an exchange ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Done,
    /// Whatever the failure of the output was.
    Lost,
    Failed(ErrorKind),
}

/// What came just as a limit was over.
#[derive(Clone, Copy, Debug)]
enum Tie {
    /// More of the script, up to here.
    More(ScriptBytes),
    End,
    /// The loss, and it had been looked at the time before that.
    Loss,
}

/// What the caller has to hear.
#[derive(Debug)]
struct Expected {
    /// More than one if they come at the same time.
    ends: Vec<End>,
    at: At,
    /// How much of the script was there by then.
    there: ScriptBytes,
    answered: Option<At>,
    /// What it can be as well if a limit was over just as something else came.
    ties: Vec<(Tie, Self)>,
}

impl Expected {
    /// The reader only looks so long after the head.
    fn read_from(&mut self, pause: u64) {
        if let Some(answered) = self.answered {
            self.at = self.at.max(answered + pause);
        }
        for (_, tie) in &mut self.ties {
            tie.read_from(pause);
        }
    }
}

/// The input as it comes: until when so many bytes are there, and the end.
struct Arrivals {
    parts: Vec<(At, ScriptBytes)>,
    end: Option<(At, Last)>,
    loss: Option<At>,
    /// The end was read before the driver heard of the loss.
    ended_first: bool,
    /// The read that brought the end of the answer brought more.
    surplus: bool,
    /// All of the request's body was taken by then.
    uploaded: bool,
    /// When the transport took output that starts the time without progress again.
    writes: Vec<At>,
}

#[test]
fn a_head_arriving_at_the_deadline_leaves_both_readings() {
    let script = Script {
        bytes: vec![1],
        owner: vec![Some(0)],
        exchanges: vec![Answer {
            head: ScriptBytes(1),
            complete: Some(ScriptBytes(1)),
            pieces: Vec::new(),
        }],
    };
    let arrivals = Arrivals {
        parts: vec![(At(HEAD), ScriptBytes(1))],
        end: None,
        loss: None,
        ended_first: false,
        surplus: false,
        uploaded: true,
        writes: Vec::new(),
    };
    let model = expected(&script, 0, false, &arrivals, 0);
    assert_eq!(model.answered, Some(At(HEAD)));
    assert_eq!(model.ends, [End::Done]);
    let [(Tie::More(ScriptBytes(1)), before)] = model.ties.as_slice() else {
        panic!("one tie")
    };
    assert_eq!(before.at, model.at);
    assert_eq!(before.answered, None);
    assert_eq!(before.ends, [End::Failed(ErrorKind::HeadTimeout)]);
}

/// The reader of the body begins `pause` after the head.
fn expected(script: &Script, x: usize, refused: bool, arrivals: &Arrivals, pause: u64) -> Expected {
    let answer = &script.exchanges[x];
    // Nobody can say whether an answer was to all of the request if that did not go out.
    let done = if arrivals.uploaded || refused {
        End::Done
    } else {
        End::Failed(ErrorKind::UploadCutShort)
    };
    let mut answered = None;
    let mut progress = At(0);
    let mut there = ScriptBytes(0);
    // Once the output is lost.
    let mut wait = None;
    // What is over first, at `now` or before.
    let limits = |answered: Option<At>, progress: At, wait: Option<At>| {
        let mut limits = vec![(TOTAL, End::Failed(ErrorKind::TotalTimeout))];
        limits.push(match answered {
            None => (At(HEAD), End::Failed(ErrorKind::HeadTimeout)),
            Some(_) => (progress + IDLE, End::Failed(ErrorKind::IdleTimeout)),
        });
        if let Some(wait) = wait {
            // The other limits only make that wait shorter. It is the loss that is told of.
            limits[1].1 = End::Lost;
            limits.push((wait, End::Lost));
        }
        limits
    };
    // A write that came after the limit does not put it off any more.
    let gone_on = |progress: At, until: At| {
        let writes = arrivals.writes.iter().filter(|&&at| at <= until);
        writes.fold(progress, |progress, &at| {
            if at <= progress + IDLE {
                progress.max(at)
            } else {
                progress
            }
        })
    };
    let mut ties: Vec<(Tie, Expected)> = Vec::new();
    let over = |limits: Vec<(At, End)>, there, answered, ties| {
        let at = limits.iter().map(|&(at, _)| at).min().unwrap();
        let ends = limits.into_iter().filter(|&(end, _)| end == at);
        Expected {
            ends: ends.map(|(_, end)| end).collect(),
            at,
            there,
            answered,
            ties,
        }
    };
    let mut events: Vec<(At, Option<ScriptBytes>)> = Vec::new();
    events.extend(arrivals.parts.iter().map(|&(at, n)| (at, Some(n))));
    events.extend(arrivals.end.map(|(at, _)| (at, None)));
    let mut loss = arrivals.loss;
    for (at, bytes) in events {
        // The loss comes before what is read with it.
        if let Some(lost) = loss.filter(|&lost| lost <= at) {
            progress = gone_on(progress, lost);
            let limits = limits(answered, progress, wait);
            if limits.iter().all(|&(end, _)| end >= lost) {
                if limits.iter().any(|&(end, _)| end == lost) {
                    ties.push((Tie::Loss, over(limits, there, answered, Vec::new())));
                }
                wait = Some(lost + ANSWER);
            }
            loss = None;
        }
        progress = gone_on(progress, at);
        let limits = limits(answered, progress, wait);
        // What is there at the very end still counts, but not for the whole.
        if limits.iter().any(|&(end, _)| end < at) || at >= TOTAL {
            return over(limits, there, answered, ties);
        }
        if limits.iter().any(|&(end, _)| end == at) {
            let tie = bytes.map_or(Tie::End, Tie::More);
            ties.push((tie, over(limits, there, answered, Vec::new())));
        }
        let Some(n) = bytes else {
            let (_, last) = arrivals.end.unwrap();
            // A body that goes on to the end has got there.
            let whole = answered.is_some() && answer.complete.is_none();
            let end = match last {
                Last::Eof if whole => done,
                Last::Alert => End::Failed(ErrorKind::OriginTls),
                _ if wait.is_some() && !arrivals.ended_first => End::Lost,
                Last::Fails(kind) if kind != io::ErrorKind::UnexpectedEof => {
                    End::Failed(ErrorKind::Transport)
                }
                _ => End::Failed(ErrorKind::Truncated),
            };
            return Expected {
                ends: vec![end],
                at,
                there,
                answered,
                ties,
            };
        };
        let own = script.owner[there.0..n.0].contains(&Some(x));
        there = n;
        if answer.head.0 > 0 && n >= answer.head {
            if answered.is_none() {
                (answered, progress) = (Some(at), at);
            }
            if own {
                progress = at;
                wait = wait.map(|_| at + ANSWER);
            }
            // Nobody has to send while some of it waits for the reader, who then starts the time
            // again.
            if let Some(answered) = answered
                && !answer.body(n).1.is_empty()
            {
                progress = progress.max(answered + pause);
            }
        }
        if answer.complete.is_some_and(|complete| n >= complete) {
            // What is read together with the end and belongs to nobody breaks the rules.
            let end = match wait {
                _ if !arrivals.surplus => done,
                Some(_) => End::Lost,
                None => End::Failed(ErrorKind::Protocol),
            };
            return Expected {
                ends: vec![end],
                at,
                there,
                answered,
                ties,
            };
        }
    }
    if let Some(lost) = loss {
        progress = gone_on(progress, lost);
        let limits = limits(answered, progress, wait);
        if limits.iter().all(|&(end, _)| end >= lost) {
            if limits.iter().any(|&(end, _)| end == lost) {
                ties.push((Tie::Loss, over(limits, there, answered, Vec::new())));
            }
            wait = Some(lost + ANSWER);
        }
    }
    progress = gone_on(progress, At(u64::MAX));
    over(limits(answered, progress, wait), there, answered, ties)
}

/// The time of a line, which counts the calls on that. Time that goes by in a call can wake somebody
/// there and then, who cannot ask the line itself.
struct Counting {
    clock: Arc<Virtual>,
    calls: Arc<AtomicUsize>,
}
// own clock: that of the target.
impl Clock for Counting {
    fn base(&self) -> straumr_base::time::TimeBase {
        self.clock.base()
    }
    fn now(&self) -> Instant {
        self.clock.now()
    }
    fn sleep_until(&self, at: Instant) -> Sleep {
        self.clock.sleep_until(at)
    }
}
impl Time for Counting {
    fn turn(&self) {
        self.clock.turn();
    }
    // Deferrals consume line time and wake due sleepers, as advances do.
    fn slip(&self, by: Duration) {
        self.clock.slip(by);
    }
    fn arrival(&self, at: Instant) -> Sleep {
        self.clock.arrival(at)
    }
    fn heard(&self, came: Came) {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.clock.heard(came);
    }
}

/// The waker of a single poll. It remembers how many calls there were when it was first woken.
struct Bell {
    caller: Waker,
    calls: Arc<AtomicUsize>,
    rung: OnceLock<Boundary>,
}
impl Wake for Bell {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.rung
            .get_or_init(|| Boundary(self.calls.load(Ordering::SeqCst)));
        self.caller.wake_by_ref();
    }
}

/// Finds out from when on the connection can have ended an exchange. Its caller is another task, which
/// hears of the end only when the poll of the connection is over, and that goes on to read for others
/// until then.
struct Watch {
    calls: Arc<AtomicUsize>,
    /// The end was not there before so many calls.
    since: Boundary,
    /// It came just then, if what was awaited last is the end.
    just: bool,
    bell: Option<Arc<Bell>>,
}
impl Watch {
    /// A poll that is ready says nothing: a head or a piece of the body is given first, though the end
    /// can lie behind it. One that is not ready has asked and found no end, unless it woke itself to
    /// let others have their turn, as the reader of a body does every so often. Whoever has asked is
    /// woken by the end, or was woken before that by something else. If the end is what is given
    /// next, that wake was for it: anything else that the connection had would have been given first.
    async fn until<T>(&mut self, future: impl Future<Output = T>) -> T {
        let mut future = std::pin::pin!(future);
        self.just = false;
        std::future::poll_fn(|cx| {
            let rung = self.bell.take().and_then(|bell| bell.rung.get().copied());
            if let Some(rung) = rung {
                (self.since, self.just) = (rung, true);
            }
            let bell = Arc::new(Bell {
                caller: cx.waker().clone(),
                calls: Arc::clone(&self.calls),
                rung: OnceLock::new(),
            });
            let waker = Waker::from(Arc::clone(&bell));
            let polled = future.as_mut().poll(&mut Context::from_waker(&waker));
            if polled.is_pending() && bell.rung.get().is_none() {
                (self.since, self.just) = (Boundary(self.calls.load(Ordering::SeqCst)), false);
                self.bell = Some(bell);
            }
            polled
        })
        .await
    }
}

/// The lines of a client, one for each connection.
struct Lines {
    lines: Mutex<VecDeque<Line>>,
    protocol: HttpProtocol,
}
impl Connector for Lines {
    fn connect(&self, _: Target) -> Connect<'_> {
        let line = self.lines.lock().unwrap().pop_front();
        Box::pin(async move {
            let Some(line) = line else {
                // It is out of time then.
                return std::future::pending().await;
            };
            Ok(Transport::origin_tls(line, self.protocol, None))
        })
    }
}

/// The body of a request, and when it was asked for: the time, and behind how many calls.
struct Witness {
    line: Line,
    left: usize,
    asked: Asked,
}
type Asked = Arc<Mutex<Vec<(At, Boundary)>>>;
impl futures_lite::AsyncRead for Witness {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let asked = (At(self.line.now()), Boundary(self.line.count()));
        self.asked.lock().unwrap().push(asked);
        let n = self.left.min(buf.len());
        buf[..n].fill(b'u');
        self.left -= n;
        Poll::Ready(Ok(n))
    }
}

/// What the caller heard.
#[derive(Debug)]
struct Heard {
    status: Option<u16>,
    body: Vec<u8>,
    /// With the kind of the stream's error behind it.
    end: Result<(), (ErrorKind, Option<io::ErrorKind>)>,
    unprocessed: bool,
    at: At,
    /// How much there was on the first connection before, and how many calls.
    before: Written,
    before_calls: Boundary,
    /// The same when it was over.
    after: Written,
    calls: Boundary,
    /// The connection had ended it behind so many calls, from the first to the last. See [`Watch`].
    ended: (Boundary, Boundary),
    /// When a piece of the body was taken.
    taken: Vec<At>,
    /// When the reader began if it waited first.
    resumed: Option<At>,
}

async fn exchange(
    client: &Client,
    request: Request,
    line: &Line,
    made: &Arc<AtomicUsize>,
    pause: Pause<'_>,
) -> Heard {
    let mut watch = Watch {
        calls: Arc::clone(made),
        since: Boundary(made.load(Ordering::SeqCst)),
        just: false,
        bell: None,
    };
    let mut heard = Heard {
        status: None,
        body: Vec::new(),
        end: Ok(()),
        unprocessed: false,
        at: At(0),
        before: Written(line.output().len()),
        before_calls: Boundary(line.count()),
        after: Written(0),
        calls: Boundary(0),
        ended: (Boundary(0), Boundary(0)),
        taken: Vec::new(),
        resumed: None,
    };
    let result = async {
        let mut response = watch.until(client.send(request)).await?;
        heard.status = Some(response.status.as_u16());
        if let Some((clock, pause)) = pause {
            clock.sleep_until(clock.now() + ms(pause)).await;
            heard.resumed = Some(At(line.now()));
        }
        while let Some(chunk) = watch.until(response.chunk()).await? {
            straumr_fuzz_engine::turn();
            heard.taken.push(At(line.now()));
            heard.body.extend(chunk);
        }
        Ok::<_, straumr_http::Error>(())
    };
    let end = result.await;
    heard.calls = Boundary(line.count());
    let last = if watch.just { watch.since } else { heard.calls };
    heard.ended = (watch.since, last);
    heard.after = Written(line.output().len());
    heard.end = end.map_err(|error| {
        heard.unprocessed = error.unprocessed();
        let mut next = std::error::Error::source(&error);
        let mut kind = None;
        while let Some(source) = next {
            straumr_fuzz_engine::turn();
            kind = source.downcast_ref::<io::Error>().map(io::Error::kind);
            if kind.is_some() {
                break;
            }
            next = source.source();
        }
        (error.kind(), kind)
    });
    heard.at = At(line.now());
    heard
}
type Pause<'a> = Option<(&'a Virtual, u64)>;

fn request(plan: Plan, line: &Line, asked: &Asked) -> Request {
    const URL: &str = "http://peer.invalid/";
    if !plan.expects {
        return Request::builder(Method::GET, URL).build().unwrap();
    }
    let body = Witness {
        line: line.clone(),
        left: UPLOAD,
        asked: Arc::clone(asked),
    };
    let body = Body::stream(body, Some(UPLOAD as u64));
    Request::builder(Method::POST, URL)
        .body(body)
        .expect_continue()
        .build()
        .unwrap()
}

/// Another connection, on which nothing goes wrong.
fn clean(clock: Arc<Virtual>) -> Line {
    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nright".to_vec();
    Line::new(Wire::new(&[]), clock, ms(0)).gated(Gate {
        when: asked,
        parts: vec![(10, answer)],
        end: None,
    })
}

fn pump(data: &[u8], marks: &mut Marks) {
    let mut input = Input(data);
    let plan = Plan::read(&mut input);
    let pieces = usize::from(input.byte() % 5);
    let sizes: Vec<usize> = (0..pieces)
        .map(|_| 1 + usize::from(input.byte() % 60))
        .collect();
    let mut faults = Faults::read(&mut input);
    if let Some(broken) = &mut faults.breaks {
        // What was never on its way can be sent again on another connection.
        broken.after = broken.after.max(1);
    }
    let script = if plan.h2 {
        Script::http2(plan, &sizes)
    } else {
        Script::http1(plan, &sizes)
    };
    let parts = Parts::cut(&mut input, &script.bytes);
    let clock = Virtual::new(false, straumr_fuzz_engine::turn);
    let shared = || Arc::<Virtual>::clone(&clock);
    let end = faults
        .last
        .end()
        .map(|end| (parts.last() + faults.last_after, end));
    // No stream is answered before it is there.
    let gate = Gate {
        when: match (plan.h2, plan.second) {
            (false, _) => asked,
            (true, false) => |output, _| streams(output) >= 1,
            (true, true) => |output, _| streams(output) >= 2,
        },
        parts: parts.0.clone(),
        end,
    };
    let mut wire = faults.wire(false);
    if plan.h2 {
        wire.push(ms(0), SETTINGS);
    }
    let made = Arc::new(AtomicUsize::new(0));
    let time = Counting {
        clock: shared(),
        calls: Arc::clone(&made),
    };
    let line = Line::new(wire, Arc::new(time), faults.step()).gated(gate);
    let known = (
        plan,
        &faults,
        "yields become deferrals",
        &parts,
        &script.exchanges,
    );
    let _known = Said(&known);
    let _story = Story(&line);

    let other = clean(shared());
    let (protocol, policy) = if plan.h2 {
        (
            HttpProtocol::Http2,
            ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        )
    } else {
        (HttpProtocol::Http1, ProtocolPolicy::Http1)
    };
    let mut limits = ClientLimits::default();
    if plan.slow {
        limits.h1_read_ahead = straumr_http::ReadAheadBytes::new(READ_AHEAD).unwrap();
    }
    let config = Config {
        clock: Some(straumr_base::Shared::new(shared())),
        connector: straumr_base::Shared::new(Arc::new(Lines {
            lines: Mutex::new([line.clone(), other.clone()].into()),
            protocol,
        })),
        protocol: policy,
        head_timeout: straumr_base::time::Timeout::After(ms(HEAD)),
        idle_timeout: straumr_base::time::Timeout::After(ms(IDLE)),
        total_timeout: straumr_base::time::Timeout::After(ms(TOTAL.0)),
        continue_timeout: straumr_base::time::Timeout::After(ms(CONTINUE)),
        limits,
        ..Config::default()
    };

    let asked = Asked::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        // The caller has its turn between any two of the connection.
        .event_interval(1)
        .build()
        .unwrap();
    let (heard, again) = runtime.block_on(async {
        let client = Client::try_tokio(config).unwrap();
        // The runtime's own time stands still while any of its tasks has something to do.
        let idle = || tokio::time::sleep(ms(1));
        let time = async {
            loop {
                straumr_fuzz_engine::turn();
                idle().await;
                assert!(clock.advance(), "nobody is woken any more");
            }
        };
        let pause: Pause<'_> = plan.slow.then_some((&*clock, plan.pause));
        let work = async {
            let first = exchange(&client, request(plan, &line, &asked), &line, &made, pause);
            let mut heard = Vec::new();
            if plan.h2 && plan.second {
                let second = exchange(&client, request(plan, &line, &asked), &line, &made, None);
                let (first, second) = future::zip(first, second).await;
                heard.extend([first, second]);
            } else {
                heard.push(first.await);
            }
            let again = if !plan.h2 && plan.second && heard[0].end.is_ok() {
                let request = Request::get("http://peer.invalid/again").build().unwrap();
                Some(exchange(&client, request, &line, &made, None).await)
            } else {
                None
            };
            (heard, again)
        };
        let heard = future::or(work, time).await;
        // What the connection does by itself.
        drop(client);
        for _ in 0..8 {
            idle().await;
            clock.advance();
        }
        heard
    });
    let asked = std::mem::take(&mut *asked.lock().unwrap());
    let case = Case {
        plan,
        faults: &faults,
        parts: &parts,
        script: &script,
        line: &line,
        other: &other,
        asked,
    };
    case.check(&heard, again.as_ref(), marks);
}

struct Case<'a> {
    plan: Plan,
    faults: &'a Faults,
    parts: &'a Parts,
    script: &'a Script,
    line: &'a Line,
    other: &'a Line,
    /// When the body of the request was read.
    asked: Vec<(At, Boundary)>,
}

/// Every exchange must have a reason. What more can be predicted
/// depends on the cost of deferrals and the room available to the reader.
enum Prediction {
    Bounded,
    Room(Option<At>),
    Exact(Expected),
}

impl Case<'_> {
    fn prediction(&self, x: usize, heard: &Heard) -> Prediction {
        if !self.faults.timed() {
            return Prediction::Bounded;
        }
        let arrivals = self.arrivals(heard);
        let pause = if self.plan.slow { self.plan.pause } else { 0 };
        let mut model = expected(self.script, x, self.plan.status(x) == 413, &arrivals, pause);
        if self.plan.slow && self.fills(x, &model, &arrivals) && !self.unanswered(x, heard, &model)
        {
            Prediction::Room(model.answered)
        } else {
            model.read_from(pause);
            Prediction::Exact(model)
        }
    }

    /// All as the caller of this exchange could have it.
    fn arrivals(&self, heard: &Heard) -> Arrivals {
        let calls = &self.line.calls()[..heard.calls.0];
        // If it never came to that, nothing comes.
        let from = self.line.gate_opened().map(At);
        let mut parts = Vec::new();
        let mut there = ScriptBytes(0);
        for (at, bytes) in &self.parts.0 {
            there.0 += bytes.len();
            parts.extend(from.map(|from| (from + *at, there)));
        }
        let end = self.parts.last() + self.faults.last_after;
        let ends = from.filter(|_| self.faults.last != Last::Silence);
        let loss = loss_of(calls);
        let ended = calls.iter().position(|call| {
            call.way == Way::Read && matches!(call.came, Came::Bytes(0) | Came::Failed(_))
        });
        Arrivals {
            parts,
            end: ends.map(|from| (from + end, self.faults.last)),
            loss: loss.map(|at| At(calls[at.0].at)),
            ended_first: ended.is_some_and(|ended| loss.is_none_or(|loss| loss.0 > ended)),
            surplus: !self.plan.h2 && self.surplus(calls),
            uploaded: !self.plan.expects || self.sent_body(heard),
            writes: self.writes(calls).collect(),
        }
    }

    fn check(&self, heard: &[Heard], again: Option<&Heard>, marks: &mut Marks) {
        let _heard = Said(&(heard, again, &self.asked));
        let calls = self.line.calls();
        if let Some(loss) = loss_of(&calls) {
            for call in &calls[loss.after().0..] {
                assert_eq!(call.way, Way::Read, "output behind a loss");
            }
        }
        for (x, heard) in heard.iter().enumerate() {
            self.has_a_reason(x, heard, marks);
            if !self.begun_by(x, heard) {
                assert!(heard.end.is_err());
                continue;
            }
            match self.prediction(x, heard) {
                Prediction::Bounded => self.bounded(x, heard, marks),
                Prediction::Room(answered) => self.read_slowly(x, heard, answered, marks),
                Prediction::Exact(model) => self.follows(x, heard, &model, marks),
            }
        }
        if self.plan.expects {
            self.upload(&self.arrivals(&heard[0]), again, marks);
        }
        if let Some(again) = again {
            self.second(again, marks);
        }
    }

    /// Whether the body can be more than there is room for before the reader begins. Nothing is read
    /// any more once more than half of that is taken.
    /// It is `expected` if there is room, and what comes after the end of that fills nothing.
    fn fills(&self, x: usize, expected: &Expected, arrivals: &Arrivals) -> bool {
        let begins = expected.answered.map_or(At(0), |at| at + self.plan.pause);
        let begins = begins.min(expected.at);
        let parts = arrivals.parts.iter();
        let there = parts.take_while(|(at, _)| *at <= begins).last();
        let there = there.map_or(ScriptBytes(0), |(_, there)| *there);
        self.script.exchanges[x].body(there).1.len() > READ_AHEAD / 2
    }

    /// How much of the script was read by these calls.
    fn read(&self, calls: &[Call]) -> ScriptBytes {
        let read = Boundary(calls.len())
            .last()
            .map_or(ByteCount(0), |last| read_by(calls, last));
        let settings = if self.plan.h2 { SETTINGS.len() } else { 0 };
        ScriptBytes(read.0.saturating_sub(settings))
    }

    fn surplus(&self, calls: &[Call]) -> bool {
        let complete = self.script.exchanges[0].complete;
        complete.is_some_and(|complete| {
            let read = read_of(calls, ByteCount(complete.0));
            read.is_some_and(|read| read_by(calls, read) > ByteCount(complete.0))
        })
    }

    fn sent_body(&self, heard: &Heard) -> bool {
        request_body(&self.line.output()[..heard.after.0]) == [b'u'; UPLOAD]
    }

    /// Whether the request had gone out by then. On HTTP/2 they go in their order.
    fn begun_by(&self, x: usize, heard: &Heard) -> bool {
        !self.plan.h2 || streams(&self.line.output()[..heard.after.0]) > x
    }

    fn lost_by(&self, heard: &Heard) -> bool {
        loss_of(&self.line.calls()[..heard.calls.0]).is_some()
    }

    /// Whether what was read since puts off the limit.
    fn goes_on(&self, x: usize, then: &Expected, read: ScriptBytes) -> bool {
        if then.answered.is_none() {
            return read >= self.script.exchanges[x].head;
        }
        let read = read.0.min(self.script.owner.len()).max(then.there.0);
        self.script.owner[then.there.0..read].contains(&Some(x))
    }

    /// When a read brought anything of this exchange.
    fn progress(&self, x: usize, calls: &[Call]) -> Vec<At> {
        let mut skip = if self.plan.h2 { SETTINGS.len() } else { 0 };
        let mut owner = &self.script.owner[..];
        let mut progress = Vec::new();
        for call in calls {
            let (Way::Read, Came::Bytes(n)) = (call.way, call.came) else {
                continue;
            };
            let (skipped, n) = (n.min(skip), n.saturating_sub(skip));
            skip -= skipped;
            let (read, rest) = owner.split_at(n.min(owner.len()));
            owner = rest;
            if read.contains(&Some(x)) {
                progress.push(At(call.at));
            }
        }
        progress
    }

    /// When the transport took output that counts as progress. That is what has the connection to
    /// itself, and over HTTP/2 only the body of a request, which no plan has there.
    fn writes(&self, calls: &[Call]) -> impl Iterator<Item = At> {
        let calls = calls.iter().filter(|_| !self.plan.h2);
        let taken = calls
            .filter(|call| call.way == Way::Write && matches!(call.came, Came::Bytes(n) if n > 0));
        taken.map(|call| At(call.at))
    }

    /// The calls that the connection can have known of when it ended this exchange. What it read
    /// between that and the turn of the caller explains nothing.
    fn verdicts<'c>(&self, heard: &Heard, all: &'c [Call]) -> impl Iterator<Item = &'c [Call]> {
        heard
            .ended
            .0
            .through(heard.ended.1)
            .map(|calls| calls.prefix(all))
    }

    /// Whether the connection can have found behind these calls that a limit was over which ended
    /// at `first` or up to `last`. It judges as of the beginning of a step, which is when that step
    /// reads. A step without a read has a body in store, and neither of these limits runs then.
    /// After a loss it is that which is told, and an end is told before any limit.
    fn out_of_time(&self, calls: &[Call], first: At, last: At) -> bool {
        let judged = calls.iter().rfind(|call| call.way == Way::Read);
        let judged = judged
            .is_some_and(|call| (first..=last + STEPS * held(self.faults)).contains(&At(call.at)));
        judged && loss_of(calls).is_none() && !ended(calls)
    }

    /// The same for the time without progress. All that was given to the caller has to be taken
    /// before that runs, and starts it again. It could end an upload before the head too, but not
    /// one of a [`Plan`]: the body is asked for within 500 ms and [`STEPS`] calls of 31 ms, there is
    /// room by 2550 ms, and writes are held off three times in a row at most.
    ///
    /// Some if so, and whether it was judged behind the end of that time.
    fn stood_still(&self, x: usize, heard: &Heard, calls: &[Call]) -> Option<bool> {
        let answer = &self.script.exchanges[x];
        let read = self.read(calls);
        let (whole, all) = answer.body(read);
        let since = self.progress(x, calls).into_iter();
        let since = since.chain(self.writes(calls)).chain(heard.taken.clone());
        let until = since.max().unwrap_or_default() + IDLE;
        let still = heard.status.is_some()
            && answer.complete.is_none_or(|complete| read < complete)
            && heard.body.starts_with(&whole)
            && all.starts_with(&heard.body)
            && self.out_of_time(calls, until, until);
        let judged = calls.iter().rfind(|call| call.way == Way::Read);
        still.then(|| judged.is_some_and(|call| At(call.at) > until))
    }

    /// When all of the head was read.
    fn head_read(&self, x: usize, calls: &[Call]) -> At {
        let head = self.script.exchanges[x].head;
        let read = (0..calls.len()).find(|&at| self.read(&calls[..=at]) >= head);
        At(calls[read.unwrap()].at)
    }

    /// Whatever goes wrong and however long it takes, all that is given was read before, and an end
    /// was seen or is due.
    fn has_a_reason(&self, x: usize, heard: &Heard, marks: &mut Marks) {
        let answer = &self.script.exchanges[x];
        let all = self.line.calls();
        let calls = &all[..heard.calls.0];
        let read = self.read(calls);
        if let Some(status) = heard.status {
            assert_eq!(status, self.plan.status(x));
            assert!(read >= answer.head, "a head that nobody has read");
        }
        let (_, body) = answer.body(read);
        assert!(body.starts_with(&heard.body), "bytes that nobody has read");
        let ended = |of: &[Last]| of.contains(&self.faults.last) && ended(calls);
        let complete = match answer.complete {
            Some(complete) => read >= complete,
            None => read >= answer.head && ended(&[Last::Eof]),
        };
        let loss = loss_of(calls);
        let lost = loss.is_some();
        // How long it can take to judge the time and to tell the caller.
        let late = 2 * STEPS * held(self.faults);
        // Whoever sleeps hears nothing meanwhile.
        assert!(heard.at <= TOTAL.max(heard.resumed.unwrap_or_default()) + late);
        // That limit is the caller's own, and is over whatever the connection has to say.
        let total = matches!(heard.end, Err((ErrorKind::TotalTimeout, _)));
        assert_eq!(heard.at >= TOTAL, total, "the time for all of it");
        if heard.status.is_some() {
            let head = self.head_read(x, calls);
            assert!(
                head <= self.begun(x) + HEAD + late,
                "a head that is too late"
            );
            let until = loss.map(|loss| At(calls[loss.0].at) + ANSWER + late);
            assert!(
                until.is_none_or(|until| head <= until),
                "a last answer that is too late"
            );
        }
        let kind = match heard.end {
            Ok(()) => {
                assert!(self.plan.h2 || !self.surplus(calls), "more than an answer");
                assert!(complete, "an end that nobody has read");
                assert_eq!(heard.body, body, "a body that was cut short");
                if !self.plan.slow {
                    self.kept_going(x, heard, calls, late);
                }
                return;
            }
            Err((kind, _)) => kind,
        };
        let eof = Last::Fails(io::ErrorKind::UnexpectedEof);
        let reason = match kind {
            ErrorKind::TotalTimeout => total,
            ErrorKind::HeadTimeout => {
                let (first, last) = (self.begun(0) + HEAD, self.begun(x) + HEAD);
                let mut verdicts = self.verdicts(heard, &all);
                heard.status.is_none()
                    && verdicts.any(|calls| {
                        self.read(calls) < answer.head && self.out_of_time(calls, first, last)
                    })
            }
            ErrorKind::IdleTimeout => {
                let mut verdicts = self.verdicts(heard, &all);
                let verdict = verdicts
                    .find_map(|then| self.stood_still(x, heard, then).map(|late| (then, late)));
                if let Some((then, late)) = verdict {
                    if late {
                        marks.reached("idle timeout told late");
                    }
                    // The connection kept reading for another stream before
                    // the caller heard the timeout. Only bytes belonging to
                    // this stream would have invalidated the earlier verdict.
                    if self.plan.h2
                        && self.plan.second
                        && self.script.owner[self.read(then).0..read.0].contains(&Some(x))
                    {
                        marks.reached("stream data after idle timeout");
                    }
                }
                verdict.is_some()
            }
            ErrorKind::OriginTls => ended(&[Last::Alert]),
            ErrorKind::Truncated => ended(&[Last::Eof, eof]),
            ErrorKind::Protocol => !self.plan.h2 && self.surplus(calls),
            ErrorKind::UploadCutShort => {
                self.plan.expects && complete && heard.status == Some(200) && !self.sent_body(heard)
            }
            ErrorKind::ConnectionClosed => !self.begun_by(x, heard),
            ErrorKind::Transport => {
                lost || matches!(self.faults.last, Last::Fails(_)) && ended(&[self.faults.last])
            }
            _ => false,
        };
        assert!(reason, "{kind:?} without a reason");
        // Of one exchange nothing is read any more once it has failed.
        if !self.plan.h2 && complete {
            use ErrorKind::{Protocol, TotalTimeout, UploadCutShort};
            let known = matches!(kind, Protocol | UploadCutShort | TotalTimeout);
            assert!(known || self.surplus(calls), "{kind:?} for a whole answer");
        }
    }

    /// The answer never stood still for longer than it may.
    fn kept_going(&self, x: usize, heard: &Heard, calls: &[Call], late: u64) {
        let head = self.head_read(x, calls);
        let loss = loss_of(calls).map(|loss| At(calls[loss.0].at));
        let mut reads = self.progress(x, calls);
        if self.script.exchanges[x].complete.is_none() {
            // The end of the input is the last word of this answer.
            let end = calls.iter().rfind(|call| call.way == Way::Read);
            reads.extend(end.map(|call| At(call.at)));
        }
        // These start the time without progress again, but not that for the last answer.
        let others: Vec<At> = self.writes(calls).chain(heard.taken.clone()).collect();
        for &at in reads.iter().filter(|&&at| at > head) {
            let last = |of: &[At]| {
                let before = of.iter().copied().filter(|&before| before < at);
                before.max().unwrap_or_default().max(head)
            };
            let before = last(&reads);
            assert!(
                at <= before.max(last(&others)) + IDLE + late,
                "a body that stood still"
            );
            let until = loss.map(|loss| loss.max(before) + ANSWER + late);
            assert!(
                until.is_none_or(|until| at <= until),
                "a last word that is too late"
            );
        }
    }

    /// When the connection took a request on: once a read had found nothing that was there before
    /// it.
    fn begun(&self, x: usize) -> At {
        let (calls, output) = (self.line.calls(), self.line.output());
        let write = calls
            .iter()
            .find(|call| call.way == Way::Write && (x == 0 || streams(&output[..call.output]) > x));
        // If it never did, only the time of the whole call is there to end it.
        write.map_or(TOTAL, |call| At(call.at))
    }

    fn lost(&self) -> (ErrorKind, Option<io::ErrorKind>) {
        let kind = self.faults.breaks.map(|breaks| breaks.kind);
        (ErrorKind::Transport, kind)
    }

    fn end(&self, heard: &Heard) -> End {
        match heard.end {
            Ok(()) => End::Done,
            Err(end) if self.lost_by(heard) && end == self.lost() => End::Lost,
            Err((kind, _)) => End::Failed(kind),
        }
    }

    /// What it can be as well, by what the connection had read. A limit only comes before what was
    /// not read yet.
    fn ties<'e>(
        &self,
        x: usize,
        heard: &Heard,
        expected: &'e Expected,
    ) -> impl Iterator<Item = &'e Expected> {
        let all = self.line.calls();
        let ties = expected.ties.iter().filter(move |(tie, then)| {
            self.verdicts(heard, &all).any(|calls| match tie {
                Tie::More(more) => {
                    let read = self.read(calls);
                    read < *more && !self.goes_on(x, then, read)
                }
                Tie::End => !ended(calls),
                Tie::Loss => loss_of(calls).is_none(),
            })
        });
        ties.map(|(_, tie)| tie)
    }

    /// Whether a limit was over just as the head came, and before that was read. Then there is
    /// nothing for a slow reader, and all is as it is for any other.
    fn unanswered(&self, x: usize, heard: &Heard, expected: &Expected) -> bool {
        heard.status.is_none()
            && self.ties(x, heard, expected).any(|tie| {
                tie.answered.is_none() && tie.at == heard.at && tie.ends.contains(&self.end(heard))
            })
    }

    fn bounded(&self, x: usize, heard: &Heard, marks: &mut Marks) {
        // Reads that are put off for long do not put off the limits. Only the time for all of it
        // can keep a head that was read from the caller.
        let calls = self.line.calls();
        let total = matches!(heard.end, Err((ErrorKind::TotalTimeout, _)));
        let kept = total && self.read(&calls[..heard.calls.0]) >= self.script.exchanges[x].head;
        if heard.status.is_none() && !kept {
            let loss = loss_of(&calls).map(|at| At(calls[at.0].at) + ANSWER);
            let until = (self.begun(x) + HEAD).min(loss.unwrap_or(At(u64::MAX)));
            assert!(heard.at <= until + 2 * STEPS * held(self.faults), "{until}");
            marks.reached("held off");
        }
    }
    fn follows(&self, x: usize, heard: &Heard, expected: &Expected, marks: &mut Marks) {
        let end = self.end(heard);
        let fits = |expected: &&Expected| {
            expected.ends.contains(&end)
                && expected.at == heard.at
                && expected.answered.is_some() == heard.status.is_some()
        };
        let found = std::iter::once(expected)
            .chain(self.ties(x, heard, expected))
            .find(fits);
        let expected = found.unwrap_or_else(|| panic!("{end:?} and not {expected:?}"));
        let (whole, all) = self.script.exchanges[x].body(expected.there);
        assert!(all.starts_with(&heard.body), "more than there was");
        if heard.status.is_some() {
            assert!(heard.body.starts_with(&whole), "less than there was");
        }
        let lossy = self.lost_by(heard);
        marks.reached(match (end, lossy) {
            (End::Done, true) => "answer behind a loss",
            (End::Done, false) => "answer",
            (End::Lost, _) if expected.answered.is_some() => "body cut by a loss",
            (End::Lost, _) if heard.at == At(HEAD) => "head timeout behind a loss",
            (End::Lost, _) => "no answer behind a loss",
            (End::Failed(ErrorKind::UploadCutShort), _) => "cut short",
            (End::Failed(ErrorKind::HeadTimeout), _) => "head timeout",
            (End::Failed(ErrorKind::IdleTimeout), _) => "idle timeout",
            (End::Failed(ErrorKind::TotalTimeout), _) => "total timeout",
            (End::Failed(ErrorKind::OriginTls), true) => "alert behind a loss",
            _ => "broken off",
        });
        if x == 1 {
            marks.reached("second stream");
        }
    }

    /// While there is no room for more the time of the server stands still, and all that came
    /// meanwhile is given.
    fn read_slowly(&self, x: usize, heard: &Heard, answered: Option<At>, marks: &mut Marks) {
        let answer = &self.script.exchanges[x];
        let Some(answered) = answered else {
            return;
        };
        let from = self.line.gate_opened().map(At).unwrap();
        let resumed = answered + self.plan.pause;
        let complete = answer
            .complete
            .filter(|&complete| self.parts.bytes().len() >= complete.0);
        let Some(complete) = complete else {
            // All that there will ever be has come before the reader begins, and nothing is lost. Then
            // the end is what it would be with room for it, seen from there on.
            let last = from + self.parts.last();
            let silent = self.faults.last == Last::Silence;
            if silent && last <= resumed && resumed + IDLE < TOTAL && !self.lost_by(heard) {
                let (_, all) = answer.body(ScriptBytes(self.parts.bytes().len()));
                assert_eq!(heard.body, all, "less than there was");
                assert_eq!(heard.end, Err((ErrorKind::IdleTimeout, None)));
                assert_eq!(
                    heard.at,
                    resumed + IDLE,
                    "its time began before it had room"
                );
                marks.reached("room, and no more");
            }
            return;
        };
        let came_with = self
            .parts
            .0
            .iter()
            .take_while(|(at, _)| from + *at <= answered);
        let there = came_with.map(|(_, bytes)| bytes.len()).sum();
        let full = answer.body(ScriptBytes(there)).1.len() >= 32;
        if full && from + self.parts.arrival(complete.0) <= resumed && resumed < TOTAL {
            assert_eq!(heard.end, Ok(()), "it was all there");
            assert_eq!(heard.at, resumed);
            if self.lost_by(heard) && resumed > answered + ANSWER {
                marks.reached("room behind a loss");
            } else {
                marks.reached("room");
            }
        }
    }

    /// The body of a request is not touched if the answer is there first, and sent without being
    /// asked for if nothing comes.
    fn upload(&self, arrivals: &Arrivals, again: Option<&Heard>, marks: &mut Marks) {
        // From when the connection took the request on.
        let until = self.begun(0) + CONTINUE;
        let step = held(self.faults);
        let last = until + STEPS * step;
        let head = self.script.exchanges[0].head;
        let asked = self.asked.first().copied();
        if let Some((asked, before)) = asked {
            assert!(
                (until..=last).contains(&asked) && asked < TOTAL,
                "{asked} {until}"
            );
            let answered = read_of(&self.line.calls(), ByteCount(head.0));
            assert!(
                answered.is_none_or(|read| !before.includes(read)),
                "it was answered"
            );
        }
        if last >= TOTAL {
            return;
        }
        let answered = arrivals.parts.iter().find(|(_, n)| *n >= head);
        let ended = arrivals.end.map(|(at, _)| at);
        let settled = answered.map(|(at, _)| *at);
        let settled = settled.into_iter().chain(ended).chain(arrivals.loss).min();
        if settled.is_none_or(|at| at > last) {
            assert!(asked.is_some(), "the body never goes out");
            marks.reached("upload");
        } else if self.faults.timed() && settled < Some(until) {
            assert!(self.asked.is_empty(), "a body that nobody wants is read");
            // Include late writes after the caller finished, up to the next GET.
            let output = self.line.output();
            let end = again.map_or(output.len(), |next| next.before.0);
            assert_eq!(request_body(&output[..end]), b"");
            marks.reached("no upload");
        }
    }

    /// What nobody has asked for is not the answer to the next request.
    fn second(&self, again: &Heard, marks: &mut Marks) {
        let Some(complete) = self.script.exchanges[0].complete else {
            return;
        };
        // Later it cannot be told from an answer.
        let came = self.parts.bytes().len() > complete.0;
        if !came || self.parts.arrival(complete.0) != self.parts.arrival(complete.0 + 1) {
            return;
        }
        assert_eq!(
            Written(self.line.output().len()),
            again.before,
            "sent where nothing can be trusted"
        );
        // Nor was that tried, and refused.
        let since = &self.line.calls()[again.before_calls.until(again.calls)];
        assert!(
            !since.iter().any(|call| call.way == Way::Write),
            "nothing more is to be sent there"
        );
        if again.end == Err((ErrorKind::ConnectionClosed, None)) {
            // It had not begun when the connection went, and nobody makes it again.
            assert!(again.unprocessed && self.other.output().is_empty());
        } else {
            assert_eq!((again.status, again.end), (Some(200), Ok(())));
            assert_eq!(again.body, b"right");
        }
        marks.reached("surplus");
    }
}

fn seed(plan: [u8; 2], sizes: &[u8], faults: Header, answers: &[u8], cuts: &[(u8, u8)]) -> Vec<u8> {
    let mut seed = plan.to_vec();
    seed.push(u8::try_from(sizes.len()).unwrap());
    seed.extend(sizes);
    faults.cuts(seed, answers, cuts, false)
}

const ANSWERS: &[u8] = &[
    code(0x20, Cue::PutOff),
    code(0x30, Cue::Interrupted),
    code(0xFF, Cue::Take(usize::MAX)),
    code(0x70, Cue::Take(1)),
];

type Marked = &'static [&'static str];
fn cases() -> Vec<(&'static str, Vec<u8>, Marked)> {
    let none = Header::default();
    let says = Header {
        broken: 3,
        after: 1,
        ..Header::default()
    };
    // Both streams have begun by then.
    let later = Header {
        broken: 3,
        after: 126,
        ..Header::default()
    };
    let breaks = Header {
        broken: 1,
        after: 20,
        ..Header::default()
    };
    let of = |name, plan, faults, cuts: &[(u8, u8)], marks: Marked| {
        (name, seed(plan, &[4, 40], faults, ANSWERS, cuts), marks)
    };
    vec![
        of(
            "length",
            [0, 0],
            none,
            &[(5, 9), (5, 33), (5, 200)],
            &["answer"],
        ),
        of(
            "chunked",
            [0x0A, 0],
            none,
            &[(5, 9), (5, 70), (5, 200)],
            &["answer"],
        ),
        of(
            "to the end",
            [0x10, 0],
            Header {
                last: 1,
                delay: 9,
                ..Header::default()
            },
            &[(5, 200)],
            &["answer"],
        ),
        of(
            "cut off",
            [0, 0],
            Header {
                last: 1,
                delay: 9,
                ..Header::default()
            },
            &[(5, 60)],
            &["broken off"],
        ),
        of(
            "an answer behind a loss",
            [2, 0],
            says,
            &[(60, 40), (30, 50), (90, 200)],
            &["answer behind a loss"],
        ),
        of(
            "a write fails",
            [2, 0],
            breaks,
            &[(60, 40), (30, 50), (90, 200)],
            &["answer behind a loss"],
        ),
        of(
            "too late",
            [2, 0],
            breaks,
            &[(60, 28), (60, 200)],
            &["no answer behind a loss"],
        ),
        of(
            "a body that stops",
            [2, 0],
            says,
            &[(60, 80), (120, 200)],
            &["body cut by a loss"],
        ),
        of(
            "an alert explains it",
            [0, 0],
            Header {
                broken: 2,
                after: 1,
                last: 5,
                delay: 9,
                ..Header::default()
            },
            &[],
            &["alert behind a loss"],
        ),
        of(
            "no head",
            [2, 0],
            none,
            &[(60, 30), (255, 1), (255, 1), (255, 200)],
            &["head timeout"],
        ),
        of(
            "no more body",
            [0, 0],
            none,
            &[(60, 60), (250, 1), (250, 1)],
            &["idle timeout"],
        ),
        of(
            "for ever",
            [0, 0],
            none,
            &[
                (250, 60),
                (250, 1),
                (250, 1),
                (250, 1),
                (250, 1),
                (250, 1),
                (250, 1),
                (250, 1),
                (250, 1),
            ],
            &["total timeout"],
        ),
        of(
            "no room",
            [0, 0],
            Header {
                broken: 3,
                after: 30,
                full_after: 20,
                until: 200,
                ..Header::default()
            },
            &[(5, 200)],
            &["answer behind a loss"],
        ),
        of(
            "held off",
            [0, 0],
            Header {
                broken: 3,
                after: 30,
                hold: 1,
                from: 1,
                repeats: 20,
                cost: 9,
                ..Header::default()
            },
            &[(5, 200)],
            &["held off"],
        ),
        // Without a length and without an end. Behind the head each look is held off and costs time, so
        // it is judged behind the end of the time without progress, but not by more than a turn.
        (
            "held off beyond the idle timeout",
            Header {
                from: 5,
                repeats: 200,
                cost: 4,
                ..Header::default()
            }
            .cuts(
                vec![0x50, 60, 0],
                &[
                    code(32, Cue::PutOff),
                    code(44, Cue::Interrupted),
                    code(255, Cue::Take(usize::MAX)),
                    code(112, Cue::Take(1)),
                    code(32, Cue::PutOff),
                    code(44, Cue::Interrupted),
                    code(255, Cue::Take(usize::MAX)),
                    code(112, Cue::Take(1)),
                    code(0, Cue::Yielded),
                    code(0, Cue::Yielded),
                    code(0, Cue::Yielded),
                    code(0, Cue::Yielded),
                    code(0, Cue::Yielded),
                    code(0, Cue::Yielded),
                    code(4, Cue::Yielded),
                    code(32, Cue::PutOff),
                    code(46, Cue::Interrupted),
                    code(255, Cue::Take(usize::MAX)),
                ],
                &[],
                true,
            ),
            &["idle timeout told late"],
        ),
        of(
            "a slow reader",
            [0x40, 250],
            none,
            &[(5, 80), (100, 200)],
            &["room"],
        ),
        of(
            "a slow reader behind a loss",
            [0x40, 250],
            says,
            &[(5, 80), (100, 200)],
            &["room behind a loss"],
        ),
        of(
            "surplus",
            [0x20, 0],
            none,
            &[(5, 84), (0, 250)],
            &["answer", "surplus"],
        ),
        of(
            "refused before the body",
            [0x84, 0],
            none,
            &[(5, 250)],
            &["answer", "no upload"],
        ),
        of(
            "nobody asks for the body",
            [0x80, 0],
            none,
            &[(100, 250)],
            &["answer", "upload"],
        ),
        of(
            "streams",
            [0x23, 0],
            none,
            &[(5, 9), (5, 60), (5, 40), (9, 250)],
            &["answer", "second stream"],
        ),
        of(
            "streams behind a loss",
            [0x23, 0],
            later,
            &[(5, 9), (5, 80), (5, 40), (90, 250)],
            &["answer behind a loss", "second stream"],
        ),
        of(
            "one stream stops",
            [0x21, 0],
            later,
            &[(5, 40), (5, 80), (120, 250)],
            &["body cut by a loss", "second stream"],
        ),
        // The answer to the PING is what fails, half a second before the end of the other limit.
        of(
            "out of time behind a loss",
            [0x03, 0],
            Header {
                broken: 1,
                after: 110,
                ..Header::default()
            },
            &[(250, 0), (250, 0), (50, 17)],
            &["head timeout behind a loss"],
        ),
        // The same, but the failure comes just as the limit is over.
        of(
            "out of time with a loss",
            [0x03, 0],
            Header {
                broken: 1,
                after: 110,
                ..Header::default()
            },
            &[(250, 0), (250, 0), (100, 17)],
            &["head timeout behind a loss"],
        ),
        // All of the head is there with it, and nothing of the body.
        of(
            "an answer with the loss",
            [0x03, 0],
            Header {
                broken: 1,
                after: 110,
                ..Header::default()
            },
            &[(250, 0), (250, 0), (100, 41)],
            &["body cut by a loss"],
        ),
        // Another head comes behind the loss, and the time for the last answer is over before the
        // final one.
        of(
            "a hint is no answer",
            [2, 0],
            says,
            &[(90, 28), (20, 200)],
            &["no answer behind a loss"],
        ),
        (
            "a slow reader with room",
            seed([0x40, 250], &[2, 3], none, ANSWERS, &[(5, 80)]),
            &["answer"],
        ),
        // It would fill the room, but the time for the last word is over before.
        (
            "a slow reader and a late body",
            seed([0x40, 250], &[9], says, &[], &[(10, 38), (150, 10)]),
            &["body cut by a loss"],
        ),
        // The head of the request goes out, and two bytes of its body. The others find room only long
        // after the head of the answer, and start the time without progress again.
        (
            "an upload without room",
            seed(
                [0x80, 0],
                &[4, 40],
                Header {
                    full_after: 115,
                    until: 255,
                    ..Header::default()
                },
                &[],
                &[(60, 38), (250, 0), (60, 0), (60, 200)],
            ),
            &["answer", "upload"],
        ),
        // It has filled its room, and the server never sends the rest.
        of(
            "a slow reader and a body that stops",
            [0x40, 100],
            none,
            &[(5, 75)],
            &["room, and no more"],
        ),
        // The time without progress runs again from when the body is taken.
        (
            "a slow reader and no more",
            seed([0x50, 60], &[1, 1], none, ANSWERS, &[(0, 80)]),
            &["idle timeout"],
        ),
        of(
            "answered before the body",
            [0x80, 0],
            none,
            &[(5, 250)],
            &["cut short", "no upload"],
        ),
    ]
}

fn seeds() -> Vec<Seed> {
    let of = |(name, input, marks)| Seed::new(name, input, marks);
    let mut seeds: Vec<_> = cases().into_iter().map(of).collect();
    seeds.push(Seed::new(
        "stream data after idle timeout",
        // embedded: only seed witnessing "stream data after idle timeout" before mutation and regression replay.
        include_bytes!("../regressions/http_pump/more-of-a-stream-behind-its-idle-timeout"),
        &["stream data after idle timeout"],
    ));
    seeds
}

pub const TARGETS: &[straumr_fuzz_engine::Target] = &[straumr_fuzz_engine::Target {
    name: "http_pump",
    run: pump,
    words: &[],
    seeds,
    mutate: None,
}];
