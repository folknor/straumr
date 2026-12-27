//! The connections of the HTTP client over a transport that is put off, interrupted, without room,
//! fails for good and says a loss beside a read. The input describes answers of HTTP/1.1 and HTTP/2
//! and when their parts come, so that what the caller has to hear, and at which time, follows from it
//! without a second parser.

use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use futures_lite::future;
use straumr_fuzz_engine::{Marks, Seed, wire::Way, wire::Wire};
use straumr_http::{
    Body, Client, ClientLimits, Config, Connect, Connector, ErrorKind, Method, Protocol,
    ProtocolPolicy, Request, Target, TlsPeer, Transport,
};
use straumr_time::Clock;

use crate::line::{
    FAULTS, Faults, Gate, Input, Last, Line, NO_REST, Parts, Said, Story, Virtual, loss_of, ms,
    read_of,
};

const HEAD: u64 = 6_000;
const IDLE: u64 = 3_000;
const TOTAL: u64 = 20_000;
const CONTINUE: u64 = 500;
/// `straumr_time::LAST_ANSWER_TIME`.
const ANSWER: u64 = 1_000;
/// So many steps of the pump can go by before it judges the time, and as many again in the
/// poll that was under way.
const STEPS: u64 = 70;
const UPLOAD: usize = 8;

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
    fn status(self) -> u16 {
        if self.refused { 413 } else { 200 }
    }
}

/// What the server sends, and what of it belongs to which exchange.
#[derive(Default, Debug)]
struct Script {
    bytes: Vec<u8>,
    /// For each byte. What belongs to none keeps none going.
    owner: Vec<Option<usize>>,
    exchanges: Vec<Answer>,
    /// There is an answer behind the last that nobody has asked for.
    surplus: bool,
}

#[derive(Clone, Default, Debug)]
struct Answer {
    /// The first so many bytes of the script hold the final head.
    head: usize,
    /// The same for each piece of the body: from where to where, and its bytes.
    pieces: Vec<(usize, Vec<u8>)>,
    complete: Option<usize>,
}

impl Script {
    fn push(&mut self, owner: Option<usize>, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
        self.owner.resize(self.bytes.len(), owner);
    }

    fn piece(&mut self, x: usize, bytes: &[u8]) {
        self.exchanges[x]
            .pieces
            .push((self.bytes.len(), bytes.to_vec()));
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
        let head = format!("HTTP/1.1 {} X\r\n{framing}\r\n", plan.status());
        script.push(Some(0), head.as_bytes());
        script.exchanges[0].head = script.bytes.len();
        for (n, &size) in sizes.iter().enumerate() {
            if plan.framing == Framing::Chunked {
                script.push(Some(0), format!("{size:x}\r\n").as_bytes());
            }
            script.piece(0, &filled(n, size));
            if plan.framing == Framing::Chunked {
                script.push(Some(0), b"\r\n");
            }
        }
        if plan.framing == Framing::Chunked {
            script.push(Some(0), b"0\r\n\r\n");
        }
        if plan.framing != Framing::End {
            script.exchanges[0].complete = Some(script.bytes.len());
            if plan.second {
                script.surplus = true;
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
        let ping = [0, 0, 8, 6, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];
        for x in 0..count {
            if plan.interim {
                script.push(None, &ping);
                script.frame(x, 1, 4, &[0x08, 3, b'1', b'0', b'3']);
            }
            let head: &[u8] = if plan.refused {
                &[0x08, 3, b'4', b'1', b'3']
            } else {
                &[0x88]
            };
            script.frame(x, 1, 4, head);
            script.exchanges[x].head = script.bytes.len();
        }
        for (n, &size) in sizes.iter().enumerate() {
            for x in 0..count {
                script.frame(x, 0, 0, &filled(n, size));
            }
        }
        for x in 0..count {
            script.frame(x, 0, 1, &[]);
            script.exchanges[x].complete = Some(script.bytes.len());
        }
        script
    }

    fn frame(&mut self, x: usize, kind: u8, flags: u8, payload: &[u8]) {
        let stream = u8::try_from(2 * x + 1).unwrap();
        let len = u8::try_from(payload.len()).unwrap();
        // It is known whose frame it is once all of its header is there.
        self.push(None, &[0, 0, len, kind, flags, 0, 0, 0]);
        self.push((kind == 0).then_some(x), &[stream]);
        if kind == 0 {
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
const SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];

/// Whether there is a request, or as much of it as there will ever be.
fn asked(output: &[u8], lost: bool) -> bool {
    lost || output.ends_with(b"\r\n\r\n")
}

/// The number of HEADERS behind the preface of HTTP/2.
fn streams(output: &[u8]) -> usize {
    let mut rest = output.get(24..).unwrap_or_default();
    let mut count = 0;
    while let [a, b, c, kind, ..] = *rest {
        let len = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
        let Some(next) = rest.get(9 + len..) else {
            break;
        };
        count += usize::from(kind == 1);
        rest = next;
    }
    count
}

fn filled(n: usize, size: usize) -> Vec<u8> {
    vec![b'a' + u8::try_from(n).unwrap(); size]
}

impl Answer {
    /// The body in the first `n` bytes of the script: what has to be given on, and what can be.
    fn body(&self, n: usize) -> (Vec<u8>, Vec<u8>) {
        let (mut whole, mut all) = (Vec::new(), Vec::new());
        for (from, bytes) in &self.pieces {
            let there = n.saturating_sub(*from).min(bytes.len());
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

/// What the caller has to hear.
#[derive(Debug)]
struct Expected {
    /// More than one if they come at the same time.
    ends: Vec<End>,
    at: u64,
    /// How much of the script was there by then.
    there: usize,
    answered: Option<u64>,
}

/// The input as it comes: until when so many bytes are there, and the end.
struct Arrivals {
    parts: Vec<(u64, usize)>,
    end: Option<(u64, Last)>,
    loss: Option<u64>,
    /// The end was read before the driver heard of the loss.
    ended_first: bool,
}

fn expected(script: &Script, x: usize, arrivals: &Arrivals) -> Expected {
    let answer = &script.exchanges[x];
    let mut answered = None;
    let mut progress = 0;
    let mut there = 0;
    // Once the output is lost.
    let mut wait = None;
    // What is over first, at `now` or before.
    let limits = |answered: Option<u64>, progress: u64, wait: Option<u64>| {
        let mut limits = vec![(TOTAL, End::Failed(ErrorKind::TotalTimeout))];
        limits.push(match answered {
            None => (HEAD, End::Failed(ErrorKind::HeadTimeout)),
            Some(_) => (progress + IDLE, End::Failed(ErrorKind::IdleTimeout)),
        });
        limits.extend(wait.map(|wait| (wait, End::Lost)));
        limits
    };
    let over = |limits: Vec<(u64, End)>, there, answered| {
        let at = limits.iter().map(|&(at, _)| at).min().unwrap();
        let ends = limits.into_iter().filter(|&(end, _)| end == at);
        Expected {
            ends: ends.map(|(_, end)| end).collect(),
            at,
            there,
            answered,
        }
    };
    let mut events: Vec<(u64, Option<usize>)> = Vec::new();
    events.extend(arrivals.parts.iter().map(|&(at, n)| (at, Some(n))));
    events.extend(arrivals.end.map(|(at, _)| (at, None)));
    let mut loss = arrivals.loss;
    for (at, bytes) in events {
        // The loss comes before what is read with it.
        if let Some(lost) = loss.filter(|&lost| lost <= at) {
            let limits = limits(answered, progress, wait);
            if limits.iter().all(|&(end, _)| end > lost) {
                wait = Some(lost + ANSWER);
            }
            loss = None;
        }
        let limits = limits(answered, progress, wait);
        // What is there at the very end still counts, but not for the whole.
        if limits.iter().any(|&(end, _)| end < at) || at >= TOTAL {
            return over(limits, there, answered);
        }
        let Some(n) = bytes else {
            let (_, last) = arrivals.end.unwrap();
            // A body that goes on to the end has got there.
            let whole = answered.is_some() && answer.complete.is_none();
            let end = match last {
                Last::Eof if whole => End::Done,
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
            };
        };
        let own = script.owner[there..n].contains(&Some(x));
        there = n;
        if answer.head > 0 && n >= answer.head {
            if answered.is_none() {
                (answered, progress) = (Some(at), at);
            }
            if own {
                progress = at;
                wait = wait.map(|_| at + ANSWER);
            }
        }
        if let Some(complete) = answer.complete.filter(|&complete| n >= complete) {
            // What is read together with the end and belongs to nobody breaks the rules.
            let surplus = n > complete && script.exchanges.len() == 1 && script.surplus;
            let first = wait.map_or(End::Failed(ErrorKind::Protocol), |_| End::Lost);
            let broken = surplus.then_some(first);
            return Expected {
                ends: [End::Done].into_iter().chain(broken).collect(),
                at,
                there,
                answered,
            };
        }
    }
    if let Some(lost) = loss
        && limits(answered, progress, wait)
            .iter()
            .all(|&(end, _)| end > lost)
    {
        wait = Some(lost + ANSWER);
    }
    over(limits(answered, progress, wait), there, answered)
}

/// The lines of a client, one for each connection.
struct Lines {
    lines: Mutex<VecDeque<Line>>,
    protocol: Protocol,
}
impl Connector for Lines {
    fn connect(&self, _: Target) -> Connect<'_> {
        let line = self.lines.lock().unwrap().pop_front();
        Box::pin(async move {
            let Some(line) = line else {
                // It is out of time then.
                return std::future::pending().await;
            };
            let mut transport = Transport::origin(line, self.protocol);
            transport.tls_peer = Some(TlsPeer::Origin);
            Ok(transport)
        })
    }
}

/// The body of a request, and when it was asked for.
struct Witness {
    line: Line,
    left: usize,
    asked: Arc<Mutex<Vec<u64>>>,
}
impl futures_lite::AsyncRead for Witness {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.asked.lock().unwrap().push(self.line.now());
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
    at: u64,
}

async fn exchange(client: &Client, request: Request, line: &Line, pause: Pause<'_>) -> Heard {
    let mut heard = Heard {
        status: None,
        body: Vec::new(),
        end: Ok(()),
        at: 0,
    };
    let result = async {
        let mut response = client.send(request).await?;
        heard.status = Some(response.status.as_u16());
        if let Some((clock, pause)) = pause {
            clock.sleep_until(clock.now() + ms(pause)).await;
        }
        while let Some(chunk) = response.chunk().await? {
            heard.body.extend(chunk);
        }
        Ok::<_, straumr_http::Error>(())
    };
    let end = result.await;
    heard.end = end.map_err(|error| {
        let mut next = std::error::Error::source(&error);
        let mut kind = None;
        while let Some(source) = next {
            kind = source.downcast_ref::<io::Error>().map(io::Error::kind);
            if kind.is_some() {
                break;
            }
            next = source.source();
        }
        (error.kind(), kind)
    });
    heard.at = line.now();
    heard
}
type Pause<'a> = Option<(&'a Virtual, u64)>;

fn request(plan: Plan, line: &Line, asked: &Arc<Mutex<Vec<u64>>>) -> Request {
    const URL: &str = "http://peer.invalid/";
    if !plan.expects {
        return Request::new(Method::GET, URL).unwrap();
    }
    let body = Witness {
        line: line.clone(),
        left: UPLOAD,
        asked: Arc::clone(asked),
    };
    let body = Body::stream(body, Some(UPLOAD as u64));
    let mut request = Request::new(Method::POST, URL).unwrap().body(body);
    request.expect_continue = true;
    request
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

pub fn pump(data: &[u8], marks: &mut Marks) {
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
    let clock = Virtual::new(false);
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
    let line = Line::new(wire, shared(), faults.step()).gated(gate);
    let known = (plan, &faults, &parts, &script.exchanges);
    let _known = Said(&known);
    let _story = Story(&line);

    let other = clean(shared());
    let (protocol, policy) = if plan.h2 {
        (Protocol::Http2, ProtocolPolicy::Http2PriorKnowledgeOnHttp)
    } else {
        (Protocol::Http1, ProtocolPolicy::Http1)
    };
    let mut limits = ClientLimits::default();
    if plan.slow {
        limits.h1_read_ahead = 16;
    }
    let config = Config {
        clock: Some(shared()),
        connector: Arc::new(Lines {
            lines: Mutex::new([line.clone(), other].into()),
            protocol,
        }),
        protocol: policy,
        head_timeout: ms(HEAD),
        idle_timeout: ms(IDLE),
        total_timeout: ms(TOTAL),
        continue_timeout: ms(CONTINUE),
        limits,
        ..Config::default()
    };

    let asked = Arc::default();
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
                idle().await;
                assert!(clock.advance(), "nobody is woken any more");
            }
        };
        let pause: Pause<'_> = plan.slow.then_some((&*clock, plan.pause));
        let work = async {
            let first = exchange(&client, request(plan, &line, &asked), &line, pause);
            let mut heard = Vec::new();
            if plan.h2 && plan.second {
                let second = exchange(&client, request(plan, &line, &asked), &line, None);
                let (first, second) = future::zip(first, second).await;
                heard.extend([first, second]);
            } else {
                heard.push(first.await);
            }
            let again = if !plan.h2 && plan.second && heard[0].end.is_ok() {
                let request = Request::get("http://peer.invalid/again").unwrap();
                Some(exchange(&client, request, &line, None).await)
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
    /// When the body of the request was read.
    asked: Vec<u64>,
}

impl Case<'_> {
    fn arrivals(&self) -> Arrivals {
        let calls = self.line.calls();
        // If it never came to that, nothing comes.
        let from = self.line.gate_opened();
        let mut parts = Vec::new();
        let mut there = 0;
        for (at, bytes) in &self.parts.0 {
            there += bytes.len();
            parts.extend(from.map(|from| (from + at, there)));
        }
        let end = self.parts.last() + self.faults.last_after;
        let ends = from.filter(|_| self.faults.last != Last::Silence);
        let loss = loss_of(&calls);
        let ended = calls.iter().position(|call| {
            use crate::line::Came;
            call.way == Way::Read && matches!(call.came, Came::Bytes(0) | Came::Failed(_))
        });
        Arrivals {
            parts,
            end: ends.map(|from| (from + end, self.faults.last)),
            loss: loss.map(|at| calls[at].at),
            ended_first: ended.is_some_and(|ended| loss.is_none_or(|loss| loss > ended)),
        }
    }

    fn check(&self, heard: &[Heard], again: Option<&Heard>, marks: &mut Marks) {
        let _heard = Said(&(heard, again, &self.asked));
        let calls = self.line.calls();
        if let Some(loss) = loss_of(&calls) {
            for call in &calls[loss + 1..] {
                assert_eq!(call.way, Way::Read, "output behind a loss");
            }
        }
        let arrivals = self.arrivals();
        for (x, heard) in heard.iter().enumerate() {
            let expected = expected(self.script, x, &arrivals);
            self.says_the_same(x, heard);
            if self.plan.h2 && self.line.gate_opened().is_none() {
                // Not all of the requests had begun, and those can be made again elsewhere.
                continue;
            }
            if self.plan.slow && self.faults.exact() {
                self.read_slowly(x, heard, &expected, marks);
            } else if !self.plan.expects {
                self.follows(x, heard, &expected, marks);
            }
        }
        if self.plan.expects {
            self.upload(&arrivals, marks);
        }
        if let Some(again) = again {
            self.second(again, marks);
        }
    }

    /// Whatever goes wrong, nothing else than what was sent is given.
    fn says_the_same(&self, x: usize, heard: &Heard) {
        let answer = &self.script.exchanges[x];
        if let Some(status) = heard.status {
            assert_eq!(status, self.plan.status());
        }
        let came = self.parts.bytes().len();
        let (_, body) = answer.body(came);
        assert!(body.starts_with(&heard.body), "bytes that never came");
        if heard.end.is_ok() {
            assert_eq!(heard.body, body, "a body that was cut short");
            assert!(answer.complete.is_none_or(|complete| complete <= came));
        }
        assert!(heard.at <= TOTAL + 2 * STEPS * held(self.faults));
    }

    /// When the connection took the first request on: once a read had found nothing that was
    /// there before it.
    fn begun(&self) -> u64 {
        let calls = self.line.calls();
        let write = calls.iter().find(|call| call.way == Way::Write);
        // If it never did, only the time of the whole call is there to end it.
        write.map_or(TOTAL, |call| call.at)
    }

    fn lost(&self) -> (ErrorKind, Option<io::ErrorKind>) {
        let kind = self.faults.breaks.map(|breaks| breaks.kind);
        (ErrorKind::Transport, kind)
    }

    fn follows(&self, x: usize, heard: &Heard, expected: &Expected, marks: &mut Marks) {
        if !self.faults.exact() {
            // Reads that are put off for long do not put off the limits.
            let calls = self.line.calls();
            let head = read_of(&calls, self.script.exchanges[x].head);
            if head.is_none_or(|at| calls[at].at > heard.at) {
                let loss = loss_of(&calls).map(|at| calls[at].at + ANSWER);
                let until = (self.begun() + HEAD).min(loss.unwrap_or(u64::MAX));
                assert!(heard.at <= until + 2 * STEPS * held(self.faults), "{until}");
                marks.reached("held off");
            }
            return;
        }
        let end = match heard.end {
            Ok(()) => End::Done,
            Err(end) if expected.ends.contains(&End::Lost) && end == self.lost() => End::Lost,
            Err((kind, _)) => End::Failed(kind),
        };
        assert!(expected.ends.contains(&end), "{end:?} and not {expected:?}");
        assert_eq!(heard.at, expected.at, "{end:?} at the wrong time");
        assert_eq!(heard.status.is_some(), expected.answered.is_some());
        let (whole, all) = self.script.exchanges[x].body(expected.there);
        assert!(all.starts_with(&heard.body), "more than there was");
        if heard.status.is_some() {
            assert!(heard.body.starts_with(&whole), "less than there was");
        }
        let lossy = self.line.lost();
        marks.reached(match (end, lossy) {
            (End::Done, true) => "answer behind a loss",
            (End::Done, false) => "answer",
            (End::Lost, _) if expected.answered.is_some() => "body cut by a loss",
            (End::Lost, _) => "no answer behind a loss",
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
    fn read_slowly(&self, x: usize, heard: &Heard, expected: &Expected, marks: &mut Marks) {
        let answer = &self.script.exchanges[x];
        let (Some(answered), Some(complete)) = (expected.answered, answer.complete) else {
            return;
        };
        let from = self.line.gate_opened().unwrap();
        let resumed = answered + self.plan.pause;
        let came_with = self
            .parts
            .0
            .iter()
            .take_while(|(at, _)| from + at <= answered);
        let there = came_with.map(|(_, bytes)| bytes.len()).sum();
        let whole = self.parts.bytes().len() >= complete;
        let full = whole && answer.body(there).1.len() >= 32;
        if full && from + self.parts.arrival(complete) <= resumed && resumed < TOTAL {
            assert_eq!(heard.end, Ok(()), "it was all there");
            assert_eq!(heard.at, resumed);
            if self.line.lost() && resumed > answered + ANSWER {
                marks.reached("room behind a loss");
            } else {
                marks.reached("room");
            }
        }
    }

    /// The body of a request is not touched if the answer is there first, and sent without being
    /// asked for if nothing comes.
    fn upload(&self, arrivals: &Arrivals, marks: &mut Marks) {
        if self.line.lost() || self.faults.full.is_some() || self.faults.breaks.is_some() {
            return;
        }
        // From when the connection took the request on.
        let until = self.begun() + CONTINUE;
        if until >= TOTAL {
            return;
        }
        let head = self.script.exchanges[0].head;
        let answered = arrivals.parts.iter().find(|(_, n)| *n >= head);
        let ended = arrivals.end.map(|(at, _)| at);
        let settled = answered.map(|(at, _)| *at).into_iter().chain(ended).min();
        let step = held(self.faults);
        if settled.is_none_or(|at| at > until + STEPS * step) {
            let asked = *self.asked.first().expect("the body never goes out");
            assert!(
                (until..=until + STEPS * step).contains(&asked),
                "{asked} {until}"
            );
            marks.reached("upload");
        } else if self.faults.exact() && settled < Some(until) && self.plan.refused {
            assert!(self.asked.is_empty(), "a body that was refused is read");
            assert!(self.line.output().ends_with(b"\r\n\r\n"));
            marks.reached("no upload");
        }
    }

    /// What nobody has asked for is not the answer to the next request.
    fn second(&self, again: &Heard, marks: &mut Marks) {
        let Some(complete) = self.script.exchanges[0].complete else {
            return;
        };
        // Later it cannot be told from an answer.
        let came = self.parts.bytes().len() > complete;
        if !came || self.parts.arrival(complete) != self.parts.arrival(complete + 1) {
            return;
        }
        // It had not begun when the connection went, or it was made on another one.
        if again.end != Err((ErrorKind::ConnectionClosed, None)) {
            assert_eq!((again.status, again.end), (Some(200), Ok(())));
            assert_eq!(again.body, b"right");
        }
        let output = self.line.output();
        let requests = output.windows(9).filter(|w| w == b" HTTP/1.1");
        assert!(requests.count() <= 1, "sent where nothing can be trusted");
        marks.reached("surplus");
    }
}

fn seed(
    plan: [u8; 2],
    sizes: &[u8],
    faults: [u8; FAULTS],
    answers: &[u8],
    cuts: &[(u8, u8)],
) -> Vec<u8> {
    let mut seed = plan.to_vec();
    seed.push(u8::try_from(sizes.len()).unwrap());
    seed.extend(sizes);
    seed.extend(faults);
    seed.push(u8::try_from(answers.len()).unwrap());
    seed.extend(answers);
    seed.push(u8::try_from(cuts.len()).unwrap() | NO_REST);
    seed.extend(cuts.iter().flat_map(|&(after, len)| [after, len]));
    seed
}

const ANSWERS: &[u8] = &[0x20, 0x30, 0xFF, 0x70];

type Marked = &'static [&'static str];
fn cases() -> Vec<(&'static str, Vec<u8>, Marked)> {
    let none = [0; FAULTS];
    let says = [3, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    // Both streams have begun by then.
    let later = [3, 126, 0, 0, 0, 0, 0, 0, 0, 0];
    let breaks = [1, 20, 0, 0, 0, 0, 0, 0, 0, 0];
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
            [0, 0, 0, 0, 1, 9, 0, 0, 0, 0],
            &[(5, 200)],
            &["answer"],
        ),
        of(
            "cut off",
            [0, 0],
            [0, 0, 0, 0, 1, 9, 0, 0, 0, 0],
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
            [2, 1, 0, 0, 5, 9, 0, 0, 0, 0],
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
            [3, 30, 20, 200, 0, 0, 0, 0, 0, 0],
            &[(5, 200)],
            &["answer behind a loss"],
        ),
        of(
            "held off",
            [0, 0],
            [3, 30, 0, 0, 0, 0, 1, 1, 20, 9],
            &[(5, 200)],
            &["held off"],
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
            &["no upload"],
        ),
        of(
            "nobody asks for the body",
            [0x80, 0],
            none,
            &[(100, 250)],
            &["upload"],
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
    ]
}

pub fn seeds() -> Vec<Seed> {
    let of = |(name, input, marks)| Seed::new(name, input, marks);
    cases().into_iter().map(of).collect()
}
