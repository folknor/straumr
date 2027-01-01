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
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use futures_lite::{AsyncReadExt as _, Stream};
use straumr_fuzz_engine::{
    Marks, Rng, Seed, Target, edit,
    wire::{Answer, Break, End, Found, Full, Side, Way, Wire},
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

// The fixed prefix is also the mutation boundary. Keep the four cuts
// contiguous and the six cyclic answers at the end.
#[derive(Clone, Copy)]
enum Slot {
    Flags,
    EndReady,
    FaultTime,
    After,
    ScaleWindow,
    At,
    Stop,
    Delay,
    Count,
    Cuts,
    Gap = 13,
    First,
    Second,
    Third,
    Fourth,
    Fifth,
    Sixth,
    Size,
}
const SETUP: usize = Slot::Size as usize;
const _: () = assert!(SETUP == 20);
const ENDS: u8 = 3;
const FAULTS: u8 = 8;

fn end_ready(end: u8, ready: u8) -> u8 {
    assert!(end < ENDS);
    ready
        .checked_mul(ENDS)
        .and_then(|n| n.checked_add(end))
        .unwrap()
}
fn fault_time(fault: u8, time: u8) -> u8 {
    assert!(fault < FAULTS);
    time.checked_mul(FAULTS)
        .and_then(|n| n.checked_add(fault))
        .unwrap()
}

fn prefix(flags: u8, last: u8, changes: &[(Slot, u8)]) -> [u8; SETUP] {
    use straumr_fuzz_engine::wire::{Cue, code};
    let mut bytes = [0; SETUP];
    bytes[Slot::Flags as usize] = flags;
    bytes[Slot::Count as usize] = 4;
    bytes[Slot::Cuts as usize..Slot::Gap as usize].copy_from_slice(&[20, 90, 130, 220]);
    bytes[Slot::First as usize..].copy_from_slice(&[
        code(60, Cue::Take(13)),
        code(200, Cue::Take(usize::MAX)),
        code(10, Cue::Yielded),
        code(30, Cue::PutOff),
        code(45, Cue::Interrupted),
        last,
    ]);
    for &(slot, value) in changes {
        bytes[slot as usize] = value;
    }
    bytes
}

const SHORT: u8 = straumr_fuzz_engine::wire::code(75, straumr_fuzz_engine::wire::Cue::Take(12));
const WHOLE: u8 =
    straumr_fuzz_engine::wire::code(250, straumr_fuzz_engine::wire::Cue::Take(usize::MAX));

#[test]
fn setup_preserves_the_script_prefix() {
    let raw = [
        0, 0, 0, 0, 0, 0, 0, 0, 4, 20, 90, 130, 220, 0, 60, 200, 10, 30, 45, 75,
    ];
    assert_eq!(prefix(0, SHORT, &[]), raw);
    let mut conversation = raw;
    conversation[0] = 0xc2;
    conversation[19] = 250;
    assert_eq!(prefix(2, WHOLE, &[(Slot::Flags, 0xc2)]), conversation);
    for byte in 0..=u8::MAX {
        let mut bytes = raw;
        bytes[1] = byte;
        bytes[2] = byte;
        let setup = Setup(bytes);
        assert_eq!(end_ready(byte % 3, setup.ready()), byte);
        assert_eq!(fault_time(byte % 8, byte / 8), byte);
    }
}

/// The first bytes of an input: how the server is set, how the bytes are cut, and what goes
/// wrong in the last run.
struct Setup([u8; SETUP]);

impl Setup {
    fn byte(&self, slot: Slot) -> u8 {
        self.0[slot as usize]
    }
    fn flag(&self, bit: u8) -> bool {
        self.byte(Slot::Flags) & (1 << bit) != 0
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
        match self.byte(Slot::Flags) >> 6 {
            2 if !self.talks() => OnDisconnect::EndReply,
            3 if !self.talks() => OnDisconnect::EndRequest,
            _ => OnDisconnect::Ignore,
        }
    }
    /// Before which pieces of a body the application has nothing to wait for, by bits that go round.
    /// Not every pattern of the highest three can be had.
    fn ready(&self) -> u8 {
        self.byte(Slot::EndReady) / ENDS
    }
    /// How long the connection may go on in the last run.
    fn time(&self) -> straumr_base::time::Timeout {
        match self.byte(Slot::FaultTime) / FAULTS {
            0 => straumr_base::time::Timeout::Off,
            n @ 1..16 => (Duration::from_millis(125) * u32::from(n)).into(),
            n => (SECOND * 5 * u32::from(n - 15)).into(),
        }
    }
    fn answers(&self) -> &[u8] {
        &self.0[Slot::First as usize..]
    }
    fn config(&self, clock: &Arc<HandClock>) -> Config {
        let mut config = Config::default();
        config.transport.clocks.monotonic = Some(clock.handle());
        config.transport.clocks.wall = straumr_base::Shared::new(Arc::<HandClock>::clone(clock));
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
            http2 = http2
                .reset_budget(straumr_server::h2::conn::ResetBudget {
                    burst: 3,
                    per_response: 1,
                })
                .control_budget(straumr_server::h2::conn::ControlBudget {
                    burst: 8,
                    per_work: 2,
                });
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
        let mut cuts: Vec<_> = self.0[Slot::Cuts as usize..Slot::Gap as usize]
            .iter()
            .take(usize::from(self.byte(Slot::Count) % 5))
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
        let gap = match self.byte(Slot::Gap) % 6 {
            0..=2 => Duration::from_millis(1),
            3 => SECOND * 10,
            4 => SECOND * 30 - Duration::from_millis(1),
            _ => SECOND * 30,
        };
        let (mut script, last) = self.cut(input, gap);
        // From the last part on.
        let end = last - gap + ms(self.byte(Slot::Delay));
        match self.byte(Slot::EndReady) % ENDS {
            0 => script.wire.end(end, End::Eof),
            1 => {
                script
                    .wire
                    .end(end, End::Fails(|| io::Error::from(READ_FAILS)));
            }
            _ => {}
        }
        let scale = if self.byte(Slot::ScaleWindow) & 1 == 0 {
            1
        } else {
            64
        };
        let after = usize::from(self.byte(Slot::After)) * scale;
        let at = ms(self.byte(Slot::At));
        let fails = |after, found| Break {
            after,
            found,
            kind: WRITE_FAILS,
        };
        match self.byte(Slot::FaultTime) % FAULTS {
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
        if self.byte(Slot::Stop) & 1 == 1 {
            script.stop = Some(ms(self.byte(Slot::Stop) - 1));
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

mod application;
mod executor;
use application::{UPGRADE, app};
use executor::run;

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
        let mut frames = straumr_test_wire::http2::frames(&content);
        let at = rng.below(frames.len());
        let from = rng.below(frames.len());
        match rng.below(6) {
            0 if !frames.is_empty() => drop(frames.remove(at)),
            1 if !frames.is_empty() => frames.insert(at, frames[from].clone()),
            2 if !frames.is_empty() => frames.swap(at, from),
            3 if !frames.is_empty() => {
                let mut payload = frames[at].split_off(9);
                edit(&mut payload, other, h2::WORDS, rng);
                straumr_test_wire::http2::resize(&mut frames[at], payload.len());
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
