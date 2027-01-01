//! Both drivers over a transport that is put off, interrupted, without room, fails for good and
//! says a loss beside a read, on a clock that moves. What they deliver and tell, and when, has to
//! be what a bare [`Connection`] finds in the same bytes and what `docs/timeouts-and-errors.md`
//! promises of the end.

use std::{
    cell::{Cell, RefCell},
    cmp::Ordering,
    collections::VecDeque,
    future::poll_fn,
    io,
    pin::Pin,
    sync::Arc,
};
use straumr_fuzz_engine::wire::{Cue, code};

use straumr_fuzz_engine::{Marks, Seed, Target, wire::Way};
use straumr_test_ws::client;
use straumr_ws::{
    CloseCode, Connection, Error, Keepalive, Message, Resume, WsError, blocking,
    frame::{FrameHeader, Opcode, apply_mask},
    tokio as ws,
};

use crate::{
    frames,
    line::{
        ANSWER, At, Boundary, ByteCount, Call, CallNo, Came, Faults, Header, Input, Last, Line,
        Parts, Said, Story, Virtual, Written, drive, ms, read_of, told,
    },
};

const IDLE: u64 = 30_000;
const CLOSE: u64 = 5_000;
/// The dialled stream's own.
const READ_TIMEOUT: u64 = 700;
/// Longer than any stretch without room.
const WRITE_TIMEOUT: u64 = 10_000;
/// One poll of one operation of the asynchronous driver makes no more calls: its budget, and the
/// flush behind a shutdown that says that the stream is shut already.
const TURN: usize = 64 + 1;
/// Fewer looks than this do not use up the search for a late Close.
const SEARCH: usize = 1_000;

fn keepalive() -> Keepalive {
    Keepalive::new()
        .with_idle_timeout(ms(IDLE))
        .with_close_timeout(ms(CLOSE))
        .with_message_timeout(straumr_base::time::Timeout::Off)
}

/// How something ended, without what cannot be compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Why {
    Io(io::ErrorKind),
    Alert,
    Protocol(WsError),
    Closed,
}

fn why(error: &Error) -> Why {
    match error {
        Error::Protocol(error) => Why::Protocol(*error),
        Error::Closed => Why::Closed,
        error if error.tls().is_some() => Why::Alert,
        Error::Io(error) => Why::Io(error.kind()),
        error => panic!("{error:?}"),
    }
}

/// What an application did, in its order, with the number of the first call behind its start and
/// behind its end.
#[derive(Debug)]
struct Did {
    what: What,
    from: Boundary,
    to: Boundary,
    start: At,
    end: At,
    /// How much was flushed when it was done.
    flushed: Written,
}

#[derive(Debug, PartialEq)]
enum What {
    Got(Message),
    /// The first is the end of the connection.
    Ended(Option<Why>),
    /// The read timeout of the stream.
    Nothing,
    Sent(Result<(), Why>),
    Closed(Result<(), Why>),
    Finished(Result<(), Why>),
}

/// The application's own record.
struct Log<'a> {
    line: &'a Line,
    did: RefCell<Vec<Did>>,
    /// The receive that is under way.
    receives: RefCell<Option<(Boundary, At)>>,
    /// A sender has woken the receiver over a loss.
    woke: Cell<bool>,
}

impl Log<'_> {
    fn add(&self, (from, start): (Boundary, At), what: What) {
        self.did.borrow_mut().push(Did {
            what,
            from,
            to: Boundary(self.line.count()),
            start,
            end: At(self.line.now()),
            flushed: Written(self.line.flushed()),
        });
    }
    fn begin(&self) -> (Boundary, At) {
        (Boundary(self.line.count()), At(self.line.now()))
    }
}

/// What the application does.
#[derive(Clone, Copy)]
struct Plan {
    server: bool,
    sends: usize,
    echo: bool,
    /// It closes behind the first message, or before it if there is nothing to wait for.
    closes: bool,
    /// It only ends the connection, behind what it sends.
    finishes: bool,
    split: bool,
    timeout: bool,
}

impl Plan {
    fn read(input: &mut Input<'_>, dialled: bool) -> Self {
        let byte = input.byte();
        let bit = |n: u8| byte & 1 << n != 0;
        Self {
            server: bit(0) && !dialled,
            sends: usize::from(byte >> 1 & 3).min(2),
            echo: bit(3),
            closes: bit(4),
            finishes: bit(5),
            split: bit(6) && !dialled && !bit(5),
            timeout: bit(7) && dialled,
        }
    }

    fn connection(self) -> Connection {
        let mut connection = if self.server {
            Connection::server()
        } else {
            client([0; 32])
        };
        connection.set_keepalive(keepalive(), connection.last_sample());
        connection
    }
}

fn message(n: usize) -> Message {
    Message::Binary(vec![u8::try_from(n % 256).unwrap(); 5 + n % 7])
}

/// The driver under test, for an application that does one thing after the other.
trait Socket {
    async fn receive(&mut self) -> Result<Option<Message>, Error>;
    async fn send(&mut self, message: Message) -> Result<(), Error>;
    async fn close(&mut self) -> Result<(), Error>;
    async fn finish(&mut self) -> Result<(), Error>;
}

/// Each poll of one operation makes no more calls than its budget.
async fn counted<T>(line: &Line, work: impl Future<Output = T>) -> T {
    let mut work = std::pin::pin!(work);
    poll_fn(|cx| {
        let before = line.count();
        let done = work.as_mut().poll(cx);
        assert!(line.count() - before <= TURN, "a poll that hardly ends");
        done
    })
    .await
}

struct Polled<'a>(ws::WebSocket<Line>, &'a Line);
impl Socket for Polled<'_> {
    async fn receive(&mut self) -> Result<Option<Message>, Error> {
        counted(self.1, self.0.recv()).await.transpose()
    }
    async fn send(&mut self, message: Message) -> Result<(), Error> {
        counted(self.1, self.0.feed(message)).await?;
        counted(self.1, self.0.flush()).await
    }
    async fn close(&mut self) -> Result<(), Error> {
        counted(self.1, self.0.close(CloseCode::NORMAL)).await
    }
    async fn finish(&mut self) -> Result<(), Error> {
        counted(self.1, self.0.finish()).await
    }
}

struct Dialled<'a>(
    blocking::WebSocket<blocking::Blocking<blocking::Dialled>>,
    &'a mut Marks,
);
impl Dialled<'_> {
    /// A call that was only ever put off gives control back, and goes on with `again`. That is no
    /// result, so nobody writes it down.
    fn resumed<T>(
        &mut self,
        how: Resume,
        mut result: Result<T, Error>,
        again: impl Fn(
            &mut blocking::WebSocket<blocking::Blocking<blocking::Dialled>>,
        ) -> Result<T, Error>,
    ) -> Result<T, Error> {
        loop {
            straumr_fuzz_engine::turn();
            match &result {
                Err(error @ Error::Io(e))
                    if matches!(
                        straumr_host::stream::after_read(e),
                        straumr_host::stream::AfterRead::Deferred
                    ) =>
                {
                    assert_eq!(
                        error.interruption(),
                        Some(straumr_ws::Interruption {
                            resume: how,
                            cause: straumr_ws::InterruptionCause::Deferred
                        })
                    );
                }
                _ => return result,
            }
            result = again(&mut self.0);
            if how == Resume::Teardown {
                self.1.reached("shutdown resumed");
            }
        }
    }
}
impl Socket for Dialled<'_> {
    async fn receive(&mut self) -> Result<Option<Message>, Error> {
        let read = self.0.read();
        match self.resumed(Resume::RetryRead, read, blocking::WebSocket::read) {
            Err(Error::Closed) => Ok(None),
            read => read.map(Some),
        }
    }
    async fn send(&mut self, message: Message) -> Result<(), Error> {
        let sent = self.0.send(&message);
        self.resumed(Resume::FlushAccepted, sent, blocking::WebSocket::flush)
    }
    async fn close(&mut self) -> Result<(), Error> {
        let closed = self.0.close(CloseCode::NORMAL);
        self.resumed(Resume::FlushAccepted, closed, blocking::WebSocket::flush)
    }
    async fn finish(&mut self) -> Result<(), Error> {
        let finished = self.0.shutdown();
        self.resumed(Resume::Teardown, finished, blocking::WebSocket::shutdown)
    }
}

async fn sends(log: &Log<'_>, socket: &mut impl Socket, n: usize) {
    let begun = log.begin();
    let sent = socket.send(message(n)).await;
    log.add(begun, What::Sent(sent.map_err(|e| why(&e))));
}

/// Until the end was told and nothing more comes. Gives the messages.
async fn receives(log: &Log<'_>, socket: &mut impl Socket) -> Option<Message> {
    loop {
        straumr_fuzz_engine::turn();
        let begun = log.begin();
        *log.receives.borrow_mut() = Some(begun);
        let received = socket.receive().await;
        *log.receives.borrow_mut() = None;
        let what = match received {
            Ok(Some(message)) => {
                log.add(begun, What::Got(message.clone()));
                return Some(message);
            }
            Ok(None) => What::Ended(None),
            Err(e) if e.is_timeout() => What::Nothing,
            Err(e) => What::Ended(Some(why(&e))),
        };
        let over = what == What::Ended(None);
        log.add(begun, what);
        if over {
            return None;
        }
        assert!(log.did.borrow().len() < 10_000, "no end");
    }
}

async fn closes(log: &Log<'_>, socket: &mut impl Socket) {
    let begun = log.begin();
    let closed = socket.close().await;
    log.add(begun, What::Closed(closed.map_err(|e| why(&e))));
}

async fn application(log: &Log<'_>, mut socket: impl Socket, plan: Plan, waits: bool) {
    for n in 0..plan.sends {
        sends(log, &mut socket, n).await;
    }
    if !plan.finishes {
        let mut closing = plan.closes;
        if closing && !waits {
            closing = false;
            closes(log, &mut socket).await;
        }
        let mut n = plan.sends;
        while let Some(got) = receives(log, &mut socket).await {
            straumr_fuzz_engine::turn();
            if std::mem::take(&mut closing) {
                closes(log, &mut socket).await;
            } else if plan.echo && got.is_data() {
                sends(log, &mut socket, n).await;
                n += 1;
            }
        }
    }
    for _ in 0..2 {
        let begun = log.begin();
        let mut finished = socket.finish().await;
        // The stream has a timeout of its own, and says so.
        while matches!(&finished, Err(e) if e.is_timeout()) {
            straumr_fuzz_engine::turn();
            finished = socket.finish().await;
        }
        log.add(begun, What::Finished(finished.map_err(|e| why(&e))));
    }
}

/// A receiver and a sender in a task each. Whichever finds out first that the output is lost has
/// to wake the other one.
fn halves(log: &Log<'_>, socket: ws::WebSocket<Line>, plan: Plan, clock: &Virtual) {
    struct Half<'a>(ws::RecvHalf<Line>, &'a Line);
    impl Socket for Half<'_> {
        async fn receive(&mut self) -> Result<Option<Message>, Error> {
            counted(self.1, self.0.recv()).await.transpose()
        }
        async fn send(&mut self, _: Message) -> Result<(), Error> {
            unreachable!()
        }
        async fn close(&mut self) -> Result<(), Error> {
            unreachable!()
        }
        async fn finish(&mut self) -> Result<(), Error> {
            counted(self.1, self.0.finish()).await
        }
    }
    let (receiver, mut sender) = socket.split();
    let receiving = Plan {
        sends: 0,
        echo: false,
        closes: false,
        ..plan
    };
    let sending = async {
        for n in 0..plan.sends {
            let begun = log.begin();
            let sent = async {
                counted(log.line, sender.feed(message(n))).await?;
                counted(log.line, sender.flush()).await
            };
            let sent = sent.await;
            log.add(begun, What::Sent(sent.map_err(|e| why(&e))));
        }
        if plan.closes {
            let begun = log.begin();
            let closed = counted(log.line, sender.close(CloseCode::NORMAL)).await;
            log.add(begun, What::Closed(closed.map_err(|e| why(&e))));
        }
    };
    let mut known = Boundary(0);
    drive(
        clock,
        &mut [
            Box::pin(application(log, Half(receiver, log.line), receiving, true)),
            Box::pin(sending),
        ],
        |task, flags| {
            let calls = log.line.calls();
            let news = output_lost(&calls).is_some_and(|loss| !known.includes(loss));
            known = Boundary(calls.len());
            // Before anything else can wake it.
            if news && task == 1 && log.receives.borrow().is_some() {
                assert!(flags[0].is_set(), "the receiver does not hear of the loss");
                log.woke.set(true);
            }
        },
    );
}

/// What a bare connection finds, and with how many bytes.
struct Found {
    messages: VecDeque<(ByteCount, Message)>,
    fault: Option<(ByteCount, WsError)>,
}

fn reference(plan: Plan, input: &[u8]) -> Found {
    let mut conn = plan.connection();
    let mut messages = VecDeque::new();
    for (at, byte) in input.iter().enumerate() {
        conn.feed_all(&[*byte]);
        loop {
            straumr_fuzz_engine::turn();
            match conn.poll() {
                Ok(event) => match event.to_message().unwrap() {
                    Some(message) => messages.push_back((ByteCount(at + 1), message)),
                    None => break,
                },
                Err(e) => {
                    return Found {
                        messages,
                        fault: Some((ByteCount(at + 1), e)),
                    };
                }
            }
        }
        if matches!(messages.back(), Some((_, Message::Close(_)))) {
            break;
        }
    }
    Found {
        messages,
        fault: None,
    }
}

/// With the payload, and where it ends in the output.
type Frame = (Opcode, Vec<u8>, Written);

/// The frames that went out, with their ends, and whether there is a part of one behind them.
fn frames(mut bytes: &[u8]) -> (Vec<Frame>, bool) {
    let mut all = Vec::new();
    let mut at = 0;
    while let Some((header, n)) = FrameHeader::decode(bytes).expect("legal frames") {
        straumr_fuzz_engine::turn();
        let end = n + usize::try_from(header.payload_len()).unwrap();
        let Some(payload) = bytes.get(n..end) else {
            break;
        };
        let mut payload = payload.to_vec();
        if let Some(key) = header.mask() {
            apply_mask(&mut payload, key, 0);
        }
        at += end;
        all.push((header.opcode(), payload, Written(at)));
        bytes = &bytes[end..];
    }
    (all, !bytes.is_empty())
}

/// Whether a call belongs to the shutdown of the stream. Once that has said that the stream is shut
/// already, a flush stands for it, also in later calls. A driver has nothing to send any more by then.
fn shuts(calls: &[Call], at: usize) -> bool {
    let already = |call: &Call| {
        call.way == Way::Close && call.came == Came::Failed(io::ErrorKind::NotConnected)
    };
    match calls[at].way {
        Way::Close => true,
        Way::Flush => calls[..at].iter().any(already),
        Way::Read | Way::Write => false,
    }
}

/// The first call that told of output that is lost. A shutdown that fails says nothing of that: the
/// connection is over then, and only whoever ends it hears of the failure.
fn output_lost(calls: &[Call]) -> Option<CallNo> {
    (0..calls.len())
        .find(|&at| calls[at].loss && !shuts(calls, at))
        .map(CallNo)
}

/// Whether an error of this kind says that the peer has left, which nobody is told once both Closes
/// are through.
fn leaves(kind: io::ErrorKind) -> bool {
    straumr_host::failure::departed(&kind.into())
}

/// All that is known behind a run.
struct Case {
    plan: Plan,
    parts: Parts,
    last: Last,
    /// When it is over behind the parts.
    last_at: At,
    exact: bool,
    faults: Faults,
    full: bool,
    did: Vec<Did>,
    calls: Vec<Call>,
    output: Vec<u8>,
    loss: Option<CallNo>,
    /// What the driver tells of it.
    lost: Why,
}

impl Case {
    /// When the application began to close.
    fn closing(&self) -> Option<At> {
        let mut did = self.did.iter();
        did.find(|did| matches!(did.what, What::Closed(_)))
            .map(|did| did.start)
    }

    /// The same, or when the driver knew that the output was lost.
    fn ending(&self) -> Option<At> {
        let loss = self.loss.map(|at| At(self.calls[at.0].at));
        self.closing().into_iter().chain(loss).min()
    }

    /// What the shutdown in these calls came to, with the number of the call that said so. None if it
    /// was put off, or there was none.
    fn shutdown(
        &self,
        from: Boundary,
        to: Boundary,
    ) -> Option<(CallNo, Result<(), io::ErrorKind>)> {
        let at = from.until(to).rfind(|&at| shuts(&self.calls, at))?;
        match self.calls[at].came {
            Came::Done => Some((CallNo(at), Ok(()))),
            Came::Failed(kind) => Some((CallNo(at), Err(kind))),
            _ => None,
        }
    }

    /// The read that brought the end of the Close of the peer, or of what broke the rules, if there was
    /// one by the end of so many calls. That is the earliest that the driver can have known of it.
    fn ended_by_peer(&self, found: &Found, to: Boundary) -> Option<CallNo> {
        let close = found.messages.back();
        let close = close.filter(|(_, message)| matches!(message, Message::Close(_)));
        let last = found.fault.map(|(n, _)| n).or(close.map(|(n, _)| *n));
        last.and_then(|n| read_of(to.prefix(&self.calls), n))
    }

    /// Whether the loss may have come when the driver had given up its output. It does that once the
    /// time to end the connection is over and something is left, and takes no notice of a loss then.
    ///
    /// The calls do not tell whether it had: a driver that looks once more before it gives up makes the
    /// same ones. So the end can be told as the loss or as the time that was over, and either passes.
    fn lost_late(&self, found: &Found) -> bool {
        let Some(loss) = self.loss else { return false };
        let call = &self.calls[loss.0];
        let mut closing = self.did.iter();
        let closing =
            closing.find(|did| matches!(did.what, What::Closed(_)) && !did.from.includes(loss));
        let read = self.ended_by_peer(found, loss.before());
        let since = read.map(|at| At(self.calls[at.0].at));
        let since = since.into_iter().chain(closing.map(|did| did.start)).min();
        let output = self.calls[..loss.0]
            .iter()
            .rfind(|call| matches!(call.way, Way::Write | Way::Flush));
        let left = call.flushed < call.output
            || output.is_some_and(|call| matches!(call.came, Came::Off | Came::Nothing));
        call.way == Way::Read && left && since.is_some_and(|since| At(call.at) >= since + CLOSE)
    }

    /// From when on the last words are waited for: the first time that a receive that knows of the
    /// loss needs more input. A receive that is under way needs it at once.
    fn asked(&self) -> Option<At> {
        let loss = self.loss?;
        let receives = self.did.iter().filter(|did| {
            did.to.includes(loss)
                && matches!(did.what, What::Got(_) | What::Ended(_) | What::Nothing)
        });
        for did in receives {
            let from = did.from.max(loss.after());
            let read = |call: &Call| call.way == Way::Read;
            let reads = self.calls[from.min(did.to).until(did.to)]
                .iter()
                .find(|c| read(c));
            let own = &self.calls[loss.0];
            let nothing =
                !did.from.includes(loss) && read(own) && !matches!(own.came, Came::Bytes(_));
            let at = if nothing {
                Some(At(own.at))
            } else {
                reads.map(|c| At(c.at))
            };
            if let Some(at) = at {
                if self.exact {
                    let known = At(own.at).max(did.start);
                    assert_eq!(at, known, "a receive slept over the loss");
                }
                return Some(at);
            }
        }
        None
    }

    fn check(&self, marks: &mut Marks) {
        let _did = Said(&self.did);
        self.output_is_whole(marks);
        self.nothing_follows_a_loss();
        let found = reference(self.plan, &self.parts.bytes());
        let got: Vec<&Did> = self
            .did
            .iter()
            .filter(|d| matches!(d.what, What::Got(_)))
            .collect();
        let close = self.ending().map(|at| at + CLOSE);
        // Past the time to close only the Close itself is looked for.
        let mut owed = found.messages.iter();
        let mut undelivered = Vec::new();
        for did in &got {
            let What::Got(message) = &did.what else {
                unreachable!()
            };
            loop {
                straumr_fuzz_engine::turn();
                let next = owed.next().expect("a message that nobody sent");
                if next.1 == *message {
                    break;
                }
                assert!(matches!(message, Message::Close(_)), "{next:?} is missing");
                undelivered.push(next);
            }
            if did.end > did.start {
                marks.reached("waited");
            }
        }
        undelivered.extend(owed);
        if self.plan.finishes {
            return self.finished(None, &found, marks);
        }
        let end = got.len();
        let ends: Vec<&Did> = self
            .did
            .iter()
            .filter(|d| matches!(d.what, What::Ended(_)))
            .collect();
        assert_eq!(ends.last().unwrap().what, What::Ended(None));
        assert!(ends.len() <= 2, "an end is told once");
        let told = match &ends[0].what {
            What::Ended(why) => *why,
            _ => unreachable!(),
        };
        // The receive that brought the end, or the Close.
        let closed = got
            .last()
            .filter(|d| matches!(d.what, What::Got(Message::Close(_))));
        let last = closed.copied().unwrap_or(ends[0]);
        self.nothing_is_left_out(&undelivered, last, close);
        self.read_timeouts(marks);
        if let Some(closed) = closed {
            assert!(got[..end - 1].iter().all(|d| d.end <= closed.end));
            self.behind_a_close(closed, ends[0], told);
            marks.reached("close");
        } else {
            self.terminal(ends[0], told, &found, marks);
        }
        self.finished(Some(told), &found, marks);
        self.pings(&got, ends[0], marks);
    }

    /// What had come while somebody received, and before the time was up, was given.
    fn nothing_is_left_out(&self, left: &[&(ByteCount, Message)], last: &Did, close: Option<At>) {
        if !self.exact {
            return;
        }
        let close = close.unwrap_or(At(u64::MAX));
        for (n, message) in left {
            let there = At(self.parts.arrival(n.0));
            if there > last.end {
                continue;
            }
            let since = there.max(last.start);
            if let Message::Close(_) = message {
                let late = self.calls[last.from.until(last.to)]
                    .iter()
                    .filter(|c| At(c.at) >= close);
                assert!(
                    late.count() >= SEARCH || since > close.max(last.start),
                    "{message:?}"
                );
            } else {
                assert!(
                    since >= close,
                    "{message:?} at {there} was not given by {}",
                    last.end
                );
            }
        }
    }

    fn known_before(&self, boundary: Boundary) -> bool {
        self.loss.is_some_and(|loss| boundary.includes(loss))
    }

    /// The read that ended the input, what it means without a Close before it, and whether that
    /// explains a loss.
    fn input_end(&self, calls: &[Call]) -> Option<(CallNo, Why, bool)> {
        let last = calls.iter().position(|call| {
            call.way == Way::Read && matches!(call.came, Came::Bytes(0) | Came::Failed(_))
        });
        last.map(CallNo).map(|at| match self.last {
            Last::Eof => (at, Why::Protocol(WsError::UnexpectedEof), false),
            Last::Alert => (at, Why::Alert, true),
            Last::Fails(kind) => (at, Why::Io(told(kind)), false),
            Last::Silence => unreachable!("nothing ends the input"),
        })
    }

    /// The end of a connection without a Close of the peer.
    fn terminal(&self, end: &Did, told_as: Option<Why>, found: &Found, marks: &mut Marks) {
        let told_as = told_as.expect("an end without a Close has a reason");
        let calls = end.to.prefix(&self.calls);
        let fault = found
            .fault
            .and_then(|(n, e)| Some((read_of(calls, n)?, Why::Protocol(e), false)));
        let last = self.input_end(calls);
        let close = self.ending().map(|at| at + CLOSE);
        if let Some((at, own, explains)) = fault.or(last) {
            // It is settled as it is parsed, which can take until the receive that returns it.
            let settled = at.before().max(end.from);
            let when = self
                .calls
                .get(settled.0)
                .map_or(end.start, |c| At(c.at))
                .max(end.start);
            let lost = self.known_before(at.after()) || self.known_before(end.from);
            let expected = if lost && !explains { self.lost } else { own };
            self.in_time(at, end);
            if close.is_some_and(|close| when >= close) {
                // The search for a late Close may be over before it has come to this.
                let late = if explains {
                    own
                } else if self.known_before(end.to) {
                    self.lost
                } else {
                    Why::Protocol(WsError::CloseTimeout)
                };
                // It was read, so only a search that has used up its looks can miss it.
                let looks = calls
                    .iter()
                    .filter(|c| close.is_some_and(|close| At(c.at) >= close));
                let missed = looks.count() >= SEARCH;
                // Without the loss the same input means what it always does.
                let timeout = Why::Protocol(WsError::CloseTimeout);
                let given_up = self.lost_late(found)
                    && (told_as == own || missed && !explains && told_as == timeout);
                assert!(
                    told_as == expected || missed && told_as == late || given_up,
                    "{told_as:?}"
                );
            } else {
                if self.exact {
                    // Its own last words can have to wait for room.
                    let most = if self.full { when + CLOSE } else { when };
                    assert!((when..=most).contains(&end.end), "{own:?} was known before");
                }
                assert_eq!(
                    told_as, expected,
                    "{own:?} at call {at:?}, loss {:?}",
                    self.loss
                );
                if lost {
                    marks.reached(if explains { "alert" } else { "loss first" });
                }
            }
            return;
        }
        let heard = calls
            .iter()
            .rfind(|c| c.way == Way::Read && matches!(c.came, Came::Bytes(_)));
        let idle = heard.map_or(At(0), |c| At(c.at)) + IDLE;
        let closing = self.closing().map(|at| at + CLOSE);
        let own = match closing {
            Some(close) if close <= idle => (Why::Protocol(WsError::CloseTimeout), close),
            _ => (Why::Protocol(WsError::IdleTimeout), idle),
        };
        // A loss that is only found by the last words behind that changes nothing.
        let lost = self.loss.map(|at| At(self.calls[at.0].at));
        let settled = lost.is_none_or(|lost| match lost.cmp(&own.1) {
            _ if !self.exact => lost >= own.1 && told_as == own.0,
            Ordering::Less => false,
            // It is over by the first look that finds nothing then.
            Ordering::Equal => calls[..self.loss.unwrap().0]
                .iter()
                .any(|c| c.way == Way::Read && At(c.at) == own.1 && c.came == Came::Nothing),
            Ordering::Greater => true,
        });
        let (expected, at) = if settled {
            own
        } else {
            // Nobody is held to being heard from once the output is lost.
            let answer = self.asked().map(|at| at + ANSWER);
            (self.lost, answer.into_iter().chain(close).min().unwrap())
        };
        assert_eq!(told_as, expected);
        if self.exact {
            assert_eq!(end.end, at.max(end.start), "{expected:?} at the wrong time");
        } else {
            // A search is over after so many looks, and a yield is no silence.
            let at = at.max(end.start);
            let most = at + self.faults.cost(calls, at.0);
            assert!((at..=most).contains(&end.end), "{at} {} {most}", end.end);
        }
        if !settled && close.is_none_or(|close| at < close) {
            marks.reached("answer time");
        }
    }

    /// The read with this number was not waited for any longer than it may be.
    fn in_time(&self, read: CallNo, end: &Did) {
        if !self.exact {
            return;
        }
        let heard = self.calls[..read.0]
            .iter()
            .rfind(|c| c.way == Way::Read && matches!(c.came, Came::Bytes(_)));
        let idle = heard.map_or(At(0), |c| At(c.at)) + IDLE;
        let until = if self.known_before(read.after()) {
            self.asked().map_or(At(u64::MAX), |at| at + ANSWER)
        } else {
            idle
        };
        let close = self.closing().map_or(At(u64::MAX), |at| at + CLOSE);
        let until = until.min(close).max(end.start);
        assert!(
            At(self.calls[read.0].at) <= until,
            "a wait that is too long"
        );
    }

    /// Behind the Close of the peer there is only the failure to answer it.
    fn behind_a_close(&self, closed: &Did, next: &Did, told_as: Option<Why>) {
        let shut = self.shutdown(Boundary(0), closed.to);
        let found = reference(self.plan, &self.parts.bytes());
        let since = At(self.calls[self.ended_by_peer(&found, closed.to).unwrap().0].at);
        let late = self.ending().map_or(since, |at| at.min(since)) + CLOSE;
        if self.known_before(closed.to) {
            let given_up =
                self.lost_late(&found) && told_as == Some(Why::Protocol(WsError::CloseTimeout));
            assert!(
                told_as == Some(self.lost) || given_up,
                "nobody hears that the Close was not answered"
            );
        } else if let Some((_, Err(kind))) = shut {
            assert_eq!(told_as, (!leaves(kind)).then_some(Why::Io(told(kind))));
        } else {
            let timeout = told_as == Some(Why::Protocol(WsError::CloseTimeout));
            assert!(
                told_as.is_none() || timeout && next.end >= late,
                "{told_as:?} for nothing"
            );
        }
    }

    /// The read timeout of a dialled stream holds, also if a loss is told of in the middle of it.
    fn read_timeouts(&self, marks: &mut Marks) {
        if !self.exact || self.full {
            return;
        }
        for did in self.did.iter().filter(|did| did.what == What::Nothing) {
            let heard = self.calls[did.from.until(did.to)]
                .iter()
                .rfind(|c| c.way == Way::Read && matches!(c.came, Came::Bytes(_)));
            let since = heard.map_or(did.start, |c| At(c.at));
            assert_eq!(did.end, since + READ_TIMEOUT, "a timeout that starts over");
            if self
                .loss
                .is_some_and(|loss| did.from.until(did.to).contains(&loss.0))
            {
                marks.reached("timeout kept");
            }
        }
    }

    fn finished(&self, told_as: Option<Option<Why>>, found: &Found, marks: &mut Marks) {
        let mut finishes = self
            .did
            .iter()
            .filter(|d| matches!(d.what, What::Finished(_)));
        let (first, second) = (finishes.next().unwrap(), finishes.next().unwrap());
        let What::Finished(result) = &first.what else {
            unreachable!()
        };
        let begun = self.ending().map_or(first.start, |at| at.min(first.start));
        if self.exact {
            // A loss that is found on the way starts nothing over.
            assert!(
                first.end <= first.start.max(begun + CLOSE),
                "a goodbye that is too long"
            );
        }
        // A shutdown that took too long is tried once more, and can take too long again.
        let own = &self.calls[second.from.until(second.to)];
        let late = What::Finished(Err(Why::Protocol(WsError::CloseTimeout)));
        let put_off = |at: usize| {
            shuts(&self.calls, at) && matches!(self.calls[at].came, Came::Off | Came::Nothing)
        };
        let again = own.len() == 1 && put_off(second.from.0);
        let open = first.to > first.from && put_off(first.to.last().unwrap().0);
        let again = again && open && result.is_err() && second.what == late;
        assert!(again || second.what == What::Finished(Ok(())), "told twice");
        assert!(second.end <= second.start + self.faults.cost(own, second.start.0));
        self.shut_down(first, *result, told_as, found, marks);
        if told_as.is_none() {
            // Nobody else could be told.
            let known = self.known_before(first.from);
            if known {
                assert_eq!(*result, Err(self.lost));
                if self.exact {
                    assert_eq!(first.end, first.start, "nobody hears an answer");
                }
                marks.reached("finished");
            } else if let Some(loss) = self.loss.map(|loss| At(self.calls[loss.0].at))
                && loss < begun + CLOSE
            {
                // What the peer had done wrong before is the first failure, and so is the end of the
                // input without a Close.
                let before = &self.calls[..self.loss.unwrap().0];
                let fault = found
                    .fault
                    .and_then(|(n, fault)| read_of(before, n).map(|_| Why::Protocol(fault)));
                let end = self.input_end(before).map(|(_, why, _)| why);
                let said = matches!(found.messages.back(), Some((_, Message::Close(_))));
                let told = fault.or(end.filter(|_| !said)).unwrap_or(self.lost);
                // Behind both Closes a failed read is only told if it does not say that the peer has
                // left.
                let read = said && end.is_some_and(|end| *result == Err(end));
                assert!(*result == Err(told) || read, "{result:?} and not {told:?}");
                if self.exact {
                    assert_eq!(first.end, loss, "a goodbye to nobody");
                }
                marks.reached("lost on the way");
            } else if self.loss.is_none()
                && self.exact
                && !self.full
                && found.fault.is_none()
                && matches!(found.messages.back(), Some((_, Message::Close(_))))
                && self.last == Last::Eof
                && self.last_at < first.start + CLOSE
                && !matches!(self.shutdown(first.from, first.to), Some((_, Err(_))))
            {
                assert_eq!(*result, Ok(()));
            }
        }
        // With both Closes through, a peer that has gone is no failure, and a timeout is one.
        let through = told_as == Some(None) && self.loss.is_none() && self.exact && !self.full;
        let late = self.last_at >= begun + CLOSE || self.last_at < first.start;
        if let Last::Fails(kind) = self.last
            && through
            && !late
        {
            let gone = leaves(kind);
            let shut = self
                .calls
                .iter()
                .any(|c| c.way == Way::Close && matches!(c.came, Came::Failed(_)));
            if !shut {
                let expected = if gone { Ok(()) } else { Err(Why::Io(kind)) };
                assert_eq!(*result, expected);
                marks.reached("departed");
            }
        }
    }

    /// The failure of a shutdown is told by the finish that made it, unless something is owed from
    /// before, or it only says that the peer has left behind both Closes.
    fn shut_down(
        &self,
        did: &Did,
        result: Result<(), Why>,
        told_as: Option<Option<Why>>,
        found: &Found,
        marks: &mut Marks,
    ) {
        let Some((at, Err(kind))) = self.shutdown(did.from, did.to) else {
            return;
        };
        if self.loss.is_some() && told_as.is_none() {
            // That is what it has to tell, and was judged.
            return;
        }
        let before = at.before().prefix(&self.calls);
        let close = found.messages.back();
        let close = close.is_some_and(|(_, message)| matches!(message, Message::Close(_)));
        let ended = self.ended_by_peer(found, at.before());
        let by_close = close && ended.is_some() && !matches!(told_as, Some(Some(_)));
        let call = &self.calls[at.0];
        let (out, _) = frames(&self.output);
        let answered = out
            .iter()
            .any(|frame| frame.0 == Opcode::Close && frame.2 <= Written(call.flushed));
        let through = by_close && answered && call.flushed == call.output && self.loss.is_none();
        // What this finish has read behind the end of the connection, and nobody was told of.
        let lingers = told_as.is_some() || ended.is_some();
        let end = self.input_end(before);
        let end = end.filter(|&(at, ..)| !did.from.includes(at));
        let fault = found.fault.filter(|_| ended.is_some() && told_as.is_none());
        let owed = match (fault, end) {
            (Some((_, fault)), _) => Some(Why::Protocol(fault)),
            (None, Some((_, why, _))) if !lingers => Some(why),
            (None, Some((_, why, _))) if self.last != Last::Eof => Some(why),
            // Only the time was over.
            (None, None) if !lingers => Some(Why::Protocol(WsError::CloseTimeout)),
            _ => None,
        };
        let expected = match owed {
            Some(why) => Err(why),
            None if through && leaves(kind) => Ok(()),
            None => Err(Why::Io(told(kind))),
        };
        assert_eq!(result, expected, "a shutdown that failed with {kind:?}");
        if self.loss.is_none() {
            marks.reached("shutdown failed");
        }
    }

    fn nothing_follows_a_loss(&self) {
        let Some(loss) = self.loss else { return };
        let mut shut_already = false;
        for call in &self.calls[loss.after().0..] {
            match call.way {
                Way::Read => {}
                Way::Write => panic!("written to after a loss"),
                Way::Flush => assert!(shut_already, "flushed after a loss"),
                Way::Close => {
                    assert_eq!(call.flushed, call.output, "that would send what is left");
                    shut_already = call.came == Came::Failed(io::ErrorKind::NotConnected);
                }
            }
        }
    }

    /// What went out is what was sent, once and in order, and a send that said so is through.
    fn output_is_whole(&self, marks: &mut Marks) {
        let found = reference(self.plan, &self.parts.bytes());
        let (frames, cut) = frames(&self.output);
        let failed = |did: &Did| match did.what {
            What::Ended(why) => why.is_some(),
            What::Finished(result) => result.is_err(),
            _ => false,
        };
        let open = |did: &Did| did.end < At(CLOSE) && !failed(did);
        let open = self.loss.is_none() && self.did.iter().all(open);
        assert!(!cut || !open, "a part of a frame");
        let mut data = frames.iter().filter(|(opcode, ..)| opcode.is_data());
        let mut sent = 0;
        let loss = self.loss;
        for (at, did) in self.did.iter().enumerate() {
            // The other half writes its own part down when it has its turn, so there it only had to
            // be under way.
            let earlier = |(n, other): &(usize, &Did)| {
                let begun = other.from <= did.to && other.start <= did.end;
                // What the same half does later is no reason.
                let other_half = matches!(other.what, What::Got(_) | What::Ended(_));
                let read = || self.over_by(&found, did);
                *n < at || self.plan.split && *n > at && other_half && begun && read()
            };
            let earlier: Vec<&Did> = self
                .did
                .iter()
                .enumerate()
                .filter(earlier)
                .map(|(_, did)| did)
                .collect();
            let result = match &did.what {
                What::Sent(result) => result,
                What::Closed(result) => {
                    self.said_closed(did, *result, &earlier, &frames, &found);
                    continue;
                }
                _ => continue,
            };
            let frame = data.next();
            if let Some((_, payload, _)) = frame {
                assert_eq!(Message::Binary(payload.clone()), message(sent));
            }
            if let Ok(()) = result {
                let end = frame.expect("a send that is not there").2;
                assert!(end <= did.flushed, "a send that was not flushed");
            } else if frame.is_none_or(|frame| frame.2 > did.flushed)
                && *result == Err(Why::Protocol(WsError::CloseTimeout))
            {
                // It was let in before the driver knew that the peer had ended the connection, and is
                // not through in time.
                let read = self.ended_by_peer(&found, did.to);
                let read = read.filter(|&read| frame.is_some() || !did.from.includes(read));
                let known =
                    loss.is_some_and(|loss| did.to.includes(loss)) && !self.lost_late(&found);
                assert!(
                    !known && read.is_some_and(|read| did.end >= At(self.calls[read.0].at) + CLOSE),
                    "a send that had time"
                );
            } else if loss.is_some_and(|loss| did.to.includes(loss))
                && !(self.lost_late(&found) && *result == Err(Why::Closed))
            {
                assert_eq!(*result, Err(self.lost));
                marks.reached("send failed");
                let loss = At(self.calls[loss.unwrap().0].at);
                if self.exact {
                    assert_eq!(did.end, loss.max(did.start), "a sender slept over the loss");
                }
            } else {
                self.refused(*result, &earlier);
            }
            sent += 1;
        }
        assert!(data.next().is_none(), "a message that nobody sent");
        let closes = frames
            .iter()
            .filter(|(opcode, ..)| *opcode == Opcode::Close);
        assert!(closes.count() <= 1, "more than one Close");
    }

    /// Whether anything had come by the end of this that ends the connection, or a time was over. That
    /// somebody closed it is another matter: whoever sends does that too, one after the other.
    fn over_by(&self, found: &Found, did: &Did) -> bool {
        let calls = did.to.prefix(&self.calls);
        self.ended_by_peer(found, did.to).is_some()
            || self.input_end(calls).is_some()
            || did.end >= At(IDLE.min(CLOSE))
    }

    /// A Close can only fail for a loss, because it is not through in time, or because there was an
    /// end before. If it does not, the frame is through.
    fn said_closed(
        &self,
        did: &Did,
        result: Result<(), Why>,
        earlier: &[&Did],
        out: &[Frame],
        found: &Found,
    ) {
        let lost = self.known_before(did.to);
        let close = out.iter().find(|frame| frame.0 == Opcode::Close);
        let through = close.is_some_and(|close| close.2 <= did.flushed);
        let late = self.ending().is_some_and(|at| did.end >= at + CLOSE);
        if result.is_ok() {
            assert!(through, "a Close that was not flushed");
        } else if result == Err(Why::Protocol(WsError::CloseTimeout)) {
            let known = self.loss.map(|loss| At(self.calls[loss.0].at));
            let first = self
                .closing()
                .is_none_or(|at| known.is_none_or(|loss| loss >= at + CLOSE));
            assert!(late && !through && first, "a Close that had time");
        } else if !lost || self.lost_late(found) && result == Err(Why::Closed) {
            self.refused(result, earlier);
        } else {
            assert_eq!(result, Err(self.lost));
        }
    }

    /// Only what is closed refuses to send.
    fn refused(&self, result: Result<(), Why>, earlier: &[&Did]) {
        let over = |d: &&Did| {
            matches!(
                d.what,
                What::Got(Message::Close(_)) | What::Ended(_) | What::Closed(_)
            )
        };
        assert_eq!(result, Err(Why::Closed));
        assert!(earlier.iter().any(over), "nothing is closed");
    }

    /// A lone Ping is answered while the receiver waits, and so is a Close, with its own code.
    fn pings(&self, got: &[&Did], end: &Did, marks: &mut Marks) {
        let closed = self.did.iter().any(|d| matches!(d.what, What::Closed(_)));
        if self.loss.is_some() || self.full || closed || !self.exact {
            return;
        }
        let (frames, _) = frames(&self.output);
        let sent = |opcode, payload: &[u8]| frames.iter().any(|f| f.0 == opcode && f.1 == payload);
        for (at, did) in got.iter().enumerate() {
            let next = got.get(at + 1).copied().unwrap_or(end);
            match &did.what {
                What::Got(Message::Ping(payload)) if next.end > did.end => {
                    assert!(
                        sent(Opcode::Pong, payload.as_ref()),
                        "a Ping without an answer"
                    );
                    marks.reached("pong");
                }
                What::Got(Message::Close(frame)) => {
                    let code = frame.as_ref().map(|f| f.code().as_u16().to_be_bytes());
                    let code = code.as_ref().map_or(&[][..], |code| &code[..]);
                    let echo = frames.iter().find(|f| f.0 == Opcode::Close);
                    assert!(
                        echo.is_some_and(|f| f.1.starts_with(code)),
                        "no answer to a Close"
                    );
                }
                _ => {}
            }
        }
    }
}

fn run(data: &[u8], marks: &mut Marks, dialled: bool) {
    let mut input = Input(data);
    let plan = Plan::read(&mut input, dialled);
    let mut faults = Faults::read(&mut input);
    let parts = Parts::read(&mut input);
    let clock = Virtual::new(dialled, straumr_fuzz_engine::turn);
    let time = Arc::<Virtual>::clone(&clock);
    let line = faults.line(true, &parts, time);
    let _story = Story(&line);
    let log = Log {
        line: &line,
        did: RefCell::default(),
        receives: RefCell::default(),
        woke: Cell::default(),
    };
    let waits = !reference(plan, &parts.bytes()).messages.is_empty();
    if dialled {
        let clock = Arc::<Virtual>::clone(&clock);
        let mut socket = crate::drivers::open(line.clone(), clock, keepalive());
        let stream = socket.get_mut();
        stream.set_write_timeout(straumr_base::time::Timeout::After(ms(WRITE_TIMEOUT)));
        stream.set_read_timeout(if plan.timeout {
            ms(READ_TIMEOUT).into()
        } else {
            straumr_base::time::Timeout::Off
        });
        futures_lite::future::block_on(application(&log, Dialled(socket, marks), plan, waits));
    } else {
        let clock_of = Arc::<Virtual>::clone(&clock);
        let conn = plan.connection();
        let socket = ws::WebSocket::from_upgraded_with_clock(
            line.clone(),
            &[],
            conn,
            straumr_base::Shared::new(clock_of),
        );
        if plan.split {
            halves(&log, socket, plan, &clock);
        } else {
            let task: Pin<Box<dyn Future<Output = ()>>> =
                Box::pin(application(&log, Polled(socket, &line), plan, waits));
            drive(&clock, &mut [task], |_, _| {});
        }
    }
    if log.woke.get() {
        marks.reached("woken");
    }
    let calls = line.calls();
    let loss = output_lost(&calls);
    let kind = faults.breaks.map_or(io::ErrorKind::Other, |b| b.kind);
    let last_at = At(parts.last() + faults.last_after);
    let case = Case {
        plan,
        last: faults.last,
        last_at,
        exact: faults.exact(),
        full: faults.full.is_some(),
        did: log.did.into_inner(),
        output: line.output(),
        lost: Why::Io(told(kind)),
        parts,
        calls,
        loss,
        faults,
    };
    case.check(marks);
}

fn async_driver(data: &[u8], marks: &mut Marks) {
    run(data, marks, false);
}

fn blocking_driver(data: &[u8], marks: &mut Marks) {
    run(data, marks, true);
}

/// `plan`, the faults in the order of [`Faults::read`], and the parts with the times before them.
fn seed(plan: u8, faults: Header, answers: &[u8], parts: &[(u8, &[u8])]) -> Vec<u8> {
    faults.parts(vec![plan], answers, parts)
}

const TEXT: &[u8] = b"\x81\x01a";
const PING: &[u8] = b"\x89\x01b";
const BYE: &[u8] = b"\x88\x02\x03\xe8";
const HALVES: u8 = 0x44;
const ALL_KINDS: &[u8] = &[
    code(0x10, Cue::Yielded),
    code(0x20, Cue::PutOff),
    code(0x30, Cue::Interrupted),
    code(0x40, Cue::Take(1)),
    code(0xFF, Cue::Take(usize::MAX)),
];

type Marked = &'static [&'static str];

/// Each with the marks of the asynchronous driver and of the blocking one.
fn cases() -> Vec<(&'static str, Vec<u8>, Marked, Marked)> {
    let of = |name, plan, faults, parts: &[(u8, &[u8])], polled: Marked, blocking: Marked| {
        // Held off, the receiver would write in place of the sender.
        let answers = if plan == HALVES { &[] } else { ALL_KINDS };
        (name, seed(plan, faults, answers, parts), polled, blocking)
    };
    vec![
        of(
            "whole",
            0x04,
            Header {
                last: 1,
                delay: 5,
                ..Header::default()
            },
            &[(0, TEXT), (9, PING), (9, BYE)],
            &["close", "pong", "waited"],
            &["close", "pong", "waited"],
        ),
        of(
            "a write fails",
            0x04,
            Header {
                broken: 1,
                after: 8,
                ..Header::default()
            },
            &[(20, TEXT), (90, TEXT)],
            &["answer time", "send failed", "waited"],
            &["answer time", "send failed", "waited"],
        ),
        of(
            "a flush fails",
            0x04,
            Header {
                broken: 2,
                after: 8,
                last: 1,
                delay: 50,
                ..Header::default()
            },
            &[(20, BYE)],
            &["close", "send failed", "waited"],
            &["close", "send failed", "waited"],
        ),
        of(
            "a read says it",
            0x02,
            Header {
                broken: 3,
                after: 7,
                ..Header::default()
            },
            &[(20, TEXT), (50, TEXT)],
            &["answer time", "waited"],
            &["answer time", "waited"],
        ),
        of(
            "an alert explains it",
            0x02,
            Header {
                broken: 3,
                after: 7,
                last: 5,
                delay: 20,
                ..Header::default()
            },
            &[(20, TEXT)],
            &["alert", "waited"],
            &["alert", "waited"],
        ),
        of(
            "the end behind a loss",
            0x02,
            Header {
                broken: 3,
                after: 7,
                last: 1,
                delay: 20,
                ..Header::default()
            },
            &[(20, TEXT)],
            &["loss first", "waited"],
            &["loss first", "waited"],
        ),
        of(
            "only a finish",
            0x24,
            Header {
                broken: 1,
                after: 8,
                ..Header::default()
            },
            &[],
            &["finished", "send failed"],
            &["finished", "send failed"],
        ),
        of(
            "a goodbye that fails",
            0x20,
            Header {
                broken: 1,
                ..Header::default()
            },
            &[],
            &["lost on the way"],
            &["lost on the way"],
        ),
        // The answer to the Close is out, and then the shutdown finds that nothing works any more.
        of(
            "a shutdown that fails",
            0,
            Header {
                broken: 19,
                after: 8,
                last: 1,
                delay: 5,
                ..Header::default()
            },
            &[(0, BYE)],
            &["close", "shutdown failed"],
            &["close", "shutdown failed"],
        ),
        of(
            "a peer that goes",
            0x10,
            Header {
                last: 2,
                delay: 20,
                ..Header::default()
            },
            &[(0, TEXT), (9, BYE)],
            &["close", "departed", "waited"],
            &["close", "departed", "waited"],
        ),
        of(
            "a peer that breaks off",
            0x10,
            Header {
                last: 3,
                delay: 20,
                ..Header::default()
            },
            &[(0, TEXT), (9, BYE)],
            &["close", "departed", "waited"],
            &["close", "departed", "waited"],
        ),
        of(
            "no room",
            0x04,
            Header {
                broken: 3,
                after: 8,
                full_after: 8,
                until: 200,
                ..Header::default()
            },
            &[(20, TEXT)],
            &["answer time"],
            &["answer time"],
        ),
        of(
            "held off",
            0x02,
            Header {
                broken: 3,
                after: 7,
                hold: 1,
                from: 1,
                repeats: 9,
                cost: 9,
                ..Header::default()
            },
            &[(20, TEXT), (50, TEXT)],
            &["answer time", "waited"],
            &["answer time", "waited"],
        ),
        of(
            "a read timeout",
            0x82,
            Header {
                broken: 3,
                after: 7,
                ..Header::default()
            },
            &[(100, TEXT), (150, TEXT)],
            &["answer time", "waited"],
            &["answer time", "timeout kept", "waited"],
        ),
        of(
            "echoes",
            0x08,
            Header {
                broken: 1,
                after: 9,
                ..Header::default()
            },
            &[(20, TEXT), (50, TEXT)],
            &["answer time", "send failed", "waited"],
            &["answer time", "send failed", "waited"],
        ),
        of(
            "halves",
            HALVES,
            Header {
                broken: 1,
                after: 8,
                ..Header::default()
            },
            &[(20, TEXT), (90, TEXT)],
            &["answer time", "send failed", "waited", "woken"],
            &["answer time", "send failed", "waited"],
        ),
        // Behind the sends the Close of the peer comes, and only the receiver has to do with it.
        of(
            "halves and a late Close",
            0x42,
            Header {
                last: 1,
                delay: 10,
                ..Header::default()
            },
            &[(20, BYE)],
            &["close", "waited"],
            &["close", "waited"],
        ),
        of(
            "halves without room",
            HALVES,
            Header {
                broken: 3,
                after: 8,
                full_after: 8,
                until: 200,
                ..Header::default()
            },
            &[(20, TEXT), (90, TEXT)],
            &["answer time", "send failed", "waited"],
            &["answer time"],
        ),
        of(
            "silence",
            0x00,
            Header::default(),
            &[(20, TEXT)],
            &["waited"],
            &["waited"],
        ),
    ]
}

fn polled_seeds() -> Vec<Seed> {
    let of = |(name, input, marks, _)| Seed::new(name, input, marks);
    cases().into_iter().map(of).collect()
}

fn blocking_seeds() -> Vec<Seed> {
    let of = |(name, input, _, marks)| Seed::new(name, input, marks);
    let mut seeds: Vec<_> = cases().into_iter().map(of).collect();
    seeds.push(Seed::new(
        "resume a deferred shutdown",
        // embedded: only seed witnessing "shutdown resumed" before mutation and regression replay.
        include_bytes!("../regressions/blocking_losses/a-shutdown-that-is-put-off-for-a-turn"),
        &["shutdown resumed"],
    ));
    seeds
}

pub const TARGETS: &[Target] = &[
    Target {
        name: "blocking_losses",
        run: blocking_driver,
        words: frames::WORDS,
        seeds: blocking_seeds,
        mutate: None,
    },
    Target {
        name: "async_losses",
        run: async_driver,
        words: frames::WORDS,
        seeds: polled_seeds,
        mutate: None,
    },
];
