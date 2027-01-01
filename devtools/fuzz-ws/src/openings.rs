//! The openings of both drivers and of the dialer over a transport that is put off, interrupted,
//! without room, fails for good and says a loss beside a read. The outcome, its time and what becomes
//! of the stream have to follow from the bytes and from what the driver has heard, whatever way it
//! was cut.
//!
//! The blocking `connect` and `accept` over a stream that keeps to a time wait by the clock of the
//! system, which nobody can move or replace. So they are here with input that is there at once,
//! however it is cut, and what they make of time is for the tests of the driver. It is the forms that take
//! options: they give the client a fixed nonce and both ends the timers of this target, where the others
//! fill in the defaults.

use std::{future::poll_fn, io, pin::Pin, sync::Arc};
use straumr_fuzz_engine::wire::{Cue, code};

use straumr_fuzz_engine::{Marks, Seed, Target, wire::Way};
use straumr_ws::{
    AcceptPolicy, ClientHandshake, ClientOpening, Clock, Connection, ConnectionOptions, Cutoff,
    DialError, Error, Fed, Keepalive, Message, ServerOpening, blocking, tokio as ws,
};

use crate::{
    drivers, heads,
    line::{
        ANSWER, Blocking, ByteCount, Call, Came, Faults, Header, Input, Last, Line, Parts, Said,
        Story, Virtual, drive, loss_of, ms, read_by, read_of, told,
    },
};

const HOST: &str = "peer.invalid";
/// The budget of one poll, for the request, the answer and the last answer.
const TURNS: usize = 3 * 64 + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Connect,
    Dial,
    BlockingDial,
    /// Over a stream that keeps to no time.
    Over,
    Accept,
    /// The blocking ones over a stream that keeps to a time.
    TimedConnect,
    TimedAccept,
}

impl Mode {
    fn accepts(self) -> bool {
        matches!(self, Self::Accept | Self::TimedAccept)
    }
    fn timed(self) -> bool {
        matches!(self, Self::TimedConnect | Self::TimedAccept)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Out {
    Opened,
    /// By the peer, with this status.
    Refused(u16),
    /// The answer breaks the rules.
    Response,
    /// The request does, and was answered.
    Request,
    Failed(io::ErrorKind),
    Alert,
    Timeout,
    /// Nothing but calls that were interrupted, for a whole turn.
    Deferred,
}

/// The stream error of an opening, whatever is around it.
fn broken(error: &(dyn std::error::Error + 'static)) -> Out {
    use straumr_dial::straumr_tls::tls::Error as Tls;
    let mut next = Some(error);
    let mut kind = None;
    while let Some(error) = next {
        straumr_fuzz_engine::turn();
        if error.is::<Tls>() {
            return Out::Alert;
        }
        if let Some(error) = error.downcast_ref::<io::Error>() {
            if Tls::of(error).is_some() {
                return Out::Alert;
            }
            kind.get_or_insert(error.kind());
        }
        next = error.source();
    }
    Out::Failed(kind.expect("a cause"))
}

fn opened<T>(result: Result<T, Error>) -> Result<T, Out> {
    result.map_err(|error| match &error {
        Error::Refused(refusal) => Out::Refused(refusal.status().as_u16()),
        Error::Response(_) => Out::Response,
        Error::Request(_) => Out::Request,
        error if error.is_timeout() => Out::Timeout,
        error
            if error.interruption().is_some_and(|interruption| {
                interruption.cause == straumr_ws::InterruptionCause::Deferred
            }) =>
        {
            Out::Deferred
        }
        Error::Io(io) => broken(&**io),
        error => panic!("{error:?}"),
    })
}

fn dialled<T>(result: Result<T, straumr_ws::DialFailure>) -> Result<T, Out> {
    result.map_err(|error| match &error.reason {
        DialError::Refused(refusal) => Out::Refused(refusal.status().as_u16()),
        DialError::Response(_) => Out::Response,
        DialError::UpgradeTimeout | DialError::ConnectorTimeout(_) => Out::Timeout,
        DialError::Io(_, error) => broken(error),
        error => panic!("{error:?}"),
    })
}

fn keepalive() -> Keepalive {
    Keepalive::new().with_idle_timeout(ms(30_000))
}

fn options() -> straumr_ws::ClientOptions {
    ClientHandshake::template()
        .with_connection(ConnectionOptions::new().with_keepalive(keepalive()))
        .with_entropy(straumr_ws::entropy::entropy_source(|bytes| {
            bytes.fill(0);
            Ok(())
        }))
}

fn handshake() -> ClientHandshake {
    ClientHandshake::with_nonce([0; 16])
        .with_connection(ConnectionOptions::new().with_keepalive(keepalive()))
}

fn policy() -> AcceptPolicy {
    AcceptPolicy::new().with_connection(ConnectionOptions::new().with_keepalive(keepalive()))
}

/// What the bytes say, one after the other: with how many of them it is settled, how, what has to
/// go out, and the connection if there is one.
struct Reference {
    settled: Option<(usize, Out)>,
    output: Vec<u8>,
    connection: Option<Connection>,
}

fn reference(accepts: bool, bytes: &[u8]) -> Reference {
    if accepts {
        let mut opening = ServerOpening::new();
        for (at, byte) in bytes.iter().enumerate() {
            let accepted = match opening.feed(std::slice::from_ref(byte)) {
                Ok(Fed::More(more)) => {
                    opening = more;
                    continue;
                }
                Ok(Fed::Done(requested)) => requested.accept(&policy()),
                Err(refused) => Err(refused),
            };
            let (out, output, connection) = match accepted {
                Ok(accepted) => (Out::Opened, accepted.response, Some(accepted.connection)),
                Err(refused) => {
                    let mut output = Vec::new();
                    refused.write_response(&mut output);
                    (Out::Request, output, None)
                }
            };
            return Reference {
                settled: Some((at + 1, out)),
                output,
                connection,
            };
        }
        return Reference {
            settled: None,
            output: Vec::new(),
            connection: None,
        };
    }
    let mut opening = ClientOpening::new(
        handshake(),
        straumr_ws::Destination::new(HOST, "/").unwrap(),
    )
    .unwrap();
    let output = opening.request().to_vec();
    for (at, byte) in bytes.iter().enumerate() {
        let (out, connection) = match opening.feed(std::slice::from_ref(byte)) {
            Ok(Fed::More(more)) => {
                opening = more;
                continue;
            }
            Ok(Fed::Done(opened)) => (Out::Opened, Some(opened.connection)),
            Err(error) => (opened::<()>(Err(error.into())).unwrap_err(), None),
        };
        return Reference {
            settled: Some((at + 1, out)),
            output,
            connection,
        };
    }
    Reference {
        settled: None,
        output,
        connection: None,
    }
}

/// A connection behind an opening, to be read to its end.
trait Behind {
    async fn next(&mut self) -> Option<Result<Message, Error>>;
}
impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Behind for ws::WebSocket<S> {
    async fn next(&mut self) -> Option<Result<Message, Error>> {
        self.recv().await
    }
}
impl<S: straumr_host::stream::BoundedIo> Behind for blocking::WebSocket<S> {
    async fn next(&mut self) -> Option<Result<Message, Error>> {
        match self.read() {
            Err(Error::Closed) => None,
            read => Some(read),
        }
    }
}

/// What was there when the opening had come to its result.
struct Done {
    out: Out,
    at: u64,
    calls: Vec<Call>,
    output: Vec<u8>,
    messages: Vec<Message>,
}

async fn done<B: Behind>(line: &Line, result: Result<B, Out>) -> Done {
    let mut done = Done {
        out: Out::Opened,
        at: line.now(),
        calls: line.calls(),
        output: line.output(),
        messages: Vec::new(),
    };
    match result {
        Err(out) => done.out = out,
        Ok(mut behind) => {
            while let Some(next) = behind.next().await {
                straumr_fuzz_engine::turn();
                match next {
                    Ok(message) => done.messages.push(message),
                    // A stream that keeps to no time says so for ever.
                    Err(error) if error.is_timeout() => break,
                    Err(_) => {}
                }
            }
        }
    }
    done
}

struct Case {
    mode: Mode,
    faults: Faults,
    parts: Parts,
    /// The end of all.
    deadline: u64,
    done: Done,
}

impl Case {
    /// The end of the last call that took the output through, or nothing.
    fn sent(&self, len: usize) -> Option<usize> {
        self.done.calls.iter().position(|call| {
            call.way == Way::Flush && call.came == Came::Done && call.output >= len
        })
    }

    fn check(mut self, marks: &mut Marks) {
        let bytes = self.parts.bytes();
        let mut found = reference(self.mode.accepts(), &bytes);
        self.no_output_behind_a_loss();
        assert!(found.output.starts_with(&self.done.output));
        if self.mode.accepts() {
            self.accepted(&found, marks);
        } else {
            self.connected(&found, marks);
        }
        if self.done.out == Out::Opened {
            marks.reached("opened");
            if self.mode.timed() {
                marks.reached("opened over a stream with a time");
            }
            let (n, _) = found.settled.unwrap();
            let conn = found.connection.as_mut().unwrap();
            let behind = messages(conn, &bytes[n..]);
            let got = std::mem::take(&mut self.done.messages);
            assert!(behind.starts_with(&got), "{got:?} of {behind:?}");
            // What was read together with the head is there, whatever fails later.
            let calls = &self.done.calls;
            let there = read_by(calls, read_of(calls, ByteCount(n)).unwrap()).0;
            let mut with = reference(self.mode.accepts(), &bytes[..n]);
            let with = messages(with.connection.as_mut().unwrap(), &bytes[n..there]);
            assert!(got.len() >= with.len(), "{with:?} came with the head");
            if self.faults.last == Last::Eof
                && self.faults.breaks.is_none()
                && self.faults.full.is_none()
                && self.faults.timed()
                && self.parts.last() + self.faults.last_after < 30_000
            {
                assert_eq!(got, behind, "bytes behind the head");
                if !got.is_empty() {
                    marks.reached("bytes behind");
                }
            }
        }
    }

    /// What this end has to say goes out as soon as there is room, if anything does.
    fn goes_out(&self, from: u64, len: usize, sent: Option<usize>, loss: Option<usize>) {
        if !self.faults.timed() {
            return;
        }
        let full = self.faults.full.filter(|full| full.after <= len);
        let room = full.map_or(0, |full| {
            u64::try_from(full.until.expect("finite scripted pause").as_millis()).unwrap()
        });
        let room = from.max(room);
        if let Some(at) = sent.or(loss) {
            assert!(
                self.done.calls[at].at <= room,
                "it could have gone out before"
            );
        } else {
            assert!(room >= self.deadline, "it could have gone out");
        }
    }

    fn no_output_behind_a_loss(&self) {
        let calls = &self.done.calls;
        let Some(loss) = loss_of(calls) else { return };
        for call in &calls[loss + 1..] {
            assert_eq!(call.way, Way::Read, "output behind a loss");
        }
    }

    /// The failure that ends the input, with the number of its call.
    fn end(&self) -> Option<(usize, Out)> {
        let calls = &self.done.calls;
        let at = calls.iter().position(|call| {
            call.way == Way::Read && matches!(call.came, Came::Bytes(0) | Came::Failed(_))
        })?;
        Some((
            at,
            match self.faults.last {
                Last::Alert => Out::Alert,
                Last::Eof => Out::Failed(io::ErrorKind::UnexpectedEof),
                Last::Fails(kind) => Out::Failed(kind),
                Last::Silence => unreachable!("nothing ends the input"),
            },
        ))
    }

    /// When the input can settle anything: the outcome and the time of the bytes that do.
    fn arrives(&self, found: &Reference) -> Option<u64> {
        let end = self.parts.last() + self.faults.last_after;
        match found.settled {
            Some((n, _)) => Some(self.parts.arrival(n)),
            None => (self.faults.last != Last::Silence).then_some(end),
        }
    }

    fn at_the_time(&self, out: Out, at: u64) {
        assert_eq!(self.done.out, out);
        if self.faults.timed() {
            assert_eq!(self.done.at, at, "{out:?} at the wrong time");
        } else {
            let most = at + self.faults.cost(&self.done.calls, at);
            assert!((at..=most).contains(&self.done.at), "{} {at}", self.done.at);
        }
    }

    fn connected(&self, found: &Reference, marks: &mut Marks) {
        let calls = &self.done.calls;
        let loss = loss_of(calls);
        let kind = self.faults.breaks.map(|breaks| breaks.kind);
        // Whatever the stream calls a timeout was its end, and not that of any time here.
        let lost = kind.map(|kind| match (self.mode, kind) {
            // But a blocking stream that has no room yet says it so.
            (Mode::Over, io::ErrorKind::WouldBlock) => Out::Timeout,
            _ => Out::Failed(told(kind)),
        });
        let sent = self.sent(found.output.len());
        self.closes(sent, loss);
        self.goes_out(0, found.output.len(), sent, loss);
        if self.mode == Mode::Over
            && let Some(at) = loss
        {
            // To look for an answer could take for ever.
            assert!(calls.iter().all(|call| call.way != Way::Read));
            self.at_the_time(lost.unwrap(), calls[at].at);
            return marks.reached("lost at once");
        }
        // Nothing can be settled before the request is out, or known to be lost.
        let open = [sent, loss].into_iter().flatten().min();
        let open = open.map(|at| calls[at].at);
        let step = u64::try_from(self.faults.step().as_millis()).unwrap();
        let until = match (loss, self.mode) {
            (_, Mode::Over) => u64::MAX,
            // The wait counts from the end of the call that told of the loss.
            (Some(at), _) => {
                let took = if calls[at].came == Came::Off { step } else { 0 };
                self.deadline.min(calls[at].at + took + ANSWER)
            }
            _ => self.deadline,
        };
        let settled = found
            .settled
            .and_then(|(n, out)| Some((read_of(calls, ByteCount(n))?.0, out)));
        let settled = settled.or_else(|| {
            let (at, out) = self.end()?;
            let more = calls[at + 1..].iter().any(|call| call.way == Way::Read);
            assert!(!more, "a read behind the end");
            Some((at, out))
        });
        if loss.is_some() {
            let late = |call: &Call| call.way == Way::Read && call.at >= until;
            assert!(
                !calls.iter().any(late),
                "a read behind the time for an answer"
            );
        }
        if self.mode == Mode::Over && self.done.out == Out::Deferred {
            // Whoever has no time to keep to gives up behind a whole turn of interrupted calls, and
            // at once, whatever would still come.
            assert_eq!(settled, None, "it was settled");
            let off = calls.iter().rev();
            let off = off.take_while(|call| call.came == Came::Off).count();
            assert_eq!(off, straumr_host::stream::Budget::LIMIT, "not a whole turn");
            assert_eq!(self.done.at, calls.last().unwrap().at + step);
            return marks.reached("deferred");
        }
        let there = open.and_then(|open| Some(self.arrives(found)?.max(open)));
        if self.faults.timed() {
            let expected = there.is_some_and(|there| there < until);
            assert_eq!(settled.is_some(), expected, "{there:?} of {until}");
        }
        let Some((at, out)) = settled else {
            if self.mode == Mode::Over {
                // The stream itself has given up.
                assert_eq!(self.done.out, Out::Timeout);
            } else if loss.is_some() && self.done.at < self.deadline {
                self.at_the_time(lost.unwrap(), until);
                marks.reached("answer time");
            } else {
                // Also behind a loss, if the driver only comes to look once all of the time is over.
                let crossed = calls.iter().any(|call| {
                    call.came == Came::Off && call.at < until && call.at + step >= self.deadline
                });
                assert!(until == self.deadline || crossed, "a wait that is too long");
                self.at_the_time(Out::Timeout, self.deadline);
                marks.reached("timeout");
            }
            return;
        };
        let when = calls[at].at;
        if self.faults.timed() {
            assert_eq!(Some(when), there, "input that was not read in time");
        }
        // What the peer says of it explains a failed write, and nothing else does.
        let explains = matches!(out, Out::Refused(_) | Out::Alert);
        let heard = loss.is_some_and(|loss| loss <= at);
        if heard {
            self.at_the_time(if explains { out } else { lost.unwrap() }, when);
            marks.reached(if explains { "explained" } else { "loss stays" });
        } else {
            self.at_the_time(out, when);
            if out != Out::Opened {
                marks.reached("not opened");
            }
        }
    }

    /// A dialer closes a stream that is of no use, but only if that can send nothing that is left
    /// and nothing has failed. Whoever brings his own stream keeps it.
    fn closes(&self, sent: Option<usize>, loss: Option<usize>) {
        let calls = &self.done.calls;
        let closes = calls.iter().filter(|call| call.way == Way::Close).count();
        let broken = calls
            .iter()
            .any(|call| call.way != Way::Close && matches!(call.came, Came::Failed(_)));
        let dials = matches!(self.mode, Mode::Dial | Mode::BlockingDial);
        let owed =
            dials && self.done.out != Out::Opened && sent.is_some() && loss.is_none() && !broken;
        assert_eq!(closes, usize::from(owed), "closes of {:?}", self.done.out);
    }

    fn accepted(&self, found: &Reference, marks: &mut Marks) {
        let calls = &self.done.calls;
        let settled = found
            .settled
            .and_then(|(n, out)| Some((read_of(calls, ByteCount(n))?.0, out)));
        if self.faults.timed() {
            let expected = self.arrives(found).is_some_and(|at| at < self.deadline);
            let ended = settled.is_some() || self.end().is_some();
            assert_eq!(ended, expected);
        }
        let Some((at, out)) = settled else {
            assert!(self.done.output.is_empty(), "an answer to nothing");
            match self.end() {
                Some((at, out)) => self.at_the_time(out, calls[at].at),
                None => self.at_the_time(Out::Timeout, self.deadline),
            }
            return marks.reached("no request");
        };
        let sent = self.sent(found.output.len());
        let closes = calls
            .iter()
            .filter(|call| {
                call.way == Way::Close && matches!(call.came, Came::Done | Came::Failed(_))
            })
            .count();
        let failure = calls
            .iter()
            .position(|call| matches!(call.way, Way::Write | Way::Flush) && call.loss);
        self.goes_out(calls[at].at, found.output.len(), sent, failure);
        if out == Out::Opened {
            assert_eq!(closes, 0);
            match (sent, failure) {
                (Some(at), _) => self.at_the_time(Out::Opened, calls[at].at),
                (_, Some(at)) => {
                    let kind = self.faults.breaks.unwrap().kind;
                    self.at_the_time(Out::Failed(told(kind)), calls[at].at);
                }
                _ => self.at_the_time(Out::Timeout, self.deadline),
            }
            return;
        }
        // Whatever becomes of its answer, the refusal is what is told.
        assert_eq!(self.done.out, Out::Request);
        let Some(sent) = sent else {
            assert_eq!(
                closes, 0,
                "a close behind a failed write can send what is left"
            );
            let last = calls.iter().rposition(|call| call.way == Way::Read);
            assert!(
                failure.is_none_or(|failure| last < Some(failure)),
                "nobody is there to wait for"
            );
            if self.faults.timed() {
                let at = failure.map_or(self.deadline, |at| calls[at].at);
                assert_eq!(self.done.at, at);
            }
            return marks.reached("refusal lost");
        };
        let until = self.deadline.min(
            calls[sent].at
                + crate::line::millis_exact(straumr_host::socket::DrainBudget::DEFAULT.timeout),
        );
        assert!(self.done.at <= until + self.faults.cost(calls, until));
        if self.faults.timed() {
            assert_eq!(closes, 1, "the output ends once");
            // Whatever still comes is read, until the peer ends it too.
            let over = self.end().map_or(until, |(at, _)| calls[at].at);
            assert_eq!(self.done.at, over);
            marks.reached("goodbye");
        }
    }
}

/// All that `conn` finds in `bytes` and in what it has.
fn messages(conn: &mut Connection, bytes: &[u8]) -> Vec<Message> {
    let mut messages = Vec::new();
    conn.feed_all(bytes);
    while let Ok(event) = conn.poll() {
        straumr_fuzz_engine::turn();
        match event.to_message().unwrap() {
            Some(message) => messages.push(message),
            None => break,
        }
    }
    messages
}

fn openings(data: &[u8], marks: &mut Marks) {
    let mut input = Input(data);
    let (mode, how) = (input.byte() % 5, input.byte());
    let by_time = how & 2 != 0;
    let mode = match mode {
        0 if by_time => Mode::TimedConnect,
        4 if by_time => Mode::TimedAccept,
        0 => Mode::Connect,
        1 => Mode::Dial,
        2 => Mode::BlockingDial,
        3 => Mode::Over,
        _ => Mode::Accept,
    };
    let deadline = if how & 1 == 0 { 10_000 } else { 700 };
    let mut faults = Faults::read(&mut input);
    let mut parts = Parts::read(&mut input);
    if mode.timed() {
        faults.still();
        parts.0.iter_mut().for_each(|(at, _)| *at = 0);
    }
    let clock = Virtual::new(
        mode == Mode::BlockingDial || mode.timed(),
        straumr_fuzz_engine::turn,
    );
    let line = faults.line(true, &parts, Arc::<Virtual>::clone(&clock));
    let _story = Story(&line);
    let known = (mode, deadline, faults.clone(), parts.clone());
    let _known = Said(&known);
    let shared = || Arc::<Virtual>::clone(&clock);
    let cutoff = Cutoff::after(shared(), ms(deadline));
    let result = match mode {
        Mode::TimedConnect | Mode::TimedAccept => {
            let stream = drivers::open(line.clone(), shared(), keepalive()).into_inner();
            // Each has a form with a time of its own and one with the default.
            let (until, end) = (
                how & 1 == 0,
                &Cutoff::after(shared(), straumr_base::time::Timeout::Off),
            );
            let opened = opened(match mode {
                Mode::TimedConnect if until => blocking::connect_until(
                    stream,
                    straumr_ws::Destination::new(HOST, "/").unwrap(),
                    &options(),
                    end,
                )
                .map(|(ws, _)| ws),
                Mode::TimedConnect => blocking::connect_with(
                    stream,
                    straumr_ws::Destination::new(HOST, "/").unwrap(),
                    &options(),
                )
                .map(|(ws, _)| ws),
                _ if until => {
                    blocking::accept_until(stream, straumr_ws::ServerOpening::new(), &policy(), end)
                        .map(|(ws, _)| ws)
                }
                _ => blocking::accept_with(stream, &policy()).map(|(ws, _)| ws),
            });
            futures_lite::future::block_on(done(&line, opened))
        }
        Mode::BlockingDial | Mode::Over => futures_lite::future::block_on(async {
            if mode == Mode::Over {
                let stream = Blocking(line.clone());
                let end = &Cutoff::after(shared(), straumr_base::time::Timeout::Off);
                let over = blocking::connect_until(
                    blocking::Untimed(stream),
                    straumr_ws::Destination::new(HOST, "/").unwrap(),
                    &options(),
                    end,
                );
                return done(&line, opened(over).map(|(ws, _)| ws)).await;
            }
            let dialer = drivers::dialer(line.clone(), false, shared())
                .with_timeout(straumr_base::time::Timeout::After(ms(deadline)));
            let dial = dialled(blocking::dial(drivers::URL, &options(), &dialer));
            let socket = dial.map(|(mut ws, _)| {
                ws.get_mut()
                    .set_write_timeout(straumr_base::time::Timeout::After(ms(10_000)));
                ws
            });
            done(&line, socket).await
        }),
        _ => {
            let work = async {
                match mode {
                    Mode::Connect => {
                        let stream = line.clone();
                        let work = ws::connect_until(
                            stream,
                            straumr_ws::Destination::new(HOST, "/").unwrap(),
                            &options(),
                            &cutoff,
                        )
                        .await;
                        done(&line, opened(work).map(|(ws, _)| ws)).await
                    }
                    Mode::Accept => {
                        let work = ws::accept_until(
                            line.clone(),
                            straumr_ws::ServerOpening::new(),
                            &policy(),
                            &cutoff,
                        )
                        .await;
                        done(&line, opened(work).map(|(ws, _)| ws)).await
                    }
                    _ => {
                        let clock: Arc<dyn Clock> = shared();
                        let dialer = drivers::dialer(line.clone(), false, clock);
                        let dialer =
                            dialer.with_timeout(straumr_base::time::Timeout::After(ms(deadline)));
                        let work = ws::dial(drivers::URL, &options(), &dialer).await;
                        done(&line, dialled(work).map(|(ws, _)| ws)).await
                    }
                }
            };
            let mut result = None;
            let task: Pin<Box<dyn Future<Output = ()> + '_>> = Box::pin(async {
                let mut work = std::pin::pin!(work);
                let work = poll_fn(|cx| {
                    let before = line.count();
                    let polled = work.as_mut().poll(cx);
                    assert!(
                        line.count() - before <= 2 * TURNS,
                        "a poll that hardly ends"
                    );
                    polled
                });
                result = Some(work.await);
            });
            drive(&clock, &mut [task], |_, _| {});
            result.unwrap()
        }
    };
    let case = Case {
        mode,
        faults,
        parts,
        deadline,
        done: result,
    };
    case.check(marks);
}

const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
    Connection: Upgrade\r\nSec-WebSocket-Accept: ICX+Yqv66kxgM0FcWaLWlFLwTAI=\r\n\r\n\x81\x01a";
const REFUSAL: &[u8] = b"HTTP/1.1 503 Not now\r\nContent-Length: 0\r\n\r\n";
const EARLY: &[u8] = b"HTTP/1.1 103 Early Hints\r\n\r\n";
const WRONG: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";
const REQUEST: &[u8] =
    b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
    Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nSec-WebSocket-Version: 13\r\n\r\n\
    \x81\x81\0\0\0\0a";
const BAD_REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";

fn seed(mode: u8, short: u8, faults: Header, parts: &[(u8, &[u8])]) -> Vec<u8> {
    answered(
        mode,
        short,
        faults,
        &[
            code(0x10, Cue::Yielded),
            code(0x20, Cue::PutOff),
            code(0x30, Cue::Interrupted),
            code(0xFF, Cue::Take(usize::MAX)),
            code(0x70, Cue::Take(1)),
        ],
        parts,
    )
}

/// `answers`: how the calls go. With none, each takes or gives all that it can.
fn answered(mode: u8, short: u8, faults: Header, answers: &[u8], parts: &[(u8, &[u8])]) -> Vec<u8> {
    faults.parts(vec![mode, short], answers, parts)
}

fn seeds() -> Vec<Seed> {
    let mut seeds = Vec::new();
    let mut add = |name: &str, input, marks| seeds.push(Seed::new(name, input, marks));
    let eof = Header {
        last: 1,
        delay: 9,
        ..Header::default()
    };
    let silent = Header::default();
    let cut = Header {
        broken: 2,
        last: 1,
        delay: 90,
        ..Header::default()
    };
    let says = Header {
        broken: 3,
        ..Header::default()
    };
    let alert = Header {
        broken: 2,
        last: 5,
        delay: 20,
        ..Header::default()
    };
    add(
        "connect",
        seed(0, 0, eof, &[(9, EARLY), (9, SWITCH)]),
        &["opened", "bytes behind"][..],
    );
    add(
        "dial",
        seed(1, 0, eof, &[(9, SWITCH)]),
        &["opened", "bytes behind"],
    );
    add(
        "blocking dial",
        seed(2, 0, eof, &[(9, SWITCH)]),
        &["opened", "bytes behind"],
    );
    add(
        "over",
        seed(3, 0, eof, &[(9, SWITCH)]),
        &["opened", "bytes behind"],
    );
    add(
        "accept",
        seed(4, 0, eof, &[(9, REQUEST)]),
        &["opened", "bytes behind"],
    );
    for (mode, name) in ["connect", "dial", "blocking dial"].into_iter().enumerate() {
        let mode = u8::try_from(mode).unwrap();
        let mut add = |case: &str, input, marks: &'static [&'static str]| {
            add(&format!("{name}, {case}"), input, marks);
        };
        let refusal = &[(20, EARLY), (70, REFUSAL)];
        add(
            "refusal after cut",
            seed(mode, 0, cut, refusal),
            &["explained"],
        );
        add(
            "refusal with loss",
            seed(mode, 0, says, refusal),
            &["explained"],
        );
        add(
            "alert",
            seed(mode, 0, alert, &[(20, EARLY)]),
            &["explained"],
        );
        add(
            "switch after cut",
            seed(mode, 0, cut, &[(20, SWITCH)]),
            &["loss stays"],
        );
        // The end of the stream, though it calls that a timeout or says that it would block.
        for (kind, description) in [(2, "loss called timeout"), (5, "loss called would block")] {
            let named = Header {
                broken: 2 + 4 * kind,
                last: 1,
                delay: 90,
                ..Header::default()
            };
            add(
                description,
                seed(mode, 0, named, &[(20, SWITCH)]),
                &["loss stays"],
            );
        }
        // The answer is good, and the read that brings it says that the output is lost.
        add(
            "switch with loss on read",
            answered(mode, 0, says, &[], &[(0, SWITCH)]),
            &["loss stays"],
        );
        add(
            "late refusal",
            seed(mode, 0, says, &[(90, EARLY), (20, REFUSAL)]),
            &["answer time"],
        );
        add(
            "timeout with loss",
            seed(mode, 1, says, &[(90, EARLY)]),
            &["timeout"],
        );
        add(
            "silent timeout",
            seed(mode, 1, silent, &[(60, EARLY)]),
            &["timeout"],
        );
        add(
            "refused",
            seed(mode, 0, silent, &[(60, REFUSAL)]),
            &["not opened"],
        );
        add(
            "wrong answer",
            seed(mode, 0, silent, &[(60, WRONG)]),
            &["not opened"],
        );
    }
    add(
        "over, cut",
        seed(3, 0, cut, &[(0, REFUSAL)]),
        &["lost at once"],
    );
    add(
        "over, interrupted",
        seed(
            3,
            0,
            Header {
                repeats: 9,
                cost: 9,
                ..Header::default()
            },
            &[(0, REFUSAL)],
        ),
        &["deferred"],
    );
    add(
        "no room",
        seed(
            1,
            0,
            Header {
                broken: 3,
                after: 9,
                full_after: 9,
                until: 200,
                ..Header::default()
            },
            &[(0, REFUSAL)],
        ),
        &["explained"],
    );
    add(
        "held off",
        seed(
            1,
            0,
            Header {
                broken: 3,
                after: 9,
                hold: 1,
                repeats: 9,
                cost: 9,
                ..Header::default()
            },
            &[(0, REFUSAL)],
        ),
        &["explained"],
    );
    add(
        "refused",
        seed(4, 0, silent, &[(9, BAD_REQUEST), (50, REQUEST)]),
        &["goodbye"],
    );
    add(
        "refusal lost",
        seed(4, 0, cut, &[(9, BAD_REQUEST)]),
        &["refusal lost"],
    );
    for (how, name) in [(2, "until a time"), (3, "with the default time")] {
        let opened = &["opened", "opened over a stream with a time", "bytes behind"];
        add(
            &format!("connect, {name}"),
            seed(0, how, eof, &[(9, EARLY), (9, SWITCH)]),
            opened,
        );
        add(
            &format!("accept, {name}"),
            seed(4, how, eof, &[(9, REQUEST)]),
            opened,
        );
        add(
            &format!("connect refused, {name}"),
            seed(0, how, eof, &[(9, REFUSAL)]),
            &["not opened"],
        );
        add(
            &format!("accept refused, {name}"),
            seed(4, how, eof, &[(9, BAD_REQUEST)]),
            &["goodbye"],
        );
    }
    add(
        "no request",
        seed(4, 1, silent, &[(9, &REQUEST[..20])]),
        &["no request"],
    );
    seeds
}

pub const TARGETS: &[Target] = &[Target {
    name: "openings",
    run: openings,
    words: heads::WORDS,
    seeds,
    mutate: None,
}];
