//! `tls-stream`: application data through two `TlsStream`s, the client's and the
//! server's.
//!
//! The handshake is setup, run on the sessions alone, so every driver takes over
//! an open session. One loop serves all drivers: each call is a poll, and the
//! blocking stream is one that is always ready, or says `WouldBlock` and is
//! asked again.
//!
//! In memory (`memory`, `choppy`) one thread has both ends, which take turns: the
//! writer writes at least [`QUOTA`] bytes and flushes, then the reader reads all of
//! them. So nothing waits, every count is the same in each run, and one clock
//! reading between turns tells the time of the writing application from that of the
//! reading one. Over loopback each end has a thread or a task of its own.
//! `duplex` splits both Tokio streams and has a task for each half.

use super::transport::{Adapter, Counted, Counts, End, Pace, Reactor, Waiting, loopback, pair};
use super::{Identity, Options, client_config, failed, server_config};
use crate::common::{Args, Failure, Report, millis};
use crate::common::{Origin, Unit};
use std::future::{Future, poll_fn};
use std::io::{self, ErrorKind, Read, Write};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};
use straumr_bench::figure::field;
use straumr_tls::TlsStream;
use straumr_tls::tls::{Connection, ProtocolVersion, SupportedCipherSuite};

const SUITE: SupportedCipherSuite = SupportedCipherSuite::Aes128GcmSha256;

/// What the writer hands over at a time in one direction, unless one write is more.
const QUOTA: u64 = 64 * 1024;

/// What a pipe of a duplex run holds.
const ROOM: usize = 64 * 1024;

/// Of the payload. Longer than any record and prime, so that a record that is
/// lost, sent twice or misplaced does not go unnoticed. An offset that is wrong
/// by whole periods does.
const PERIOD: usize = 65_537;

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let driver = args.string("driver")?;
    let transport = args.string("transport")?;
    let flow = args.string("flow")?;
    let work = Work {
        flow: match flow.as_str() {
            "upload" => Flow::Upload,
            "download" => Flow::Download,
            "echo" => Flow::Echo,
            "duplex" => Flow::Duplex,
            _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
        },
        write: size(args, "write-bytes")?,
        read: size(args, "read-bytes")?,
        bytes: args.u64("bytes")?,
    };
    let identity = Identity::from_args(args)?;
    args.finish()?;

    let options = Options {
        versions: &[ProtocolVersion::TLSv1_3],
        suites: &[SUITE],
        ..Options::default()
    };
    let client = client_config(&identity, &options, |builder| builder)?;
    let server = server_config(&identity, &options, |builder| builder)?;
    let mut sessions = (
        Connection::client(&client).map_err(|e| format!("client: {e:?}"))?,
        Connection::server(&server),
    );
    crate::tls_fixture::handshake(&mut sessions.0, &mut sessions.1, &mut Vec::new())?;
    for session in [&sessions.0, &sessions.1] {
        if session.negotiated_cipher_suite() != Some(SUITE) {
            return Err(format!("negotiated {:?}", session.negotiated_cipher_suite_name()).into());
        }
    }
    let text = Text::new(work.write.max(work.read));
    let run = Run {
        work,
        text,
        sessions,
    };
    let done = match (driver.as_str(), transport.as_str()) {
        ("blocking", "tcp") => run.threads(setup)?,
        ("blocking", "memory" | "choppy") => run.turns(setup, &transport, open_blocking)?,
        ("tokio-io", "tcp") => run.tasks(setup, open_tokio)?,
        ("tokio-io", "memory" | "choppy") if flow == "duplex" => run.duplex_in_memory(setup)?,
        ("tokio-io", "memory" | "choppy") => run.turns(setup, &transport, open_tokio)?,
        ("futures-io", "tcp") => run.tasks(setup, open_futures)?,
        ("futures-io", "memory" | "choppy") => run.turns(setup, &transport, open_futures)?,
        _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
    };
    report.describe(field::DRIVER, driver);
    report.describe(field::TRANSPORT, transport);
    report.describe(field::FLOW, flow);
    report.describe(field::SUITE, SUITE.name());
    super::put_kernel(report);
    report.measure(field::WRITE_BYTES, work.write);
    report.measure(field::READ_BYTES, work.read);
    report.measure(field::ASKED_BYTES, work.bytes);
    done.put(report);
    let finished = done.measured.finish(report);
    Ok(finished)
}

fn size(args: &mut Args, name: &str) -> Result<usize, Failure> {
    let value = args.u64(name)?;
    usize::try_from(value).map_err(|e| e.to_string().into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Flow {
    /// The client writes and the server reads.
    Upload,
    Download,
    /// The client writes a message of one write, the server sends it back.
    Echo,
    /// Both write and read at once.
    Duplex,
}

/// `bytes` go in each direction that the flow has.
#[derive(Clone, Copy)]
struct Work {
    flow: Flow,
    write: usize,
    read: usize,
    bytes: u64,
}

/// The payload: byte `i` of a direction is byte `i % PERIOD` of this.
struct Text(Vec<u8>);

impl Text {
    fn new(longest: usize) -> Self {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut period: Vec<u8> = (0..PERIOD)
            .map(|_| {
                // xorshift64
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[7]
            })
            .collect();
        while period.len() < PERIOD + longest {
            period.extend_from_within(..PERIOD.min(PERIOD + longest - period.len()));
        }
        Self(period)
    }
}

/// A place in the payload.
#[derive(Clone, Copy, Default)]
struct Place(usize);

impl Place {
    fn next(&mut self, text: &Text, n: usize) -> std::ops::Range<usize> {
        let from = self.0;
        debug_assert!(from + n <= text.0.len());
        self.0 = (from + n) % PERIOD;
        from..from + n
    }
}

/// What an application asked of its stream.
#[derive(Clone, Copy, Default)]
struct Calls {
    /// Reads and writes that gave a count, and those that were pending or would
    /// have blocked. A flush is apart.
    writes: u64,
    write_again: u64,
    reads: u64,
    read_again: u64,
    flushes: u64,
    flush_again: u64,
    /// What was left at the application's flushes, for as long as the ends take turns.
    left: Left,
}

/// What the writes of a turn did not deliver by themselves.
#[derive(Clone, Copy, Default)]
struct Left {
    /// Bytes the transport had and nobody had flushed.
    unflushed_bytes: u64,
    /// Turns after which the stream itself owed output.
    owed_turns: u64,
    /// What the application's flush then wrote.
    late_writes: u64,
    late_bytes: u64,
}

impl Calls {
    fn plus(self, other: Self) -> Self {
        Self {
            writes: self.writes + other.writes,
            write_again: self.write_again + other.write_again,
            reads: self.reads + other.reads,
            read_again: self.read_again + other.read_again,
            flushes: self.flushes + other.flushes,
            flush_again: self.flush_again + other.flush_again,
            left: Left {
                unflushed_bytes: self.left.unflushed_bytes + other.left.unflushed_bytes,
                owed_turns: self.left.owed_turns + other.left.owed_turns,
                late_writes: self.left.late_writes + other.left.late_writes,
                late_bytes: self.left.late_bytes + other.left.late_bytes,
            },
        }
    }
}

/// One end of the work, whoever drives it.
trait Reads {
    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<io::Result<usize>>;
}
trait Writes {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

struct Blocking<T>(T);
struct Tokio<T>(T);
struct Futures<T>(T);

/// `WouldBlock` is no wait here: the call can be made again at once.
fn again<T>(cx: &Context<'_>, result: io::Result<T>) -> Poll<io::Result<T>> {
    match result {
        Err(e) if e.kind() == ErrorKind::WouldBlock => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        result => Poll::Ready(result),
    }
}

impl<T: Read> Reads for Blocking<T> {
    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<io::Result<usize>> {
        again(cx, self.0.read(out))
    }
}
impl<T: Write> Writes for Blocking<T> {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        again(cx, self.0.write(buf))
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        again(cx, self.0.flush())
    }
}

impl<T: tokio::io::AsyncRead + Unpin> Reads for Tokio<T> {
    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = tokio::io::ReadBuf::new(out);
        Pin::new(&mut self.0)
            .poll_read(cx, &mut buf)
            .map_ok(|()| buf.filled().len())
    }
}
impl<T: tokio::io::AsyncWrite + Unpin> Writes for Tokio<T> {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
}

impl<T: futures_io::AsyncRead + Unpin> Reads for Futures<T> {
    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_read(cx, out)
    }
}
impl<T: futures_io::AsyncWrite + Unpin> Writes for Futures<T> {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
}

type Tls<R> = TlsStream<Adapter<Counted<R>>>;

/// The stream inside, for its transport's counts and its session.
trait Holds<R> {
    fn tls(&mut self) -> &mut Tls<R>;
}
impl<R> Holds<R> for Blocking<Tls<R>> {
    fn tls(&mut self) -> &mut Tls<R> {
        &mut self.0
    }
}
impl<R> Holds<R> for Tokio<Tls<R>> {
    fn tls(&mut self) -> &mut Tls<R> {
        &mut self.0
    }
}
impl<R> Holds<R> for Futures<Tls<R>> {
    fn tls(&mut self) -> &mut Tls<R> {
        &mut self.0
    }
}

/// Opens a stream over a session whose handshake is done.
async fn open_blocking<R: super::transport::Raw>(
    raw: R,
    session: Connection,
) -> io::Result<Blocking<Tls<R>>> {
    TlsStream::new(Adapter(Counted::new(raw)), session)
        .map(Blocking)
        .map_err(straumr_tls::StreamError::into_io)
}
async fn open_tokio<R: super::transport::Raw + Unpin>(
    raw: R,
    session: Connection,
) -> io::Result<Tokio<Tls<R>>> {
    TlsStream::new_async(Adapter(Counted::new(raw)), session)
        .await
        .map(Tokio)
        .map_err(straumr_tls::StreamError::into_io)
}
async fn open_futures<R: super::transport::Raw + Unpin>(
    raw: R,
    session: Connection,
) -> io::Result<Futures<Tls<R>>> {
    TlsStream::new_futures(Adapter(Counted::new(raw)), session)
        .await
        .map(Futures)
        .map_err(straumr_tls::StreamError::into_io)
}

/// Writes one buffer, however many calls that takes.
async fn write_all(io: &mut impl Writes, calls: &mut Calls, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = poll_fn(|cx| {
            let poll = io.poll_write(cx, buf);
            calls.write_again += u64::from(poll.is_pending());
            poll
        })
        .await?;
        if n == 0 {
            return Err(ErrorKind::WriteZero.into());
        }
        calls.writes += 1;
        buf = &buf[n..];
    }
    Ok(())
}

async fn flush(io: &mut impl Writes, calls: &mut Calls) -> io::Result<()> {
    poll_fn(|cx| {
        let poll = io.poll_flush(cx);
        calls.flush_again += u64::from(poll.is_pending());
        poll
    })
    .await?;
    calls.flushes += 1;
    Ok(())
}

/// Reads and compares `left` bytes.
async fn read_all(
    io: &mut impl Reads,
    calls: &mut Calls,
    text: &Text,
    place: &mut Place,
    out: &mut [u8],
    mut left: u64,
) -> io::Result<()> {
    while left > 0 {
        let most = usize::try_from(left).unwrap_or(usize::MAX).min(out.len());
        let n = poll_fn(|cx| {
            let poll = io.poll_read(cx, &mut out[..most]);
            calls.read_again += u64::from(poll.is_pending());
            poll
        })
        .await?;
        if n == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        calls.reads += 1;
        if out[..n] != text.0[place.next(text, n)] {
            return Err(io::Error::other("the payload arrived changed"));
        }
        left -= n as u64;
    }
    Ok(())
}

/// Writes one direction whole, with a flush after each quota.
async fn send(io: &mut impl Writes, calls: &mut Calls, text: &Text, work: Work) -> io::Result<()> {
    let mut place = Place::default();
    let mut left = work.bytes;
    let quota = quota(work.write);
    while left > 0 {
        let turn = left.min(quota);
        for _ in 0..turn / work.write as u64 {
            write_all(io, calls, &text.0[place.next(text, work.write)]).await?;
        }
        flush(io, calls).await?;
        left -= turn;
    }
    Ok(())
}

/// The least number of whole writes that make up [`QUOTA`].
fn quota(write: usize) -> u64 {
    QUOTA.next_multiple_of(write as u64)
}

/// The client's side of an echo.
async fn ask(
    io: &mut (impl Reads + Writes),
    calls: &mut Calls,
    text: &Text,
    work: Work,
) -> io::Result<()> {
    let (mut out, mut sent, mut read) = (vec![0; work.read], Place::default(), Place::default());
    for _ in 0..work.bytes / work.write as u64 {
        write_all(io, calls, &text.0[sent.next(text, work.write)]).await?;
        flush(io, calls).await?;
        read_all(io, calls, text, &mut read, &mut out, work.write as u64).await?;
    }
    Ok(())
}

/// The server's.
async fn answer(
    io: &mut (impl Reads + Writes),
    calls: &mut Calls,
    text: &Text,
    work: Work,
) -> io::Result<()> {
    let (mut out, mut sent, mut read) = (vec![0; work.read], Place::default(), Place::default());
    for _ in 0..work.bytes / work.write as u64 {
        read_all(io, calls, text, &mut read, &mut out, work.write as u64).await?;
        write_all(io, calls, &text.0[sent.next(text, work.write)]).await?;
        flush(io, calls).await?;
    }
    Ok(())
}

/// One end when both have their own thread or task.
async fn one_end(
    io: &mut (impl Reads + Writes),
    calls: &mut Calls,
    text: &Text,
    work: Work,
    client: bool,
) -> io::Result<()> {
    match (work.flow, client) {
        (Flow::Upload, true) | (Flow::Download, false) => send(io, calls, text, work).await,
        (Flow::Echo, true) => ask(io, calls, text, work).await,
        (Flow::Echo, false) => answer(io, calls, text, work).await,
        _ => {
            let mut out = vec![0; work.read];
            read_all(io, calls, text, &mut Place::default(), &mut out, work.bytes).await
        }
    }
}

/// What came of a run.
struct Done {
    measured: straumr_bench::window::Closed,
    client: Ended,
    server: Ended,
    /// The writer's turns and the reader's, where they take turns in one
    /// direction.
    turns: Option<(Duration, Duration)>,
}

#[derive(Clone, Copy)]
struct Ended {
    calls: Calls,
    counts: Counts,
    /// Of the counts when the window opened.
    before: Counts,
    key_updates: u64,
}

impl Ended {
    fn of<R>(calls: Calls, before: Counts, tls: &Tls<R>) -> Self {
        Self {
            calls,
            counts: tls.get_ref().0.counts,
            before,
            key_updates: tls.connection().sent_key_updates(),
        }
    }

    fn put(self, report: &mut Report, end: &str) {
        let (calls, counts, before) = (self.calls, self.counts, self.before);
        for (name, value) in [
            ("app_writes", calls.writes),
            ("app_writes_again", calls.write_again),
            ("app_reads", calls.reads),
            ("app_reads_again", calls.read_again),
            ("app_flushes", calls.flushes),
            ("app_flushes_again", calls.flush_again),
            ("reads", counts.reads - before.reads),
            ("read_pending", counts.read_pending - before.read_pending),
            ("read_wire_bytes", counts.read_bytes - before.read_bytes),
            ("writes", counts.writes - before.writes),
            (
                "partial_writes",
                counts.partial_writes - before.partial_writes,
            ),
            ("write_pending", counts.write_pending - before.write_pending),
            ("write_wire_bytes", counts.write_bytes - before.write_bytes),
            ("flushes", counts.flushes - before.flushes),
            ("flush_pending", counts.flush_pending - before.flush_pending),
            ("records", counts.records - before.records),
            ("both_pending", counts.both_pending - before.both_pending),
            ("key_updates", self.key_updates),
        ] {
            report.number(
                &format!("{end}_{name}"),
                Origin::Observed,
                if name.ends_with("bytes") || matches!(name, "received" | "sent") {
                    Unit::Bytes
                } else {
                    Unit::Count
                },
                value,
            );
        }
    }
}

impl Done {
    fn put(&self, report: &mut Report) {
        self.client.put(report, "client");
        self.server.put(report, "server");
        if let Some((writer, reader)) = self.turns {
            let left = self.client.calls.plus(self.server.calls).left;
            report.measure(field::WRITER_MS, millis(writer));
            report.measure(field::READER_MS, millis(reader));
            report.measure(field::UNFLUSHED_BYTES, left.unflushed_bytes);
            report.measure(field::OWED_TURNS, left.owed_turns);
            report.measure(field::LATE_WRITES, left.late_writes);
            report.measure(field::LATE_BYTES, left.late_bytes);
        }
    }
}

struct Run {
    work: Work,
    text: Text,
    sessions: (Connection, Connection),
}

struct Again(AtomicBool);
impl Wake for Again {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.store(true, Relaxed);
    }
}

/// Runs what never waits for anybody else: all that is pending has woken itself.
pub fn drive<T>(future: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    let woken = Arc::new(Again(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&woken));
    let mut cx = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(result) = future.as_mut().poll(&mut cx) {
            return result;
        }
        if !woken.0.swap(false, Relaxed) {
            return Err(io::Error::other("a stream waits and nobody will wake it"));
        }
    }
}

impl Run {
    /// Both ends in turn on this thread.
    fn turns<S, F>(
        self,
        setup: straumr_bench::window::Setup,
        transport: &str,
        open: impl Fn(End, Connection) -> F,
    ) -> Result<Done, Failure>
    where
        S: Reads + Writes + Holds<End>,
        F: Future<Output = io::Result<S>>,
    {
        let pace = if transport == "choppy" {
            Pace::Choppy
        } else {
            Pace::Whole
        };
        let (near, far) = pair(pace);
        let Self {
            work,
            text,
            sessions,
        } = self;
        let mut client = drive(open(near, sessions.0)).map_err(failed)?;
        let mut server = drive(open(far, sessions.1)).map_err(failed)?;
        for end in [client.tls(), server.tls()] {
            end.get_mut().0.raw.restart();
        }
        let before = (
            client.tls().get_ref().0.counts,
            server.tls().get_ref().0.counts,
        );
        let mut calls = (Calls::default(), Calls::default());
        let mut out = vec![0; work.read];
        let mut turns = None;
        let measuring = setup.open();
        let result = match work.flow {
            Flow::Upload | Flow::Download => {
                let (writer, reader) = if work.flow == Flow::Upload {
                    ((&mut client, &mut calls.0), (&mut server, &mut calls.1))
                } else {
                    ((&mut server, &mut calls.1), (&mut client, &mut calls.0))
                };
                drive(one_way(writer, reader, &text, work, &mut out)).map(|t| turns = Some(t))
            }
            _ => drive(echo(
                (&mut client, &mut calls.0),
                (&mut server, &mut calls.1),
                &text,
                work,
                &mut out,
            )),
        };
        let measured = measuring.close();
        result.map_err(failed)?;
        Ok(Done {
            measured,
            client: Ended::of(calls.0, before.0, client.tls()),
            server: Ended::of(calls.1, before.1, server.tls()),
            turns,
        })
    }

    /// Two blocking streams over loopback, with a thread each.
    fn threads(self, setup: straumr_bench::window::Setup) -> Result<Done, Failure> {
        let (near, far) = loopback().map_err(failed)?;
        let Self {
            work,
            text,
            sessions,
        } = self;
        let mut client = drive(open_blocking(Waiting(near), sessions.0)).map_err(failed)?;
        let mut server = drive(open_blocking(Waiting(far), sessions.1)).map_err(failed)?;
        let before = (
            client.tls().get_ref().0.counts,
            server.tls().get_ref().0.counts,
        );
        // Whichever end fails lets go of its socket, or the other would wait.
        let end = |stream: &mut Blocking<Tls<Waiting>>, client: bool| -> io::Result<Calls> {
            let mut calls = Calls::default();
            let result = drive(one_end(stream, &mut calls, &text, work, client));
            if result.is_err() {
                drop(
                    stream
                        .0
                        .get_ref()
                        .0
                        .raw
                        .0
                        .shutdown(std::net::Shutdown::Both),
                );
            }
            result.map(|()| calls)
        };
        let measuring = setup.open();
        let (near, far) = std::thread::scope(|scope| {
            let far = scope.spawn(|| end(&mut server, false));
            let near = end(&mut client, true);
            (near, far.join())
        });
        let measured = measuring.close();
        let far = far.map_err(|_| "the server's thread panicked".to_owned())?;
        let (near, far) = both(near, far)?;
        Ok(Done {
            measured,
            client: Ended::of(near, before.0, client.tls()),
            server: Ended::of(far, before.1, server.tls()),
            turns: None,
        })
    }

    /// Two asynchronous streams over loopback, with a task each, or four for a
    /// duplex run.
    fn tasks<S, F>(
        self,
        setup: straumr_bench::window::Setup,
        open: impl Fn(Reactor, Connection) -> F,
    ) -> Result<Done, Failure>
    where
        S: Reads + Writes + Holds<Reactor> + Send + 'static,
        F: Future<Output = io::Result<S>>,
    {
        let runtime = crate::runtime::multi(crate::runtime::STREAM_WORKERS)
            .enable_io()
            .build()
            .map_err(failed)?;
        let (near, far) = loopback().map_err(failed)?;
        let Self {
            work,
            text,
            sessions,
        } = self;
        let text = Arc::new(text);
        runtime.block_on(async {
            if work.flow == Flow::Duplex {
                let client = open_tokio(Reactor::new(near).map_err(failed)?, sessions.0);
                let client = client.await.map_err(failed)?;
                let server = open_tokio(Reactor::new(far).map_err(failed)?, sessions.1);
                let server = server.await.map_err(failed)?;
                let before = (client.0.get_ref().0.counts, server.0.get_ref().0.counts);
                let measuring = setup.open();
                let tasks = [client, server].map(|stream| {
                    let (reader, writer) = tokio::io::split(stream.0);
                    (
                        tokio::spawn(read_half(reader, Arc::clone(&text), work)),
                        tokio::spawn(write_half(writer, Arc::clone(&text), work)),
                    )
                });
                return join_halves(tasks, before, measuring).await;
            }
            let client = open(Reactor::new(near).map_err(failed)?, sessions.0);
            let mut client = client.await.map_err(failed)?;
            let server = open(Reactor::new(far).map_err(failed)?, sessions.1);
            let mut server = server.await.map_err(failed)?;
            let before = (
                client.tls().get_ref().0.counts,
                server.tls().get_ref().0.counts,
            );
            let measuring = setup.open();
            let [near, far] = [(client, true), (server, false)].map(|(mut stream, client)| {
                let text = Arc::clone(&text);
                tokio::spawn(async move {
                    let mut calls = Calls::default();
                    one_end(&mut stream, &mut calls, &text, work, client).await?;
                    Ok((stream, calls))
                })
            });
            let near = near.await.map_err(|e| e.to_string())?;
            let far = far.await.map_err(|e| e.to_string())?;
            let measured = measuring.close();
            let ((mut client, near), (mut server, far)) = both(near, far)?;
            Ok(Done {
                measured,
                client: Ended::of(near, before.0, client.tls()),
                server: Ended::of(far, before.1, server.tls()),
                turns: None,
            })
        })
    }

    /// Four tasks on this thread over pipes that fill up.
    fn duplex_in_memory(self, setup: straumr_bench::window::Setup) -> Result<Done, Failure> {
        let (near, far) = pair(Pace::Bounded(ROOM));
        let client = drive(open_tokio(near, self.sessions.0)).map_err(failed)?;
        let server = drive(open_tokio(far, self.sessions.1)).map_err(failed)?;
        let before = (client.0.get_ref().0.counts, server.0.get_ref().0.counts);
        let (work, text) = (self.work, Arc::new(self.text));
        let runtime = crate::runtime::current().build().map_err(failed)?;
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let measuring = setup.open();
            let tasks = [client, server].map(|stream| {
                let (reader, writer) = tokio::io::split(stream.0);
                (
                    tokio::task::spawn_local(read_half(reader, Arc::clone(&text), work)),
                    tokio::task::spawn_local(write_half(writer, Arc::clone(&text), work)),
                )
            });
            join_halves(tasks, before, measuring).await
        })
    }
}

/// Both results, or the failure that came first. An end that fails takes the
/// other one with it, whose failure says less.
fn both<A, B>(near: io::Result<A>, far: io::Result<B>) -> Result<(A, B), Failure> {
    match (near, far) {
        (Ok(near), Ok(far)) => Ok((near, far)),
        (Err(near), Err(far)) => {
            Err(format!("client: {}; server: {}", failed(near), failed(far)).into())
        }
        (Err(near), Ok(_)) => Err(format!("client: {}", failed(near)).into()),
        (Ok(_), Err(far)) => Err(format!("server: {}", failed(far)).into()),
    }
}

type Reading<R> = (tokio::io::ReadHalf<Tls<R>>, Calls);
type Writing<R> = (tokio::io::WriteHalf<Tls<R>>, Calls);
type Task<T> = tokio::task::JoinHandle<io::Result<T>>;
/// The two tasks of one end.
type Halves<R> = (Task<Reading<R>>, Task<Writing<R>>);

async fn read_half<R: super::transport::Raw + Unpin>(
    reader: tokio::io::ReadHalf<Tls<R>>,
    text: Arc<Text>,
    work: Work,
) -> io::Result<Reading<R>> {
    let (mut io, mut calls, mut out) = (Tokio(reader), Calls::default(), vec![0; work.read]);
    let mut place = Place::default();
    read_all(&mut io, &mut calls, &text, &mut place, &mut out, work.bytes).await?;
    Ok((io.0, calls))
}

async fn write_half<R: super::transport::Raw + Unpin>(
    writer: tokio::io::WriteHalf<Tls<R>>,
    text: Arc<Text>,
    work: Work,
) -> io::Result<Writing<R>> {
    let (mut io, mut calls) = (Tokio(writer), Calls::default());
    send(&mut io, &mut calls, &text, work).await?;
    Ok((io.0, calls))
}

async fn join_halves<R: Unpin>(
    tasks: [Halves<R>; 2],
    before: (Counts, Counts),
    measuring: straumr_bench::window::Open,
) -> Result<Done, Failure> {
    let mut halves = Vec::with_capacity(2);
    for (reader, writer) in tasks {
        let (reader, reads) = reader.await.map_err(|e| e.to_string())?.map_err(failed)?;
        let (writer, writes) = writer.await.map_err(|e| e.to_string())?.map_err(failed)?;
        halves.push((reader, writer, reads.plus(writes)));
    }
    let measured = measuring.close();
    let mut ended = halves
        .into_iter()
        .zip([before.0, before.1])
        .map(|((reader, writer, calls), before)| Ended::of(calls, before, &reader.unsplit(writer)));
    match (ended.next(), ended.next()) {
        (Some(client), Some(server)) => Ok(Done {
            measured,
            client,
            server,
            turns: None,
        }),
        _ => Err("two ends".to_owned().into()),
    }
}

/// The writer's turn: what it owes at the end of a turn is looked at before the
/// flush that an application makes there.
async fn finish_turn<S: Writes + Holds<End>>(io: &mut S, calls: &mut Calls) -> io::Result<()> {
    let tls = io.tls();
    let owed = tls.output_owed();
    let transport = &tls.get_ref().0;
    let (staged, before) = (transport.raw.staged(), transport.counts);
    flush(io, calls).await?;
    let after = io.tls().get_ref().0.counts;
    calls.left.unflushed_bytes += staged;
    calls.left.owed_turns += u64::from(owed);
    calls.left.late_writes += after.writes - before.writes;
    calls.left.late_bytes += after.write_bytes - before.write_bytes;
    Ok(())
}

/// One direction in turns. Returns the time of the writer and of the reader.
async fn one_way<S: Reads + Writes + Holds<End>>(
    (writer, wrote): (&mut S, &mut Calls),
    (reader, got): (&mut S, &mut Calls),
    text: &Text,
    work: Work,
    out: &mut [u8],
) -> io::Result<(Duration, Duration)> {
    let (mut sent, mut read) = (Place::default(), Place::default());
    let (mut writing, mut reading) = (Duration::ZERO, Duration::ZERO);
    let quota = quota(work.write);
    let mut left = work.bytes;
    let mut turned = Instant::now();
    while left > 0 {
        let turn = left.min(quota);
        for _ in 0..turn / work.write as u64 {
            write_all(writer, wrote, &text.0[sent.next(text, work.write)]).await?;
        }
        finish_turn(writer, wrote).await?;
        let handed = Instant::now();
        read_all(reader, got, text, &mut read, out, turn).await?;
        let over = Instant::now();
        writing += handed - turned;
        reading += over - handed;
        turned = over;
        left -= turn;
    }
    Ok((writing, reading))
}

/// A message there and back, in turns.
async fn echo<S: Reads + Writes>(
    (client, asked): (&mut S, &mut Calls),
    (server, answered): (&mut S, &mut Calls),
    text: &Text,
    work: Work,
    out: &mut [u8],
) -> io::Result<()> {
    let mut places = [Place::default(); 4];
    let message = work.write as u64;
    for _ in 0..work.bytes / message {
        write_all(client, asked, &text.0[places[0].next(text, work.write)]).await?;
        flush(client, asked).await?;
        read_all(server, answered, text, &mut places[1], out, message).await?;
        write_all(server, answered, &text.0[places[2].next(text, work.write)]).await?;
        flush(server, answered).await?;
        read_all(client, asked, text, &mut places[3], out, message).await?;
    }
    Ok(())
}
