//! The transports below a `TlsStream`, written once as polls ([`Raw`]) and
//! given to the blocking, the Tokio and the futures-io driver by [`Adapter`], so
//! all three meet the same one. [`Counted`] says what a driver asked of it.

use std::cell::RefCell;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker, ready};

/// A transport. A blocking one waits in the call and is never pending.
pub trait Raw {
    fn read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
    fn write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
    fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

/// The traits of each driver over a [`Raw`]. To the blocking driver, pending is
/// `WouldBlock`.
pub struct Adapter<R>(pub R);

fn now<T>(poll: Poll<io::Result<T>>) -> io::Result<T> {
    match poll {
        Poll::Ready(result) => result,
        Poll::Pending => Err(ErrorKind::WouldBlock.into()),
    }
}

impl<R: Raw> Read for Adapter<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        now(self.0.read(&mut Context::from_waker(Waker::noop()), buf))
    }
}

impl<R: Raw> Write for Adapter<R> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        now(self.0.write(&mut Context::from_waker(Waker::noop()), buf))
    }
    fn flush(&mut self) -> io::Result<()> {
        now(self.0.flush(&mut Context::from_waker(Waker::noop())))
    }
}

impl<R: Raw + Unpin> tokio::io::AsyncRead for Adapter<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = ready!(self.get_mut().0.read(cx, buf.initialize_unfilled()))?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<R: Raw + Unpin> tokio::io::AsyncWrite for Adapter<R> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().0.write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().0.flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().0.flush(cx)
    }
}

impl<R: Raw + Unpin> futures_io::AsyncRead for Adapter<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().0.read(cx, buf)
    }
}

impl<R: Raw + Unpin> futures_io::AsyncWrite for Adapter<R> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().0.write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().0.flush(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().0.flush(cx)
    }
}

/// What a driver asked of its transport and what it got.
#[derive(Clone, Copy, Default)]
pub struct Counts {
    /// Calls with a result. The pending ones are apart.
    pub reads: u64,
    pub writes: u64,
    pub flushes: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
    /// Writes that took less than they were given.
    pub partial_writes: u64,
    pub read_pending: u64,
    pub write_pending: u64,
    pub flush_pending: u64,
    /// TLS records written, by their headers, control traffic included.
    pub records: u64,
    /// How often a read or a write became pending while the other one was: after
    /// a split two tasks wait for this transport then.
    pub both_pending: u64,
}

impl Counts {
    pub fn plus(self, other: Self) -> Self {
        Self {
            reads: self.reads + other.reads,
            writes: self.writes + other.writes,
            flushes: self.flushes + other.flushes,
            read_bytes: self.read_bytes + other.read_bytes,
            write_bytes: self.write_bytes + other.write_bytes,
            partial_writes: self.partial_writes + other.partial_writes,
            read_pending: self.read_pending + other.read_pending,
            write_pending: self.write_pending + other.write_pending,
            flush_pending: self.flush_pending + other.flush_pending,
            records: self.records + other.records,
            both_pending: self.both_pending + other.both_pending,
        }
    }
}

/// Finds the records in a stream of ciphertext that comes in any pieces.
#[derive(Default)]
struct Walker {
    header: [u8; 5],
    have: usize,
    /// Of the body of the record the header is of.
    body: usize,
}

impl Walker {
    /// How many records begin in `wire`.
    fn walk(&mut self, mut wire: &[u8]) -> u64 {
        let mut begun = 0;
        while !wire.is_empty() {
            if self.body > 0 {
                let n = self.body.min(wire.len());
                self.body -= n;
                wire = &wire[n..];
                continue;
            }
            begun += u64::from(self.have == 0);
            let n = (5 - self.have).min(wire.len());
            self.header[self.have..self.have + n].copy_from_slice(&wire[..n]);
            self.have += n;
            wire = &wire[n..];
            if self.have == 5 {
                self.have = 0;
                self.body = usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
            }
        }
        begun
    }
}

/// A transport that counts.
pub struct Counted<R> {
    pub raw: R,
    pub counts: Counts,
    walker: Walker,
    read_waits: bool,
    write_waits: bool,
}

impl<R> Counted<R> {
    pub fn new(raw: R) -> Self {
        Self {
            raw,
            counts: Counts::default(),
            walker: Walker::default(),
            read_waits: false,
            write_waits: false,
        }
    }
}

impl<R: Raw> Raw for Counted<R> {
    fn read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let poll = self.raw.read(cx, buf);
        self.read_waits = poll.is_pending();
        match &poll {
            Poll::Pending => {
                self.counts.read_pending += 1;
                self.counts.both_pending += u64::from(self.write_waits);
            }
            Poll::Ready(result) => {
                self.counts.reads += 1;
                self.counts.read_bytes += result.as_ref().map_or(0, |n| *n as u64);
            }
        }
        poll
    }

    fn write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let poll = self.raw.write(cx, buf);
        self.write_waits = poll.is_pending();
        match &poll {
            Poll::Pending => {
                self.counts.write_pending += 1;
                self.counts.both_pending += u64::from(self.read_waits);
            }
            Poll::Ready(result) => {
                let n = result.as_ref().map_or(0, |n| *n);
                self.counts.writes += 1;
                self.counts.write_bytes += n as u64;
                self.counts.partial_writes += u64::from(n < buf.len());
                self.counts.records += self.walker.walk(&buf[..n]);
            }
        }
        poll
    }

    fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let poll = self.raw.flush(cx);
        if poll.is_pending() {
            self.counts.flush_pending += 1;
        } else {
            self.counts.flushes += 1;
        }
        poll
    }
}

// ---- in memory ----

/// The most one call moves over a choppy pipe.
const CHOP: usize = 4096;

/// What a pipe does with a call.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pace {
    /// It takes and gives everything. The two ends take turns, so a read that
    /// finds nothing is a fault: the writer kept something back.
    Whole,
    /// The same, but every other call of each kind is pending and wakes at once, and
    /// the others move no more than [`CHOP`] bytes.
    Choppy,
    /// It holds this many bytes. Whoever finds no room or no data waits.
    Bounded(usize),
}

/// One direction of a connection in memory. What was written can be read once
/// it was flushed, so output that a driver forgets to flush never arrives.
#[derive(Default)]
struct Pipe {
    buf: Vec<u8>,
    taken: usize,
    flushed: usize,
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Pipe {
    fn take(&mut self, buf: &mut [u8]) -> usize {
        let n = buf.len().min(self.flushed - self.taken);
        buf[..n].copy_from_slice(&self.buf[self.taken..self.taken + n]);
        self.taken += n;
        if self.taken == self.buf.len() {
            self.buf.clear();
            (self.taken, self.flushed) = (0, 0);
        } else if self.taken >= 1 << 20 {
            // Never empty, so let go of what was read.
            self.buf.drain(..self.taken);
            self.flushed -= self.taken;
            self.taken = 0;
        }
        n
    }
}

/// One end of a connection in memory, of two on one thread.
pub struct End {
    input: Rc<RefCell<Pipe>>,
    output: Rc<RefCell<Pipe>>,
    pace: Pace,
    /// Whether the next read, write and flush of a choppy pipe is pending.
    stalls: [bool; 3],
}

/// Both ends of a connection in memory.
pub fn pair(pace: Pace) -> (End, End) {
    let (one, other) = (
        Rc::new(RefCell::new(Pipe::default())),
        Rc::new(RefCell::new(Pipe::default())),
    );
    let end = |input: &Rc<RefCell<Pipe>>, output: &Rc<RefCell<Pipe>>| End {
        input: Rc::clone(input),
        output: Rc::clone(output),
        pace,
        stalls: [true; 3],
    };
    (end(&one, &other), end(&other, &one))
}

impl End {
    /// Has the choppy schedule begin anew, whatever setup did.
    pub fn restart(&mut self) {
        self.stalls = [true; 3];
    }

    /// Written and not yet flushed.
    pub fn staged(&self) -> u64 {
        let output = self.output.borrow();
        (output.buf.len() - output.flushed) as u64
    }

    /// Whether this call of a choppy pipe is one of the pending ones.
    fn stall(&mut self, kind: usize, cx: &Context<'_>) -> bool {
        if self.pace != Pace::Choppy {
            return false;
        }
        let stalls = self.stalls[kind];
        self.stalls[kind] = !stalls;
        if stalls {
            cx.waker().wake_by_ref();
        }
        stalls
    }

    fn most(&self, len: usize) -> usize {
        if self.pace == Pace::Choppy {
            len.min(CHOP)
        } else {
            len
        }
    }
}

fn wake(waker: Option<Waker>) {
    if let Some(waker) = waker {
        waker.wake();
    }
}

impl Raw for End {
    fn read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if self.stall(0, cx) {
            return Poll::Pending;
        }
        let most = self.most(buf.len());
        let mut input = self.input.borrow_mut();
        let n = input.take(&mut buf[..most]);
        if n > 0 {
            let writer = input.writer.take();
            drop(input);
            wake(writer);
            return Poll::Ready(Ok(n));
        }
        if matches!(self.pace, Pace::Bounded(_)) {
            input.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Err(io::Error::other(
            "nothing to read: the other end left output unsent or unflushed",
        )))
    }

    fn write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.stall(1, cx) {
            return Poll::Pending;
        }
        let mut most = self.most(buf.len());
        let mut output = self.output.borrow_mut();
        if let Pace::Bounded(room) = self.pace {
            most = most.min(room.saturating_sub(output.buf.len() - output.taken));
            if most == 0 {
                output.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }
        output.buf.extend_from_slice(&buf[..most]);
        Poll::Ready(Ok(most))
    }

    fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.stall(2, cx) {
            return Poll::Pending;
        }
        let mut output = self.output.borrow_mut();
        output.flushed = output.buf.len();
        let reader = output.reader.take();
        drop(output);
        wake(reader);
        Poll::Ready(Ok(()))
    }
}

// ---- loopback ----

/// Both ends of a loopback connection without Nagle's algorithm.
pub fn loopback() -> io::Result<(TcpStream, TcpStream)> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let near = TcpStream::connect(listener.local_addr()?)?;
    let (far, _) = listener.accept()?;
    for socket in [&near, &far] {
        #[expect(clippy::disallowed_methods, reason = "the run is over if it fails")]
        socket.set_nodelay(true)?;
    }
    Ok((near, far))
}

/// A socket that waits in its calls.
pub struct Waiting(pub TcpStream);

impl Raw for Waiting {
    fn read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(self.0.read(buf))
    }
    fn write(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(self.0.write(buf))
    }
    fn flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.0.flush())
    }
}

/// A socket on Tokio's reactor, also below the futures-io driver.
pub struct Reactor(tokio::net::TcpStream);

impl Reactor {
    /// Within a runtime.
    pub fn new(socket: TcpStream) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        tokio::net::TcpStream::from_std(socket).map(Self)
    }
}

impl Raw for Reactor {
    fn read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = tokio::io::ReadBuf::new(buf);
        ready!(tokio::io::AsyncRead::poll_read(
            Pin::new(&mut self.0),
            cx,
            &mut buf
        ))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
    fn write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
    }
    fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_are_counted_in_any_pieces() {
        let wire: Vec<u8> = [0usize, 1, 300, 7]
            .iter()
            .flat_map(|&len| {
                let mut record = vec![23, 3, 3];
                record.extend(u16::try_from(len).unwrap().to_be_bytes());
                record.resize(5 + len, 0);
                record
            })
            .collect();
        for piece in [1, 2, 3, 5, 6, 7, 299, wire.len()] {
            let mut walker = Walker::default();
            let begun: u64 = wire.chunks(piece).map(|part| walker.walk(part)).sum();
            assert_eq!(begun, 4, "pieces of {piece}");
        }
    }

    #[test]
    fn output_arrives_once_it_is_flushed() {
        let (mut near, mut far) = pair(Pace::Whole);
        let mut cx = Context::from_waker(Waker::noop());
        let mut buf = [0; 8];
        assert!(matches!(near.write(&mut cx, b"abc"), Poll::Ready(Ok(3))));
        assert_eq!(near.staged(), 3);
        assert!(matches!(far.read(&mut cx, &mut buf), Poll::Ready(Err(_))));
        assert!(near.flush(&mut cx).is_ready());
        assert!(matches!(far.read(&mut cx, &mut buf), Poll::Ready(Ok(3))));
        assert_eq!((near.staged(), &buf[..3]), (0, &b"abc"[..]));
    }

    #[test]
    fn a_choppy_pipe_puts_off_every_other_call_and_moves_little() {
        let (mut near, mut far) = pair(Pace::Choppy);
        let mut cx = Context::from_waker(Waker::noop());
        let mut buf = [0; 2 * CHOP];
        let sent = buf;
        assert!(near.write(&mut cx, &sent).is_pending());
        assert!(matches!(near.write(&mut cx, &sent), Poll::Ready(Ok(CHOP))));
        assert!(near.flush(&mut cx).is_pending());
        assert!(near.flush(&mut cx).is_ready());
        assert!(near.write(&mut cx, &sent).is_pending());
        near.restart();
        assert!(near.write(&mut cx, &sent).is_pending());
        assert!(far.read(&mut cx, &mut buf).is_pending());
        assert!(matches!(far.read(&mut cx, &mut buf), Poll::Ready(Ok(CHOP))));
    }
}
