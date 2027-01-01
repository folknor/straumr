//! The streams under the measured WebSocket: a wrapper that counts the calls of
//! the driver, and a stand-in for the socket and the other process that keeps
//! both in memory.

use super::shape::{self, Answers, Flow, Plan};
use crate::common::Outcome;
use std::hint::black_box;
use std::io::{self, ErrorKind, Read, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use straumr_ws::blocking::TimedSocket;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// How long either end waits for the other before it gives up.
pub fn wire_limit() -> Duration {
    crate::process::Step::Progress.limit()
}

/// Calls of the driver on its stream, which one task or thread makes at a time.
/// They are no system calls: a read of a `TimedSocket` that waits is three.
#[derive(Default)]
pub struct Counts {
    /// Reads that brought something.
    pub reads: AtomicU64,
    /// Reads that found nothing.
    pub empty: AtomicU64,
    pub writes: AtomicU64,
    /// The room that the last read offered, which the connection holds while
    /// that read waits.
    pub offered: AtomicU64,
}

/// One caller at a time, so this needs no locked instruction.
fn add(counter: &AtomicU64) {
    counter.store(counter.load(Relaxed) + 1, Relaxed);
}

#[derive(Clone, Copy, Default)]
pub struct Calls {
    pub reads: u64,
    pub empty: u64,
    pub writes: u64,
}
impl Calls {
    pub fn since(self, start: Self) -> Self {
        Self {
            reads: self.reads - start.reads,
            empty: self.empty - start.empty,
            writes: self.writes - start.writes,
        }
    }
}
impl Counts {
    pub fn now(&self) -> Calls {
        Calls {
            reads: self.reads.load(Relaxed),
            empty: self.empty.load(Relaxed),
            writes: self.writes.load(Relaxed),
        }
    }

    fn read(&self, room: usize, got: Option<usize>) {
        self.offered.store(room as u64, Relaxed);
        match got {
            Some(1..) => add(&self.reads),
            Some(0) => {}
            None => add(&self.empty),
        }
    }
}

pub struct Counted<S> {
    pub stream: S,
    counts: Arc<Counts>,
}

impl<S> Counted<S> {
    pub fn new(stream: S, counts: &Arc<Counts>) -> Self {
        Self {
            stream,
            counts: Arc::clone(counts),
        }
    }
}

impl<S: straumr_host::stream::BoundedIo> straumr_host::stream::BoundedIo for Counted<S> {
    fn bounded(&self) -> bool {
        self.stream.bounded()
    }
}

impl<S: Read> Read for Counted<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // The room is held while the read waits, and looked at meanwhile.
        self.counts.offered.store(buf.len() as u64, Relaxed);
        let result = self.stream.read(buf);
        match &result {
            Ok(n) => self.counts.read(buf.len(), Some(*n)),
            Err(e) if e.kind() == ErrorKind::WouldBlock => self.counts.read(buf.len(), None),
            Err(_) => {}
        }
        result
    }
}

impl<S: Write> Write for Counted<S> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        add(&self.counts.writes);
        self.stream.write(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let (room, before) = (buf.remaining(), buf.filled().len());
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        let got = result.is_ready().then(|| buf.filled().len() - before);
        self.counts.read(room, got);
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        add(&self.counts.writes);
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// A blocking stream whose reads can be told not to wait.
pub trait Impatient {
    fn wait(&mut self, wait: bool);
}

impl Impatient for TimedSocket {
    fn wait(&mut self, wait: bool) {
        self.set_read_timeout(straumr_base::time::Timeout::After(if wait {
            wire_limit()
        } else {
            Duration::ZERO
        }));
    }
}

/// Never waits: nobody could bring it anything meanwhile.
impl straumr_host::stream::BoundedIo for Memory {
    fn bounded(&self) -> bool {
        false
    }
}

impl Impatient for Memory {
    fn wait(&mut self, _: bool) {}
}

/// The other end without a socket and a process: it does what `ws-peer` does in
/// no time. Input is there as soon as what has to come before it was written.
///
/// All output of the warm-up is checked as the peer does, and after it the first
/// two units, one in [`SAMPLE`] and what is left at the end. The rest is only counted, so that the check does not
/// cost more than what it checks.
pub struct Memory {
    /// Given out over and over.
    input: Vec<u8>,
    at: usize,
    /// Bytes that can be read now.
    readable: u64,
    /// Bytes to be written until `grant` more can be read.
    owed: u64,
    owed_each: u64,
    grant: u64,
    output: Output,
    waiting: Option<Waker>,
}

const SAMPLE: u64 = 64;

struct Output {
    answers: Answers,
    unit: usize,
    /// Units that are checked before the sampling begins.
    whole: u64,
    done: u64,
    checked: bool,
    /// Bytes of the current unit written so far.
    at: usize,
    sample: Vec<u8>,
}

impl Output {
    fn take(&mut self, mut data: &[u8]) -> Outcome {
        while !data.is_empty() {
            let (now, rest) = data.split_at(data.len().min(self.unit - self.at));
            if self.checked {
                self.sample.extend_from_slice(now);
            } else {
                let _seen = black_box(now);
            }
            self.at += now.len();
            if self.at == self.unit {
                self.end()?;
            }
            data = rest;
        }
        Ok(())
    }

    /// Ends a unit, which can be short if it is the last.
    fn end(&mut self) -> Outcome {
        if self.checked {
            self.answers.check(&self.sample)?;
            self.sample.clear();
        }
        self.at = 0;
        self.done += 1;
        let after = self.done.saturating_sub(self.whole);
        self.checked = after < 2 || after.is_multiple_of(SAMPLE);
        Ok(())
    }
}

impl Memory {
    pub fn new(plan: &Plan) -> Self {
        let answers = plan.answers();
        let len = answers.len() as u64;
        let ack = shape::ack(plan.side);
        let (input, readable, owed, grant, answers, group) = match plan.flow {
            Flow::Echo => {
                let input = plan.incoming(plan.depth);
                let batch = input.len() as u64;
                (
                    input,
                    batch,
                    len * plan.depth as u64,
                    batch,
                    answers,
                    plan.depth,
                )
            }
            Flow::Recv => {
                let one = plan.incoming(1).len() as u64;
                let input = plan.incoming(plan.group());
                let answers = shape::ack_answers(plan.side);
                let owed = answers.len() as u64;
                (input, one * plan.total(), owed, 0, answers, 1)
            }
            Flow::Send => {
                let grant = ack.len() as u64;
                (ack, 0, len * plan.total(), grant, answers, plan.group())
            }
        };
        let unit = answers.len() * group;
        Self {
            input,
            at: 0,
            readable,
            owed,
            owed_each: owed,
            grant,
            output: Output {
                answers,
                unit,
                whole: plan.warmup() / group as u64,
                done: 0,
                checked: true,
                at: 0,
                sample: Vec::with_capacity(unit),
            },
            waiting: None,
        }
    }

    /// What is there, as much as one copy brings. `None`: nothing.
    fn give(&mut self, room: usize) -> Option<&[u8]> {
        if self.readable == 0 {
            return None;
        }
        let left = usize::try_from(self.readable).unwrap_or(usize::MAX);
        let n = room.min(left).min(self.input.len() - self.at);
        let from = self.at;
        self.at = (from + n) % self.input.len();
        self.readable -= n as u64;
        self.input.get(from..from + n)
    }

    fn accept(&mut self, data: &[u8]) -> io::Result<usize> {
        self.output.take(data).map_err(io::Error::other)?;
        self.owed = self
            .owed
            .checked_sub(data.len() as u64)
            .ok_or_else(|| io::Error::other("more was sent than the answers have"))?;
        if self.owed == 0 {
            if self.output.at > 0 {
                self.output.end().map_err(io::Error::other)?;
            }
            self.owed = self.owed_each;
            self.readable += self.grant;
            if let Some(waker) = self.waiting.take() {
                waker.wake();
            }
        }
        Ok(data.len())
    }
}

impl Read for Memory {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let given = self.give(buf.len()).ok_or(ErrorKind::WouldBlock)?;
        buf[..given.len()].copy_from_slice(given);
        Ok(given.len())
    }
}

impl Write for Memory {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.accept(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl AsyncRead for Memory {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(given) = self.give(buf.remaining()) {
            buf.put_slice(given);
            return Poll::Ready(Ok(()));
        }
        // As a socket's: the same waker is not cloned again.
        let same = self.waiting.as_ref();
        if !same.is_some_and(|waker| waker.will_wake(cx.waker())) {
            self.waiting = Some(cx.waker().clone());
        }
        Poll::Pending
    }
}

impl AsyncWrite for Memory {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.accept(data))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::super::shape::{Content, Side};
    use super::*;

    #[test]
    fn memory_gives_the_next_batch_for_the_answers_to_the_last() {
        let plan = Plan {
            side: Side::Server,
            flow: Flow::Echo,
            content: Content::Text,
            size: 5,
            frame: None,
            depth: 2,
            messages: 40,
        };
        // What a client would be sent is what the server has to answer.
        let answer = Plan {
            side: Side::Client,
            ..plan.clone()
        };
        let answer = answer.incoming(1);
        let mut memory = Memory::new(&plan);
        let mut buf = [0; 64];
        for _ in 0..3 {
            assert_eq!(memory.read(&mut buf).unwrap(), 2 * 11);
            for _ in 0..2 {
                let nothing = memory.read(&mut buf).unwrap_err();
                assert_eq!(nothing.kind(), ErrorKind::WouldBlock);
                assert_eq!(memory.write(&answer).unwrap(), 7);
            }
        }
        // The warm-up is one batch of 40 / 2 / 20, so the third is past the first two.
        assert!(memory.write(b"seven b").is_ok(), "not one that is checked");
    }
}
