//! The generator's HTTP/1.1.

use super::wire::{Expected, Got, Held, Input, Io, Prepared};
use crate::common::Failure;
use std::sync::atomic::Ordering::Relaxed;
use std::task::Poll;
use std::time::Instant;
use tokio::io::{AsyncWriteExt as _, ReadBuf};

pub struct H1 {
    io: Box<dyn Io>,
    input: Input,
}

/// How a reply says where its body ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Framing {
    Length(usize),
    Chunked,
}

struct Head {
    status: u16,
    framing: Framing,
}

fn ended(e: &std::io::Error) -> Failure {
    format!("reading a reply: {e}")
}

impl H1 {
    pub fn new(io: Box<dyn Io>) -> Self {
        Self {
            io,
            input: Input::new(),
        }
    }
    pub fn io(&mut self) -> &mut dyn Io {
        &mut *self.io
    }

    async fn more(&mut self) -> Result<(), Failure> {
        if self
            .input
            .more(&mut *self.io)
            .await
            .map_err(|e| ended(&e))?
        {
            Ok(())
        } else {
            Err("the connection ended before a reply did".to_owned())
        }
    }

    /// The length of the next line, without its end.
    async fn line(&mut self) -> Result<usize, Failure> {
        loop {
            let rest = self.input.rest();
            if let Some(at) = rest.iter().position(|&b| b == b'\n') {
                return at
                    .checked_sub(1)
                    .filter(|&n| rest.get(n) == Some(&b'\r'))
                    .ok_or_else(|| "a line does not end in CRLF".to_owned());
            }
            if rest.len() > 16 * 1024 {
                return Err("a line is too long".to_owned());
            }
            self.more().await?;
        }
    }

    async fn head(&mut self) -> Result<Head, Failure> {
        let n = self.line().await?;
        let line = self.input.rest().get(..n).unwrap_or_default();
        let status = line
            .strip_prefix(b"HTTP/1.1 ")
            .and_then(|rest| std::str::from_utf8(rest.get(..3)?).ok()?.parse().ok())
            .ok_or_else(|| format!("no status line: {}", line.escape_ascii()))?;
        self.input.take(n + 2);
        let mut framing = None;
        loop {
            let n = self.line().await?;
            let line = self.input.rest().get(..n).unwrap_or_default();
            let mut found = None;
            if let Some(value) = field(line, b"content-length") {
                let length = std::str::from_utf8(value).ok().and_then(|v| v.parse().ok());
                found = Some(Framing::Length(length.ok_or("no length")?));
            } else if let Some(value) = field(line, b"transfer-encoding") {
                if value != b"chunked" {
                    return Err("a coding other than chunked".to_owned());
                }
                found = Some(Framing::Chunked);
            }
            if let Some(found) = found
                && framing.replace(found).is_some()
            {
                return Err("a reply is framed twice".to_owned());
            }
            self.input.take(n + 2);
            if n == 0 {
                break;
            }
        }
        let framing = framing.ok_or("a reply has no framing")?;
        Ok(Head { status, framing })
    }

    /// `n` bytes of a body from `at` on, judged only if `expected` is there.
    async fn content(
        &mut self,
        expected: Option<&Expected>,
        mut at: usize,
        mut n: usize,
    ) -> Result<(), Failure> {
        while n > 0 {
            if self.input.rest().is_empty() {
                self.more().await?;
            }
            let rest = self.input.rest();
            let part = rest.get(..n.min(rest.len())).unwrap_or_default();
            if expected.is_some_and(|expected| !expected.holds(at, part)) {
                return Err("a reply has other content".to_owned());
            }
            let len = part.len();
            self.input.take(len);
            (at, n) = (at + len, n - len);
        }
        Ok(())
    }

    /// One reply, to its end. Its status, with everything else as expected if that
    /// is 200.
    async fn reply(&mut self, expected: &Expected) -> Result<u16, Failure> {
        let head = self.head().await?;
        let ok = head.status == 200;
        let judge = ok.then_some(expected);
        if ok && (head.framing != Framing::Chunked) != expected.sized {
            return Err("a reply has other framing".to_owned());
        }
        let mut total = 0;
        match head.framing {
            Framing::Length(length) => {
                if ok && length != expected.len {
                    return Err(format!("a reply of {length} bytes"));
                }
                self.content(judge, 0, length).await?;
                total = length;
            }
            Framing::Chunked => loop {
                let n = self.line().await?;
                let line = self.input.rest().get(..n).unwrap_or_default();
                let size = std::str::from_utf8(line)
                    .ok()
                    .and_then(|size| usize::from_str_radix(size, 16).ok())
                    .ok_or("a chunk has no size")?;
                self.input.take(n + 2);
                self.content(judge, total, size).await?;
                if self.line().await? != 0 {
                    return Err("a chunk does not end".to_owned());
                }
                self.input.take(2);
                total += size;
                if size == 0 {
                    break;
                }
            },
        }
        if ok && total != expected.len {
            return Err(format!("a reply of {total} bytes"));
        }
        Ok(head.status)
    }

    pub async fn run(
        &mut self,
        what: &Prepared,
        quota: u64,
        depth: usize,
        got: &mut Got,
    ) -> Result<(), Failure> {
        let writing = |e: std::io::Error| format!("sending a request: {e}");
        let batch = if depth > 1 {
            what.h1.repeat(depth)
        } else {
            Vec::new()
        };
        let batch = if depth > 1 { &batch } else { &what.h1 };
        let mut left = quota;
        // Since when each slot has been free, and since when each request waits.
        let mut free = vec![Instant::now(); depth];
        let mut waiting = std::collections::VecDeque::with_capacity(depth);
        while left > 0 || !waiting.is_empty() {
            let now = free.len().min(super::size(left)?);
            if now > 0 {
                let bytes = batch
                    .get(..now * what.h1.len())
                    .ok_or("a batch too large")?;
                self.io.write_all(bytes).await.map_err(writing)?;
                self.io.flush().await.map_err(writing)?;
                waiting.extend(free.drain(..now));
                left -= now as u64;
            }
            while let Some(since) = waiting.pop_front() {
                let status = self.reply(&what.expected).await?;
                if status != 200 {
                    return Err(format!("the server answered {status}"));
                }
                let now = Instant::now();
                got.times.record(now - since);
                got.done = Some(now);
                free.push(now);
                if self.input.rest().is_empty() {
                    break;
                }
            }
        }
        Ok(())
    }

    /// The one upload that a connection can have. Read while writing: a refusal can
    /// come at any time, and the connection closes behind it.
    pub async fn hold(&mut self, what: &Prepared, mut held: Held<'_>) -> Result<(), Failure> {
        let progress = held.progress;
        let bytes = &what.h1;
        let prefix = bytes.len() - 1;
        let head = bytes.len() - what.body.len();
        let (mut at, mut refused) = (0, false);
        while self.input.rest().is_empty() {
            let open = *held.release.borrow_and_update();
            let end = if open { bytes.len() } else { prefix };
            let (io, input) = (&mut self.io, &mut self.input);
            let turn = std::future::poll_fn(|cx| {
                while at < end && !refused {
                    let part = bytes.get(at..end).unwrap_or_default();
                    match std::pin::Pin::new(&mut **io).poll_write(cx, part) {
                        Poll::Ready(Ok(n)) => {
                            let body = (at + n).max(head) - at.max(head);
                            progress.sent.fetch_add(body as u64, Relaxed);
                            if at < head && at + n >= head {
                                progress.heads.add();
                            }
                            at += n;
                            if at == prefix {
                                progress.complete.add();
                            }
                        }
                        // The reason may be there to read.
                        Poll::Ready(Err(_)) => refused = true,
                        Poll::Pending => break,
                    }
                }
                let _flushed = std::pin::Pin::new(&mut **io).poll_flush(cx).is_ready();
                let mut buf = ReadBuf::new(input.room());
                match std::pin::Pin::new(&mut **io).poll_read(cx, &mut buf) {
                    Poll::Ready(read) => {
                        let n = buf.filled().len();
                        input.put(n);
                        Poll::Ready(read.map(|()| n))
                    }
                    Poll::Pending => Poll::Pending,
                }
            });
            let read = tokio::select! {
                read = turn => read,
                _ = held.release.changed(), if !open => continue,
            };
            if read.map_err(|e| ended(&e))? == 0 {
                return Err("the connection ended before a reply came".to_owned());
            }
        }
        let status = self.reply(&what.expected).await?;
        if progress.over(status) {
            Ok(())
        } else {
            Err(format!("the server answered {status}"))
        }
    }

    pub async fn ended(&mut self) -> Result<(), Failure> {
        // A reset is an end as well.
        if matches!(self.input.more(&mut *self.io).await, Ok(true)) {
            return Err("the server sent something after its last reply".to_owned());
        }
        Ok(())
    }
}

/// The value, if the line has that name.
fn field<'a>(line: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    let (own, value) = line.split_at_checked(name.len())?;
    let value = value.strip_prefix(b":")?;
    own.eq_ignore_ascii_case(name).then(|| value.trim_ascii())
}
