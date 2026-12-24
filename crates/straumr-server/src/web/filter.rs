//! What layers put around the body of a reply. The filters of a reply are a
//! list beside its source and start with it. A synchronous source feeds them
//! where it runs, on its worker or on the connection's thread, and any other
//! is read through them.
use super::{Producer, Reader, SyncReader, drive::BLOCK, sync::terminal};
use crate::failure::Kept;
use futures_lite::{AsyncRead, AsyncReadExt, future::block_on, io::Cursor};
use std::{
    io::{self, Write},
    pin::Pin,
    task::{Context, Poll, ready},
};
use straumr_http_core::BodyLength;

/// Changes, or only watches, the bytes of a reply's body on their way out. A
/// layer adds one with [`Reply::filter_body`](super::Reply::filter_body).
///
/// It does no I/O. The same filter serves a buffered body, a reader and a
/// writer on every server, so it may run on a worker, on the connection's
/// thread or in an async task. It must not block, and cannot count on a
/// runtime.
///
/// It starts when the body does, so a server calls neither
/// [`push`](Self::push) nor [`finish`](Self::finish) for a reply that answers
/// HEAD, that another layer replaces or that it refuses. The filter is dropped
/// then, as it is if a body breaks off. A layer that reads the body itself
/// starts it in any case, and so does the answer to a failed upload, see
/// [`Reply::filter_body`](super::Reply::filter_body).
pub trait BodyFilter: Send + 'static {
    /// Take the next bytes, never none, and append to `out` what goes on from
    /// here. What a source wants out at once, by a flush or because it is a
    /// reader, goes out as far as it is in `out` by then. Bytes that are held
    /// back wait for a later call. The server also keeps the last block of a
    /// body whose length is known until the source and every filter have ended
    /// well.
    ///
    /// After an error, or a panic, nothing is called any more, and what that
    /// call has put into `out` goes nowhere. The body has failed then. `out`
    /// has no limit but the filter's own restraint.
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()>;
    /// The body has ended, and as announced. Append what is left.
    fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        let _ = out;
        Ok(())
    }
    /// How long the body will be behind this filter, given how long it is
    /// before it, where that is known. The filter is held to its answer. That
    /// also goes into the head, but for a zero that takes the whole source to
    /// verify, and `None` makes the body a chunked one. It is asked for when
    /// the filter is added, also if nobody gets the body.
    fn length(&self, source: Option<u64>) -> Option<u64> {
        let _ = source;
        None
    }
}

fn mismatch(error: crate::UsageError) -> io::Error {
    io::Error::other(error)
}
/// Somebody has caught a panic, and what it left out is missing.
pub(super) fn broken_off() -> io::Error {
    io::Error::other("a panic has broken off the body")
}

struct Stage {
    filter: Box<dyn BodyFilter>,
    /// What it is still owed of the length announced to it.
    left: Option<BodyLength>,
}
impl Stage {
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        if let Some(left) = &mut self.left {
            left.consume(data.len()).map_err(mismatch)?;
        }
        self.filter.push(data, out).map_err(terminal)
    }
    fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        if let Some(left) = self.left {
            left.finish().map_err(mismatch)?;
        }
        self.filter.finish(out).map_err(terminal)
    }
}

/// The filters of one body, at least one, the innermost first. The length
/// announced at each step is checked there: a later filter may make up for a
/// wrong one.
pub(super) struct Chain {
    stages: Vec<Stage>,
    source: Option<u64>,
    /// What the last filter announced. The head may say less, see
    /// [`Reply::filter_body`](super::Reply::filter_body).
    output: Option<u64>,
    left: Option<BodyLength>,
    /// Set while a filter runs, so that a panic somebody catches counts too.
    /// It never becomes an end.
    failed: Option<io::ErrorKind>,
    scratch: Vec<u8>,
}
impl Chain {
    pub fn new(source: Option<u64>) -> Self {
        Self {
            stages: Vec::new(),
            source,
            output: source,
            left: None,
            failed: None,
            scratch: Vec::new(),
        }
    }
    /// For a source without filters, to have it held to its length.
    pub fn plain(source: Option<u64>) -> Self {
        struct Same;
        impl BodyFilter for Same {
            fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
                out.extend_from_slice(data);
                Ok(())
            }
            fn length(&self, source: Option<u64>) -> Option<u64> {
                source
            }
        }
        let mut chain = Self::new(source);
        chain.add(Box::new(Same));
        chain
    }
    pub fn add(&mut self, filter: Box<dyn BodyFilter>) {
        let left = self.output.map(BodyLength::new);
        self.output = filter.length(self.output);
        self.left = self.output.map(BodyLength::new);
        self.stages.push(Stage { filter, left });
    }
    /// The length declared for the source itself.
    pub fn source(&self) -> Option<u64> {
        self.source
    }
    pub fn output(&self) -> Option<u64> {
        self.output
    }
    /// Whether anybody has announced a length on the way, also one that a
    /// later filter has hidden again.
    fn measured(&self) -> bool {
        self.left.is_some() || self.stages.iter().any(|stage| stage.left.is_some())
    }
    /// Whether the source may give `more` after what is `pending`.
    fn check(&self, pending: usize, more: usize) -> io::Result<()> {
        if let Some(mut left) = self.stages[0].left {
            left.consume(pending)
                .and_then(|()| left.consume(more))
                .map_err(mismatch)?;
        }
        Ok(())
    }
    fn fail(&mut self, kind: io::ErrorKind) {
        self.failed = Some(match kind {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => io::ErrorKind::Other,
            kind => kind,
        });
    }
    /// What a call that fails has put into `out` goes nowhere.
    fn guard(
        &mut self,
        out: &mut Vec<u8>,
        call: impl FnOnce(&mut Self, &mut Vec<u8>) -> io::Result<()>,
    ) -> io::Result<()> {
        out.clear();
        if let Some(kind) = self.failed {
            return Err(kind.into());
        }
        self.failed = Some(io::ErrorKind::Other);
        let result = call(self, out);
        self.failed = None;
        if let Err(error) = &result {
            out.clear();
            self.fail(error.kind());
        }
        result
    }
    fn pass(&mut self, from: usize, out: &mut Vec<u8>) -> io::Result<()> {
        for stage in &mut self.stages[from..] {
            if out.is_empty() {
                return Ok(());
            }
            self.scratch.clear();
            stage.push(out, &mut self.scratch)?;
            std::mem::swap(out, &mut self.scratch);
        }
        if let Some(left) = &mut self.left {
            left.consume(out.len()).map_err(mismatch)?;
        }
        Ok(())
    }
    /// Replace `out` with what comes of `data`.
    pub fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.guard(out, |chain, out| {
            chain.stages[0].push(data, out)?;
            chain.pass(1, out)
        })
    }
    /// Replace `out` with what the filters still had. Each has all that is
    /// before it by the time it is finished itself.
    pub fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.guard(out, |chain, out| {
            let mut last = Vec::new();
            for at in 0..chain.stages.len() {
                chain.stages[at].finish(&mut last)?;
                chain.pass(at + 1, &mut last)?;
                out.append(&mut last);
            }
            if let Some(left) = chain.left {
                left.finish().map_err(mismatch)?;
            }
            Ok(())
        })
    }
}

/// Where a synchronous body goes.
pub(super) trait BodySink: Write {
    /// Fails once nobody wants the rest. Ask before every block of a source:
    /// a filter may give nothing for it, or less than makes for a write. A
    /// sink that fails keeps that in mind, since whoever asks may not.
    fn alive(&mut self) -> io::Result<()>;
}

/// A writer of the application's.
pub(super) struct Destination<'a>(pub &'a mut dyn Write);
impl Write for Destination<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }
    /// As `write_all` does for a write.
    fn flush(&mut self) -> io::Result<()> {
        loop {
            match self.0.flush() {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                done => return done,
            }
        }
    }
}
impl BodySink for Destination<'_> {
    fn alive(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The source of a synchronous body.
pub(super) enum Work {
    Read(SyncReader),
    Write(Producer),
}
impl Work {
    fn feed(self, out: &mut dyn BodySink) -> io::Result<()> {
        let mut reader = match self {
            Self::Write(producer) => return producer(out),
            Self::Read(reader) => reader,
        };
        // A reader cannot say when its bytes matter, and the next read may
        // wait for somebody to have seen them. So they go out at once, also
        // before an error. A sink that others take them from may join them.
        let mut block = [0; BLOCK];
        loop {
            out.alive()?;
            match reader.read(&mut block) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    out.write_all(&block[..n])?;
                    out.flush()?;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
    /// Run it to its end on this thread. The sink is not finished by that.
    pub fn run(self, chain: Option<Box<Chain>>, sink: &mut dyn BodySink) -> io::Result<()> {
        let Some(chain) = chain else {
            return self.feed(sink);
        };
        let mut out = FilterWriter {
            chain,
            sink,
            input: Vec::new(),
            output: Vec::new(),
            failed: None,
            broken: false,
        };
        let fed = self.feed(&mut out);
        // The first failure counts, also if the source has made something
        // else of it, or nothing.
        if let Some(first) = out.failed {
            // It may have come back through the source.
            drop(fed);
            return Err(first.into_error());
        }
        if out.broken {
            return Err(broken_off());
        }
        fed?;
        out.finish()
    }
}

/// Takes what a source writes, and passes it on through the filters.
struct FilterWriter<'a> {
    chain: Box<Chain>,
    sink: &'a mut dyn BodySink,
    /// A filter should not have to deal with every byte by itself.
    input: Vec<u8>,
    output: Vec<u8>,
    /// What the body has failed with, kept with its cause for whoever waits
    /// for it.
    failed: Option<Kept>,
    /// Set during every call, since a source may catch a panic after which
    /// output is missing.
    broken: bool,
}
impl FilterWriter<'_> {
    fn guard<T>(&mut self, call: impl FnOnce(&mut Self) -> io::Result<T>) -> io::Result<T> {
        if let Some(first) = &self.failed {
            return Err(first.told());
        }
        if self.broken {
            return Err(broken_off());
        }
        self.broken = true;
        let result = call(self);
        self.broken = false;
        result.map_err(|error| self.failed.insert(Kept::new(error)).told())
    }
    fn pass(&mut self) -> io::Result<()> {
        self.sink.alive()?;
        if self.input.is_empty() {
            return Ok(());
        }
        self.chain.push(&self.input, &mut self.output)?;
        self.input.clear();
        self.sink.write_all(&self.output)
    }
    fn finish(mut self) -> io::Result<()> {
        self.pass()?;
        self.chain.finish(&mut self.output)?;
        self.sink.write_all(&self.output)
    }
}
impl Write for FilterWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.guard(|out| {
            // All of it, before anything that waits is passed on: once a
            // source has said too much, nothing more of it goes out.
            out.chain.check(out.input.len(), data.len())?;
            if data.is_empty() {
                return Ok(0);
            }
            if out.input.len() == BLOCK {
                out.pass()?;
            }
            let n = data.len().min(BLOCK - out.input.len());
            out.input.extend_from_slice(&data[..n]);
            Ok(n)
        })
    }
    fn flush(&mut self) -> io::Result<()> {
        self.guard(|out| {
            out.pass()?;
            out.sink.flush()
        })
    }
}
impl BodySink for FilterWriter<'_> {
    fn alive(&mut self) -> io::Result<()> {
        self.sink.alive()
    }
}

/// Reads a source through its filters. A failed one lets go of its source,
/// which may keep a worker.
pub(crate) struct Filtered {
    source: Option<Reader>,
    chain: Box<Chain>,
    output: Cursor<Vec<u8>>,
    /// The filters are finished, and this is their last output.
    ended: bool,
}
impl Filtered {
    pub(super) fn new(source: Reader, chain: Box<Chain>) -> Self {
        Self {
            source: Some(source),
            chain,
            output: Cursor::new(Vec::new()),
            ended: false,
        }
    }
    /// A heartbeat would count towards a length that was announced without it.
    pub fn beats(&self) -> bool {
        !self.chain.measured() && self.source.as_ref().is_some_and(Reader::beats)
    }
    pub fn beat(&mut self) {
        if self.beats()
            && let Some(source) = &mut self.source
        {
            source.beat();
        }
    }
    fn poll(
        &mut self,
        source: &mut Option<Reader>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            // First: after a panic there is output that was never finished.
            if let Some(kind) = self.chain.failed {
                return Poll::Ready(Err(kind.into()));
            }
            let n = ready!(Pin::new(&mut self.output).poll_read(cx, out))?;
            if n > 0 || self.ended {
                return Poll::Ready(Ok(n));
            }
            let Some(source) = &mut *source else {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            };
            let mut block = [0; BLOCK];
            let n = ready!(Pin::new(source).poll_read(cx, &mut block))
                .inspect_err(|error| self.chain.fail(error.kind()))?;
            self.output.set_position(0);
            let output = self.output.get_mut();
            if n == 0 {
                self.chain.finish(output)?;
                self.ended = true;
            } else {
                self.chain.push(&block[..n], output)?;
                // The source may be ready for ever.
                if output.is_empty() {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
            }
        }
    }
}
impl AsyncRead for Filtered {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // It comes back only from a good call, so a panic lets go of it too.
        let mut source = self.source.take();
        let result = self.poll(&mut source, cx, out);
        if !matches!(result, Poll::Ready(Err(_))) {
            self.source = source;
        }
        result
    }
}

/// Waits for an asynchronous reader on the thread that reads.
pub(super) struct Awaited<R>(pub R);
impl<R: AsyncRead + Unpin> io::Read for Awaited<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        block_on(self.0.read(out))
    }
}

/// The application sees one terminal outcome, even if the source would
/// resume after an error or EOF. Check any declared length on the way.
pub(super) struct BodyReader {
    source: Option<Reader>,
    left: Option<BodyLength>,
    ended: bool,
}
impl BodyReader {
    pub fn new(source: Reader, length: Option<u64>) -> Self {
        Self {
            source: Some(source),
            left: length.map(BodyLength::new),
            ended: false,
        }
    }
}
impl AsyncRead for BodyReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if out.is_empty() || this.ended {
            return Poll::Ready(Ok(0));
        }
        // It comes back only from a good read, so a panic lets go of it too.
        let Some(mut source) = this.source.take() else {
            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
        };
        let Poll::Ready(read) = Pin::new(&mut source).poll_read(cx, out) else {
            this.source = Some(source);
            return Poll::Pending;
        };
        let n = read.map_err(terminal)?;
        if let Some(left) = &mut this.left {
            if n == 0 {
                left.finish().map_err(mismatch)?;
            } else {
                left.consume(n).map_err(mismatch)?;
            }
        }
        if n == 0 {
            this.ended = true;
        } else {
            this.source = Some(source);
        }
        Poll::Ready(Ok(n))
    }
}
