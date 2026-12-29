//! What layers put around the body of a reply. The filters of a reply are a
//! list beside its source and start with it. A synchronous source feeds them
//! where it runs, on its worker or on the connection's thread, and any other
//! is read through them.
use super::{
    Producer, Reader, SyncReader, blocks::Owed, drive::BLOCK, producer::Outcome, sync::terminal,
};
use crate::{
    failure::Failed,
    tuning::web::{JOINED_READS, JOINING},
};
use futures_lite::{AsyncRead, AsyncReadExt, future::block_on, io::Cursor};
use std::{
    io::{self, Write},
    pin::Pin,
    task::{Context, Poll, ready},
    time::Instant,
};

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
    /// here. Bytes that are held back wait for a later call, a
    /// [`flush`](Self::flush) for one. The server also keeps the last block of a
    /// body whose length is known until the source and every filter have ended
    /// well.
    ///
    /// After an error, or a panic, nothing is called any more, and what that
    /// call has put into `out` goes nowhere. The body has failed then. `out`
    /// has no limit but the filter's own restraint.
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()>;
    /// Somebody may be waiting for what has been pushed: append as much of it as can
    /// go on by now. A filter that holds nothing back, or cannot do without what
    /// comes next, has nothing to do here.
    ///
    /// It is called when a synchronous writer flushes, after each read of a
    /// synchronous reader, and when an asynchronous source has nothing at the moment. One
    /// that always has something, but so little that nothing comes out of the filters,
    /// gets it now and then as well. It never comes twice without a push in between.
    fn flush(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        let _ = out;
        Ok(())
    }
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

struct Stage {
    filter: Box<dyn BodyFilter>,
    /// To this filter, of the length announced to it.
    owed: Owed,
    /// Something was pushed since the last flush.
    dirty: bool,
}
impl Stage {
    fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.owed.take(data.len())?;
        self.dirty = true;
        self.filter.push(data, out).map_err(terminal)
    }
    fn flush(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        if !std::mem::take(&mut self.dirty) {
            return Ok(());
        }
        self.filter.flush(out).map_err(terminal)
    }
    fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.owed.finish()?;
        self.filter.finish(out).map_err(terminal)
    }
}

/// The filters of one body, at least one, the innermost first. The length
/// announced at each step is checked there: a later filter may make up for a
/// wrong one.
pub(super) struct Chain {
    first: Stage,
    stages: Vec<Stage>,
    source: Option<u64>,
    /// What the last filter announced. The head may say less, see
    /// [`Reply::filter_body`](super::Reply::filter_body).
    output: Option<u64>,
    owed: Owed,
    /// Set while a filter runs, so that a panic somebody catches counts too.
    /// It never becomes an end.
    failed: Option<io::ErrorKind>,
    scratch: Vec<u8>,
}
impl Chain {
    pub fn new(source: Option<u64>, filter: Box<dyn BodyFilter>) -> Self {
        let output = filter.length(source);
        Self {
            first: Stage {
                filter,
                owed: Owed::new(source),
                dirty: false,
            },
            stages: Vec::new(),
            source,
            output,
            owed: Owed::new(output),
            failed: None,
            scratch: Vec::new(),
        }
    }
    pub fn add(&mut self, filter: Box<dyn BodyFilter>) {
        let owed = Owed::new(self.output);
        self.output = filter.length(self.output);
        self.owed = Owed::new(self.output);
        self.stages.push(Stage {
            filter,
            owed,
            dirty: false,
        });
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
        self.owed.is_known()
            || self.first.owed.is_known()
            || self.stages.iter().any(|stage| stage.owed.is_known())
    }
    /// Whether the source may give `more` after what is `pending`.
    fn check(&self, pending: usize, more: usize) -> io::Result<()> {
        let mut owed = self.first.owed;
        owed.take(pending)?;
        owed.check(more)
    }
    fn fail(&mut self, kind: io::ErrorKind) {
        self.failed = Some(straumr_time::lasting(kind));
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
        self.owed.take(out.len())
    }
    /// Replace `out` with what comes of `data`.
    pub fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        self.guard(out, |chain, out| {
            chain.first.push(data, out)?;
            chain.pass(0, out)
        })
    }
    /// Have each stage give what it held, and pass that on. Each has all that is before
    /// it by the time of its own turn.
    fn drain(
        &mut self,
        out: &mut Vec<u8>,
        mut call: impl FnMut(&mut Stage, &mut Vec<u8>) -> io::Result<()>,
    ) -> io::Result<()> {
        call(&mut self.first, out)?;
        self.pass(0, out)?;
        let mut last = Vec::new();
        for at in 0..self.stages.len() {
            call(&mut self.stages[at], &mut last)?;
            self.pass(at + 1, &mut last)?;
            out.append(&mut last);
        }
        Ok(())
    }
    /// Replace `out` with what the filters can give without more to come. That is nothing
    /// if nothing was pushed since the last time.
    pub fn flush(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.guard(out, |chain, out| chain.drain(out, Stage::flush))
    }
    /// Replace `out` with what the filters still had.
    pub fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
        self.guard(out, |chain, out| {
            chain.drain(out, Stage::finish)?;
            chain.owed.finish()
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
        self.checked(Some(chain), None, sink)
    }
    /// Local writes have no wire framing to enforce the length.
    pub fn checked(
        self,
        chain: Option<Box<Chain>>,
        declared: Option<u64>,
        sink: &mut dyn BodySink,
    ) -> io::Result<()> {
        let mut out = FilterWriter {
            check: match chain {
                Some(chain) => Check::Filtered(chain),
                None => Check::Plain(Owed::new(declared)),
            },
            sink,
            input: Vec::new(),
            output: Vec::new(),
            outcome: Outcome::Open,
        };
        let fed = self.feed(&mut out);
        std::mem::take(&mut out.outcome)
            .end(fed)
            .map_err(Failed::into_error)?;
        out.finish()
    }
}

enum Check {
    Plain(Owed),
    Filtered(Box<Chain>),
}

/// Takes what a source writes, and passes it on through the filters.
struct FilterWriter<'a> {
    check: Check,
    sink: &'a mut dyn BodySink,
    /// A filter should not have to deal with every byte by itself.
    input: Vec<u8>,
    output: Vec<u8>,
    outcome: Outcome,
}
impl FilterWriter<'_> {
    fn guard<T>(&mut self, call: impl FnOnce(&mut Self) -> io::Result<T>) -> io::Result<T> {
        self.outcome.begin()?;
        let result = call(self);
        self.outcome.returned(result.map_err(Failed::application))
    }
    fn pass(&mut self) -> io::Result<()> {
        self.sink.alive()?;
        if self.input.is_empty() {
            return Ok(());
        }
        match &mut self.check {
            Check::Plain(owed) => {
                owed.take(self.input.len())?;
                self.sink.write_all(&self.input)?;
            }
            Check::Filtered(chain) => {
                chain.push(&self.input, &mut self.output)?;
                self.sink.write_all(&self.output)?;
            }
        }
        self.input.clear();
        Ok(())
    }
    fn finish(mut self) -> io::Result<()> {
        self.pass()?;
        match &mut self.check {
            Check::Plain(owed) => owed.finish(),
            Check::Filtered(chain) => {
                chain.finish(&mut self.output)?;
                self.sink.write_all(&self.output)
            }
        }
    }
}
impl Write for FilterWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.guard(|out| {
            // All of it, before anything that waits is passed on: once a
            // source has said too much, nothing more of it goes out.
            match &out.check {
                Check::Plain(owed) => {
                    let mut left = *owed;
                    left.take(out.input.len())?;
                    left.check(data.len())?;
                }
                Check::Filtered(chain) => chain.check(out.input.len(), data.len())?,
            }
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
            if let Check::Filtered(chain) = &mut out.check {
                chain.flush(&mut out.output)?;
                out.sink.write_all(&out.output)?;
            }
            out.sink.flush()
        })
    }
}
impl BodySink for FilterWriter<'_> {
    fn alive(&mut self) -> io::Result<()> {
        self.sink.alive()
    }
}

/// Reads a source through its filters. A failed one reads its source no more, but
/// keeps it: a worker behind it is to hear why it has failed, and whoever has this knows.
/// That is the [`Stage`](super::stage::Stage) of a driver, or a [`BodyReader`]. There is no
/// worker behind a buffered reply that is read ahead of its head. A panic lets go of the
/// source.
pub(crate) struct Filtered {
    source: Option<Reader>,
    /// It is not read any more. See above.
    spent: Option<Reader>,
    chain: Box<Chain>,
    output: Cursor<Vec<u8>>,
    /// Reads whose bytes the filters have taken since anything came out of them, or since
    /// the last flush.
    absorbed: usize,
    /// The filters are finished, and this is their last output.
    ended: bool,
}
impl Filtered {
    pub(super) fn new(source: Reader, chain: Box<Chain>) -> Self {
        Self {
            source: Some(source),
            spent: None,
            chain,
            output: Cursor::new(Vec::new()),
            absorbed: 0,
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
    /// Read until something comes out of the filters or the source has nothing, which is
    /// when they are flushed. If each read that gives nothing let other tasks go first, a
    /// source with pauses could always have the next piece by its turn, and nobody would
    /// see the pauses.
    ///
    /// The time for that is only for the sake of those tasks. It must not decide on a
    /// flush: the same source gives the same bytes behind an encoder, however busy the
    /// machine is.
    fn poll(
        &mut self,
        source: &mut Option<Reader>,
        mut clock: impl FnMut() -> Instant,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        // Since the first read that gave nothing.
        let mut since = None;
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
            let read = Pin::new(source)
                .poll_read(cx, &mut block)
                .map_err(|error| {
                    self.chain.fail(error.kind());
                    error
                })?;
            self.output.set_position(0);
            let output = self.output.get_mut();
            let Poll::Ready(n) = read else {
                self.absorbed = 0;
                self.chain.flush(output)?;
                if output.is_empty() {
                    return Poll::Pending;
                }
                continue;
            };
            if n == 0 {
                self.chain.finish(output)?;
                self.ended = true;
                continue;
            }
            self.chain.push(&block[..n], output)?;
            self.absorbed += 1;
            let full = self.absorbed == JOINED_READS;
            if output.is_empty() && full {
                self.chain.flush(output)?;
            }
            if full || !output.is_empty() {
                self.absorbed = 0;
            }
            if output.is_empty() {
                let now = clock();
                let late = now.duration_since(*since.get_or_insert(now)) >= JOINING;
                // The source may be ready for ever.
                if full || late {
                    straumr_time::repoll(cx.waker());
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
        // It comes back only from a good call, so nothing reads it after a panic either.
        let mut source = self.source.take();
        // real-time: the other tasks of this thread wait in it.
        let result = self.poll(&mut source, Instant::now, cx, out);
        if !matches!(result, Poll::Ready(Err(_))) {
            self.source = source;
        } else if source.is_some() {
            self.spent = source;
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
/// resume after an error or EOF. Check any declared length on the way. Its last
/// bytes do not wait for the end: whoever reads them here can still be told.
///
/// A failed one lets go of its source at once, since the application may keep it and
/// there may be a worker behind it. That worker is not told why: no exchange has ended
/// over this, and the application can still answer with something else. If it has
/// [sent this on](Self::send_on) instead, the source stays for as long as this does, as
/// behind any [filter](Filtered). Whoever has this decides then: a driver, over whose
/// exchange it is, tells the worker first, and another one of these lets go at once.
pub(super) struct BodyReader {
    source: Option<Reader>,
    /// It is not read any more. See above.
    spent: Option<Reader>,
    sent_on: bool,
    owed: Owed,
    ended: bool,
}
impl BodyReader {
    pub fn new(source: Reader, length: Option<u64>) -> Self {
        Self {
            source: Some(source),
            spent: None,
            sent_on: false,
            owed: Owed::new(length),
            ended: false,
        }
    }
    /// It is the source of a reply again. Whoever takes the body of that gets another
    /// one of these around it, which lets go of this.
    pub fn send_on(&mut self) {
        self.sent_on = true;
    }
    /// Count what a read has given. None is the end.
    fn count(&mut self, read: io::Result<usize>) -> io::Result<usize> {
        let n = read.map_err(terminal)?;
        if n == 0 {
            self.owed.finish()?;
            self.ended = true;
        } else {
            self.owed.take(n)?;
        }
        Ok(n)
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
        let read = this.count(read);
        match read {
            // It has come to its end.
            Ok(0) => {}
            Ok(_) => this.source = Some(source),
            Err(_) if this.sent_on => this.spent = Some(source),
            Err(_) => {}
        }
        Poll::Ready(read)
    }
}

#[test]
fn elapsed_and_counted_yields_preserve_flushes() {
    struct Count(u8);
    impl BodyFilter for Count {
        fn push(&mut self, _: &[u8], _: &mut Vec<u8>) -> io::Result<()> {
            Ok(())
        }
        fn flush(&mut self, _: &mut Vec<u8>) -> io::Result<()> {
            self.0 += 1;
            Ok(())
        }
        fn finish(&mut self, out: &mut Vec<u8>) -> io::Result<()> {
            out.push(self.0);
            Ok(())
        }
    }
    for early in [true, false] {
        let calls = std::sync::Arc::new(super::sse::Calls::default());
        let wake = std::sync::Arc::clone(&calls).into();
        let mut cx = Context::from_waker(&wake);
        let mut now = Instant::now();
        let mut reader = Filtered::new(
            Reader::plain(Cursor::new(vec![0; BLOCK * JOINED_READS])),
            Box::new(Chain::new(None, Box::new(Count(0)))),
        );
        let mut source = reader.source.take();
        let mut out = [0];
        assert!(
            reader
                .poll(
                    &mut source,
                    || {
                        if early {
                            now += JOINING;
                        }
                        now
                    },
                    &mut cx,
                    &mut out
                )
                .is_pending()
        );
        assert_eq!(reader.absorbed, if early { 2 } else { 0 });
        assert_eq!(calls.count(), 1);
        if early {
            assert!(
                reader
                    .poll(&mut source, || now, &mut cx, &mut out)
                    .is_pending()
            );
            assert_eq!(calls.count(), 2);
        }
        assert!(matches!(
            reader.poll(&mut source, || now, &mut cx, &mut out),
            Poll::Ready(Ok(1))
        ));
        assert_eq!(out, [1]);
    }
}
