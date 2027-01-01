//! The generator's HTTP/2: as much of a client as the benches need. It keeps to the
//! windows and the settings of the server, and fails the run over anything it
//! does not expect.

use super::wire::{Expected, Got, Held, Input, Io, Prepared, Progress};
use crate::common::Failure;
use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::Ordering::Relaxed;
use std::task::Poll;
use std::time::Instant;
use straumr_http_core::H2_PREFACE;
use straumr_http_core::h2::frame::INITIAL_HEADER_TABLE_SIZE;
use straumr_http_core::h2::hpack::{Decoder, HeaderList};
use straumr_test_wire::http2::{
    ACK, DATA, END_HEADERS, END_STREAM, GOAWAY, HEADERS, PADDED, PING, PRIORITY,
    RESET as RST_STREAM, SETTINGS, WINDOW as WINDOW_UPDATE, header,
};
use tokio::io::{AsyncWriteExt as _, ReadBuf};

/// What a connection has for the replies: of one stream, and of all together. As
/// much as browsers give, or nearly.
const STREAM_WINDOW: usize = 1 << 20;
const WINDOW: usize = 16 << 20;
/// The windows either side begins with (RFC 9113 section 6.9.2).
const FIRST_WINDOW: i64 = 65_535;
/// The largest frame that is always allowed. None larger is sent, nor asked for.
const FRAME: usize = 16 * 1024;
/// Bytes to have ready for the socket at once.
const OUTPUT: usize = 64 * 1024;

pub struct H2 {
    io: Box<dyn Io>,
    input: Input,
    out: Vec<u8>,
    written: usize,
    flushed: bool,
    decoder: Decoder,
    fields: HeaderList,
    streams: Vec<Stream>,
    /// Frames of held uploads that are on their way to the socket.
    marks: VecDeque<Mark>,
    /// Bytes the socket has taken, but for those of `out`.
    passed: usize,
    /// Which of them sends next.
    turn: usize,
    next: u32,
    /// The request's fields once the server's table has them.
    block: Option<Vec<u8>>,
    /// What may still be sent on the connection.
    credit: i64,
    /// What a new stream may send.
    first_credit: i64,
    /// Content of replies that the server has not had credit for again.
    owed: usize,
    settled: bool,
    max_streams: usize,
    goaway: bool,
}

struct Stream {
    id: u32,
    since: Instant,
    /// Bytes of the body that are out.
    sent: usize,
    credit: i64,
    status: u16,
    received: usize,
    owed: usize,
}

/// What is told of an upload once the socket has taken its frame, which ends at `end`
/// of all that was ever put out.
struct Mark {
    end: usize,
    head: bool,
    body: usize,
    /// The body lacks no more than its last byte from here on.
    complete: bool,
}

struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    len: usize,
}

/// What a run of requests is about, for those who deal with frames.
struct Run<'a> {
    what: &'a Prepared,
    got: &'a mut Got,
    left: u64,
    now: Instant,
    progress: Option<&'a Progress>,
}

fn word(bytes: &[u8]) -> Result<u32, Failure> {
    let bytes = bytes.first_chunk().ok_or("a frame is too short")?;
    Ok(u32::from_be_bytes(*bytes))
}

impl H2 {
    pub fn new(io: Box<dyn Io>) -> Self {
        let mut new = Self {
            io,
            input: Input::new(),
            out: H2_PREFACE.to_vec(),
            written: 0,
            flushed: true,
            decoder: Decoder::new(straumr_http_core::h2::hpack::TableSize::INITIAL),
            fields: HeaderList::new(16 * 1024),
            streams: Vec::new(),
            marks: VecDeque::new(),
            passed: 0,
            turn: 0,
            next: 1,
            block: None,
            credit: FIRST_WINDOW,
            first_credit: FIRST_WINDOW,
            owed: 0,
            settled: false,
            max_streams: usize::MAX,
            goaway: false,
        };
        // No pushes, and a window for each stream.
        let mut settings = vec![0, 2, 0, 0, 0, 0, 0, 4];
        settings.extend_from_slice(&number(STREAM_WINDOW).to_be_bytes());
        new.frame(SETTINGS, 0, 0, &settings);
        new.grant(0, WINDOW - 65_535);
        new
    }
    pub fn io(&mut self) -> &mut dyn Io {
        &mut *self.io
    }

    fn frame(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        self.out
            .extend_from_slice(&header(payload.len(), kind, flags, stream));
        self.out.extend_from_slice(payload);
    }
    fn grant(&mut self, stream: u32, n: usize) {
        self.frame(WINDOW_UPDATE, 0, stream, &number(n).to_be_bytes());
    }

    /// The field block of a request. The first puts what never changes into the
    /// server's table, and all others refer to that, as those of a client do that
    /// asks for one thing again and again.
    fn request_block(&mut self, what: &Prepared) -> Result<Vec<u8>, Failure> {
        if let Some(block) = &self.block {
            return Ok(block.clone());
        }
        let get = what.body.is_empty();
        let length = what.body.len().to_string();
        // Names by their places in the static table.
        let mut literal = vec![(1u8, ":authority", "localhost"), (19, "accept", "*/*")];
        if what.shape.path != "/" {
            literal.push((4, ":path", &what.shape.path));
        }
        if !get && what.shape.sized {
            literal.push((28, "content-length", &length));
        }
        if let Some(form) = &what.form {
            literal.push((31, "content-type", form));
        }
        // This generator indexes the entire first request for reuse. If
        // even one of these entries is evicted, the next block is invalid.
        let table: usize = literal
            .iter()
            .map(|(_, name, value)| straumr_http_core::FIELD_OVERHEAD + name.len() + value.len())
            .sum();
        if table as u64 > u64::from(INITIAL_HEADER_TABLE_SIZE) {
            return Err(format!("request needs {table} bytes of HPACK table space").into());
        }
        // Pseudo-fields come first.
        literal.sort_by_key(|(index, ..)| (*index > 14, *index));
        let method = if get { 0x82 } else { 0x83 };
        let scheme = if what.transport.encrypted() {
            0x87
        } else {
            0x86
        };
        let mut first = vec![method, scheme];
        if what.shape.path == "/" {
            first.push(0x84);
        }
        let mut later = first.clone();
        // The newest entry of the table is the 62nd.
        for (place, (index, _, value)) in (62..62 + literal.len()).rev().zip(literal) {
            crate::hpack::integer(&mut first, 0x40, 6, usize::from(index));
            crate::hpack::string(&mut first, value.as_bytes(), false);
            crate::hpack::integer(&mut later, 0x80, 7, place);
        }
        self.block = Some(later);
        Ok(first)
    }

    fn open(&mut self, run: &mut Run<'_>, depth: usize) -> Result<(), Failure> {
        while self.streams.len() < depth && run.left > 0 {
            if self.goaway {
                return Err("the server has said goodbye".to_owned().into());
            }
            let id = self.next;
            self.next = id.checked_add(2).ok_or("out of streams")?;
            let block = self.request_block(run.what)?;
            let ends = if run.what.body.is_empty() {
                END_STREAM
            } else {
                0
            };
            self.frame(HEADERS, END_HEADERS | ends, id, &block);
            self.streams.push(Stream {
                id,
                since: run.now,
                sent: 0,
                credit: self.first_credit,
                status: 0,
                received: 0,
                owed: 0,
            });
            run.left -= 1;
            if run.progress.is_some() {
                self.mark(true, 0, false);
            }
        }
        Ok(())
    }

    /// What was just put out is of a held upload.
    fn mark(&mut self, head: bool, body: usize, complete: bool) {
        self.marks.push_back(Mark {
            end: self.passed + self.out.len(),
            head,
            body,
            complete,
        });
    }
    /// Tell of all the socket has taken.
    fn settle_marks(&mut self, progress: &Progress) {
        let taken = self.passed + self.written;
        while let Some(mark) = self.marks.pop_front_if(|mark| mark.end <= taken) {
            progress.sent.fetch_add(mark.body as u64, Relaxed);
            if mark.head {
                progress.heads.add();
            }
            if mark.complete {
                progress.complete.add();
            }
        }
    }

    /// Queue a frame of each body in turn, as far as the windows and `end` allow.
    fn pump(&mut self, run: &Run<'_>, end: usize) {
        let body = &run.what.body;
        let mut idle = 0;
        while self.out.len() - self.written < OUTPUT && self.credit > 0 && idle < self.streams.len()
        {
            self.turn = (self.turn + 1) % self.streams.len();
            let credit = self.credit;
            let Some(stream) = self.streams.get_mut(self.turn) else {
                break;
            };
            let window = usize::try_from(stream.credit.min(credit)).unwrap_or(0);
            let n = end.saturating_sub(stream.sent).min(window).min(FRAME);
            if n == 0 {
                idle += 1;
                continue;
            }
            idle = 0;
            let (from, whole) = (stream.sent, body.len());
            stream.sent += n;
            stream.credit -= i64::from(number(n));
            self.credit -= i64::from(number(n));
            let (id, sent) = (stream.id, stream.sent);
            let flags = if sent == whole { END_STREAM } else { 0 };
            self.frame(DATA, flags, id, body.get(from..sent).unwrap_or_default());
            if run.progress.is_some() {
                self.mark(false, n, from + 1 < whole && sent + 1 >= whole);
            }
        }
    }

    /// Write what there is and read what has come. Returns once either has
    /// moved, so that there may be more to do. False at the end of the input.
    async fn exchange(&mut self) -> std::io::Result<bool> {
        std::future::poll_fn(|cx| {
            let mut moved = false;
            while self.written < self.out.len() {
                let rest = self.out.get(self.written..).unwrap_or_default();
                match Pin::new(&mut *self.io).poll_write(cx, rest) {
                    Poll::Ready(Ok(n)) => {
                        self.written += n;
                        (moved, self.flushed) = (true, false);
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Pending => break,
                }
            }
            if self.written == self.out.len() {
                self.passed += self.written;
                self.out.clear();
                self.written = 0;
                if !self.flushed {
                    match Pin::new(&mut *self.io).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.flushed = true,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => {}
                    }
                }
            } else if self.written > OUTPUT {
                self.passed += self.written;
                self.out.drain(..self.written);
                self.written = 0;
            }
            let mut buf = ReadBuf::new(self.input.room());
            match Pin::new(&mut *self.io).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) => {
                    let n = buf.filled().len();
                    self.input.put(n);
                    Poll::Ready(Ok(n > 0))
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending if moved => Poll::Ready(Ok(true)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    /// Acknowledgements that are left, before the connection is idle or over.
    async fn flush(&mut self) -> Result<(), Failure> {
        let failed = |e: std::io::Error| format!("an HTTP/2 connection: {e}");
        let rest = self.out.get(self.written..).unwrap_or_default();
        self.io.write_all(rest).await.map_err(failed)?;
        self.io.flush().await.map_err(failed)?;
        self.passed += self.out.len();
        self.out.clear();
        (self.written, self.flushed) = (0, true);
        Ok(())
    }

    async fn turn(&mut self) -> Result<(), Failure> {
        match self.exchange().await {
            Ok(true) => Ok(()),
            Ok(false) => Err("the connection ended before a reply did".to_owned().into()),
            Err(e) => Err(format!("an HTTP/2 connection: {e}").into()),
        }
    }

    /// The next whole frame, left where it is.
    fn whole(&self) -> Result<Option<Frame>, Failure> {
        let Some(&[a, b, c, kind, flags, d, e, f, g]) = self.input.rest().first_chunk::<9>() else {
            return Ok(None);
        };
        let len = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
        if len > FRAME {
            return Err(format!("a frame of {len} bytes").into());
        }
        let stream = u32::from_be_bytes([d & 0x7f, e, f, g]);
        Ok((self.input.rest().len() >= 9 + len).then_some(Frame {
            kind,
            flags,
            stream,
            len,
        }))
    }

    /// Deal with every whole frame there is. `run` is None between two runs, when no
    /// stream is open.
    fn digest(&mut self, mut run: Option<&mut Run<'_>>) -> Result<(), Failure> {
        while let Some(frame) = self.whole()? {
            let at = 9..9 + frame.len;
            match frame.kind {
                DATA | HEADERS | RST_STREAM => {
                    // Moved out for as long as it takes, since the rest of the
                    // connection is needed beside it.
                    let input = std::mem::replace(&mut self.input, Input::none());
                    let payload = input.rest().get(at).unwrap_or_default();
                    let done = match &mut run {
                        Some(run) => self.reply(run, &frame, payload),
                        // A refusal can be followed by a reset.
                        None if frame.kind == RST_STREAM => Ok(()),
                        None => Err(format!("a frame of type {} for nobody", frame.kind).into()),
                    };
                    self.input = input;
                    done?;
                }
                SETTINGS if frame.flags & ACK == 0 => self.settings(at)?,
                SETTINGS => {}
                PING if frame.flags & ACK == 0 => {
                    let echo = self.input.rest().get(at).unwrap_or_default().to_vec();
                    self.frame(PING, ACK, 0, &echo);
                }
                PING => {}
                GOAWAY => {
                    let payload = self.input.rest().get(at).unwrap_or_default();
                    let code = word(payload.get(4..).unwrap_or_default())?;
                    if code != 0 {
                        return Err(format!("the server ended the connection with {code}").into());
                    }
                    self.goaway = true;
                }
                WINDOW_UPDATE => {
                    let more = word(self.input.rest().get(at).unwrap_or_default())? & 0x7fff_ffff;
                    let own = self.streams.iter_mut().find(|s| s.id == frame.stream);
                    if frame.stream == 0 {
                        self.credit += i64::from(more);
                    } else if let Some(own) = own {
                        own.credit += i64::from(more);
                    }
                    if let Some(progress) = run.as_ref().and_then(|run| run.progress) {
                        let [connection, stream] = &progress.credit;
                        let of = if frame.stream == 0 {
                            connection
                        } else {
                            stream
                        };
                        of.fetch_add(u64::from(more), Relaxed);
                    }
                }
                // Types that nobody knows are to be ignored, but the server has no
                // reason to send one, nor a CONTINUATION or a push.
                kind => return Err(format!("a frame of type {kind}").into()),
            }
            self.input.take(9 + frame.len);
        }
        Ok(())
    }

    fn settings(&mut self, at: std::ops::Range<usize>) -> Result<(), Failure> {
        let payload = self.input.rest().get(at).unwrap_or_default().to_vec();
        let (settings, _) = payload.as_chunks::<6>();
        for [a, b, value @ ..] in settings {
            let value = u32::from_be_bytes(*value);
            match u16::from_be_bytes([*a, *b]) {
                1 if value < INITIAL_HEADER_TABLE_SIZE => {
                    return Err(format!(
                        "prepared requests need the initial HPACK table, got {value}"
                    )
                    .into());
                }
                3 => self.max_streams = super::size(value.into())?,
                4 => {
                    let grown = i64::from(value) - self.first_credit;
                    self.first_credit += grown;
                    self.streams.iter_mut().for_each(|s| s.credit += grown);
                }
                _ => {}
            }
        }
        self.settled = true;
        self.frame(SETTINGS, ACK, 0, &[]);
        Ok(())
    }

    /// A frame that belongs to a reply.
    fn reply(&mut self, run: &mut Run<'_>, frame: &Frame, payload: &[u8]) -> Result<(), Failure> {
        let place = self.streams.iter().position(|s| s.id == frame.stream);
        let Some((at, stream)) = place.and_then(|at| Some((at, self.streams.get_mut(at)?))) else {
            // A stream that was answered early may be reset after that.
            return if frame.kind == RST_STREAM && frame.stream < self.next {
                Ok(())
            } else {
                Err(format!("a frame of type {} for stream {}", frame.kind, frame.stream).into())
            };
        };
        let expected = &run.what.expected;
        match frame.kind {
            RST_STREAM => {
                let code = word(payload)?;
                return Err(format!("the server reset a request with {code}").into());
            }
            HEADERS => {
                if frame.flags & END_HEADERS == 0 {
                    return Err("a field block in parts".to_owned().into());
                }
                let mut block = unpadded(frame.flags, payload)?;
                if frame.flags & PRIORITY != 0 {
                    block = block.get(5..).ok_or("a frame is too short")?;
                }
                self.decoder
                    .decode(block, &mut self.fields)
                    .map_err(|e| format!("a field block: {e}"))?;
                if stream.status != 0 {
                    return Err("trailers".to_owned().into());
                }
                let fields = self.fields.complete().ok_or("incomplete field section")?;
                stream.status = number_of(fields.get(":status")).ok_or("no status")?;
                let length = fields.get("content-length");
                if stream.status == 200 {
                    let length: Option<usize> = match length {
                        Some(length) => Some(number_of(Some(length)).ok_or("no length")?),
                        None => None,
                    };
                    if length != expected.sized.then_some(expected.len) {
                        return Err(format!("a reply with a length of {length:?}").into());
                    }
                }
            }
            _ => {
                let content = unpadded(frame.flags, payload)?;
                if stream.status == 200 && !expected.holds(stream.received, content) {
                    return Err("a reply has other content".to_owned().into());
                }
                stream.received += content.len();
                stream.owed += payload.len();
                self.owed += payload.len();
            }
        }
        let over = frame.flags & END_STREAM != 0;
        let again = (!over && stream.owed >= STREAM_WINDOW / 2).then(|| {
            let owed = std::mem::take(&mut stream.owed);
            (stream.id, owed)
        });
        if over {
            finish(run, stream, expected)?;
            self.streams.swap_remove(at);
        }
        if let Some((id, owed)) = again {
            self.grant(id, owed);
        }
        if self.owed >= WINDOW / 4 {
            let owed = std::mem::take(&mut self.owed);
            self.grant(0, owed);
        }
        Ok(())
    }

    /// Wait for the server's settings, and see that it takes `depth` streams.
    pub async fn ready(&mut self, depth: usize) -> Result<(), Failure> {
        while !self.settled {
            self.turn().await?;
            self.digest(None)?;
        }
        if depth > self.max_streams {
            return Err(format!("the server takes {} streams", self.max_streams).into());
        }
        Ok(())
    }

    /// Send `quota` requests, `depth` at a time. With `held`, their bodies lack the
    /// last byte until it says so.
    pub async fn run(
        &mut self,
        what: &Prepared,
        quota: u64,
        depth: usize,
        got: &mut Got,
        mut held: Option<Held<'_>>,
    ) -> Result<(), Failure> {
        let mut run = Run {
            what,
            got,
            left: quota,
            now: Instant::now(),
            progress: held.as_ref().map(|held| held.progress),
        };
        loop {
            let open = held
                .as_mut()
                .is_none_or(|held| *held.release.borrow_and_update());
            let end = if open {
                what.body.len()
            } else {
                what.body.len().saturating_sub(1)
            };
            self.open(&mut run, depth)?;
            self.pump(&run, end);
            if self.streams.is_empty() {
                return self.flush().await;
            }
            match &mut held {
                Some(held) if !open => tokio::select! {
                    turned = self.turn() => turned?,
                    _ = held.release.changed() => continue,
                },
                _ => self.turn().await?,
            }
            if let Some(progress) = run.progress {
                self.settle_marks(progress);
            }
            run.now = Instant::now();
            self.digest(Some(&mut run))?;
        }
    }

    /// Another request than before comes next, so all of it is said again.
    pub fn forget_request(&mut self) {
        self.block = None;
    }

    pub async fn ended(&mut self) -> Result<(), Failure> {
        // A reset is an end as well.
        while matches!(self.exchange().await, Ok(true)) {
            self.digest(None)?;
        }
        Ok(())
    }
}

/// A reply has ended.
fn finish(run: &mut Run<'_>, stream: &Stream, expected: &Expected) -> Result<(), Failure> {
    match (stream.status, run.progress) {
        (200, _) if stream.sent < run.what.body.len() => {
            return Err("an answer to half an upload".to_owned().into());
        }
        (200, _) if stream.received != expected.len => {
            return Err(format!("a reply of {} bytes", stream.received).into());
        }
        (200, None) => {}
        // If it is refused, the rest of the body is not wanted, and never sent.
        (status, Some(progress)) if progress.over(status) => {}
        (status, _) => return Err(format!("the server answered {status}").into()),
    }
    run.got.times.record(run.now - stream.since);
    run.got.done = Some(run.now);
    Ok(())
}

fn number(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn number_of<T: std::str::FromStr>(value: Option<&[u8]>) -> Option<T> {
    std::str::from_utf8(value?).ok()?.parse().ok()
}

fn unpadded(flags: u8, payload: &[u8]) -> Result<&[u8], Failure> {
    if flags & PADDED == 0 {
        return Ok(payload);
    }
    let (padding, rest) = payload.split_first().ok_or("a frame is too short")?;
    rest.len()
        .checked_sub(usize::from(*padding))
        .and_then(|n| rest.get(..n))
        .ok_or_else(|| "more padding than frame".to_owned().into())
}

#[test]
fn prepared_paths_decode_on_first_and_repeated_requests() {
    use super::Shape;
    for len in [126, 127, 128, 255, 256] {
        let mut shape = Shape::get(0);
        shape.path = format!("/{}", "p".repeat(len - 1));
        let what = Prepared::new(shape, straumr_bench::wire::Transport::Clear);
        let mut h2 = H2::new(Box::new(tokio::io::duplex(64).0));
        for _ in 0..2 {
            let block = h2.request_block(&what).unwrap();
            h2.decoder.decode(&block, &mut h2.fields).unwrap();
            assert_eq!(
                h2.fields.complete().unwrap().get(":path"),
                Some(what.shape.path.as_bytes())
            );
            assert_eq!(
                h2.fields.complete().unwrap().get(":authority"),
                Some(&b"localhost"[..])
            );
        }
    }
}

#[test]
fn prepared_request_cannot_evict_its_own_entries() {
    let mut shape = super::Shape::get(0);
    shape.path = "/".repeat(usize::try_from(INITIAL_HEADER_TABLE_SIZE).unwrap());
    let mut h2 = H2::new(Box::new(tokio::io::duplex(64).0));
    assert!(
        h2.request_block(&Prepared::new(shape, straumr_bench::wire::Transport::Clear))
            .is_err()
    );
    assert!(h2.block.is_none());
}
