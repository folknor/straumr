//! What a client of straumr-http makes of a `gzip`, `br` or `zstd` body. A connector gives it a
//! connection that answers with a head and a body, all in one piece and then cut up, and what the
//! caller gets is held against a second reading of the content by other decoders: that in
//! [`inflate`], with the envelope of gzip read here, mbrotli, and that in [`zstd`].
//!
//! The two readings have to agree on what is sound, wherever the second one comes to a verdict:
//! see [`Verdict`]. If they do not, that says that one of them is wrong, and not which: the RFC of
//! the coding decides.
//!
//! An input is [`HEAD`] bytes of settings, the answers of the connection, and the coded content
//! as it is. So a saved input stays the same whatever the encoders do, which only make new ones.
mod inflate;
mod zstd;

use std::{
    cell::Cell,
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::{Pin, pin},
    sync::{
        Arc, Mutex, Once,
        atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use futures_lite::{AsyncRead, AsyncReadExt, AsyncWrite};
use mbrotli::{Quality, WindowLimit};
use straumr_fuzz_engine::{
    Marks, Rng, Seed, Target, edit,
    wire::{Answer, End, Wire},
};
use straumr_http::{
    Client, Clock, Config, Connect, Connector, DecodeError, DecodedBytes, Error, ErrorKind,
    LimitKind, Protocol, Request, Sleep, Transport, WireBytes,
};
use straumr_http_core::ContentCoding;
use zlib_rs::{Deflate, DeflateFlush};

/// Of the second reading, which stops there. More than [`MAX_LIMIT`].
const MAX_BYTES: usize = 1 << 20;
/// The highest limit that a caller has here.
const MAX_LIMIT: u64 = 200 * 1024;
/// The largest window of zstd that the client takes.
const MAX_WINDOW: u64 = 1 << 24;
/// Far more than any input needs, so it is taken for work without an end.
const MAX_STEPS: u64 = 1_000_000;

// The settings, a byte each.
const CODING: usize = 0;
const FRAMING: usize = 1;
/// Two bytes: where the framed body is cut.
const CUT: usize = 2;
const LIMIT: usize = 4;
const WIRE_LIMIT: usize = 5;
const READ: usize = 6;
const CHUNK: usize = 7;
const ANSWERS: usize = 8;
const HEAD: usize = 9;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Coding {
    Gzip,
    Br,
    Zstd,
}
impl Coding {
    fn of(byte: u8) -> Self {
        [Self::Gzip, Self::Br, Self::Zstd][usize::from(byte % 3)]
    }
    fn named(self) -> ContentCoding {
        match self {
            Self::Gzip => ContentCoding::Gzip,
            Self::Br => ContentCoding::Br,
            Self::Zstd => ContentCoding::Zstd,
        }
    }
    fn mark(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Br => "br",
            Self::Zstd => "zstd",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Message {
    Complete,
    /// The connection ended in the middle.
    Ended,
    /// It failed, in the middle or where only its end could end the body.
    Failed,
}

struct Script<'a> {
    coding: Coding,
    /// The head and as much of the framed body as the connection gives.
    wire: Vec<u8>,
    /// A failure and not an end comes behind that.
    fails: bool,
    message: Message,
    /// The part of the content that is in `wire`.
    content: &'a [u8],
    /// The content before the cut.
    uncut: &'a [u8],
    limit: u64,
    wire_limit: u64,
    read: usize,
    answers: &'a [u8],
}

impl<'a> Script<'a> {
    fn read(data: &'a [u8]) -> Option<Self> {
        let (head, rest) = data.split_at_checked(HEAD)?;
        let (answers, content) = rest.split_at(usize::from(head[ANSWERS] % 32).min(rest.len()));
        let coding = Coding::of(head[CODING]);
        let name = match (coding, head[CODING] / 3 % 2) {
            (Coding::Gzip, 1) => "x-gzip",
            _ => coding.mark(),
        };
        let mut wire = format!("HTTP/1.1 200 OK\r\nContent-Encoding: {name}\r\n").into_bytes();
        let framing = head[FRAMING] % 3;
        match framing {
            0 => wire.extend(format!("Content-Length: {}\r\n\r\n", content.len()).bytes()),
            1 => wire.extend(b"Transfer-Encoding: chunked\r\n\r\n"),
            _ => wire.extend(b"\r\n"),
        }
        let start = wire.len();
        // Where each piece of the content ends, and where that is on the wire.
        let mut ends = Vec::new();
        if framing == 1 {
            let size = match head[CHUNK] {
                0 => content.len().max(1),
                n => n.into(),
            };
            let mut done = 0;
            for chunk in content.chunks(size) {
                wire.extend(format!("{:x}\r\n", chunk.len()).bytes());
                wire.extend(chunk);
                done += chunk.len();
                ends.push((done, wire.len()));
                wire.extend(b"\r\n");
            }
            wire.extend(b"0\r\n\r\n");
        } else {
            wire.extend(content);
            ends.push((content.len(), wire.len()));
        }

        let end = head[FRAMING] / 3 % 3;
        let whole = wire.len();
        if end != 0 {
            let cut = usize::from(u16::from_le_bytes([head[CUT], head[CUT + 1]]));
            wire.truncate(start + cut % (whole - start + 1));
        }
        let mut came = 0;
        for (done, at) in ends {
            // What is missing of this piece is missing on the wire.
            let there = done.saturating_sub(at.saturating_sub(wire.len()));
            came = there.max(came);
        }
        let fails = end == 2;
        let message = match (framing, wire.len() == whole) {
            (2, _) if fails => Message::Failed,
            // Nobody can see that it was cut.
            (2, _) | (_, true) => Message::Complete,
            _ if fails => Message::Failed,
            _ => Message::Ended,
        };
        Some(Self {
            coding,
            wire,
            fails,
            message,
            content: &content[..came],
            uncut: content,
            limit: match u64::from(head[LIMIT]) {
                0 => MAX_LIMIT,
                n => n * n,
            },
            wire_limit: match u64::from(head[WIRE_LIMIT]) {
                0 => u64::MAX,
                n => n * 8,
            },
            read: match head[READ] {
                0 => 16 * 1024,
                n => n.into(),
            },
            answers,
        })
    }
}

/// Its time stands still. It is read in every step of a connection, which is how one that takes
/// steps without an end is found.
struct Still {
    now: Instant,
    looks: AtomicU64,
}
impl Clock for Still {
    fn base(&self) -> straumr_time::TimeBase {
        static ID: std::sync::LazyLock<straumr_time::Timeline> =
            std::sync::LazyLock::new(straumr_time::Timeline::unique);
        straumr_time::TimeBase::Independent(*ID)
    }
    fn now(&self) -> Instant {
        let looks = self.looks.fetch_add(1, SeqCst);
        assert!(looks < MAX_STEPS, "the connection does not come to an end");
        self.now
    }
    fn sleep_until(&self, _: Instant) -> Sleep {
        Box::pin(std::future::pending())
    }
}

/// The server's side of the connection. It says nothing before it has the request.
struct Peer {
    wire: Wire,
    reply: Option<(Vec<u8>, End)>,
    reader: Option<Waker>,
    /// Held for as long as the client has the connection.
    _open: Arc<()>,
}
impl Peer {
    fn answered<T>(&mut self, cx: &Context<'_>, answer: Answer<T>) -> Poll<io::Result<T>> {
        if matches!(answer, Answer::Nothing) {
            self.reader = Some(cx.waker().clone());
        }
        answer.poll(cx)
    }
}
impl AsyncRead for Peer {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let answer = self.wire.read(Duration::ZERO, buf);
        self.answered(cx, answer)
    }
}
impl AsyncWrite for Peer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let answer = self.wire.write(Duration::ZERO, bytes);
        if self.wire.output().ends_with(b"\r\n\r\n")
            && let Some((reply, end)) = self.reply.take()
        {
            self.wire.push(Duration::ZERO, &reply);
            self.wire.end(Duration::ZERO, end);
            if let Some(reader) = self.reader.take() {
                reader.wake();
            }
        }
        self.answered(cx, answer)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let answer = self.wire.flush(Duration::ZERO);
        self.answered(cx, answer)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let answer = self.wire.close(Duration::ZERO);
        self.answered(cx, answer)
    }
}

struct Single(Mutex<Option<Peer>>);
impl Connector for Single {
    fn connect(&self, target: straumr_http::Target) -> Connect<'_> {
        let peer = self.0.lock().unwrap().take().expect("one connection");
        assert_eq!(target.preferred_protocol, Protocol::Http1);
        Box::pin(async move { Ok(Transport::origin(peer, Protocol::Http1)) })
    }
}

thread_local! {
    static PANICS: Cell<u64> = const { Cell::new(0) };
}
/// How many panics there were in this thread. The client catches those of a connection, and the
/// caller need not hear of one that comes after the answer.
fn panics() -> u64 {
    static COUNT: Once = Once::new();
    COUNT.call_once(|| {
        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            PANICS.set(PANICS.get() + 1);
            before(info);
        }));
    });
    PANICS.get()
}

/// Notices that a runtime has nothing left to do. There are no timers, no sockets and no other
/// threads here, so nothing can wake it any more.
#[derive(Default)]
struct Idle {
    seen: AtomicBool,
    waits: Mutex<Option<Waker>>,
}
impl Idle {
    fn see(&self) {
        self.seen.store(true, SeqCst);
        let waits = self.waits.lock().unwrap().take();
        if let Some(waker) = waits {
            waker.wake();
        }
    }
    /// What `work` comes to, or `None` if the runtime has nothing to do before that.
    async fn or<T>(&self, work: impl Future<Output = T>) -> Option<T> {
        let mut work = pin!(work);
        let mut polls = 0;
        std::future::poll_fn(|cx| {
            if self.seen.swap(false, SeqCst) {
                return Poll::Ready(None);
            }
            polls += 1;
            assert!(polls < MAX_STEPS, "the caller does not come to an end");
            *self.waits.lock().unwrap() = Some(cx.waker().clone());
            work.as_mut().poll(cx).map(Some)
        })
        .await
    }
}

type Failure = (ErrorKind, Option<DecodeError>);
/// The kind, what the coding has to do with it, and which error it is.
fn facts(error: &Error) -> (Failure, Option<*const ()>) {
    let source = std::error::Error::source(error);
    let reason = source.and_then(|source| source.downcast_ref()).copied();
    let same = source.map(|source| std::ptr::from_ref(source).cast());
    ((error.kind(), reason), same)
}

/// All that a caller gets of the body, and how it ends.
async fn call(client: Client, limit: u64, size: usize) -> (Vec<u8>, Result<(), Failure>) {
    let mut request = Request::get("http://a.example/").expect("a sound request");
    request.decoded_limit = Some(DecodedBytes(limit));
    let mut response = client
        .send(request)
        .await
        .expect("the head is always there");
    drop(client);
    assert!(!response.headers.contains_key("content-encoding"));
    let (mut bytes, mut buf) = (Vec::new(), vec![0; size]);
    loop {
        match AsyncReadExt::read(&mut response, &mut buf).await {
            Ok(0) => {
                let again = AsyncReadExt::read(&mut response, &mut buf).await;
                assert_eq!(again.expect("it had ended"), 0);
                return (bytes, Ok(()));
            }
            Ok(n) => {
                bytes.extend_from_slice(&buf[..n]);
                assert!(bytes.len() as u64 <= limit, "more than the limit");
            }
            Err(error) => {
                let error = Error::from(error);
                for size in [0, size] {
                    let again = AsyncReadExt::read(&mut response, &mut buf[..size]).await;
                    let again = Error::from(again.expect_err("it had failed"));
                    assert_eq!(facts(&again), facts(&error));
                }
                return (bytes, Err(facts(&error).0));
            }
        }
    }
}

/// A client, a connection and a runtime of their own, so an input does the same whatever ran
/// before it. A poll that does not return, and work that goes on without a look at the clock
/// and without the caller, are not found here.
fn receive(script: &Script<'_>, answers: &[u8], size: usize) -> (Vec<u8>, Result<(), Failure>) {
    let before = panics();
    let open = Arc::new(());
    let end = if script.fails {
        End::Fails(|| io::ErrorKind::ConnectionReset.into())
    } else {
        End::Eof
    };
    let peer = Peer {
        wire: Wire::new(answers),
        reply: Some((script.wire.clone(), end)),
        reader: None,
        _open: Arc::clone(&open),
    };
    let clock = Still {
        // It only ever stands for itself.
        now: Instant::now(),
        looks: AtomicU64::new(0),
    };
    let config = Config {
        clock: Some(Arc::new(clock)),
        connector: Arc::new(Single(Mutex::new(Some(peer)))),
        idle_pool: None,
        wire_limit: WireBytes(script.wire_limit),
        ..Config::default()
    };
    let idle = Arc::new(Idle::default());
    let sees = Arc::clone(&idle);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .on_thread_park(move || sees.see())
        .build()
        .expect("a runtime without drivers");
    let got =
        runtime.block_on(idle.or(call(Client::try_tokio(config).unwrap(), script.limit, size)));
    let got = got.expect("the caller waits for something that never comes");
    let rest = runtime.block_on(idle.or(std::future::pending::<()>()));
    assert!(rest.is_none());
    assert_eq!(Arc::strong_count(&open), 1, "the connection is still there");
    drop(runtime);
    assert_eq!(panics(), before, "a panic in the client");
    got
}

/// How far a second reading got.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Verdict {
    Whole,
    /// It stops before its end. Nothing wrong was found by then, which does not say that it could
    /// go on in a sound way.
    Short,
    Bad,
    /// The client refuses something that the RFC of the coding allows, whatever comes behind it,
    /// which is not read, and need not be sound: see [`inflate::Stop::Distances`] and [`zstd`]. A
    /// seed reaches each of these by its name.
    Stricter(&'static str),
    Dictionary,
    Window(u64),
    /// More than [`MAX_BYTES`]. Nothing is known of the rest.
    Large,
    /// A block of zstd has literals that are not coded as RFC 8878 has it, and that mzstd, the
    /// client's decoder, can take all the same, as the C decoder does: see [`zstd`]. It was
    /// decided that the client leaves that to mzstd. So it may take them or refuse them, and what
    /// comes from there on is compared with nothing. The end of a run says how often, as
    /// "not compared".
    Disputed,
    /// The other decoder failed in itself.
    Unknown,
}

/// Bytes to put into a content so that its checksums hold.
type Patches = Vec<(usize, Vec<u8>)>;

/// The second reading. With `patches` a checksum that does not hold is written down there and
/// passes. Each is worked out from what the second reading decoded before it.
struct Reading<'a> {
    content: &'a [u8],
    at: usize,
    bytes: Vec<u8>,
    parts: usize,
    /// What the other decoder says is wrong, for whoever has to settle a disagreement.
    why: String,
    patches: Option<Patches>,
}

impl<'a> Reading<'a> {
    fn new(content: &'a [u8]) -> Self {
        Self {
            content,
            at: 0,
            bytes: Vec::new(),
            parts: 0,
            why: String::new(),
            patches: None,
        }
    }

    fn run(&mut self, coding: Coding) -> Verdict {
        // The client takes a body without any content for one that is empty.
        if self.content.is_empty() {
            return Verdict::Whole;
        }
        let end = match coding {
            Coding::Gzip => self.members(),
            // The others are our own. A panic there is for us to repair.
            Coding::Br => {
                catch_unwind(AssertUnwindSafe(|| self.brotli())).unwrap_or(Err(Verdict::Unknown))
            }
            Coding::Zstd => self.frames(),
        };
        end.err().unwrap_or(Verdict::Whole)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Verdict> {
        let part = self.content[self.at..].get(..n).ok_or(Verdict::Short)?;
        self.at += n;
        Ok(part)
    }
    fn number<const N: usize>(&mut self) -> Result<[u8; N], Verdict> {
        self.take(N)?.try_into().map_err(|_| Verdict::Unknown)
    }
    /// What comes next has to be `right`.
    fn checksum(&mut self, right: &[u8]) -> Result<(), Verdict> {
        let at = self.at;
        if self.take(right.len())? != right {
            let patches = self.patches.as_mut().ok_or(Verdict::Bad)?;
            patches.push((at, right.to_vec()));
        }
        Ok(())
    }
    fn give(&mut self, bytes: &[u8]) -> Result<(), Verdict> {
        self.bytes.extend_from_slice(bytes);
        if self.bytes.len() > MAX_BYTES {
            return Err(Verdict::Large);
        }
        Ok(())
    }

    /// RFC 1952.
    fn members(&mut self) -> Result<(), Verdict> {
        while self.at < self.content.len() {
            let (start, from) = (self.at, self.bytes.len());
            for right in [0x1f, 0x8b, 8] {
                if self.take(1)? != [right] {
                    return Err(Verdict::Bad);
                }
            }
            let flags = self.take(1)?[0];
            if flags & 0xe0 != 0 {
                return Err(Verdict::Bad);
            }
            let _time_and_system = self.take(6)?;
            if flags & 4 != 0 {
                let len = u16::from_le_bytes(self.number()?);
                let _extra = self.take(len.into())?;
            }
            for text in [8, 16] {
                while flags & text != 0 && self.take(1)? != [0] {}
            }
            if flags & 2 != 0 {
                let sum = crc32fast::hash(&self.content[start..self.at]);
                self.checksum(&sum.to_le_bytes()[..2])?;
            }
            self.inflate()?;
            let member = &self.bytes[from..];
            let len = u32::try_from(member.len()).map_err(|_| Verdict::Unknown)?;
            let sum = crc32fast::hash(member);
            self.checksum(&sum.to_le_bytes())?;
            self.checksum(&len.to_le_bytes())?;
            self.parts += 1;
        }
        Ok(())
    }

    /// One stream of DEFLATE.
    fn inflate(&mut self) -> Result<(), Verdict> {
        use inflate::Stop;
        let mut bits = inflate::Bits::new(&self.content[self.at..]);
        let end = inflate::stream(&mut bits, &mut self.bytes, MAX_BYTES);
        self.at += bits.bytes();
        end.map_err(|stop| match stop {
            Stop::Short => Verdict::Short,
            Stop::Large => Verdict::Large,
            Stop::Distances => Verdict::Stricter("too many distances"),
            Stop::Bad(why) => {
                self.why = why.into();
                Verdict::Bad
            }
        })
    }

    /// RFC 7932, with the windows that it has.
    fn brotli(&mut self) -> Result<(), Verdict> {
        use mbrotli::{DecodeOperation, DecoderConfig, DecoderStatus, Decompressor};
        let window = WindowLimit::standard(24).map_err(|_| Verdict::Unknown)?;
        let config = DecoderConfig::default().with_window_limit(window);
        let mut decoder = Decompressor::new(config).map_err(|_| Verdict::Unknown)?;
        let mut session = decoder
            .start(Default::default())
            .map_err(|_| Verdict::Unknown)?;
        let mut out = [0; 4096];
        loop {
            let rest = &self.content[self.at..];
            let step = session.process(rest, &mut out, DecodeOperation::Process);
            let step = step.map_err(|error| {
                self.why = format!("{error:?}");
                Verdict::Bad
            })?;
            self.at += step.consumed;
            self.give(&out[..step.produced])?;
            match step.status {
                DecoderStatus::Finished => break,
                DecoderStatus::NeedsInput if self.at == self.content.len() => {
                    return Err(Verdict::Short);
                }
                _ => {}
            }
        }
        self.parts += 1;
        // There is one stream, and nothing behind it.
        if self.at < self.content.len() {
            return Err(Verdict::Bad);
        }
        Ok(())
    }
}

/// Whether the caller may get this, or has to.
fn check(
    script: &Script<'_>,
    reading: &Reading<'_>,
    verdict: Verdict,
    got: &(Vec<u8>, Result<(), Failure>),
) {
    let (bytes, end) = got;
    let wire_over = script.content.len() as u64 > script.wire_limit;
    // The second reading of zstd judges where the client's decoder does, and has all bytes that are
    // before that. So more is asked of the client there, first of all that it knows nothing of what
    // is behind the limit of the wire.
    let zstd = script.coding == Coding::Zstd;
    let mut given;
    let (reading, verdict) = if zstd && wire_over {
        let len = usize::try_from(script.wire_limit).expect("less than there is");
        given = Reading::new(&script.content[..len]);
        let verdict = given.run(script.coding);
        (&given, verdict)
    } else {
        (reading, verdict)
    };
    let second = &reading.bytes;
    let said = || {
        format!(
            "{:?}, {:?}: the client has {} bytes and {end:?}, the second reading {} and {verdict:?} {}",
            script.coding,
            script.message,
            bytes.len(),
            second.len(),
            reading.why
        )
    };
    let unknown = matches!(verdict, Verdict::Unknown | Verdict::Disputed);
    let both = bytes.len().min(second.len());
    assert!(
        verdict == Verdict::Unknown || bytes[..both] == second[..both],
        "other bytes, from {:?}. {}\n{bytes:x?}\n{second:x?}",
        bytes
            .iter()
            .zip(second)
            .position(|(one, other)| one != other),
        said()
    );

    let exact = zstd && !unknown;
    assert!(
        !exact || bytes.len() <= second.len(),
        "bytes of a block that is not sound. {}",
        said()
    );

    let failed = verdict == Verdict::Unknown;
    let over = !failed && second.len() as u64 > script.limit;
    // The client asks its decoder for one byte more than its caller may have, and the decoder goes on
    // only when all that it has is taken. So it finds nothing wrong behind this. The wire is read
    // ahead of it, and can fail before.
    let taken_up = zstd && second.len() as u64 > script.limit + 1;
    let complete = script.message == Message::Complete;
    // How far a reading gets before it fails is its own matter, so the other one can have come
    // to the limit where this one did not.
    let partly = !exact
        && matches!(
            verdict,
            Verdict::Bad | Verdict::Stricter(_) | Verdict::Short
        )
        || unknown;
    let sound_uncut = verdict == Verdict::Short
        && Reading::new(script.uncut).run(script.coding) == Verdict::Whole;
    let allowed = match *end {
        Ok(()) => {
            let sound = verdict == Verdict::Whole && bytes == second;
            // What came before a disputed block is not disputed.
            let open = unknown && (!zstd || bytes.len() >= second.len());
            complete && !over && !wire_over && (sound || open)
        }
        Err((ErrorKind::Truncated, _)) => script.message == Message::Ended,
        Err((ErrorKind::Transport, _)) => script.message == Message::Failed,
        Err((ErrorKind::Limit(LimitKind::WireBody), _)) => wire_over,
        Err((ErrorKind::Limit(LimitKind::DecodedBody), _)) => over || partly,
        Err((
            ErrorKind::Limit(LimitKind::DecoderWindow),
            Some(DecodeError::Window { window_size, limit }),
        )) => limit == MAX_WINDOW && (verdict == Verdict::Window(window_size) || unknown),
        Err((ErrorKind::Decode, Some(DecodeError::DictionaryRequired))) => {
            verdict == Verdict::Dictionary || unknown
        }
        Err((ErrorKind::Decode, Some(reason))) => {
            let own = script.coding.named();
            let wrong = matches!(verdict, Verdict::Bad | Verdict::Stricter(_));
            let refused = unknown || wrong || verdict == Verdict::Large;
            match reason {
                DecodeError::Corrupt(coding) if exact && coding == own => wrong,
                // The client only finds the end once it has all that was decoded before it. If that is
                // over the limit, even by the one byte that it asks for more, it has to say so.
                DecodeError::EndsEarly(coding) if exact && coding == own => {
                    complete && !wire_over && !over && verdict == Verdict::Short
                }
                // One reading can see sooner than the other that there is no way on. There is one
                // if the content was sound before it was cut.
                DecodeError::Corrupt(coding) if coding == own => {
                    refused || verdict == Verdict::Short && !sound_uncut
                }
                // The client has seen the end of the message.
                DecodeError::EndsEarly(coding) if coding == own => {
                    complete && !wire_over && (refused || verdict == Verdict::Short)
                }
                DecodeError::TrailingData(ContentCoding::Br) => own == ContentCoding::Br && refused,
                _ => false,
            }
        }
        Err(_) => false,
    };
    let decoder = matches!(
        end,
        Err((
            ErrorKind::Decode | ErrorKind::Limit(LimitKind::DecoderWindow),
            _
        ))
    );
    assert!(
        allowed && !(decoder && taken_up),
        "the two do not agree. {}",
        said()
    );
}

fn bodies(data: &[u8], marks: &mut Marks) {
    let Some(script) = Script::read(data) else {
        return;
    };
    let mut reading = Reading::new(script.content);
    let verdict = reading.run(script.coding);
    if verdict == Verdict::Unknown {
        // It is to be seen how much of a run was not compared.
        eprintln!("no second reading of {} bytes", script.content.len());
    }
    let whole = receive(&script, &[], 16 * 1024);
    check(&script, &reading, verdict, &whole);
    let cut = receive(&script, script.answers, script.read);
    check(&script, &reading, verdict, &cut);
    // How much comes before a failure can depend on the cuts, and what comes cannot.
    let both = whole.0.len().min(cut.0.len());
    assert!(
        whole.0[..both] == cut.0[..both],
        "the cuts change the bytes"
    );
    if whole.1.is_ok() || cut.1.is_ok() {
        assert_eq!(whole, cut, "the cuts show");
    }

    if verdict == Verdict::Disputed {
        marks.reached("not compared");
    }
    match whole.1 {
        _ if matches!(verdict, Verdict::Disputed | Verdict::Unknown) => {}
        Ok(()) if verdict == Verdict::Whole && !reading.bytes.is_empty() => {
            marks.reached(script.coding.mark());
            if reading.parts > 1 {
                marks.reached("parts");
            }
        }
        Err((ErrorKind::Truncated | ErrorKind::Transport, _)) if !reading.bytes.is_empty() => {
            marks.reached("cut off");
        }
        Err((ErrorKind::Decode, Some(DecodeError::DictionaryRequired))) => {
            marks.reached("dictionary");
        }
        Err((ErrorKind::Decode, _)) if verdict == Verdict::Short => marks.reached("ends early"),
        Err((ErrorKind::Decode, _)) if verdict == Verdict::Bad => marks.reached("corrupt"),
        Err((ErrorKind::Decode, _)) if let Verdict::Stricter(what) = verdict => {
            marks.reached(what);
        }
        Err((ErrorKind::Limit(LimitKind::DecodedBody), _)) => marks.reached("limit"),
        Err((ErrorKind::Limit(LimitKind::WireBody), _)) => marks.reached("wire limit"),
        Err((ErrorKind::Limit(LimitKind::DecoderWindow), _)) => marks.reached("window"),
        _ => {}
    }
}

/// Runs, noise of few symbols, and copies of what was before.
fn plain(rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..1 + rng.below(6) {
        let most = [8, 300, 3000, 40_000][rng.below(4)];
        let len = 1 + rng.below(most);
        match rng.below(4) {
            0 => out.resize(out.len() + len, rng.byte()),
            1 => {
                let symbols = 1 + rng.below(24);
                let first = rng.below(200);
                out.extend((0..len.min(2000)).map(|_| {
                    let byte = first + rng.below(symbols) * rng.below(3) / 2;
                    byte.to_le_bytes()[0]
                }));
            }
            2 => out.extend((0..len.min(600)).map(|_| rng.byte())),
            _ => {
                let from = rng.below(out.len().max(1));
                let copy: Vec<u8> = out[from.min(out.len())..]
                    .iter()
                    .copied()
                    .take(len)
                    .collect();
                out.extend(copy);
            }
        }
    }
    out
}

/// One member, with any of the fields that its header can have.
fn member(plain: &[u8], level: i32, flags: u8) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, flags & 0x1f, 1, 2, 3, 4, 0, 255];
    if flags & 4 != 0 {
        out.extend(b"\x04\x00ab\0\0");
    }
    for text in [8, 16] {
        if flags & text != 0 {
            out.extend(b"name\0");
        }
    }
    if flags & 2 != 0 {
        let sum = crc32fast::hash(&out).to_le_bytes();
        out.extend(&sum[..2]);
    }
    let mut deflate = Deflate::new(level, false, 15);
    let mut packed = vec![0; plain.len() + plain.len() / 8 + 1024];
    // Two blocks at least, the first one flushed.
    let (first, second) = plain.split_at(plain.len() / 2);
    for (part, flush) in [
        (first, DeflateFlush::SyncFlush),
        (second, DeflateFlush::Finish),
    ] {
        let at = usize::try_from(deflate.total_out()).expect("of a slice");
        let done = deflate.compress(part, &mut packed[at..], flush);
        done.expect("room for all of it");
    }
    packed.truncate(usize::try_from(deflate.total_out()).expect("of a slice"));
    out.extend(packed);
    out.extend(crc32fast::hash(plain).to_le_bytes());
    out.extend(
        u32::try_from(plain.len())
            .expect("a short text")
            .to_le_bytes(),
    );
    out
}

fn brotli(plain: &[u8], quality: Quality) -> Vec<u8> {
    let config = mbrotli::EncoderConfig::default().with_quality(quality);
    let mut encoder = mbrotli::Compressor::new(config).expect("a sound configuration");
    encoder.compress(plain).expect("a short text")
}

fn frame(plain: &[u8], level: i32, checksum: bool, size: bool) -> Vec<u8> {
    let config = mzstd::EncoderConfig::new()
        .with_level(mzstd::Level::try_from(level).expect("a level"))
        .with_checksum(checksum)
        .with_content_size(size);
    let mut encoder = mzstd::Compressor::new(config).expect("a sound configuration");
    encoder.compress(plain).expect("a short text")
}
const SKIPPED: &[u8] = b"\x53\x2a\x4d\x18\x03\0\0\0abc";

fn sound(coding: Coding, rng: &mut Rng) -> Vec<u8> {
    let plain = plain(rng);
    match coding {
        Coding::Gzip => {
            let level = [0, 1, 4, 6, 9][rng.below(5)];
            let flags = if rng.below(3) == 0 { rng.byte() } else { 0 };
            member(&plain, level, flags)
        }
        Coding::Br => {
            let quality = [Quality::Q0, Quality::Q2, Quality::Q5, Quality::Q9];
            brotli(&plain, quality[rng.below(4)])
        }
        Coding::Zstd if rng.below(8) == 0 => SKIPPED.to_vec(),
        Coding::Zstd => {
            let level = [-5, 1, 3, 7, 15][rng.below(5)];
            frame(&plain, level, rng.below(2) == 0, rng.below(2) == 0)
        }
    }
}

/// Makes the checksums hold, so that a change is not found there but where it was made. It does so
/// as far as the second reading comes. Where that refuses the coded data itself, the checksum behind
/// it stays wrong. So coded data that the client takes against the format is hardly met
/// here, as its checksum would have to hold by itself: the seeds have that.
fn mend(coding: Coding, content: &mut [u8]) {
    let mut reading = Reading::new(content);
    reading.patches = Some(Vec::new());
    let _verdict = reading.run(coding);
    for (at, right) in reading.patches.unwrap_or_default() {
        content[at..at + right.len()].copy_from_slice(&right);
    }
}

fn mutate(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    if input.len() < HEAD {
        input.resize(HEAD, 0);
    }
    let split = |input: &[u8]| (HEAD + usize::from(input[ANSWERS] % 32)).min(input.len());
    let mut content = input.split_off(split(input));
    let coding = Coding::of(input[CODING]);
    match rng.below(6) {
        0 => {
            input[CODING] = rng.byte();
            content = sound(Coding::of(input[CODING]), rng);
        }
        1 => content.extend(sound(coding, rng)),
        2 if other.len() >= HEAD && Coding::of(other[CODING]) == coding => {
            content.extend(&other[split(other)..]);
        }
        3 => {
            let at = rng.below(HEAD - 1);
            input[at] = if rng.below(3) == 0 { 0 } else { rng.byte() };
        }
        4 => {
            let answers = 1 + rng.below(31);
            input.truncate(HEAD);
            input[ANSWERS] = answers.to_le_bytes()[0];
            input.extend((0..answers).map(|_| rng.byte()));
        }
        _ => {
            edit(&mut content, &[], &[], rng);
            mend(coding, &mut content);
        }
    }
    input.extend(content);
}

const WORDS: &[&[u8]] = &[
    b"\x1f\x8b\x08\0\0\0\0\0\0\x03",
    b"\x03\0\0\0\0\0\0\0\0\0",
    b"\x28\xb5\x2f\xfd",
    b"\x01\0\0",
    // A run of 128 KiB.
    b"\x02\0\x10a",
    SKIPPED,
    b"\x06",
    b"\x3b",
];

const LONG: &[u8] = b"so it goes on and on, and so it goes on. ";

/// Bytes that take a few symbols of unequal frequency, which get codes of their own.
fn symbols() -> Vec<u8> {
    let mut rng = Rng::from_seed(1);
    let symbols = (0..600).map(|_| (rng.below(3) * rng.below(5)).to_le_bytes()[0]);
    symbols.collect()
}
/// All that one changed bit in the second half of a frame makes of it, as far as it then has
/// literals that end elsewhere.
fn disputed(coded: &[u8]) -> impl Iterator<Item = Vec<u8>> {
    assert_eq!(Reading::new(coded).run(Coding::Zstd), Verdict::Whole);
    let changed = (8 * coded.len() / 2..8 * coded.len()).map(|bit| {
        let mut coded = coded.to_vec();
        coded[bit / 8] ^= 1 << (bit % 8);
        coded
    });
    changed.filter(|content| Reading::new(content).run(Coding::Zstd) == Verdict::Disputed)
}
/// A match of three bytes at a distance of one, with nothing before it, and the checksum of three
/// zeros.
const FAR_BACK: &[u8] = b"\x1f\x8b\x08\0\0\0\0\0\0\xff\x03\x02\0\x12\xd9\x41\xff\x03\0\0\0";

/// A literal whose tree has its weights in a table of 64 states for 13 symbols.
const WEIGHTS: &[u8] =
    b"\x28\xb5\x2f\xfd\0\0\x75\0\0\x12\x80\x02\x08\x21\xd4\x92\x24\x49\x3a\x41\x10\x04\0";

fn seeds() -> Vec<Seed> {
    const PIECES: &[u8] = &[5, 70, 30, 50, 200, 75, 61];
    // Settings that are not zero, by their place.
    let input = |settings: &[(usize, u8)], content: &[u8]| {
        let mut input = [0; HEAD];
        input[ANSWERS] = u8::try_from(PIECES.len()).expect("a few");
        input[READ] = 7;
        for &(at, byte) in settings {
            input[at] = byte;
        }
        [&input[..], PIECES, content].concat()
    };
    let text = LONG.repeat(20);
    let gzip = member(&text, 6, 0);
    let br = brotli(&text, Quality::Q5);
    let zstd = frame(&text, 3, true, true);
    let half = |content: &[u8]| content[..content.len() / 2].to_vec();
    let mut wrong = gzip.clone();
    let sum = wrong.len() - 8;
    wrong[sum] ^= 1;
    let two = [member(b"hello", 0, 0x1f), member(&text, 9, 0)].concat();
    let distances = [&member(b"", 6, 0)[..10], &inflate::describes(32), &[0; 8]].concat();
    let disputed = disputed(&frame(&symbols(), 1, false, true))
        .next()
        .expect("a stream of literals that ends elsewhere");
    let frames = [
        frame(b"hello", 1, false, false),
        SKIPPED.to_vec(),
        zstd.clone(),
    ]
    .concat();
    let (br_is, zstd_is) = ((CODING, 1), (CODING, 2));
    let chunked = (FRAMING, 1);
    vec![
        Seed::new("gzip", input(&[], &gzip), &["gzip"]),
        Seed::new(
            "gzip in chunks",
            input(&[chunked, (CHUNK, 9)], &gzip),
            &["gzip"],
        ),
        Seed::new(
            "two members",
            input(&[(FRAMING, 2)], &two),
            &["gzip", "parts"],
        ),
        Seed::new("a wrong checksum", input(&[], &wrong), &["corrupt"]),
        Seed::new("a match too far back", input(&[], FAR_BACK), &["corrupt"]),
        Seed::new(
            "32 distances",
            input(&[], &distances),
            &["too many distances"],
        ),
        Seed::new("half a member", input(&[], &half(&gzip)), &["ends early"]),
        Seed::new("nothing", input(&[], b""), &[]),
        Seed::new("br", input(&[br_is], &br), &["br"]),
        Seed::new("br in chunks", input(&[br_is, chunked], &br), &["br"]),
        Seed::new(
            "data behind br",
            input(&[br_is], &[&br[..], b"x"].concat()),
            &["corrupt"],
        ),
        Seed::new("half of br", input(&[br_is], &half(&br)), &["ends early"]),
        Seed::new("zstd", input(&[zstd_is], &zstd), &["zstd"]),
        Seed::new(
            "frames",
            input(&[zstd_is, chunked], &frames),
            &["zstd", "parts"],
        ),
        Seed::new(
            "half a frame",
            input(&[zstd_is, (FRAMING, 2)], &half(&zstd)),
            &["ends early"],
        ),
        Seed::new(
            "literals that end elsewhere",
            input(&[zstd_is], &disputed),
            &["not compared"],
        ),
        Seed::new(
            "a dictionary",
            input(&[zstd_is], b"\x28\xb5\x2f\xfd\x21\x07\0\x01\0\0"),
            &["dictionary"],
        ),
        Seed::new(
            "weights of 13 symbols",
            input(&[zstd_is], WEIGHTS),
            &["too many weights"],
        ),
        Seed::new(
            "all that can be skipped",
            input(&[zstd_is], b"\x50\x2a\x4d\x18\xff\xff\xff\xff"),
            &["too much to skip"],
        ),
        Seed::new(
            "a window that is too large",
            input(&[zstd_is], b"\x28\xb5\x2f\xfd\0\x78\x01\0\0"),
            &["window"],
        ),
        // All of the content is there, and only the last chunk is not.
        Seed::new(
            "ended before the last chunk",
            input(
                &[(FRAMING, 1 + 3), (CUT, gzip.len().to_le_bytes()[0] + 6)],
                &gzip,
            ),
            &["cut off"],
        ),
        Seed::new(
            "a failure where the end should be",
            input(
                &[(FRAMING, 2 + 6), (CUT, gzip.len().to_le_bytes()[0])],
                &gzip,
            ),
            &["cut off"],
        ),
        Seed::new("over the limit", input(&[(LIMIT, 9)], &gzip), &["limit"]),
        // Two bytes are decoded, and then the frame stops.
        Seed::new(
            "one byte over the limit and cut off",
            input(&[zstd_is, (LIMIT, 1)], b"\x28\xb5\x2f\xfd\0\0\x12\0\0a"),
            &["limit"],
        ),
        Seed::new(
            "over the limit of the wire",
            input(&[(WIRE_LIMIT, 1)], &gzip),
            &["wire limit"],
        ),
    ]
}

pub(super) const TARGETS: &[Target] = &[Target {
    name: "bodies",
    run: bodies,
    words: WORDS,
    seeds,
    mutate: Some(mutate),
}];

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether the target lets a client pass that made `bytes` and `end` of this.
    fn passes(limits: [u8; 2], content: &[u8], bytes: &[u8], end: Result<(), Failure>) -> bool {
        let settings = [2, 0, 0, 0, limits[0], limits[1], 0, 0, 0];
        let input = [&settings, content].concat();
        let script = Script::read(&input).unwrap();
        let mut reading = Reading::new(script.content);
        let verdict = reading.run(script.coding);
        let got = (bytes.to_vec(), end);
        catch_unwind(AssertUnwindSafe(|| {
            check(&script, &reading, verdict, &got);
        }))
        .is_ok()
    }

    /// The limits are one byte that is decoded, and eight that are not.
    #[test]
    fn a_client_cannot_know_what_is_behind_a_limit_or_forget_what_was_before() {
        let corrupt = DecodeError::Corrupt(ContentCoding::Zstd);
        let corrupt = Err((ErrorKind::Decode, Some(corrupt)));
        let wire = Err((ErrorKind::Limit(LimitKind::WireBody), None));
        let decoded = Err((ErrorKind::Limit(LimitKind::DecodedBody), None));

        let dictionary = b"\x28\xb5\x2f\xfd\x23\x01\0\0\0\0\x01\0\0";
        let needed = Err((ErrorKind::Decode, Some(DecodeError::DictionaryRequired)));
        assert!(passes([0, 0], dictionary, b"", needed));
        assert!(!passes([0, 1], dictionary, b"", needed));
        assert!(passes([0, 1], dictionary, b"", wire));

        let window = b"\x28\xb5\x2f\xfd\xa0\x01\0\0\x01\x01\0\0";
        let too_large = DecodeError::Window {
            window_size: MAX_WINDOW + 1,
            limit: MAX_WINDOW,
        };
        let too_large = Err((ErrorKind::Limit(LimitKind::DecoderWindow), Some(too_large)));
        assert!(passes([0, 0], window, b"", too_large));
        assert!(!passes([0, 1], window, b"", too_large));

        // So many times the same byte, and then a kind of block that there is not.
        let repeated = |count: u8| {
            let head = [0x28, 0xb5, 0x2f, 0xfd, 0, 0, count << 3 | 2, 0, 0, b'a'];
            [&head[..], &[7, 0, 0]].concat()
        };
        assert!(!passes([1, 1], &repeated(3), b"", decoded));
        assert!(!passes([1, 1], &repeated(3), b"a", wire));
        assert!(passes([1, 1], &repeated(3), b"", wire));
        for (count, may_fail, over) in [(1, true, false), (2, true, true), (3, false, true)] {
            assert_eq!(passes([1, 0], &repeated(count), b"", corrupt), may_fail);
            assert_eq!(passes([1, 0], &repeated(count), b"", decoded), over);
            assert!(!passes([0, 0], &repeated(count), b"", decoded));
            // The connection is read ahead of the decoder, so its limit can come first.
            let behind = [&repeated(count)[..10], &[0; 9]].concat();
            assert!(passes([1, 2], &behind, b"", wire));
            bodies(
                &[&[2, 0, 0, 0, 1, 0, 0, 0, 0], &repeated(count)[..]].concat(),
                &mut Marks::default(),
            );
        }
        // The same block, and no more of the frame.
        let early = DecodeError::EndsEarly(ContentCoding::Zstd);
        let early = Err((ErrorKind::Decode, Some(early)));
        for (count, may_end, over) in [(1, true, false), (2, false, true), (3, false, true)] {
            let cut = &repeated(count)[..10];
            assert_eq!(passes([1, 0], cut, b"", early), may_end);
            assert_eq!(passes([1, 0], cut, b"", decoded), over);
            bodies(
                &[&[2, 0, 0, 0, 1, 0, 0, 0, 0], cut].concat(),
                &mut Marks::default(),
            );
        }
        // Bytes of a block that is not sound.
        assert!(passes([0, 0], &repeated(3), b"aaa", corrupt));
        assert!(!passes([0, 0], &repeated(3), b"aaaa", corrupt));

        let second = disputed(&frame(&symbols(), 1, false, true)).next().unwrap();
        let both = [frame(b"abc", 1, false, true), second].concat();
        assert!(passes([0, 0], &both, b"abc and more", Ok(())));
        assert!(!passes([0, 0], &both, b"ab", Ok(())));
        assert!(passes([0, 0], &both, b"ab", corrupt));
    }

    /// The rest of a frame is not compared if its literals end elsewhere, so what the client checks
    /// there is shown here.
    #[test]
    fn the_size_and_the_checksum_hold_for_disputed_literals() {
        let get = |content: &[u8]| {
            let input = [&[2, 0, 0, 0, 0, 0, 0, 0, 0][..], content].concat();
            receive(&Script::read(&input).unwrap(), &[], 16 * 1024)
        };
        let corrupt = DecodeError::Corrupt(ContentCoding::Zstd);
        let corrupt = Err((ErrorKind::Decode, Some(corrupt)));
        let mut taken = 0;
        for content in disputed(&frame(&symbols(), 1, false, true)) {
            let (bytes, end) = get(&content);
            if end.is_err() {
                continue;
            }
            taken += 1;
            let same = frame(&bytes, 1, true, true);
            let mut summed = [&content[..], &same[same.len() - 4..]].concat();
            summed[4] |= 4;
            assert_eq!(get(&summed), (bytes, Ok(())));
            *summed.last_mut().unwrap() ^= 1;
            assert_eq!(get(&summed).1, corrupt);
            // A single segment with a size of two bytes.
            assert_eq!(content[4], 0x60);
            for size in [599 - 256, 601 - 256] {
                let mut other = content.clone();
                other[5..7].copy_from_slice(&u16::to_le_bytes(size));
                assert_eq!(get(&other).1, corrupt);
            }
        }
        assert_ne!(taken, 0);
    }
}
