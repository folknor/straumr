//! Server-sent events and streaming responses.
//!
//! An event stream may have nothing to say for a long time, and whatever is
//! between the server and the client may take that for a dead connection. The
//! servers send a [`HEARTBEAT`] in a quiet asynchronous one, every
//! [`Config::heartbeat`](super::Config::heartbeat), so its source needs no timer
//! of its own. That is what [`Reply::sse`], [`Reply::sse_chunks`] and
//! `runtime::sse` make. [`Reply::events`] writes its own.
//!
//! The server reads along to find out where an event ends. It sends a
//! heartbeat before the first event or right after an empty line, and never inside of what is not finished. A source that stops there, also
//! after a comment or a `retry` without an empty line behind it, ends with
//! [`Config::silence`](super::Config::silence) as any other does. If a
//! heartbeat was first, the byte order mark that the source may begin with is
//! left out: it has a meaning only at the very start.
use super::{Reader, Reply, chunks::Chunks};
use crate::Head;
use futures_lite::{AsyncRead, Stream, io::Cursor};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};

/// A single-line field contained a CR, LF or NUL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidField {
    Id,
    Name,
}
impl std::fmt::Display for InvalidField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let field = match self {
            Self::Id => "id",
            Self::Name => "name",
        };
        write!(f, "event {field} contains CR, LF or NUL")
    }
}
impl std::error::Error for InvalidField
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidField {}
impl From<InvalidField> for io::Error {
    fn from(error: InvalidField) -> Self {
        Self::new(io::ErrorKind::InvalidData, error)
    }
}

/// One event with multiline data and optional single-line fields.
pub struct Event<'a> {
    id: Option<&'a str>,
    name: Option<&'a str>,
    data: &'a str,
}
impl<'a> Event<'a> {
    pub fn new(data: &'a str) -> Self {
        Self {
            id: None,
            name: None,
            data,
        }
    }
    pub fn id(mut self, value: &'a str) -> Result<Self, InvalidField> {
        if value.contains(['\r', '\n', '\0']) {
            return Err(InvalidField::Id);
        }
        self.id = Some(value);
        Ok(self)
    }
    pub fn name(mut self, value: &'a str) -> Result<Self, InvalidField> {
        if value.contains(['\r', '\n', '\0']) {
            return Err(InvalidField::Name);
        }
        self.name = Some(value);
        Ok(self)
    }
    /// Include the empty line that ends the event.
    pub fn encode(&self) -> String {
        let mut out = String::new();
        for (key, value) in [("id", self.id), ("event", self.name)] {
            if let Some(v) = value {
                out.push_str(&format!("{key}: {v}\n"));
            }
        }
        for line in self
            .data
            .replace("\r\n", "\n")
            .replace('\r', "\n")
            .split('\n')
        {
            out.push_str("data: ");
            out.push_str(line);
            out.push('\n');
        }
        out.push('\n');
        out
    }
}
/// A comment, which clients ignore. Write it between two events only.
pub const HEARTBEAT: &[u8] = b": keep-alive\n\n";

impl super::Config {
    /// Actual heartbeat interval for a quiet event stream. `Off` means no
    /// heartbeats. Half the silence budget can round down to zero.
    pub fn effective_heartbeat(&self) -> straumr_base::time::Timeout {
        super::quiet::Patience::of(self).interval()
    }
}

impl Reply {
    /// An event stream written from a closure, as [`writer`](Self::writer).
    /// Format events with [`Event::encode`] and `flush` after each. Between
    /// events, wait with [`super::ContextInfo::wait_stop`] and send
    /// [`HEARTBEAT`]. The server does not do that here: the closure has the
    /// thread.
    ///
    /// ```
    /// use std::time::Duration;
    /// use straumr_server::{BodyLimit, web::{App, Reply, sse}};
    ///
    /// let mut app = App::default();
    /// app.blocking_route(straumr_server::Method::GET, "/clock", BodyLimit(0), |req| {
    ///     let info = req.info().clone();
    ///     Reply::events(move |out| {
    ///         while !info.wait_stop(Duration::from_secs(1)) {
    ///             out.write_all(sse::Event::new("tick").encode().as_bytes())?;
    ///             out.flush()?;
    ///         }
    ///         Ok(())
    ///     })
    /// });
    /// ```
    pub fn events(
        producer: impl FnOnce(&mut dyn io::Write) -> io::Result<()> + Send + 'static,
    ) -> Self {
        Self::writer(event_stream(), None, producer)
    }
    /// An event stream from a reader. It may be quiet between two events for as
    /// long as it likes: the server sends a [`HEARTBEAT`] every
    /// [`Config::heartbeat`](super::Config::heartbeat), and never inside an
    /// event, see [the module](self). Without heartbeats
    /// [`Config::silence`](super::Config::silence) ends it. For a source that
    /// should not be quiet for long, use [`stream`](Self::stream) with the
    /// headers of an event stream.
    ///
    /// Heartbeats go through every
    /// [`filter_body`](Self::filter_body) as the events do, so a filter that
    /// keeps or drops them lets the silence go on. There are none
    /// with a filter that announces a length, or if a layer takes the body out
    /// with [`into_reader`](Self::into_reader) to send it on with something
    /// other than this.
    pub fn sse(reader: impl AsyncRead + Unpin + Send + 'static) -> Self {
        Self::reading(event_stream(), None, Reader::Events(Events::new(reader)))
    }
    /// The same from a stream of pieces, as [`chunks`](Self::chunks). Where
    /// one ends means nothing, so an event may have a piece of its own or not.
    ///
    /// ```
    /// use futures_lite::stream;
    /// use straumr_server::{BodyLimit, web::{App, Reply, sse}};
    ///
    /// let mut app = App::default();
    /// app.route(straumr_server::Method::GET, "/count", BodyLimit(0), |_| async {
    ///     Reply::sse_chunks(stream::unfold(0, |n| async move {
    ///         // This would wait for something to tell.
    ///         (n < 3).then(|| (Ok(sse::Event::new(&n.to_string()).encode()), n + 1))
    ///     }))
    /// });
    /// ```
    pub fn sse_chunks<S, B>(stream: S) -> Self
    where
        S: Stream<Item = io::Result<B>> + Send + 'static,
        B: AsRef<[u8]> + Send + 'static,
    {
        Self::sse(Chunks::new(stream))
    }
}
pub(crate) const MEDIA_TYPE: &str = "text/event-stream";

fn event_stream() -> Head {
    Head::new(crate::FinalStatus::OK)
        .header("content-type", MEDIA_TYPE)
        .header("cache-control", "no-cache, no-transform")
        .header("x-accel-buffering", "no")
}

/// Clients drop one at the very start.
const BOM: [u8; 3] = [0xef, 0xbb, 0xbf];

#[derive(Clone, Copy)]
enum Prefix {
    Initial,
    Passing(usize),
    Withholding(usize),
    Text,
}

/// Where an event stream is, by the bytes that went by. A line ends with CR, LF
/// or both.
struct Lines {
    start: bool,
    /// Whether the last line was an empty one, or there was none yet.
    between: bool,
    /// An LF would belong to the line that has ended already.
    cr: bool,
    /// How much of a [`BOM`] there was, for as long as nothing else was.
    prefix: Prefix,
}
impl Lines {
    fn pass(&mut self, data: &[u8]) {
        for &byte in data {
            if let Prefix::Initial | Prefix::Passing(_) = self.prefix {
                let n = if let Prefix::Passing(n) = self.prefix {
                    n
                } else {
                    0
                };
                if byte == BOM[n] {
                    self.prefix = if n + 1 == BOM.len() {
                        Prefix::Text
                    } else {
                        Prefix::Passing(n + 1)
                    };
                    self.between = n + 1 == BOM.len();
                    continue;
                }
                self.prefix = Prefix::Text;
                self.start = n == 0;
            }
            let after = std::mem::replace(&mut self.cr, byte == b'\r');
            match byte {
                b'\n' if after => {}
                b'\r' | b'\n' => {
                    self.between = self.start;
                    self.start = true;
                }
                _ => {
                    self.between = false;
                    self.start = false;
                }
            }
        }
    }
}

/// The source of an event stream, with a heartbeat where one was asked for.
pub(crate) struct Events {
    source: Reader,
    lines: Lines,
    /// The next poll gives a heartbeat if the source has nothing.
    due: bool,
    /// What goes out before anything else of the source.
    rest: Cursor<Vec<u8>>,
    /// The source has ended, and is not asked again.
    ended: bool,
}
impl Events {
    fn new(source: impl AsyncRead + Unpin + Send + 'static) -> Box<Self> {
        Box::new(Self {
            source: Reader::plain(source),
            lines: Lines {
                start: true,
                between: true,
                cr: false,
                prefix: Prefix::Initial,
            },
            due: false,
            rest: Cursor::new(Vec::new()),
            ended: false,
        })
    }
    /// Have the next poll, and only that, give a heartbeat if the source has
    /// nothing and is between two events.
    pub fn beat(&mut self) {
        self.due = true;
    }
    fn poll_source(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<Option<usize>>> {
        if self.ended {
            return Poll::Ready(Ok(Some(0)));
        }
        let source = Pin::new(&mut self.source);
        let Prefix::Withholding(held) = self.lines.prefix else {
            let n = ready!(source.poll_read(cx, out))?;
            self.ended = n == 0;
            self.lines.pass(&out[..n]);
            return Poll::Ready(Ok(Some(n)));
        };
        // Byte by byte, since there may be no room for what is held back.
        let mut byte = [0];
        let n = ready!(source.poll_read(cx, &mut byte))?;
        self.ended = n == 0;
        if n > 0 && byte[0] == BOM[held] {
            self.lines.prefix = if held + 1 == BOM.len() {
                Prefix::Text
            } else {
                Prefix::Withholding(held + 1)
            };
            return Poll::Ready(Ok(None));
        }
        self.lines.prefix = Prefix::Text;
        let mut rest = BOM[..held].to_vec();
        rest.extend_from_slice(&byte[..n]);
        self.lines.pass(&rest);
        self.rest = Cursor::new(rest);
        Poll::Ready(Ok(None))
    }
}
impl AsyncRead for Events {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let due = std::mem::take(&mut this.due);
        loop {
            let n = ready!(Pin::new(&mut this.rest).poll_read(cx, out))?;
            if n > 0 {
                return Poll::Ready(Ok(n));
            }
            match this.poll_source(cx, out) {
                Poll::Ready(Ok(None)) => {}
                Poll::Ready(Ok(Some(n))) => return Poll::Ready(Ok(n)),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending if due && this.lines.between => {
                    if matches!(this.lines.prefix, Prefix::Initial) {
                        this.lines.prefix = Prefix::Withholding(0);
                    }
                    this.rest = Cursor::new(HEARTBEAT.to_vec());
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// Begins an event and never goes on, nor calls anybody.
#[cfg(test)]
#[derive(Default)]
#[cfg(any(feature = "h2", feature = "tokio"))]
pub(super) struct Unfinished(bool);
#[cfg(test)]
#[cfg(any(feature = "h2", feature = "tokio"))]
impl AsyncRead for Unfinished {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if std::mem::replace(&mut self.0, true) {
            return Poll::Pending;
        }
        out[..5].copy_from_slice(b"data:");
        Poll::Ready(Ok(5))
    }
}
/// How often a task was woken.
#[cfg(test)]
#[derive(Default)]
pub(super) struct Calls(std::sync::atomic::AtomicUsize);
#[cfg(test)]
impl Calls {
    pub fn count(&self) -> usize {
        self.0.load(std::sync::atomic::Ordering::Relaxed)
    }
}
#[cfg(test)]
impl std::task::Wake for Calls {
    fn wake(self: std::sync::Arc<Self>) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
        task::Waker,
    };

    /// Gives a piece for each read, or nothing for now.
    #[derive(Clone, Default)]
    struct Script(Arc<Mutex<VecDeque<Option<Vec<u8>>>>>);
    impl AsyncRead for Script {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let mut steps = self.0.lock().unwrap();
            match steps.pop_front() {
                None => panic!("asked past its end"),
                Some(None) => Poll::Pending,
                Some(Some(mut piece)) => {
                    let n = piece.len().min(out.len());
                    out[..n].copy_from_slice(&piece[..n]);
                    piece.drain(..n);
                    if !piece.is_empty() {
                        steps.push_front(Some(piece));
                    }
                    Poll::Ready(Ok(n))
                }
            }
        }
    }
    /// All that comes of a script, asked for a heartbeat before every poll,
    /// through a buffer of `size`.
    fn run(steps: &[Option<&[u8]>], size: usize) -> String {
        let script = Script::default();
        let owned = steps.iter().map(|step| step.map(<[u8]>::to_vec));
        let end = Some(Vec::new());
        script.0.lock().unwrap().extend(owned.chain([end]));
        let mut events = Events::new(script);
        let mut cx = Context::from_waker(Waker::noop());
        let (mut all, mut out) = (Vec::new(), vec![0; size]);
        loop {
            events.beat();
            match Pin::new(&mut events).poll_read(&mut cx, &mut out) {
                Poll::Ready(Ok(0)) => return String::from_utf8(all).unwrap(),
                Poll::Ready(read) => all.extend_from_slice(&out[..read.unwrap()]),
                Poll::Pending => {}
            }
        }
    }

    const BEAT: &str = ": keep-alive\n\n";

    #[test]
    fn a_heartbeat_goes_between_two_events_only() {
        for size in [1, 3, 100] {
            for (before, after, beats) in [
                ("", "data: x\n\n", true),
                ("data: x\n\n", "data: y\n\n", true),
                ("data: x\r\r", "data: y\r\r", true),
                ("data: x\r\n\r\n", "data: y\n\n", true),
                // The LF comes behind the heartbeat, and ends nothing.
                ("data: x\r\n\r", "\ndata: y\n\n", true),
                (": c\n\n", "", true),
                ("data: x", "\n\n", false),
                ("data: x\n", "\n", false),
                ("data: x\r", "\n\r\n", false),
                ("data: x\r\n", "\r\n", false),
                ("data: x\n\nda", "ta: y\n\n", false),
                (": c\n", "\n", false),
                ("retry: 1\n", "\n", false),
            ] {
                let steps = [Some(before), None, Some(after)];
                // An empty piece would be the end.
                let steps: Vec<_> = steps
                    .iter()
                    .filter(|step| **step != Some(""))
                    .map(|step| step.map(str::as_bytes))
                    .collect();
                let beat = if beats { BEAT } else { "" };
                let expected = format!("{before}{beat}{after}");
                assert_eq!(run(&steps, size), expected, "{before:?} {after:?}");
            }
        }
    }

    /// That of the source no longer counts behind a heartbeat, and would be
    /// taken for a part of the first line.
    #[test]
    fn a_byte_order_mark_is_left_out_behind_a_heartbeat() {
        let bom = "\u{feff}".as_bytes();
        let (one, two) = bom.split_at(1);
        for size in [1, 100] {
            for (steps, expected) in [
                // Nothing was ahead of it.
                (vec![Some(bom), Some(b"a\n\n")], "\u{feff}a\n\n".to_owned()),
                (
                    vec![Some(bom), None, Some(b"a\n\n")],
                    format!("\u{feff}{BEAT}a\n\n"),
                ),
                (
                    vec![Some(one), None, Some(two), Some(b"a\n\n")],
                    "\u{feff}a\n\n".to_owned(),
                ),
                // Something was.
                (
                    vec![None, Some(bom), Some(b"a\n\n")],
                    format!("{BEAT}a\n\n"),
                ),
                (
                    vec![None, Some(one), None, Some(two), Some(b"a\n\n")],
                    format!("{BEAT}{BEAT}a\n\n"),
                ),
                // Only one is.
                (
                    vec![None, Some(bom), Some(bom), None, Some(b"a\n\n")],
                    format!("{BEAT}\u{feff}a\n\n"),
                ),
                // It looks like one for a while.
                (
                    vec![None, Some("\u{fefe}a\n\n".as_bytes()), None],
                    format!("{BEAT}\u{fefe}a\n\n{BEAT}"),
                ),
                (
                    vec![None, Some("\u{ff01}\n".as_bytes()), None, Some(b"\n")],
                    format!("{BEAT}\u{ff01}\n\n"),
                ),
            ] {
                assert_eq!(run(&steps, size), expected, "{steps:?}");
            }
        }
        // Also at the end.
        let script = Script::default();
        *script.0.lock().unwrap() = [None, Some(one.to_vec()), Some(Vec::new())].into();
        let mut events = Events::new(script);
        let mut cx = Context::from_waker(Waker::noop());
        let mut out = [0; 100];
        events.beat();
        for expected in [HEARTBEAT, one, &[], &[]] {
            let Poll::Ready(Ok(n)) = Pin::new(&mut events).poll_read(&mut cx, &mut out) else {
                panic!("nothing");
            };
            assert_eq!(&out[..n], expected);
        }
    }

    #[test]
    fn a_heartbeat_waits_for_no_later_poll() {
        let script = Script::default();
        *script.0.lock().unwrap() = [Some(b"data: x\n\n".to_vec()), None].into();
        let mut events = Events::new(script);
        let mut cx = Context::from_waker(Waker::noop());
        events.beat();
        let mut out = [0; 100];
        let read = Pin::new(&mut events).poll_read(&mut cx, &mut out);
        assert!(matches!(read, Poll::Ready(Ok(9))));
        assert!(
            Pin::new(&mut events)
                .poll_read(&mut cx, &mut out)
                .is_pending()
        );
    }
}
