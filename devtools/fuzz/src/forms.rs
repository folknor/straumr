//! Multipart forms as straumr-server reads them, against a second reading that has all of the body
//! before it and looks for the boundary at every place.
//!
//! An input is a [`Setup`], the boundary, a line feed and the body. The body is read three times:
//!
//! - whole, from a request that no connection has brought;
//! - over a connection of the Tokio driver, cut as the setup says. A watcher of the body sees that
//!   each cut has got as far as the reader;
//! - over a connection that ends before the length that was declared. That is never a good form.
//!
//! Which parts there are, what is in them and how it ends depends on the bytes alone. How much
//! of a part that is too large comes ahead of the error does not, since a limit that is known to
//! be passed is told at once.

use std::{
    collections::{BTreeSet, VecDeque},
    future::poll_fn,
    io,
    ops::Range,
    pin::{Pin, pin},
    sync::{Arc, Mutex, atomic::Ordering},
    task::{Context, Poll, Waker},
};

use futures_lite::future::{block_on, poll_once};
use straumr_fuzz_engine::{MAX_INPUT, Marks, Rng, Seed, Target, edit};
use straumr_http_core::grammar::is_token;
use straumr_server::{
    BodyError, BodyLimit, ContentError, EventSink, FinalStatus, Format, Method,
    web::{
        App, BodyWatch, Config, ContextInfo, OnDisconnect, Request,
        multipart::{HeaderBytes, Limits, Multipart, Part, PartCount},
        runtime::serve_connection,
    },
};
use straumr_test_support::HandClock;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::server::Woken;

const SETUP: usize = 14;
/// Up to here a body can come byte by byte.
const SINGLY: usize = 600;

/// The first bytes of an input.
#[derive(Clone, Copy)]
struct Setup([u8; SETUP]);
impl Setup {
    fn flag(self, bit: u8) -> bool {
        self.0[0] & (1 << bit) != 0
    }
    /// The first reading is by the calls that block.
    fn blocks(self) -> bool {
        self.flag(0)
    }
    /// Every wait for a piece is given up, and begun anew.
    fn gives_up(self) -> bool {
        self.flag(1)
    }
    fn singly(self) -> bool {
        self.flag(2)
    }
    /// Without quotes, where the boundary can do without.
    fn bare(self) -> bool {
        self.flag(3)
    }
    fn wish(self, part: usize) -> Wish {
        let byte = self.0[1 + part / 2 % 2];
        match (byte >> (part % 2 * 4)) & 15 {
            1 => Wish::Collect,
            2 => Wish::Text,
            3 => Wish::OnePiece,
            4 => Wish::Nothing,
            5 => Wish::GiveUp,
            _ => Wish::Pieces,
        }
    }
    /// Nothing stands for a limit that no input here gets to.
    fn small(self, at: usize, scale: usize) -> usize {
        match usize::from(self.0[at]) {
            0 => MAX_INPUT + 1,
            n => (n - 1) * scale,
        }
    }
    fn limits(self) -> Limits {
        Limits {
            parts: PartCount(self.small(3, 1)),
            header: HeaderBytes(self.small(4, 1)),
            part: BodyLimit(self.small(5, 1) as u64),
            total: BodyLimit((self.small(6, 2) + usize::from(self.flag(4))) as u64),
        }
    }
    fn cap(self) -> usize {
        self.small(7, 1)
    }
    fn cuts(self, len: usize) -> BTreeSet<usize> {
        if self.singly() && len <= SINGLY {
            return (1..len).collect();
        }
        let places = self.0[9..13].iter().take(usize::from(self.0[8] % 5));
        let places = places.map(|&at| len * usize::from(at) / 256);
        places.filter(|&at| at > 0).collect()
    }
    /// How much there is of an upload that is cut short.
    fn short(self, len: usize) -> usize {
        len - len * usize::from(self.0[13]) / 256
    }
}

/// What the application wants of a part.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wish {
    Pieces,
    Collect,
    Text,
    OnePiece,
    Nothing,
    /// All of it, unless it has to wait for that.
    GiveUp,
}
impl Wish {
    fn is_all(self) -> bool {
        matches!(self, Self::Pieces | Self::Collect | Self::Text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Good,
    Malformed,
    TooLarge,
    /// Of the body and not of the form.
    Upload,
}
impl End {
    fn of(error: &BodyError) -> Self {
        let own = |error: &ContentError| error.format() == Format::Multipart;
        match error {
            BodyError::TooLarge | BodyError::MultipartLimit { .. } => Self::TooLarge,
            BodyError::Content(error) if own(error) && error.is_malformed() => Self::Malformed,
            BodyError::Peer(_) => Self::Upload,
            other => panic!("{other:?}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Head {
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
}

/// The second reading.
mod plain {
    use super::{End, Head, Limits, Range, Setup, Wish, is_token};

    pub struct Part {
        pub head: Head,
        /// All of it, or what cannot be anything else if its end is not there.
        pub content: Vec<u8>,
        /// It ends well, and is what was wished for.
        pub good: bool,
    }
    pub struct Form {
        pub parts: Vec<Part>,
        pub end: End,
        /// The boundaries behind the first one, with the two bytes that follow them.
        pub boundaries: Vec<Range<usize>>,
    }

    fn ends(behind: &[u8]) -> bool {
        matches!(behind, b"--" | b"\r\n" | [b' ' | b'\t', _])
    }
    /// It can still turn out to be a boundary, whatever follows.
    fn may_be(rest: &[u8], marker: &[u8]) -> bool {
        marker.starts_with(rest)
            || rest
                .strip_prefix(marker)
                .is_some_and(|behind| matches!(behind, [b'-' | b'\r' | b' ' | b'\t']))
    }

    pub fn read(body: &[u8], boundary: &str, limits: Limits, setup: Setup) -> Form {
        let mut form = Form {
            parts: Vec::new(),
            end: End::Good,
            boundaries: Vec::new(),
        };
        form.end = form.fill(body, boundary, limits, setup);
        form
    }

    impl Form {
        fn fill(&mut self, body: &[u8], boundary: &str, limits: Limits, setup: Setup) -> End {
            let total = usize::try_from(limits.total.0).expect("a small limit");
            let all = &body[..body.len().min(total)];
            // What becomes of a form that wants more than there is.
            let missing = if all.len() < body.len() {
                End::TooLarge
            } else {
                End::Malformed
            };
            let marker = format!("\r\n--{boundary}").into_bytes();
            let first = marker.len();
            if all.len() < first {
                return missing;
            }
            if !all.starts_with(&marker[2..]) {
                return End::Malformed;
            }
            let mut at = first;
            loop {
                match &all[at - 2..at] {
                    b"\r\n" => {}
                    b"--" => break,
                    _ => return End::Malformed,
                }
                // The headers of a part.
                let rest = &all[at..];
                let Some(len) = rest.windows(4).position(|four| four == b"\r\n\r\n") else {
                    return if rest.len() > limits.header.0 + 3 {
                        End::TooLarge
                    } else {
                        missing
                    };
                };
                if len > limits.header.0 || self.parts.len() == limits.parts.0 {
                    return End::TooLarge;
                }
                let Some(head) = head(&rest[..len]) else {
                    return End::Malformed;
                };
                at += len + 4;
                // And its content.
                let rest = &all[at..];
                let mut places = rest.windows(marker.len() + 2);
                let found = places
                    .position(|w| w.starts_with(&marker) && ends(&w[marker.len()..]))
                    .map(|len| (len, at + len..at + len + marker.len() + 2));
                let len = found.as_ref().map_or_else(
                    || {
                        let mut from = 0..rest.len();
                        let held = from.find(|&from| may_be(&rest[from..], &marker));
                        held.unwrap_or(rest.len())
                    },
                    |(len, _)| *len,
                );
                let wish = setup.wish(self.parts.len());
                let most = usize::try_from(limits.part.0).expect("a small limit");
                let most = match wish {
                    Wish::Collect | Wish::Text => most.min(setup.cap()),
                    _ => most,
                };
                self.parts.push(Part {
                    head,
                    content: rest[..len].to_vec(),
                    good: false,
                });
                if len > most {
                    return End::TooLarge;
                }
                let Some((_, boundary)) = found else {
                    return missing;
                };
                let white = matches!(all[boundary.end - 2], b' ' | b'\t');
                let text = wish != Wish::Text || std::str::from_utf8(&rest[..len]).is_ok();
                at = boundary.end;
                self.boundaries.push(boundary);
                if white || !text {
                    return End::Malformed;
                }
                self.parts.last_mut().expect("this one").good = true;
            }
            match &all[at..] {
                [_, _, _, ..] => End::Malformed,
                _ if all.len() < body.len() => End::TooLarge,
                b"" | b"\r\n" => End::Good,
                _ => End::Malformed,
            }
        }
    }

    fn head(block: &[u8]) -> Option<Head> {
        let text = std::str::from_utf8(block).ok()?;
        let (mut dispositions, mut types) = (Vec::new(), Vec::new());
        for line in text.split("\r\n") {
            let (key, value) = line.split_at(line.find(':')?);
            let value = &value[1..];
            let control = |c| matches!(c, '\0'..='\x08' | '\x0a'..='\x1f' | '\x7f'..='\u{9f}');
            if !is_token(key.as_bytes()) || value.contains(control) {
                return None;
            }
            let bare = value.trim_matches([' ', '\t']);
            match key.to_ascii_lowercase().as_str() {
                "content-disposition" => dispositions.push(disposition(value)?),
                "content-type" => types.push(bare),
                "content-transfer-encoding" => {
                    let known = ["binary", "7bit", "8bit"];
                    if !known.iter().any(|known| known.eq_ignore_ascii_case(bare)) {
                        return None;
                    }
                }
                _ => {}
            }
        }
        let ([(name, filename)], [] | [_]) = (&dispositions[..], &types[..]) else {
            return None;
        };
        let content_type = types.first().map(|&kind| kind.to_owned());
        if let Some(kind) = &content_type
            && kind.to_ascii_lowercase().starts_with("multipart/")
        {
            return None;
        }
        Some(Head {
            name: name.clone(),
            filename: filename.clone(),
            content_type,
        })
    }

    /// The name and the file name.
    fn disposition(value: &str) -> Option<(String, Option<String>)> {
        let (kind, rest) = value.split_once(';').unwrap_or((value, ""));
        if !kind
            .trim_matches([' ', '\t'])
            .eq_ignore_ascii_case("form-data")
        {
            return None;
        }
        // One slot for each semicolon that is not between quotes.
        let mut slots = vec![String::new()];
        let (mut quoted, mut escaped) = (false, false);
        for c in rest.chars() {
            if c == ';' && !quoted {
                slots.push(String::new());
                continue;
            }
            if c == '"' && !escaped {
                quoted = !quoted;
            }
            escaped = quoted && c == '\\' && !escaped;
            slots.last_mut()?.push(c);
        }
        if quoted {
            return None;
        }
        let (mut names, mut files) = (Vec::new(), Vec::new());
        for slot in &slots {
            let slot = slot.trim_matches([' ', '\t']);
            if slot.is_empty() {
                continue;
            }
            let (key, value) = slot.split_once('=')?;
            let value = if value.starts_with('"') {
                unquoted(value)?
            } else {
                is_token(value.as_bytes()).then(|| value.to_owned())?
            };
            match key.to_ascii_lowercase().as_str() {
                _ if !is_token(key.as_bytes()) => return None,
                "name" => names.push(value),
                "filename" => files.push(value),
                _ => {}
            }
        }
        let ([name], [] | [_]) = (&names[..], &files[..]) else {
            return None;
        };
        (!name.is_empty()).then(|| (name.clone(), files.pop()))
    }

    /// What is between two quotes that are the first and the last character.
    fn unquoted(value: &str) -> Option<String> {
        let inner = value.strip_prefix('"')?.strip_suffix('"')?;
        let mut text = String::new();
        let mut escaped = false;
        for c in inner.chars() {
            match c {
                _ if escaped => escaped = false,
                '\\' => {
                    escaped = true;
                    continue;
                }
                '"' => return None,
                _ => {}
            }
            text.push(c);
        }
        (!escaped).then_some(text)
    }
}

/// What the application has had of a part.
struct Had {
    head: Head,
    data: Vec<u8>,
    /// It was told that this is all of it.
    whole: bool,
}
struct Seen {
    parts: Vec<Had>,
    end: End,
}

async fn piece(
    part: &mut Part<'_>,
    setup: Setup,
    blocks: bool,
) -> Result<Option<Vec<u8>>, BodyError> {
    let piece = if blocks {
        part.data_blocking()?.map(<[u8]>::to_vec)
    } else if setup.gives_up() {
        poll_fn(|cx| {
            let polled = pin!(part.data()).poll(cx);
            polled.map_ok(|piece| piece.map(<[u8]>::to_vec))
        })
        .await?
    } else {
        part.data().await?.map(<[u8]>::to_vec)
    };
    assert!(piece.as_ref().is_none_or(|piece| !piece.is_empty()));
    Ok(piece)
}

async fn have(
    mut part: Part<'_>,
    wish: Wish,
    setup: Setup,
    blocks: bool,
    had: &mut Had,
) -> Result<(), BodyError> {
    let cap = BodyLimit(setup.cap() as u64);
    match wish {
        Wish::Pieces => {
            while let Some(piece) = piece(&mut part, setup, blocks).await? {
                had.data.extend(piece);
            }
            assert_eq!(piece(&mut part, setup, blocks).await?, None);
        }
        Wish::Collect if blocks => had.data = part.collect_blocking(cap)?,
        Wish::Collect => had.data = part.collect(cap).await?,
        Wish::Text if blocks => had.data = part.text_blocking(cap)?.into(),
        Wish::Text => had.data = part.text(cap).await?.into(),
        Wish::OnePiece => had
            .data
            .extend(piece(&mut part, setup, blocks).await?.into_iter().flatten()),
        Wish::Nothing => {}
        Wish::GiveUp => {
            let all = poll_once(part.collect(BodyLimit(u64::MAX))).await;
            if let Some(all) = all.transpose()? {
                (had.data, had.whole) = (all, true);
            }
        }
    }
    had.whole |= wish.is_all();
    Ok(())
}

async fn next(form: &mut Multipart, blocks: bool) -> Result<Option<Part<'_>>, BodyError> {
    if blocks {
        form.next_blocking()
    } else {
        form.next().await
    }
}

/// Read a form to its end, or to its first failure.
async fn read(mut form: Multipart, setup: Setup, blocks: bool) -> Seen {
    let mut parts = Vec::new();
    let end = loop {
        let part = match next(&mut form, blocks).await {
            Ok(Some(part)) => part,
            Ok(None) => break End::Good,
            Err(error) => break End::of(&error),
        };
        let mut had = Had {
            head: Head {
                name: part.name.clone(),
                filename: part.filename.clone(),
                content_type: part.raw_content_type.clone(),
            },
            data: Vec::new(),
            whole: false,
        };
        let done = have(part, setup.wish(parts.len()), setup, blocks, &mut had).await;
        parts.push(had);
        if let Err(error) = done {
            break End::of(&error);
        }
    };
    // It stays as it is.
    for blocks in [blocks, false] {
        let again = match next(&mut form, blocks).await {
            Ok(None) => End::Good,
            Ok(Some(_)) => panic!("a part behind the end"),
            Err(error) => End::of(&error),
        };
        assert_eq!(again, end);
    }
    Seen { parts, end }
}

impl Seen {
    fn check(&self, form: &plain::Form, setup: Setup) {
        assert_eq!(self.end, form.end);
        assert_eq!(self.parts.len(), form.parts.len());
        for (i, (had, part)) in self.parts.iter().zip(&form.parts).enumerate() {
            assert_eq!(had.head, part.head);
            if setup.wish(i) == Wish::GiveUp {
                assert!(part.good || !had.whole, "part {i}");
            } else {
                assert_eq!(had.whole, part.good && setup.wish(i).is_all(), "part {i}");
            }
            had.check(part, setup);
            let some = part.good && !part.content.is_empty();
            if some && setup.wish(i) == Wish::OnePiece {
                assert!(!had.data.is_empty(), "nothing of part {i}");
            }
        }
    }
    /// The client has left before the end.
    fn check_short(&self, form: &plain::Form, setup: Setup) {
        assert_ne!(self.end, End::Good, "half a form");
        if self.end != End::Upload {
            assert_eq!(self.end, form.end);
        }
        assert!(self.parts.len() <= form.parts.len());
        for (had, part) in self.parts.iter().zip(&form.parts) {
            assert_eq!(had.head, part.head);
            assert!(part.good || !had.whole);
            had.check(part, setup);
        }
    }
}
impl Had {
    fn check(&self, part: &plain::Part, setup: Setup) {
        assert!(part.content.starts_with(&self.data), "other content");
        let len = self.data.len() as u64;
        assert!(len <= setup.limits().part.0, "{len} bytes are too many");
        if self.whole {
            assert_eq!(self.data, part.content);
        }
    }
}

/// Gives each part of the input to a read of its own, which has to wait for it.
struct Line {
    parts: VecDeque<Vec<u8>>,
    waited: bool,
}
impl AsyncRead for Line {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !std::mem::replace(&mut self.waited, true) {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if let Some(part) = self.parts.front_mut() {
            let n = part.len().min(buf.remaining());
            buf.put_slice(&part[..n]);
            drop(part.drain(..n));
            if part.is_empty() {
                drop(self.parts.pop_front());
                self.waited = false;
            }
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for Line {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Where each read of the body has ended.
#[derive(Clone, Default)]
struct Reads(Arc<Mutex<Vec<usize>>>);
impl Reads {
    fn all(&self) -> Vec<usize> {
        self.0.lock().expect("nobody panicked").clone()
    }
}
impl BodyWatch for Reads {
    fn push(&mut self, data: &[u8]) {
        let mut ends = self.0.lock().expect("nobody panicked");
        let from = ends.last().copied().unwrap_or(0);
        ends.push(from + data.len());
    }
}

/// Read the body as it comes over a connection.
fn arrive(kind: &str, body: &[u8], cuts: &BTreeSet<usize>, length: usize, setup: Setup) -> Seen {
    let head = format!(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Type: {kind}\r\nContent-Length: {length}\r\n\r\n"
    );
    let mut parts = VecDeque::from([head.into_bytes()]);
    let mut from = 0;
    for &cut in cuts.iter().chain([&body.len()]) {
        if (from + 1..=body.len()).contains(&cut) {
            parts.push_back(body[from..cut].to_vec());
            from = cut;
        }
    }
    let (reads, seen) = (Reads::default(), Arc::new(Mutex::new(None)));
    let mut app = App::default();
    let (watch, out) = (reads.clone(), Arc::clone(&seen));
    let _route = app.route(Method::POST, "/", BodyLimit(u64::MAX), move |mut req| {
        let (watch, out) = (watch.clone(), Arc::clone(&out));
        async move {
            req.body.watch(watch);
            let form = req.multipart(setup.limits())?;
            let seen = read(form, setup, false).await;
            let before = out.lock().expect("nobody panicked").replace(seen);
            assert!(before.is_none(), "one request, and two");
            Ok::<_, BodyError>(FinalStatus::NO_CONTENT)
        }
    });
    let clock = HandClock::new();
    let mut config = Config::default();
    config.transport.clocks.monotonic = Some(clock.handle());
    config.on_disconnect = OnDisconnect::Ignore;
    let (tx, _events) = std::sync::mpsc::sync_channel(16);
    let line = Line {
        parts,
        waited: false,
    };
    let info = ContextInfo::default();
    let mut serve = pin!(serve_connection(
        line,
        &app,
        config,
        info,
        EventSink::new(tx).into()
    ));
    let woken = Arc::new(Woken::default());
    let waker = Waker::from(Arc::clone(&woken));
    // How the connection ends is for its own target.
    while serve
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending()
    {
        assert!(woken.0.swap(false, Ordering::Relaxed), "nobody wakes it");
    }
    let ends = reads.all();
    let had = ends.last().copied().unwrap_or(0);
    for cut in cuts.iter().take_while(|&&cut| cut < had) {
        assert!(ends.contains(cut), "the cut at {cut} was lost: {ends:?}");
    }
    let mut seen = seen.lock().expect("nobody panicked");
    seen.take().expect("the form was read")
}

/// As a parameter of a type, or None if a field cannot have it, or has no room for it.
fn parameter(boundary: &str, bare: bool) -> Option<String> {
    if boundary.len() > 1000 || !boundary.bytes().all(|b| matches!(b, b' '..=b'~')) {
        return None;
    }
    if bare && is_token(boundary.as_bytes()) {
        return Some(boundary.to_owned());
    }
    let escaped = boundary.replace('\\', "\\\\").replace('"', "\\\"");
    Some(format!("\"{escaped}\""))
}
/// RFC 2046 section 5.1.1.
fn is_boundary(text: &str) -> bool {
    let known = |b: u8| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b);
    (1..=70).contains(&text.len()) && !text.ends_with(' ') && text.bytes().all(known)
}

/// The boundary and the body.
fn split(content: &[u8]) -> Option<(&str, &[u8])> {
    let end = content.iter().position(|&b| b == b'\n')?;
    Some((
        std::str::from_utf8(&content[..end]).ok()?,
        &content[end + 1..],
    ))
}

fn form(data: &[u8], marks: &mut Marks) {
    let data = &data[..data.len().min(MAX_INPUT)];
    let Some((setup, content)) = data.split_first_chunk() else {
        return;
    };
    let setup = Setup(*setup);
    let Some((boundary, body)) = split(content) else {
        return;
    };
    let Some(parameter) = parameter(boundary, setup.bare()) else {
        return;
    };
    let kind = format!("multipart/form-data; boundary={parameter}");
    let request = Request::build(Method::POST, "/")
        .header("host", "a")
        .header("content-type", &kind);
    let mut request = request.body(body).expect("a sound request");
    let reader = match request.multipart(setup.limits()) {
        Ok(reader) => reader,
        Err(error) => {
            assert!(!is_boundary(boundary), "{boundary:?}");
            assert_eq!(End::of(&error), End::Malformed);
            let left = block_on(request.body.collect(BodyLimit(u64::MAX)));
            assert_eq!(left.expect("nobody has read it"), body);
            marks.reached("refused boundary");
            return;
        }
    };
    assert!(is_boundary(boundary), "{boundary:?}");
    let plain = plain::read(body, boundary, setup.limits(), setup);
    block_on(read(reader, setup, setup.blocks())).check(&plain, setup);

    let cuts = setup.cuts(body.len());
    arrive(&kind, body, &cuts, body.len(), setup).check(&plain, setup);
    let short = &body[..setup.short(body.len())];
    arrive(&kind, short, &cuts, body.len() + 1, setup).check_short(&plain, setup);

    let within = |cut: &usize| {
        let mut boundaries = plain.boundaries.iter();
        boundaries.any(|b| b.start < *cut && *cut < b.end)
    };
    if cuts.iter().any(within) {
        marks.reached("cut in a boundary");
    }
    match plain.end {
        End::Good if plain.parts.is_empty() => marks.reached("empty form"),
        End::Good => marks.reached("form"),
        End::Malformed => marks.reached("malformed"),
        End::TooLarge => marks.reached("too large"),
        End::Upload => {}
    }
}

/// Changes the setup alone, or the body with words that have the boundary of this input.
fn mutate(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    let Some((setup, content)) = input.split_first_chunk::<SETUP>() else {
        return edit(input, other, WORDS, rng);
    };
    let Some((boundary, body)) = split(content) else {
        return edit(input, other, WORDS, rng);
    };
    let (mut setup, mut body) = (*setup, body.to_vec());
    if rng.below(3) == 0 {
        setup[rng.below(SETUP)] = rng.byte();
    } else {
        let marker = format!("\r\n--{boundary}");
        let next = format!("{marker}\r\n");
        let part = format!("{next}Content-Disposition: form-data; name=a\r\n\r\n");
        let end = format!("{marker}--");
        let (white, half) = (format!("{marker} "), format!("{marker}-"));
        let own = [&marker, &next, &part, &end, &white, &half].map(String::as_bytes);
        let words = [&own[..], WORDS].concat();
        edit(&mut body, other, &words, rng);
    }
    *input = [&setup[..], boundary.as_bytes(), b"\n", &body].concat();
}

const WORDS: &[&[u8]] = &[
    b"\r\n",
    b"\r\n\r\n",
    b"\r",
    b"--",
    b"\r\n--b",
    b"\r\n--b\r\n",
    b"\r\n--b--",
    b"Content-Disposition: form-data; name=a\r\n",
    b"Content-Disposition: form-data; name=\"a\"; filename=\"b\"\r\n",
    b"Content-Type: text/plain\r\n",
    b"Content-Type: multipart/mixed\r\n",
    b"Content-Transfer-Encoding: binary\r\n",
    b"Content-Transfer-Encoding: base64\r\n",
    b"; name=a",
    b"; filename=b",
    b"; filename*=UTF-8''c",
    b"; x=\"a;b\\\"c\"",
    b";;",
    b"\"",
    b"\\",
    b"\t",
    b" ",
    b"\xc3\xa5",
    b"\xc2\x85",
    b"\xff",
];

fn seeds() -> Vec<Seed> {
    /// The headers of a part that has nothing but a name.
    const X: &str = "Content-Disposition: form-data; name=x\r\n\r\n";
    let seed = |name, changes: &[(usize, u8)], body: &str, reaches| {
        let mut setup = [0; SETUP];
        for &(at, byte) in changes {
            setup[at] = byte;
        }
        Seed::new(
            name,
            [&setup[..], b"b\n", body.as_bytes()].concat(),
            reaches,
        )
    };
    let part = |content: &str| format!("--b\r\n{X}{content}");
    let headers = |lines: &str| format!("--b\r\n{lines}\r\n\r\nabc\r\n--b--");
    let several = format!(
        "{}\r\n{}\r\n{}\r\n--b\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: 8BIT\r\n\
         content-disposition: Form-Data ;; x=\"a;b\\\"c\"; NAME=\"\\f\u{e5}\"; filename*=UTF-8''c; \
         filename=\"../a b\";\r\n\r\n%\r\r\n--\r\n--bX\r\n--b-\r\n{}\r\n{}\r\n--b--\r\n",
        part("bl\u{e5}"),
        part(""),
        part("\r\n--"),
        part("nobody wants this"),
        part("the last"),
    );
    let ways = [(1, 0x21), (2, 0x30)];
    let with = |more: &[(usize, u8)]| [&ways[..], more].concat();
    let raw = |name, boundary: &str, body: &str, reaches| {
        let input = [&[0; SETUP][..], boundary.as_bytes(), b"\n", body.as_bytes()];
        Seed::new(name, input.concat(), reaches)
    };
    let widest = format!("'()+_,-./:=? {}", "z".repeat(57));
    let text = [&part("")[..], "\r\n--b--"].concat();
    let not_text = {
        let (head, end) = text.split_at(part("").len());
        let mut setup = [0; SETUP];
        setup[1] = 2;
        [&setup[..], b"b\n", head.as_bytes(), b"\xff", end.as_bytes()].concat()
    };
    let malformed = &["malformed"][..];
    let large = &["too large"][..];
    let good = &["form"][..];
    vec![
        seed("several parts", &with(&[(0, 9)]), &several, good),
        seed(
            "several parts byte by byte",
            &with(&[(0, 6), (13, 40)]),
            &several,
            &["form", "cut in a boundary"],
        ),
        seed(
            "pieces of parts that nobody wants",
            &[
                (0, 3),
                (1, 0x43),
                (2, 0x34),
                (8, 4),
                (9, 40),
                (10, 90),
                (11, 150),
                (12, 220),
            ],
            &several,
            good,
        ),
        seed("no parts", &[(3, 1)], "--b--", &["empty form"]),
        raw(
            "all that a boundary can be",
            &widest,
            &format!("--{widest}\r\n{X}a\r\n--{widest}--"),
            good,
        ),
        raw("a boundary of nothing", "", "----", &["refused boundary"]),
        raw(
            "a space at the end of the boundary",
            "b ",
            "--b --",
            &["refused boundary"],
        ),
        raw("a quote in the boundary", "\"\\", "", &["refused boundary"]),
        // How it ends.
        seed("something ahead", &[], &format!("\r\n{text}"), malformed),
        seed(
            "something behind",
            &[],
            &format!("{text}\r\n\r\n"),
            malformed,
        ),
        seed("one byte behind", &[], &format!("{text}\r"), malformed),
        seed("no end", &[], &part("abc\r\n--b"), malformed),
        seed("half an end", &[(5, 4)], &part("abc\r\n--b-"), malformed),
        seed("no end after all", &[(5, 4)], &part("abc\r\n--bX"), large),
        seed(
            "a space behind a boundary",
            &[(8, 1), (9, 230)],
            &part("abc\r\n--b \r\n--b--"),
            &["malformed", "cut in a boundary"],
        ),
        Seed::new("no text", not_text, malformed),
        // The limits, right at them and one past them.
        seed("as many parts as may be", &[(3, 2)], &text, good),
        seed("a part too many", &[(3, 1)], &text, large),
        seed(
            "as large a part as may be",
            &[(5, 4)],
            &headers(X.trim_end()),
            good,
        ),
        seed(
            "too large a part",
            &[(5, 3), (0, 4)],
            &headers(X.trim_end()),
            large,
        ),
        seed(
            "too much to collect",
            &[(1, 1), (7, 3)],
            &headers(X.trim_end()),
            large,
        ),
        seed("headers as long as may be", &[(4, 39)], &text, good),
        seed("headers too long", &[(4, 38)], &text, large),
        seed("headers without an end", &[(4, 1)], "--b\r\nabcd", large),
        // All of it comes in one read or byte by byte, and the answer is the same.
        seed(
            "malformed within the limit of the form",
            &[(0, 4), (6, 6)],
            "--b, and so on, for longer than the form may be",
            malformed,
        ),
        seed(
            "too large a form",
            &[(0, 4), (6, 27)],
            &part("abcdefghijklmnopqrstuvwxyz\r\n--b--"),
            large,
        ),
        seed(
            "a byte behind the end, and all within the limit",
            &[(6, 4)],
            "--b--X",
            malformed,
        ),
        seed(
            "a form that ends at its limit",
            &[(0, 16 + 4), (6, 3)],
            "--b--",
            &["empty form"],
        ),
        seed("a form a byte too long", &[(6, 3)], "--b--", large),
        seed(
            "a part that is given up",
            &[(0, 4), (1, 0x55)],
            &several,
            &["form", "cut in a boundary"],
        ),
        // Headers that others may read in another way.
        seed(
            "two names",
            &[],
            &headers("Content-Disposition: form-data; name=a; NAME=b"),
            malformed,
        ),
        seed(
            "two file names",
            &[],
            &headers("Content-Disposition: form-data; name=a; filename=b; filename=c"),
            malformed,
        ),
        seed(
            "two dispositions",
            &[],
            &headers(
                "Content-Disposition: form-data; name=a\r\nContent-Disposition: form-data; name=b",
            ),
            malformed,
        ),
        seed(
            "no name",
            &[],
            &headers("Content-Disposition: form-data; name*=UTF-8''a"),
            malformed,
        ),
        seed(
            "a quote without an end",
            &[],
            &headers("Content-Disposition: form-data; name=a; x=\"b"),
            malformed,
        ),
        seed(
            "text behind a quote",
            &[],
            &headers("Content-Disposition: form-data; name=\"a\"b"),
            malformed,
        ),
        seed(
            "a form in the form",
            &[],
            &headers("Content-Disposition: form-data; name=a\r\nContent-Type: Multipart/mixed"),
            malformed,
        ),
        seed(
            "a part in a coding",
            &[],
            &headers("Content-Disposition: form-data; name=a\r\nContent-Transfer-Encoding: base64"),
            malformed,
        ),
        seed(
            "a control character of C1",
            &[],
            &headers("Content-Disposition: form-data; name=\"\u{85}\""),
            malformed,
        ),
    ]
}

pub const TARGETS: &[Target] = &[Target {
    name: "form",
    run: form,
    words: WORDS,
    seeds,
    mutate: Some(mutate),
}];
