//! Forms of `multipart/form-data`, read part by part, from [`Request::multipart`].
//!
//! ```
//! use straumr_server::{BodyError, BodyLimit, FinalStatus, Method, Response};
//! use straumr_server::web::{App, Request, multipart::Limits};
//!
//! async fn attach(mut req: Request) -> Result<Response, BodyError> {
//!     let mut form = req.multipart(Limits::default())?;
//!     let (mut title, mut size) = (String::new(), 0);
//!     while let Some(mut part) = form.next().await? {
//!         match part.name.as_str() {
//!             "title" => title = part.text(BodyLimit(200)).await?,
//!             // A large one goes to temporary storage as it comes.
//!             "file" => {
//!                 while let Some(data) = part.data().await? {
//!                     size += data.len();
//!                 }
//!             }
//!             // Nobody wants the others.
//!             _ => {}
//!         }
//!     }
//!     // All of the form was good, so this is the time to publish the file.
//!     let card = req.param("card").unwrap();
//!     Ok(Response::text(FinalStatus::OK, &format!("{} {title} {size}", card.as_str())))
//! }
//! let mut app = App::default();
//! app.routes.add(Method::POST, "/cards/:card", Limits::default().total, straumr_server::web::Handler::future(attach));
//!
//! let form = "--b\r\nContent-Disposition: form-data; name=title\r\n\r\nInvoice\r\n\
//!     --b\r\nContent-Disposition: form-data; name=file; filename=a.pdf\r\n\r\n%PDF\r\n--b--\r\n";
//! let request = Request::build(Method::POST, "/cards/7").header("host", "localhost");
//! let request = request.header("content-type", "multipart/form-data; boundary=b");
//! let reply = app.call_blocking(request.body(form).unwrap());
//! assert_eq!(reply.body_bytes(), Some(&b"7 Invoice 4"[..]));
//! ```
//!
//! Only the `None` of [`Multipart::next`] says that the whole form was good. Before
//! that the end can still be missing, or a limit be passed, so publish nothing.
//!
//! The names come from `name` and `filename` in the `content-disposition` of a part, and
//! each of these can be there once. Any other parameter is passed over if it is well-formed.
//! That includes `filename*`, which RFC 7578 forbids: nothing is ever taken from it, and a
//! part that has it alone has no file name here.
//!
//! Between quotes everything up to the next quote is the name, a backslash too, as browsers send it by the
//! HTML standard. They write a quote as `%22`, CR as `%0D` and LF as `%0A`, and `%` as it is, so
//! `%22` can be either and is left as it came. A client that puts a backslash before a quote instead is
//! refused in most cases, since what it means could as well be the end of the name.
//!
//! A form that is none is a [`BodyError::Content`], and one that is over a
//! limit [`BodyError::MultipartLimit`]. A reader that has failed says so again, whether that
//! was in a part or between two, and has let go of the body.
use super::{Body, Request, media};
use crate::tuning::application::{
    DEFAULT_FORM, DEFAULT_PART, DEFAULT_PART_HEADER, DEFAULT_PARTS, FORM_READ, SEARCHED,
};
use crate::{
    BodyError, BodyFormat, BodyLimit, ContentError, MultipartLimit as Limit,
    MultipartProblem as Problem,
};
use futures_lite::future::block_on;
use std::ops::Range;
use straumr_http_core::grammar::is_token;

/// Maximum number of parts.
#[derive(Clone, Copy)]
pub struct PartCount(pub usize);

/// Maximum header bytes per part.
#[derive(Clone, Copy)]
pub struct HeaderBytes(pub usize);

impl Limits {
    pub(super) fn tighten(&mut self, other: &Self) {
        let Self {
            parts,
            header,
            part,
            total,
        } = self;
        let Self {
            parts: count,
            header: head,
            part: each,
            total: form,
        } = other;
        parts.0 = parts.0.min(count.0);
        header.0 = header.0.min(head.0);
        part.0 = part.0.min(each.0);
        total.0 = total.0.min(form.0);
    }
}

/// The route body limit applies independently. The first limit reached
/// wins. To allow the default 50 MiB part plus framing, give the route
/// room for the full 52 MiB form.
#[derive(Clone, Copy)]
pub struct Limits {
    pub parts: PartCount,
    pub header: HeaderBytes,
    pub part: BodyLimit,
    /// Entire encoded form, including headers and boundaries. What is within it is read as if it
    /// were all, so parts come out and mistakes are found before this limit is told.
    pub total: BodyLimit,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            parts: PartCount(DEFAULT_PARTS),
            header: HeaderBytes(DEFAULT_PART_HEADER),
            part: BodyLimit(DEFAULT_PART),
            total: BodyLimit(DEFAULT_FORM),
        }
    }
}

/// One part of a form, from [`Multipart::next`]. What it has can come in any number of
/// pieces, and an empty one has none: [`collect`](Self::collect) and
/// [`text`](Self::text) put them together.
///
/// Drop it to have done with it, read or not. The reader then passes over the rest,
/// which counts against the [`Limits`] all the same. That includes a part whose
/// `collect` or `text` was cancelled.
pub struct Part<'a> {
    form: &'a mut Multipart,
    pub name: String,
    /// What the client calls the file, if it says that it is one. Untrusted, and never a
    /// path in the filesystem.
    pub filename: Option<String>,
    pub raw_content_type: Option<String>,
}
// The headers of a part are request body bytes.
impl std::fmt::Debug for Part<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let length = |text: &Option<String>| text.as_ref().map(String::len);
        f.debug_struct("Part")
            .field("name_len", &self.name.len())
            .field("filename_len", &length(&self.filename))
            .field("raw_content_type_len", &length(&self.raw_content_type))
            .finish_non_exhaustive()
    }
}
impl Part<'_> {
    /// The next piece, which is never empty, or `None` at the end of the part. It is lent
    /// from the buffer of the reader, until the next call.
    pub async fn data(&mut self) -> Result<Option<&[u8]>, BodyError> {
        self.form.data().await
    }
    /// [`data`](Self::data) for a synchronous handler.
    pub fn data_blocking(&mut self) -> Result<Option<&[u8]>, BodyError> {
        let piece = self.form.wait(async |form| form.piece().await)?;
        Ok(piece.map(|piece| &self.form.buf[piece]))
    }
    /// All that is still to come of the part, up to this cap and
    /// [`Limits::part`]. More is a [`BodyError::MultipartLimit`], and the end of the form.
    pub async fn collect(self, cap: BodyLimit) -> Result<Vec<u8>, BodyError> {
        self.form.collect(cap).await
    }
    /// [`collect`](Self::collect) for a synchronous handler.
    pub fn collect_blocking(self, cap: BodyLimit) -> Result<Vec<u8>, BodyError> {
        self.form.wait(async |form| form.collect(cap).await)
    }
    /// As [`collect`](Self::collect), for text in UTF-8. Anything else is a
    /// [`BodyError::Content`], and the end of the form. Nothing looks at a charset in
    /// the [`raw_content_type`](Self::raw_content_type).
    pub async fn text(self, cap: BodyLimit) -> Result<String, BodyError> {
        let data = self.form.collect(cap).await?;
        self.form.text(data)
    }
    /// [`text`](Self::text) for a synchronous handler.
    pub fn text_blocking(self, cap: BodyLimit) -> Result<String, BodyError> {
        let data = self.form.wait(async |form| form.collect(cap).await)?;
        self.form.text(data)
    }
}
/// The headers of a part.
struct Head {
    name: String,
    filename: Option<String>,
    raw_content_type: Option<String>,
}
enum State {
    First,
    Headers { seen: usize },
    Data { left: u64 },
    Tail,
    Done,
    Failed(BodyError),
}
/// The reader of a form, from [`Request::multipart`].
pub struct Multipart {
    body: Body,
    /// All of it is initialized, and what was read and not used yet is at `held`.
    buf: Vec<u8>,
    held: Range<usize>,
    marker: Vec<u8>,
    state: State,
    limits: Limits,
    parts: usize,
    remaining: u64,
    eof: bool,
}
fn invalid(part: usize, problem: Problem) -> BodyError {
    ContentError::Multipart {
        part: std::num::NonZeroUsize::new(part),
        problem,
    }
    .into()
}
/// A part can be streamed past the size of one Vec on a narrow target.
/// Only the headers and a part collected in memory need to fit in one.
fn room(used: usize, limit: u64) -> usize {
    crate::exchange::CollectionCapacity::new(BodyLimit(limit)).remaining(used)
}
/// What the bytes of an open part have in them.
#[derive(Debug, PartialEq, Eq)]
enum Found {
    /// So many bytes of content, and all of them if there is none.
    Content(usize),
    /// A boundary is right at the start, and this is behind it.
    Boundary(Delimiter),
}
#[derive(Debug, PartialEq, Eq)]
enum Delimiter {
    Next,
    Last,
    Padding,
}
impl Delimiter {
    fn state(self, part: usize) -> Result<State, BodyError> {
        match self {
            Self::Next => Ok(State::Headers { seen: 0 }),
            Self::Last => Ok(State::Tail),
            Self::Padding => Err(invalid(part, Problem::Delimiter)),
        }
    }
}

enum Suffix {
    Incomplete,
    Ordinary,
    Boundary(Delimiter),
}
fn suffix(bytes: &[u8]) -> Suffix {
    match bytes {
        [b'\r', b'\n', ..] => Suffix::Boundary(Delimiter::Next),
        [b'-', b'-', ..] => Suffix::Boundary(Delimiter::Last),
        // Refuse padding even in data, lest another reader see a hidden part.
        [b' ' | b'\t', _, ..] => Suffix::Boundary(Delimiter::Padding),
        [] | [b'-' | b'\r' | b' ' | b'\t'] => Suffix::Incomplete,
        _ => Suffix::Ordinary,
    }
}
/// Look for the boundary in what there is of a part. The marker is the one before a boundary, with
/// its CR LF.
///
/// Nothing but its first byte can be a CR, so another one never begins within it. That is why a
/// search that goes from CR to CR looks at each byte about once, whatever the content.
fn find(data: &[u8], marker: &[u8]) -> Found {
    let mut from = 0;
    while let Some(at) = find_cr(&data[from..]).map(|n| from + n) {
        let rest = &data[at..];
        let n = rest.len().min(marker.len());
        if rest[..n] != marker[..n] {
            from = at + 1;
            continue;
        }
        match suffix(&rest[n..]) {
            Suffix::Ordinary => from = at + n,
            Suffix::Boundary(delimiter) if at == 0 => return Found::Boundary(delimiter),
            Suffix::Incomplete | Suffix::Boundary(_) => return Found::Content(at),
        }
    }
    Found::Content(data.len())
}
/// The first CR. Whole blocks without one are passed over, by a comparison of all their bytes
/// that every compiler target with vectors does in a few instructions.
fn find_cr(data: &[u8]) -> Option<usize> {
    let (blocks, _) = data.as_chunks::<SEARCHED>();
    let has_cr =
        |block: &[u8; SEARCHED]| block.iter().fold(false, |found, b| found | (*b == b'\r'));
    let from = SEARCHED * blocks.iter().take_while(|block| !has_cr(block)).count();
    let at = data[from..].iter().position(|b| *b == b'\r')?;
    Some(from + at)
}
fn headers(data: &[u8], part: usize) -> Result<Head, BodyError> {
    let bad_header = || invalid(part, Problem::Headers);
    let bad_disposition = || invalid(part, Problem::Disposition);
    let mut name = None;
    let mut filename = None;
    let mut raw_content_type = None;
    for line in std::str::from_utf8(data)
        .map_err(|_| bad_header())?
        .split("\r\n")
    {
        let (k, v) = line.split_once(':').ok_or_else(bad_header)?;
        if !is_token(k.as_bytes()) || v.chars().any(|c| c.is_control() && c != '\t') {
            return Err(bad_header());
        }
        if k.eq_ignore_ascii_case("content-disposition") {
            if name.is_some() {
                return Err(bad_disposition());
            }
            let (kind, rest) = v.split_at(v.find(';').unwrap_or(v.len()));
            if !kind.trim_ascii().eq_ignore_ascii_case("form-data") {
                return Err(bad_disposition());
            }
            for (k, v) in media::form_params(rest).ok_or_else(bad_disposition)? {
                if k.eq_ignore_ascii_case("name") {
                    if v.is_empty() || name.replace(v).is_some() {
                        return Err(bad_disposition());
                    }
                } else if k.eq_ignore_ascii_case("filename") && filename.replace(v).is_some() {
                    return Err(bad_disposition());
                }
                // RFC 7578 section 4.2 forbids `filename*`, which some clients send beside
                // the other. It is passed over as any parameter that is not known, and
                // never read, since other readers of the form may go by the other name.
            }
            if name.is_none() {
                return Err(bad_disposition());
            }
        } else if k.eq_ignore_ascii_case("content-type") && raw_content_type.is_none() {
            let ty = v.trim_ascii();
            // Keep the raw type for the application. Reject nested forms even
            // when invalid parameters would defeat a full media type parse.
            if super::field::essence(ty.as_bytes())
                .get(..10)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"multipart/"))
            {
                return Err(bad_header());
            }
            raw_content_type = Some(ty.to_string());
        } else if k.eq_ignore_ascii_case("content-type")
            || (k.eq_ignore_ascii_case("content-transfer-encoding")
                && !matches!(
                    v.trim_ascii().to_ascii_lowercase().as_str(),
                    "binary" | "7bit" | "8bit"
                ))
        {
            return Err(bad_header());
        }
    }
    Ok(Head {
        name: name.ok_or_else(bad_disposition)?,
        filename,
        raw_content_type,
    })
}
impl Request {
    /// Read the body as a form of parts. This takes the body, and
    /// [`body`](Self::body) then says that it is [`Unavailable`](BodyError::Unavailable).
    /// The rest of the request stays.
    ///
    /// The request has to declare it as `multipart/form-data`. Otherwise this is a
    /// [`BodyError::UnsupportedType`], a 415. Without a boundary that can be used it is a
    /// [`BodyError::Content`], and in a coding, such as gzip, a
    /// [`BodyError::UnsupportedCoding`], also if it is empty. In each case the body stays as
    /// it was. The type says nothing of where the form comes from: it is one of those that a
    /// page can have a browser send to another origin without a preflight.
    pub fn multipart(&mut self, limits: Limits) -> Result<Multipart, BodyError> {
        self.open_multipart(Some(limits))
    }

    pub(super) fn open_multipart(
        &mut self,
        limits: Option<Limits>,
    ) -> Result<Multipart, BodyError> {
        let limits = limits.unwrap_or_else(|| self.collection().multipart);
        let marker = {
            let params = media::declared(self.content(), BodyFormat::Multipart)?;
            let mut boundaries = params
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("boundary"));
            let (Some((_, boundary)), None) = (boundaries.next(), boundaries.next()) else {
                return Err(invalid(0, Problem::Boundary));
            };
            if !(1..=70).contains(&boundary.len())
                || boundary.ends_with(' ')
                || !boundary
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b))
            {
                return Err(invalid(0, Problem::Boundary));
            }
            format!("\r\n--{boundary}").into_bytes()
        };
        Ok(Multipart {
            body: self.take_body(),
            marker,
            buf: vec![],
            held: 0..0,
            state: State::First,
            limits,
            parts: 0,
            remaining: limits.total.0,
            eof: false,
        })
    }
}
impl Multipart {
    /// The next part, or `None` once the whole form has come to a good end. This passes
    /// over whatever is left of the part before.
    pub async fn next(&mut self) -> Result<Option<Part<'_>>, BodyError> {
        let head = self.open().await?;
        Ok(self.part(head))
    }
    /// [`next`](Self::next) for a synchronous handler. As with
    /// [`Body::blocking`], never call this or the like of a [`Part`] on the task that
    /// drives a Tokio connection, which supplies the input.
    pub fn next_blocking(&mut self) -> Result<Option<Part<'_>>, BodyError> {
        let head = self.wait(async |form| form.open().await)?;
        Ok(self.part(head))
    }
    fn part(&mut self, head: Option<Head>) -> Option<Part<'_>> {
        let Head {
            name,
            filename,
            raw_content_type,
        } = head?;
        Some(Part {
            form: self,
            name,
            filename,
            raw_content_type,
        })
    }
    /// Do it on this thread, which waits for the client itself if the body lets it.
    fn wait<T>(&mut self, work: impl AsyncFnOnce(&mut Self) -> T) -> T {
        struct Blocks<'a>(&'a mut Multipart, super::body::ReadMode);
        impl Drop for Blocks<'_> {
            fn drop(&mut self) {
                self.0.body.set_mode(self.1);
            }
        }
        let before = self.body.set_mode(super::body::ReadMode::Blocking);
        let form = Blocks(self, before);
        block_on(work(form.0))
    }
    /// The first failure is the last thing that is read of the form.
    fn settle<T>(&mut self, result: Result<T, BodyError>) -> Result<T, BodyError> {
        if let Err(error) = &result
            && !matches!(self.state, State::Failed(_))
        {
            self.state = State::Failed(error.clone());
            self.buf = Vec::new();
            self.held = 0..0;
            self.body.refuse();
        }
        result
    }
    async fn open(&mut self) -> Result<Option<Head>, BodyError> {
        while self.piece().await?.is_some() {}
        let head = self.advance().await;
        self.settle(head)
    }
    async fn data(&mut self) -> Result<Option<&[u8]>, BodyError> {
        let piece = self.piece().await?;
        Ok(piece.map(|piece| &self.buf[piece]))
    }
    async fn collect(&mut self, cap: BodyLimit) -> Result<Vec<u8>, BodyError> {
        let mut data = Vec::new();
        while let Some(piece) = self.piece().await? {
            if piece.len() > room(data.len(), cap.0) {
                return self.settle(Err(BodyError::MultipartLimit {
                    part: std::num::NonZeroUsize::new(self.parts),
                    limit: Limit::Collection,
                }));
            }
            data.extend_from_slice(&self.buf[piece]);
        }
        Ok(data)
    }
    fn text(&mut self, data: Vec<u8>) -> Result<String, BodyError> {
        self.settle(String::from_utf8(data).map_err(|_| invalid(self.parts, Problem::Text)))
    }
    /// Where in the buffer the next bytes of the open part are, until more is read. They
    /// are not held any more. `None` if no part is open.
    async fn piece(&mut self) -> Result<Option<Range<usize>>, BodyError> {
        let piece = self.scan().await;
        self.settle(piece)
    }
    /// The bytes that are held.
    fn rest(&self) -> &[u8] {
        &self.buf[self.held.clone()]
    }
    /// The first `n` of them are not held any more.
    fn pass(&mut self, n: usize) -> Range<usize> {
        let from = self.held.start;
        self.held.start += n;
        from..self.held.start
    }
    async fn scan(&mut self) -> Result<Option<Range<usize>>, BodyError> {
        loop {
            let left = match &self.state {
                State::Data { left } => *left,
                State::Failed(error) => return Err(error.clone()),
                _ => return Ok(None),
            };
            match find(self.rest(), &self.marker) {
                Found::Boundary(behind) => {
                    self.state = behind.state(self.parts)?;
                    self.pass(self.marker.len() + 2);
                    return Ok(None);
                }
                Found::Content(0) => {}
                Found::Content(n) => {
                    let left = left
                        .checked_sub(n as u64)
                        .ok_or(BodyError::MultipartLimit {
                            part: std::num::NonZeroUsize::new(self.parts),
                            limit: Limit::Part,
                        })?;
                    self.state = State::Data { left };
                    return Ok(Some(self.pass(n)));
                }
            }
            self.fill().await?;
        }
    }
    /// From the end of a part, or the start of the form, to the next part.
    async fn advance(&mut self) -> Result<Option<Head>, BodyError> {
        loop {
            let size = self.held.len();
            match &self.state {
                State::First if size >= self.marker.len() => {
                    let end = self.marker.len();
                    let (first, behind) = self.rest()[..end].split_at(end - 2);
                    if first != &self.marker[2..] {
                        return Err(invalid(0, Problem::Boundary));
                    }
                    let Suffix::Boundary(delimiter) = suffix(behind) else {
                        return Err(invalid(0, Problem::Delimiter));
                    };
                    self.state = delimiter.state(0)?;
                    self.pass(end);
                    continue;
                }
                State::Headers { seen } => {
                    let part = self.parts.saturating_add(1);
                    // The end may have begun with the last three.
                    let from = seen.saturating_sub(3);
                    let end = self.rest()[from..]
                        .windows(4)
                        .position(|s| s == b"\r\n\r\n");
                    if let Some(n) = end.map(|n| from + n) {
                        if n > self.limits.header.0 {
                            return Err(BodyError::MultipartLimit {
                                part: std::num::NonZeroUsize::new(part),
                                limit: Limit::Header,
                            });
                        }
                        if self.parts == self.limits.parts.0 {
                            return Err(BodyError::MultipartLimit {
                                part: std::num::NonZeroUsize::new(part),
                                limit: Limit::Parts,
                            });
                        }
                        let head = headers(&self.rest()[..n], part)?;
                        self.pass(n + 4);
                        self.parts = part;
                        self.state = State::Data {
                            left: self.limits.part.0,
                        };
                        return Ok(Some(head));
                    }
                    if size > self.limits.header.0.saturating_add(3) {
                        return Err(BodyError::MultipartLimit {
                            part: std::num::NonZeroUsize::new(part),
                            limit: Limit::Header,
                        });
                    }
                    self.state = State::Headers { seen: size };
                }
                State::Tail => {
                    if size > 2 {
                        return Err(invalid(self.parts, Problem::Tail));
                    }
                    if self.eof && matches!(self.rest(), b"" | b"\r\n") {
                        self.state = State::Done;
                        return Ok(None);
                    }
                }
                State::Done => return Ok(None),
                State::Failed(error) => return Err(error.clone()),
                State::First | State::Data { .. } => {}
            }
            self.fill().await?;
        }
    }
    async fn fill(&mut self) -> Result<(), BodyError> {
        let part = if matches!(self.state, State::Headers { .. }) {
            self.parts.saturating_add(1)
        } else {
            self.parts
        };
        if self.eof {
            let problem = match self.state {
                State::Tail => Problem::Tail,
                State::First => Problem::Boundary,
                State::Headers { .. } => Problem::Headers,
                _ => Problem::Incomplete,
            };
            return Err(invalid(part, problem));
        }
        // What is held is little of a part, which is all a boundary may be, or its headers.
        if self.held.start > 0 {
            self.buf.copy_within(self.held.clone(), 0);
            self.held = 0..self.held.len();
        }
        // Up to the limit first, so that all within it is looked at before anybody hears that there
        // is more. Otherwise the way the body is cut would decide what is wrong with it. Then one
        // more byte tells more from the end. Reading on would make it a matter of luck how much of
        // the body is left.
        let most = self.remaining.clamp(1, FORM_READ as u64);
        let space = room(self.held.end, u64::MAX);
        if space == 0 {
            return Err(BodyError::MultipartLimit {
                part: std::num::NonZeroUsize::new(part),
                limit: Limit::Collection,
            });
        }
        let end = self.held.end + space.min(usize::try_from(most).unwrap_or(FORM_READ));
        if self.buf.len() < end {
            self.buf.resize(end, 0);
        }
        let n = self.body.read(&mut self.buf[self.held.end..end]).await?;
        let total = self.remaining.checked_sub(n as u64);
        self.remaining = total.ok_or(BodyError::MultipartLimit {
            part: std::num::NonZeroUsize::new(part),
            limit: Limit::Total,
        })?;
        self.held.end += n;
        self.eof = n == 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multipart_buffers_stop_at_the_smaller_of_the_cap_and_one_vec() {
        let max = isize::MAX.unsigned_abs();
        assert_eq!(room(max - 1, u64::MAX), 1);
        assert_eq!(room(max, u64::MAX), 0);
        assert_eq!(room(max + 1, u64::MAX), 0);
        assert_eq!(room(0, u64::MAX), max);
        assert_eq!(room(3, 4), 1);
        assert_eq!(room(4, 4), 0);
    }

    /// What it was before: every place is compared.
    fn plain(data: &[u8], marker: &[u8]) -> Option<usize> {
        let n = marker.len();
        data.windows(n + 2).position(|w| {
            w.starts_with(marker) && matches!(&w[n..], b"--" | b"\r\n" | [b' ' | b'\t', _])
        })
    }

    /// Cut off anywhere, the content comes out up to the boundary and no further, and only what
    /// may still be one is held back.
    #[test]
    fn a_boundary_is_found_wherever_the_input_is_cut() {
        for boundary in ["b", "-", "--", "abc--abc", &"x".repeat(70)] {
            let marker = format!("\r\n--{boundary}");
            let near = [
                String::new(),
                "\r".into(),
                "\r\r\n-".into(),
                marker.clone(),
                format!("{marker}-"),
                format!("{marker}\r"),
                format!("{marker}x"),
                format!("{marker}-\r"),
                format!("{marker}\r{marker}x{marker}-"),
                format!("{}\r{}", "y".repeat(63), "z".repeat(130)),
            ];
            for content in &near {
                for end in ["--", "\r\n", " \r", "\t\r"] {
                    let all = format!("{content}{marker}{end}");
                    let (data, marker) = (all.as_bytes(), marker.as_bytes());
                    let at = plain(data, marker).unwrap();
                    for cut in 0..=data.len() {
                        // Fed bit by bit, as the reader does it.
                        let (mut out, mut held) = (0, 0..cut);
                        let boundary = loop {
                            match find(&data[held.clone()], marker) {
                                Found::Boundary(_) => break true,
                                Found::Content(0) if held.end == data.len() => break false,
                                Found::Content(0) => held.end += 1,
                                Found::Content(n) => {
                                    assert!(n <= held.len());
                                    held.start += n;
                                    out += n;
                                }
                            }
                        };
                        assert!(boundary, "{all:?} cut at {cut}");
                        assert_eq!(out, at, "{all:?} cut at {cut}");
                    }
                }
            }
        }
        // Nothing that cannot be one is held back.
        for data in ["x", "\r\n", "\r\n--ax", "\r\n--b-x", "\r\n--b\n"] {
            let held = usize::from(data == "\r\n") * 2;
            assert_eq!(
                find(data.as_bytes(), b"\r\n--b"),
                Found::Content(data.len() - held)
            );
        }
        assert_eq!(find(b"ab\r\n--b\r", b"\r\n--b"), Found::Content(2));
    }

    #[test]
    fn the_first_cr_is_found_at_every_place() {
        for size in 0..200 {
            assert_eq!(find_cr(&vec![b'\n'; size]), None);
            for at in 0..size {
                let mut data = vec![b'\x0c'; size];
                data[at] = b'\r';
                data[size - 1] = b'\r';
                assert_eq!(find_cr(&data), Some(at));
            }
        }
    }
}
