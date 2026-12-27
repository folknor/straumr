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
//! app.route(Method::POST, "/cards/:card", BodyLimit(52 << 20), attach);
//!
//! let form = "--b\r\nContent-Disposition: form-data; name=title\r\n\r\nInvoice\r\n\
//!     --b\r\nContent-Disposition: form-data; name=file; filename=a.pdf\r\n\r\n%PDF\r\n--b--\r\n";
//! let request = Request::build(Method::POST, "/cards/7").header("host", "localhost");
//! let request = request.header("content-type", "multipart/form-data; boundary=b");
//! let reply = app.call_blocking(request.body(form).unwrap());
//! assert_eq!(reply.response().body_bytes(), Some(&b"7 Invoice 4"[..]));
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
//! A form that is none is a [`BodyError::Content`], and one that is over a
//! limit [`BodyError::TooLarge`]. A reader that has failed says so again, whether that
//! was in a part or between two, and has let go of the body.
use super::{Body, Request, media};
use crate::tuning::web::{
    DEFAULT_FORM, DEFAULT_PART, DEFAULT_PART_HEADER, DEFAULT_PARTS, FORM_READ,
};
use crate::{BodyError, BodyLimit, ContentError, Format};
use futures_lite::future::block_on;
use straumr_http_core::grammar::is_token;

/// The route body limit applies independently. The first limit reached
/// wins. To allow the default 50 MiB part plus framing, give the route
/// room for the full 52 MiB form.
#[derive(Clone, Copy)]
pub struct Limits {
    pub parts: usize,
    pub header: usize,
    pub part: u64,
    /// Entire encoded form, including headers and boundaries.
    pub total: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            parts: DEFAULT_PARTS,
            header: DEFAULT_PART_HEADER,
            part: DEFAULT_PART,
            total: DEFAULT_FORM,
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
    pub content_type: Option<String>,
}
// The headers of a part are request body bytes.
impl std::fmt::Debug for Part<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let length = |text: &Option<String>| text.as_ref().map(String::len);
        f.debug_struct("Part")
            .field("name_len", &self.name.len())
            .field("filename_len", &length(&self.filename))
            .field("content_type_len", &length(&self.content_type))
            .finish_non_exhaustive()
    }
}
impl Part<'_> {
    /// The next piece, which is never empty, or `None` at the end of the part.
    pub async fn data(&mut self) -> Result<Option<Vec<u8>>, BodyError> {
        self.form.data().await
    }
    /// [`data`](Self::data) for a synchronous handler.
    pub fn data_blocking(&mut self) -> Result<Option<Vec<u8>>, BodyError> {
        self.form.wait(async |form| form.data().await)
    }
    /// All that is still to come of the part, up to this cap and
    /// [`Limits::part`]. More is a [`BodyError::TooLarge`], and the end of the form.
    pub async fn collect(self, cap: BodyLimit) -> Result<Vec<u8>, BodyError> {
        self.form.collect(cap).await
    }
    /// [`collect`](Self::collect) for a synchronous handler.
    pub fn collect_blocking(self, cap: BodyLimit) -> Result<Vec<u8>, BodyError> {
        self.form.wait(async |form| form.collect(cap).await)
    }
    /// As [`collect`](Self::collect), for text in UTF-8. Anything else is a
    /// [`BodyError::Content`], and the end of the form. Nothing looks at a charset in
    /// the [`content_type`](Self::content_type).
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
    content_type: Option<String>,
}
enum State {
    First,
    Headers,
    Data,
    Tail,
    Done,
    Failed(BodyError),
}
/// The reader of a form, from [`Request::multipart`].
pub struct Multipart {
    body: Body,
    buf: Vec<u8>,
    marker: Vec<u8>,
    state: State,
    limits: Limits,
    left: u64,
    eof: bool,
}
fn invalid() -> BodyError {
    ContentError::malformed(Format::Multipart).into()
}
fn headers(data: &[u8]) -> Result<Head, BodyError> {
    let mut name = None;
    let mut filename = None;
    let mut content_type = None;
    for line in std::str::from_utf8(data)
        .map_err(|_| invalid())?
        .split("\r\n")
    {
        let (k, v) = line.split_once(':').ok_or_else(invalid)?;
        if !is_token(k.as_bytes()) || v.chars().any(|c| c.is_control() && c != '\t') {
            return Err(invalid());
        }
        if k.eq_ignore_ascii_case("content-disposition") {
            if name.is_some() {
                return Err(invalid());
            }
            let (kind, rest) = v.split_at(v.find(';').unwrap_or(v.len()));
            if !kind.trim_ascii().eq_ignore_ascii_case("form-data") {
                return Err(invalid());
            }
            for (k, v) in media::params(rest).ok_or_else(invalid)? {
                if k.eq_ignore_ascii_case("name") {
                    if v.is_empty() || name.replace(v).is_some() {
                        return Err(invalid());
                    }
                } else if k.eq_ignore_ascii_case("filename") && filename.replace(v).is_some() {
                    return Err(invalid());
                }
                // RFC 7578 section 4.2 forbids `filename*`, which some clients send beside
                // the other. It is passed over as any parameter that is not known, and
                // never read, since other readers of the form may go by the other name.
            }
            if name.is_none() {
                return Err(invalid());
            }
        } else if k.eq_ignore_ascii_case("content-type") && content_type.is_none() {
            let ty = v.trim_ascii();
            if ty.to_ascii_lowercase().starts_with("multipart/") {
                return Err(invalid());
            }
            content_type = Some(ty.to_string());
        } else if k.eq_ignore_ascii_case("content-type")
            || (k.eq_ignore_ascii_case("content-transfer-encoding")
                && !matches!(
                    v.trim_ascii().to_ascii_lowercase().as_str(),
                    "binary" | "7bit" | "8bit"
                ))
        {
            return Err(invalid());
        }
    }
    Ok(Head {
        name: name.ok_or_else(invalid)?,
        filename,
        content_type,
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
        let marker = {
            let head = self.head.view();
            let params = media::declared(&head, Format::Multipart)?;
            let mut boundaries = params
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("boundary"));
            let (Some((_, boundary)), None) = (boundaries.next(), boundaries.next()) else {
                return Err(invalid());
            };
            if !(1..=70).contains(&boundary.len())
                || boundary.ends_with(' ')
                || !boundary
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b))
            {
                return Err(invalid());
            }
            format!("\r\n--{boundary}").into_bytes()
        };
        Ok(Multipart {
            body: self.body.take(),
            marker,
            buf: vec![],
            state: State::First,
            limits,
            left: 0,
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
            content_type,
        } = head?;
        Some(Part {
            form: self,
            name,
            filename,
            content_type,
        })
    }
    /// Do it on this thread, which waits for the client itself if the body lets it.
    fn wait<T>(&mut self, work: impl AsyncFnOnce(&mut Self) -> T) -> T {
        struct Blocks<'a>(&'a mut Multipart, bool);
        impl Drop for Blocks<'_> {
            fn drop(&mut self) {
                self.0.body.set_blocks(self.1);
            }
        }
        let before = self.body.set_blocks(true);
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
            self.body.refuse();
        }
        result
    }
    async fn open(&mut self) -> Result<Option<Head>, BodyError> {
        while let Some(n) = self.piece().await? {
            self.buf.drain(..n);
        }
        let head = self.advance().await;
        self.settle(head)
    }
    async fn data(&mut self) -> Result<Option<Vec<u8>>, BodyError> {
        let piece = self.piece().await?;
        Ok(piece.map(|n| self.buf.drain(..n).collect()))
    }
    async fn collect(&mut self, cap: BodyLimit) -> Result<Vec<u8>, BodyError> {
        let mut data = Vec::new();
        while let Some(n) = self.piece().await? {
            if (data.len() + n) as u64 > cap.0 {
                return self.settle(Err(BodyError::TooLarge));
            }
            data.extend_from_slice(&self.buf[..n]);
            self.buf.drain(..n);
        }
        Ok(data)
    }
    fn text(&mut self, data: Vec<u8>) -> Result<String, BodyError> {
        self.settle(String::from_utf8(data).map_err(|_| invalid()))
    }
    /// How many bytes at the start of the buffer are the next of the open part. They
    /// count as read, and the caller takes them out at once. `None` if no part is open.
    async fn piece(&mut self) -> Result<Option<usize>, BodyError> {
        let piece = self.scan().await;
        self.settle(piece)
    }
    async fn scan(&mut self) -> Result<Option<usize>, BodyError> {
        loop {
            match &self.state {
                State::Data => {}
                State::Failed(error) => return Err(error.clone()),
                _ => return Ok(None),
            }
            let size = self.buf.len();
            let n = self.marker.len();
            // White space may follow a boundary (RFC 2046 section
            // 5.1.1). Nobody sends it, and it is refused here as
            // behind the first one. Taken for content, it would hide
            // the next part, which others see, in this one.
            let end = self.buf.windows(n + 2).position(|w| {
                w.starts_with(&self.marker)
                    && matches!(&w[n..], b"--" | b"\r\n" | [b' ' | b'\t', _])
            });
            let ready = match end {
                Some(0) => {
                    self.state = match &self.buf[n..n + 2] {
                        b"--" => State::Tail,
                        b"\r\n" => State::Headers,
                        _ => return Err(invalid()),
                    };
                    self.buf.drain(..n + 2);
                    return Ok(None);
                }
                Some(i) => i,
                None => size.saturating_sub(n + 1),
            };
            if ready > 0 {
                let left = self.left.checked_sub(ready as u64);
                self.left = left.ok_or(BodyError::TooLarge)?;
                return Ok(Some(ready));
            }
            self.fill().await?;
        }
    }
    /// From the end of a part, or the start of the form, to the next part.
    async fn advance(&mut self) -> Result<Option<Head>, BodyError> {
        loop {
            let size = self.buf.len();
            match &self.state {
                State::First if size >= self.marker.len() => {
                    let end = self.marker.len();
                    if self.buf[..end - 2] != self.marker[2..] {
                        return Err(invalid());
                    }
                    self.state = match &self.buf[end - 2..end] {
                        b"\r\n" => State::Headers,
                        b"--" => State::Tail,
                        _ => return Err(invalid()),
                    };
                    self.buf.drain(..end);
                    continue;
                }
                State::Headers => {
                    if let Some(n) = self.buf.windows(4).position(|s| s == b"\r\n\r\n") {
                        if n > self.limits.header || self.limits.parts == 0 {
                            return Err(BodyError::TooLarge);
                        }
                        let head = headers(&self.buf[..n])?;
                        self.buf.drain(..n + 4);
                        self.limits.parts -= 1;
                        self.left = self.limits.part;
                        self.state = State::Data;
                        return Ok(Some(head));
                    }
                    if size > self.limits.header.saturating_add(3) {
                        return Err(BodyError::TooLarge);
                    }
                }
                State::Tail => {
                    if size > 2 {
                        return Err(invalid());
                    }
                    if self.eof && (self.buf.is_empty() || self.buf == b"\r\n") {
                        self.state = State::Done;
                        return Ok(None);
                    }
                }
                State::Done => return Ok(None),
                State::Failed(error) => return Err(error.clone()),
                State::First | State::Data => {}
            }
            self.fill().await?;
        }
    }
    async fn fill(&mut self) -> Result<(), BodyError> {
        if self.eof {
            return Err(invalid());
        }
        // One past the limit tells more from the end. Reading on would
        // make it a matter of luck how much of the body is left.
        let most = self.limits.total.saturating_add(1).min(FORM_READ as u64);
        let mut buf = vec![0; usize::try_from(most).unwrap_or(FORM_READ)];
        let n = self.body.read(&mut buf).await?;
        let total = self.limits.total.checked_sub(n as u64);
        self.limits.total = total.ok_or(BodyError::TooLarge)?;
        self.buf.extend_from_slice(&buf[..n]);
        self.eof = n == 0;
        Ok(())
    }
}
