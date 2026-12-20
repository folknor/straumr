//! Incremental form-data reader. Consume through Ok(None) before publishing
//! any upload. Filenames are untrusted metadata, never filesystem paths.
use super::{Body, Request, headers::unique};
use futures_lite::AsyncReadExt;
use std::io;
use straumr_http_core::grammar::is_token;

#[derive(Clone, Copy)]
pub struct Limits {
    pub parts: usize,
    pub header: usize,
    pub part: u64,
    pub total: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            parts: 64,
            header: 8192,
            part: 50 << 20,
            total: 52 << 20,
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Start {
        name: String,
        filename: Option<String>,
        content_type: Option<String>,
    },
    Data(Vec<u8>),
    End,
}
enum State {
    First,
    Headers,
    Data,
    Tail,
    Done,
    Failed,
}
pub struct Multipart {
    body: Body,
    buf: Vec<u8>,
    marker: Vec<u8>,
    state: State,
    limits: Limits,
    left: u64,
    eof: bool,
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid multipart form")
}
fn params<'a>(s: &'a str, kind: &str) -> io::Result<Vec<(&'a str, String)>> {
    let (k, mut rest) = s.split_once(';').ok_or_else(invalid)?;
    if !k.trim_ascii().eq_ignore_ascii_case(kind) {
        return Err(invalid());
    }
    let mut pairs: Vec<(&str, String)> = Vec::new();
    loop {
        let (key, value) = rest.trim_ascii().split_once('=').ok_or_else(invalid)?;
        let key = key.trim_ascii();
        let value = value.trim_ascii_start();
        if !is_token(key.as_bytes())
            || pairs.iter().any(|(k, _)| k.eq_ignore_ascii_case(key))
            || pairs.len() >= 16
        {
            return Err(invalid());
        }
        let (v, tail) = if let Some(s) = value.strip_prefix('"') {
            let mut text = String::new();
            let mut chars = s.chars();
            loop {
                match chars.next().ok_or_else(invalid)? {
                    '"' => break,
                    '\\' => text.push(chars.next().ok_or_else(invalid)?),
                    c => text.push(c),
                }
            }
            (text, chars.as_str().trim_ascii_start())
        } else {
            let n = value.find(';').unwrap_or(value.len());
            let v = value[..n].trim_ascii();
            if !is_token(v.as_bytes()) {
                return Err(invalid());
            }
            (v.to_string(), &value[n..])
        };
        if v.chars().any(char::is_control) {
            return Err(invalid());
        }
        pairs.push((key, v));
        if tail.is_empty() {
            return Ok(pairs);
        }
        rest = tail.strip_prefix(';').ok_or_else(invalid)?;
    }
}
fn headers(data: &[u8]) -> io::Result<Event> {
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
            for (k, v) in params(v, "form-data")? {
                if k.eq_ignore_ascii_case("name") && !v.is_empty() {
                    name = Some(v);
                } else if k.eq_ignore_ascii_case("filename") {
                    filename = Some(v);
                } else {
                    return Err(invalid());
                }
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
    Ok(Event::Start {
        name: name.ok_or_else(invalid)?,
        filename,
        content_type,
    })
}
impl Multipart {
    pub fn new(req: Request, limits: Limits) -> io::Result<Self> {
        let ty = unique(&req.head.view(), "content-type")?.ok_or_else(invalid)?;
        let boundary = params(ty, "multipart/form-data")?
            .into_iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("boundary"))
            .ok_or_else(invalid)?
            .1;
        if !(1..=70).contains(&boundary.len())
            || boundary.ends_with(' ')
            || !boundary
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b))
        {
            return Err(invalid());
        }
        Ok(Self {
            body: req.body,
            marker: format!("\r\n--{boundary}").into_bytes(),
            buf: vec![],
            state: State::First,
            limits,
            left: 0,
            eof: false,
        })
    }
    pub async fn next(&mut self) -> io::Result<Option<Event>> {
        let result = self.advance().await;
        if result.is_err() {
            self.state = State::Failed;
        }
        result
    }
    /// [`next`](Self::next) for a synchronous handler.
    pub fn next_blocking(&mut self) -> io::Result<Option<Event>> {
        futures_lite::future::block_on(self.next())
    }
    fn take(&mut self, n: usize) -> io::Result<Option<Event>> {
        self.left = self.left.checked_sub(n as u64).ok_or_else(invalid)?;
        Ok(Some(Event::Data(self.buf.drain(..n).collect())))
    }
    async fn advance(&mut self) -> io::Result<Option<Event>> {
        loop {
            let size = self.buf.len();
            match self.state {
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
                            return Err(invalid());
                        }
                        let event = headers(&self.buf[..n])?;
                        self.buf.drain(..n + 4);
                        self.limits.parts -= 1;
                        self.left = self.limits.part;
                        self.state = State::Data;
                        return Ok(Some(event));
                    }
                    if size > self.limits.header.saturating_add(3) {
                        return Err(invalid());
                    }
                }
                State::Data => {
                    let n = self.marker.len();
                    if let Some(i) = self.buf.windows(n + 2).position(|w| {
                        w.starts_with(&self.marker) && matches!(&w[n..], b"--" | b"\r\n")
                    }) {
                        if i > 0 {
                            return self.take(i);
                        }
                        self.state = if &self.buf[n..n + 2] == b"--" {
                            State::Tail
                        } else {
                            State::Headers
                        };
                        self.buf.drain(..n + 2);
                        return Ok(Some(Event::End));
                    }
                    if size > n + 1 {
                        return self.take(size - n - 1);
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
                State::Failed => return Err(invalid()),
                _ => {}
            }
            if self.eof {
                return Err(invalid());
            }
            let mut buf = vec![0; 8192];
            let n = self.body.read(&mut buf).await?;
            self.limits.total = self
                .limits
                .total
                .checked_sub(n as u64)
                .ok_or_else(invalid)?;
            self.buf.extend_from_slice(&buf[..n]);
            self.eof = n == 0;
        }
    }
}
