//! Resume from server-confirmed offsets only. The application owns persistence,
//! retries, provider session creation and the identity of the local file.
//!
//! What makes a request here fails as the methods of [`Request`] do, and
//! [`Error::unprocessed`] is true. What reads an answer, [`acknowledged`] and
//! [`next_expected`], says nothing of the request behind it.
use super::*;
use crate::error::Unbuilt;
use std::num::NonZeroU64;

fn failed(reason: ResumeError) -> Error {
    Error::new(crate::Reason::Resume(reason))
}
fn decimal(s: &str) -> Option<u64> {
    straumr_http_core::grammar::parse_decimal(s.as_bytes())
}
/// Range units are case-insensitive (RFC 9110 section 14.1). Keep the
/// rest of each field's grammar and the validator byte-exact.
fn byte_range(value: &str, separator: char) -> Option<&str> {
    let (unit, range) = value.split_once(separator)?;
    unit.eq_ignore_ascii_case("bytes").then_some(range)
}
/// The value of a field that is there once. An entity tag can have bytes that are
/// no text, so nothing is said of them here.
fn single(headers: &HeaderMap, name: HeaderName) -> Option<&[u8]> {
    let Singleton::One(value) = singleton(headers, name) else {
        return None;
    };
    Some(value.as_bytes())
}
fn text(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    std::str::from_utf8(single(headers, name)?).ok()
}
fn is_identity(headers: &HeaderMap, name: HeaderName) -> bool {
    let identity = straumr_http_core::ContentCoding::Identity.token();
    text(headers, name).is_some_and(|coding| coding.eq_ignore_ascii_case(identity))
}
/// A position confirmed by the server, or supplied from persisted state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteOffset(pub u64);
/// The length of the entire representation, including the stored prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompleteLength(pub u64);

/// The request and its response check travel together until admission.
pub struct Outgoing {
    request: Request,
    resume: Option<Download>,
}
impl Outgoing {
    pub(crate) fn request(&self) -> &Request {
        &self.request
    }
    pub(crate) fn into_parts(self) -> (Request, Option<Download>) {
        (self.request, self.resume)
    }
}
impl From<Request> for Outgoing {
    fn from(request: Request) -> Self {
        Self {
            request,
            resume: None,
        }
    }
}
impl From<ResumeRequest> for Outgoing {
    fn from(pin: ResumeRequest) -> Self {
        pin.0
    }
}

/// A fixed download, upload or probe. Send directly with either client.
///
/// ```compile_fail
/// use straumr_http::{Body, resume::{probe, CompleteLength}};
/// let mut pin = probe("https://example.org/", CompleteLength(2)).unwrap();
/// pin.body = Body::bytes("xx");
/// ```
///
/// ```compile_fail
/// use straumr_http::resume::{download, ByteOffset};
/// let mut pin = download("https://example.org/", ByteOffset(2), "\"tag\"").unwrap();
/// pin.url.set_path("/other");
/// ```
pub struct ResumeRequest(Outgoing);
impl ResumeRequest {
    pub fn headers(&self) -> &HeaderMap {
        &self.0.request.headers
    }
    pub fn header(mut self, name: &str, value: impl HeaderInput) -> Result<Self> {
        if [RANGE, IF_RANGE, ACCEPT_ENCODING, CONTENT_RANGE]
            .iter()
            .any(|field| field.as_str().eq_ignore_ascii_case(name))
        {
            return Err(Unbuilt::Invalid(BuildError::PinnedHeader).into());
        }
        self.0.request = self.0.request.header(name, value)?;
        Ok(self)
    }
    pub fn bearer(mut self, token: &str) -> Result<Self> {
        self.0.request = self.0.request.bearer(token)?;
        Ok(self)
    }
    pub fn basic(mut self, user: &str, password: &str) -> Result<Self> {
        self.0.request = self.0.request.basic(user, password)?;
        Ok(self)
    }
    pub fn timeout(mut self, timeout: impl Into<straumr_base::time::Timeout>) -> Self {
        self.0.request.timeout = Some(timeout.into());
        self
    }
    pub fn head_timeout(mut self, timeout: impl Into<straumr_base::time::Timeout>) -> Self {
        self.0.request.head_timeout = Some(timeout.into());
        self
    }
    pub fn never_index_target(mut self) -> Self {
        self.0.request.never_index_target = true;
        self
    }
    pub fn expect_continue(mut self) -> Self {
        self.0.request.expect_continue = true;
        self
    }
    pub fn decoded_limit(mut self, limit: DecodedBytes) -> Self {
        self.0.request.decoded_limit = Some(limit);
        self
    }
    pub fn replay(mut self, replay: Replay) -> Self {
        self.0.request.replay = Some(replay);
        self
    }
}
impl std::fmt::Debug for ResumeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.request.fmt(f)
    }
}

pub(crate) struct Download {
    offset: ByteOffset,
    etag: HeaderValue,
    total: Option<CompleteLength>,
}
/// Also pin the complete length learned from the original response.
pub fn download_sized(
    url: &str,
    offset: ByteOffset,
    etag: impl HeaderInput,
    total: CompleteLength,
) -> Result<ResumeRequest> {
    if offset.0 >= total.0 {
        return Err(Unbuilt::Invalid(BuildError::ResumeOffset).into());
    }
    pinned(url, offset, etag, Some(total))
}
/// Reject a 200 restart before returning any bytes to an appending caller.
/// Supply the strong ETag as received, including quotes and any non-text bytes.
pub fn download(url: &str, offset: ByteOffset, etag: impl HeaderInput) -> Result<ResumeRequest> {
    pinned(url, offset, etag, None)
}
fn pinned(
    url: &str,
    offset: ByteOffset,
    etag: impl HeaderInput,
    total: Option<CompleteLength>,
) -> Result<ResumeRequest> {
    let etag = etag
        .header_value()
        .ok()
        .filter(|v| straumr_http_core::EntityTag::strong(v.as_bytes()).is_some())
        .ok_or(Unbuilt::Invalid(BuildError::EntityTag))?;
    let mut r = Request::get(url)?
        .range(offset.0, None)?
        .header(
            "accept-encoding",
            straumr_http_core::ContentCoding::Identity.token(),
        )?
        .header("if-range", &etag)?;
    let resume = Some(Download {
        offset,
        etag,
        total,
    });
    r.redirects = Some(Redirect::Manual);
    Ok(ResumeRequest(Outgoing { request: r, resume }))
}
impl Download {
    pub(super) fn expected(&self, status: straumr_http_core::Status, h: &HeaderMap) -> Result<u64> {
        self.length(status, h).map_err(failed)
    }
    fn length(
        &self,
        status: straumr_http_core::Status,
        h: &HeaderMap,
    ) -> std::result::Result<u64, ResumeError> {
        if status != straumr_http_core::status::PARTIAL_CONTENT {
            return Err(ResumeError::Status(status.into()));
        }
        if single(h, ETAG) != Some(self.etag.as_bytes()) {
            return Err(ResumeError::EntityTag);
        }
        if h.contains_key(CONTENT_ENCODING) && !is_identity(h, CONTENT_ENCODING) {
            return Err(ResumeError::ContentEncoding);
        }
        if h.get_all(CONTENT_TYPE).iter().any(|value| {
            let kind = value.as_bytes().split(|b| *b == b';').next();
            let kind = kind.unwrap_or_default().trim_ascii();
            kind.eq_ignore_ascii_case(b"multipart/byteranges")
        }) {
            return Err(ResumeError::Multipart);
        }
        let (a, b, total) = text(h, CONTENT_RANGE)
            .and_then(|range| {
                let (range, total) = byte_range(range, ' ')?.split_once('/')?;
                let (a, b) = range.split_once('-')?;
                Some((
                    ByteOffset(decimal(a)?),
                    decimal(b)?,
                    CompleteLength(decimal(total)?),
                ))
            })
            .ok_or(ResumeError::ContentRange)?;
        let span = Span::bounds(
            a,
            ByteOffset(b.checked_add(1).ok_or(ResumeError::ContentRange)?),
            total,
        )
        .ok_or(ResumeError::ContentRange)?;
        if span.start != self.offset || span.end_exclusive.0 != total.0 {
            return Err(ResumeError::ContentRange);
        }
        if self.total.is_some_and(|n| n != total) {
            return Err(ResumeError::CompleteLength);
        }
        let len = span.end_exclusive.0 - span.start.0;
        if h.contains_key(CONTENT_LENGTH) && text(h, CONTENT_LENGTH).and_then(decimal) != Some(len)
        {
            return Err(ResumeError::ContentLength);
        }
        Ok(len)
    }
}

/// A nonempty part of a representation of known size.
struct Span {
    start: ByteOffset,
    end_exclusive: ByteOffset,
}
impl Span {
    fn new(start: ByteOffset, size: u64, total: CompleteLength) -> Option<Self> {
        Self::bounds(start, ByteOffset(start.0.checked_add(size)?), total)
    }
    fn bounds(start: ByteOffset, end_exclusive: ByteOffset, total: CompleteLength) -> Option<Self> {
        (start < end_exclusive && end_exclusive.0 <= total.0).then_some(Self {
            start,
            end_exclusive,
        })
    }
}

fn put(url: &str, range: String, body: Body) -> Result<ResumeRequest> {
    let mut request = Request::new(Method::PUT, url)?
        .header("content-range", range)?
        .body(body);
    request.redirects = Some(Redirect::Manual);
    Ok(ResumeRequest(request.into()))
}
/// Redirects stay manual so a 308 can be interpreted by the caller.
pub fn upload(
    url: &str,
    offset: ByteOffset,
    total: CompleteLength,
    chunk: Body,
) -> Result<ResumeRequest> {
    let span = chunk
        .length()
        .and_then(|size| Span::new(offset, size, total))
        .ok_or(Unbuilt::Invalid(BuildError::UploadChunk))?;
    put(
        url,
        format!(
            "bytes {}-{}/{}",
            span.start.0,
            span.end_exclusive.0 - 1,
            total.0
        ),
        chunk,
    )
}
/// A pinned empty PUT asking how much the server has stored.
pub fn probe(url: &str, total: CompleteLength) -> Result<ResumeRequest> {
    put(url, format!("bytes */{}", total.0), Body::empty())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prefix {
    Empty,
    Confirmed(NonZeroU64),
}
impl Prefix {
    pub fn next_offset(self) -> ByteOffset {
        ByteOffset(match self {
            Self::Empty => 0,
            Self::Confirmed(n) => n.get(),
        })
    }
}

/// Google Drive style acknowledgement. A missing Range on a 308 confirms
/// an empty prefix. Any other status is refused.
pub fn acknowledged(response: &Response, total: CompleteLength) -> Result<Prefix> {
    parse_acknowledgement(response.status, &response.headers, total)
}
/// The same check on the status and headers of a response held separately.
pub fn parse_acknowledgement(
    status: StatusCode,
    headers: &HeaderMap,
    total: CompleteLength,
) -> Result<Prefix> {
    if status != StatusCode::PERMANENT_REDIRECT {
        return Err(failed(ResumeError::UploadStatus(status)));
    }
    if headers.contains_key(LOCATION) {
        return Err(failed(ResumeError::Location));
    }
    if !headers.contains_key(RANGE) {
        return Ok(Prefix::Empty);
    }
    text(headers, RANGE)
        .and_then(|range| decimal(byte_range(range, '=')?.strip_prefix("0-")?)?.checked_add(1))
        .filter(|n| *n <= total.0)
        .and_then(NonZeroU64::new)
        .map(Prefix::Confirmed)
        .ok_or_else(|| failed(ResumeError::Offset))
}
/// This says nothing about bytes after the first gap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EarliestGap {
    pub start: ByteOffset,
}

/// Graph can report multiple gaps. Resume at the earliest one.
pub fn next_expected(json: &serde_json::Value, total: CompleteLength) -> Result<EarliestGap> {
    let gaps = json["nextExpectedRanges"].as_array();
    let start = |gap: &serde_json::Value| {
        let (a, b) = gap.as_str()?.split_once('-')?;
        let start = decimal(a)?;
        let ends = b.is_empty() || (start..total.0).contains(&decimal(b)?);
        (start < total.0 && ends).then_some(start)
    };
    gaps.and_then(|gaps| {
        gaps.iter().try_fold(None, |next: Option<u64>, gap| {
            let start = start(gap)?;
            Some(Some(next.map_or(start, |next| next.min(start))))
        })
    })
    .flatten()
    .map(|start| EarliestGap {
        start: ByteOffset(start),
    })
    .ok_or_else(|| failed(ResumeError::Offset))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn uploads_keep_their_range_and_allow_credentials() {
        for make in [
            || {
                upload(
                    "https://a/",
                    ByteOffset(0),
                    CompleteLength(2),
                    Body::bytes("a"),
                )
            },
            || probe("https://a/", CompleteLength(2)),
        ] {
            let pin = make().unwrap().bearer("token").unwrap();
            assert!(pin.headers()[AUTHORIZATION].is_sensitive());
            assert!(pin.header("Content-Range", "bytes */1").is_err());
        }
        assert!(
            parse_acknowledgement(StatusCode::OK, &HeaderMap::new(), CompleteLength(2)).is_err()
        );
        let last = upload(
            "https://a/",
            ByteOffset(u64::MAX - 1),
            CompleteLength(u64::MAX),
            Body::bytes("x"),
        )
        .unwrap();
        assert_eq!(
            last.headers()[CONTENT_RANGE],
            "bytes 18446744073709551614-18446744073709551614/18446744073709551615"
        );
    }

    #[test]
    fn open_range_and_acknowledgement_boundaries() {
        let req = download("https://a/", ByteOffset(u64::MAX), "\"one\"").unwrap();
        assert_eq!(req.headers()[RANGE], "bytes=18446744073709551615-");
        let mut h = HeaderMap::new();
        assert_eq!(
            parse_acknowledgement(StatusCode::PERMANENT_REDIRECT, &h, CompleteLength(3)).unwrap(),
            Prefix::Empty
        );
        h.insert(RANGE, HeaderValue::from_static("bytes=0-1"));
        for other in ["bytes=0-1", "bytes=0-2"] {
            let mut pair = h.clone();
            pair.append(RANGE, other.parse().unwrap());
            assert!(
                parse_acknowledgement(StatusCode::PERMANENT_REDIRECT, &pair, CompleteLength(3))
                    .is_err()
            );
        }
        h.insert(RANGE, HeaderValue::from_bytes(&[255]).unwrap());
        assert!(
            parse_acknowledgement(StatusCode::PERMANENT_REDIRECT, &h, CompleteLength(3)).is_err()
        );
    }
    #[test]
    fn resume_preserves_non_text_tags() {
        let raw = b"\"\x80\"";
        let req = download("https://a/", ByteOffset(1), raw).unwrap();
        let pin = req.0.resume.as_ref().unwrap();
        let mut fields = HeaderMap::new();
        fields.insert(ETAG, HeaderValue::from_bytes(raw).unwrap());
        fields.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 1-2/3"));
        assert_eq!(
            pin.length(straumr_http_core::status::PARTIAL_CONTENT, &fields),
            Ok(2)
        );
        assert!(download("https://a/", ByteOffset(1), b"W/\"\x80\"").is_err());
    }

    proptest::proptest! {
        #[test]
        fn intervals_require_exact_coverage(a in 0u64..u64::MAX, b in proptest::num::u64::ANY,
            total in proptest::num::u64::ANY, offset in proptest::num::u64::ANY) {
            let req = download("https://a/",ByteOffset(offset),"\"one\"").unwrap();
            let pin = req.0.resume.unwrap();
            let mut h = HeaderMap::new();
            h.insert(ETAG,HeaderValue::from_static("\"one\""));
            h.insert(CONTENT_RANGE,format!("bytes {a}-{b}/{total}").parse().unwrap());
            let got = pin.expected(straumr_http_core::status::PARTIAL_CONTENT,&h);
            proptest::prop_assert_eq!(got.is_ok(),a==offset && a<=b && b.checked_add(1)==Some(total));
            let end = offset.saturating_add(1);
            h.insert(CONTENT_RANGE,format!("bytes {offset}-{offset}/{end}").parse().unwrap());
            proptest::prop_assert_eq!(pin.expected(straumr_http_core::status::PARTIAL_CONTENT,&h).is_ok(),offset<u64::MAX);
        }
    }

    #[test]
    fn a_response_that_does_not_continue_says_why() {
        // The tag has a byte that is no ASCII text.
        let pin =
            download_sized("https://a/", ByteOffset(3), "\"\u{e9}\"", CompleteLength(6)).unwrap();
        let pin = pin.0.resume.unwrap();
        let good: &[(HeaderName, &[u8])] = &[
            (ETAG, "\"\u{e9}\"".as_bytes()),
            (CONTENT_RANGE, b"bytes 3-5/6"),
            (CONTENT_LENGTH, b"3"),
        ];
        let with = |name: HeaderName, value: &'static [u8]| {
            let mut map = HeaderMap::new();
            for (name, value) in good {
                map.insert(name, HeaderValue::from_bytes(value).unwrap());
            }
            map.insert(name, HeaderValue::from_bytes(value).unwrap());
            map
        };
        let partial = straumr_http_core::status::PARTIAL_CONTENT;
        assert_eq!(pin.length(partial, &with(CONTENT_LENGTH, b"3")), Ok(3));
        for (name, value, reason) in [
            (ETAG, &b"\"e\""[..], ResumeError::EntityTag),
            (CONTENT_ENCODING, b"gzip", ResumeError::ContentEncoding),
            (CONTENT_RANGE, b"bytes 2-5/6", ResumeError::ContentRange),
            (CONTENT_RANGE, b"3-5", ResumeError::ContentRange),
            (CONTENT_RANGE, b"bytes 3-6/7", ResumeError::CompleteLength),
            (
                CONTENT_TYPE,
                b"multipart/byteranges; boundary=x",
                ResumeError::Multipart,
            ),
            (CONTENT_LENGTH, b"4", ResumeError::ContentLength),
        ] {
            assert_eq!(pin.length(partial, &with(name, value)), Err(reason));
        }
        let whole = with(CONTENT_LENGTH, b"3");
        assert_eq!(
            pin.length(straumr_http_core::status::OK, &whole),
            Err(ResumeError::Status(StatusCode::OK))
        );
        let refused = straumr_http_core::status::RANGE_NOT_SATISFIABLE;
        assert_eq!(
            pin.length(refused, &whole),
            Err(ResumeError::Status(refused.into()))
        );
        assert!(
            ResumeError::Status(refused.into())
                .to_string()
                .contains("416")
        );
        assert!(
            ResumeError::Multipart
                .to_string()
                .contains("multipart/byteranges")
        );
    }

    #[test]
    fn the_range_unit_is_case_insensitive_in_both_directions() {
        let pin = download_sized("https://a/", ByteOffset(3), "\"tag\"", CompleteLength(6))
            .unwrap()
            .0
            .resume
            .unwrap();
        let status = straumr_http_core::status::PARTIAL_CONTENT;
        let mut headers = HeaderMap::new();
        headers.insert(ETAG, HeaderValue::from_static("\"tag\""));
        for (unit, valid) in [
            ("Bytes", true),
            ("bYtEs", true),
            ("bits", false),
            ("bytes ", false),
        ] {
            headers.insert(CONTENT_RANGE, format!("{unit} 3-5/6").parse().unwrap());
            headers.insert(RANGE, format!("{unit}=0-2").parse().unwrap());
            assert_eq!(pin.length(status, &headers).ok(), valid.then_some(3));
            assert_eq!(
                parse_acknowledgement(StatusCode::PERMANENT_REDIRECT, &headers, CompleteLength(6))
                    .ok()
                    .map(Prefix::next_offset),
                valid.then_some(ByteOffset(3))
            );
        }
    }

    #[test]
    fn unusable_offsets_are_the_servers_fault() {
        let json = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
        for ranges in [
            "{}",
            "[]",
            "[\"9-\"]",
            "[\"1\"]",
            "[\"2-1\"]",
            "[\"0-\", 3]",
        ] {
            let answer = json(&format!("{{\"nextExpectedRanges\": {ranges}}}"));
            let error = next_expected(&answer, CompleteLength(5)).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Resume, "{ranges}");
        }
        let answer = json("{\"nextExpectedRanges\": [\"3-\", \"1-2\"]}");
        assert_eq!(
            next_expected(&answer, CompleteLength(5)).unwrap().start,
            ByteOffset(1)
        );
        let error = upload(
            "https://a/",
            ByteOffset(0),
            CompleteLength(5),
            Body::empty(),
        )
        .err()
        .unwrap();
        assert_eq!(error.kind(), ErrorKind::Invalid);
    }
}
