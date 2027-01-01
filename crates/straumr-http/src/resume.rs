//! Resume from server-confirmed offsets only. The application owns persistence,
//! retries, provider session creation and the identity of the local file.
//!
//! Build the pinned request with [`RequestBuilder::build`]. For a construction error,
//! [`Error::unprocessed`] is true. What reads an answer, [`drive::acknowledged`] and
//! [`graph::next_expected`], says nothing of the request behind it.
use super::*;
use crate::error::Unbuilt;
use std::num::NonZeroU64;

fn failed(reason: ResumeError) -> Error {
    Error::new(crate::Reason::Resume(reason))
}
fn decimal(s: &str) -> Option<u64> {
    straumr_http_core::grammar::parse_decimal(s.as_bytes())
}
use straumr_http_core::range::{ByteRange, ContentRange};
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
/// use straumr_http::{Body, resume::{drive::probe, CompleteLength}};
/// let mut pin = probe("https://example.org/", CompleteLength(2));
/// pin.body(Body::bytes("xx"));
/// ```
///
/// ```compile_fail
/// use straumr_http::resume::{download, ByteOffset};
/// let mut pin = download("https://example.org/", ByteOffset(2), "\"tag\"");
/// pin.query(&[("x","y")]);
/// ```
pub struct ResumeRequest(Outgoing);
impl ResumeRequest {
    pub fn headers(&self) -> &HeaderMap {
        &self.0.request.headers
    }
    pub fn into_builder(self) -> RequestBuilder<(), Self> {
        RequestBuilder::detached(Ok(self))
    }
}
impl crate::builder::State for ResumeRequest {
    const PINNED: bool = true;
    fn request(&self) -> &Request {
        &self.0.request
    }
    fn change(mut self, step: impl FnOnce(Request) -> Result<Request>) -> Result<Self> {
        self.0.request = step(self.0.request)?;
        Ok(self)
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
mod download;
pub use download::{download, download_sized};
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
        if decode::is_coded(h) {
            return Err(ResumeError::ContentEncoding);
        }
        if h.get_all(CONTENT_TYPE).iter().any(|value| {
            let kind = value.as_bytes().split(|b| *b == b';').next();
            let kind = kind.unwrap_or_default().trim_ascii();
            kind.eq_ignore_ascii_case(b"multipart/byteranges")
        }) {
            return Err(ResumeError::Multipart);
        }
        let field = text(h, CONTENT_RANGE)
            .and_then(ContentRange::parse)
            .ok_or(ResumeError::ContentRange)?;
        let total = CompleteLength(field.total().ok_or(ResumeError::ContentRange)?);
        let span = field.span().ok_or(ResumeError::ContentRange)?;
        if span.start() != self.offset.0 || span.end_inclusive() + 1 != total.0 {
            return Err(ResumeError::ContentRange);
        }
        if self.total.is_some_and(|n| n != total) {
            return Err(ResumeError::CompleteLength);
        }
        let len = span.count();
        if h.contains_key(CONTENT_LENGTH) && text(h, CONTENT_LENGTH).and_then(decimal) != Some(len)
        {
            return Err(ResumeError::ContentLength);
        }
        Ok(len)
    }
}

fn put(url: &str, range: String, body: Body) -> RequestBuilder<(), ResumeRequest> {
    let request = Request::builder(Method::PUT, url)
        .header("content-range", range)
        .body(body)
        .redirects(Redirect::Manual)
        .build();
    RequestBuilder::detached(request.map(|r| ResumeRequest(r.into())))
}
/// Redirects stay manual so a 308 can be interpreted by the caller.
pub fn upload(
    url: &str,
    offset: ByteOffset,
    total: CompleteLength,
    chunk: Body,
) -> RequestBuilder<(), ResumeRequest> {
    let Some(span) = chunk
        .length()
        .and_then(|size| ByteRange::new(offset.0, size))
        .and_then(|span| ContentRange::part(span, Some(total.0)))
    else {
        return RequestBuilder::detached(Err(Unbuilt::Invalid(BuildError::UploadChunk).into()));
    };
    put(url, span.to_string(), chunk)
}
// Keep the provider grammars independently callable by parsers and fuzz tests.
// Neither is part of validating a download or constructing a generic span.
pub mod drive;
pub mod graph;
#[cfg(test)]
mod tests {
    use super::*;
    use drive::*;
    use graph::*;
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
                .build()
            },
            || probe("https://a/", CompleteLength(2)).build(),
        ] {
            assert!(
                make()
                    .unwrap()
                    .into_builder()
                    .append_header("CoNtEnT-RaNgE", "bytes */1")
                    .build()
                    .is_err()
            );
            let pin = make()
                .unwrap()
                .into_builder()
                .bearer("token")
                .build()
                .unwrap();
            assert!(pin.headers()[AUTHORIZATION].is_sensitive());
            assert!(
                pin.into_builder()
                    .header("Content-Range", "bytes */1")
                    .build()
                    .is_err()
            );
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
        .build()
        .unwrap();
        assert_eq!(
            last.headers()[CONTENT_RANGE],
            "bytes 18446744073709551614-18446744073709551614/18446744073709551615"
        );
    }

    #[test]
    fn open_range_and_acknowledgement_boundaries() {
        let req = download("https://a/", ByteOffset(u64::MAX), "\"one\"")
            .build()
            .unwrap();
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
        let req = download("https://a/", ByteOffset(1), raw).build().unwrap();
        let pin = req.0.resume.as_ref().unwrap();
        let mut fields = HeaderMap::new();
        fields.insert(ETAG, HeaderValue::from_bytes(raw).unwrap());
        fields.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 1-2/3"));
        assert_eq!(
            pin.length(straumr_http_core::status::PARTIAL_CONTENT, &fields),
            Ok(2)
        );
        assert!(
            download("https://a/", ByteOffset(1), b"W/\"\x80\"")
                .build()
                .is_err()
        );
    }

    proptest::proptest! {
        #[test]
        fn intervals_require_exact_coverage(a in 0u64..u64::MAX, b in proptest::num::u64::ANY,
            total in proptest::num::u64::ANY, offset in proptest::num::u64::ANY) {
            let req = download("https://a/",ByteOffset(offset),"\"one\"").build().unwrap();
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
        let pin = download_sized("https://a/", ByteOffset(3), "\"\u{e9}\"", CompleteLength(6))
            .build()
            .unwrap();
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
        let mut list = with(CONTENT_ENCODING, b", Identity, ,");
        list.append(CONTENT_ENCODING, HeaderValue::from_static("identity,"));
        assert_eq!(pin.length(partial, &list), Ok(3));
        for value in [&b"identity, gzip"[..], b"unknown", b"\xff"] {
            let mut fields = list.clone();
            fields.append(CONTENT_ENCODING, HeaderValue::from_bytes(value).unwrap());
            assert_eq!(
                pin.length(partial, &fields),
                Err(ResumeError::ContentEncoding)
            );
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
            .build()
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
        .build()
        .err()
        .unwrap();
        assert_eq!(error.kind(), ErrorKind::Invalid);
    }
}
