//! Resume from server-confirmed offsets only. The application owns persistence,
//! retries, provider session creation and the identity of the local file.
//!
//! What makes a request here fails as the methods of [`Request`] do, and
//! [`Error::unprocessed`] is true. What reads an answer, [`acknowledged`] and
//! [`next_expected`], says nothing of the request behind it.
use super::*;
use crate::error::Unbuilt;
use std::{num::NonZeroU64, sync::Arc};

fn failed(reason: ResumeError) -> Error {
    Error::with_source(ErrorKind::Resume, reason)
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
#[derive(Clone)]
pub(crate) struct Download {
    url: Url,
    offset: u64,
    etag: HeaderValue,
    total: Option<u64>,
}
/// Also pin the complete length learned from the original response.
pub fn download_sized(
    url: &str,
    offset: u64,
    etag: impl HeaderInput,
    total: u64,
) -> Result<Request> {
    if offset >= total {
        return Err(Unbuilt::Invalid(InvalidRequest::ResumeOffset).into());
    }
    pinned(url, offset, etag, Some(total))
}
/// Reject a 200 restart before returning any bytes to an appending caller.
/// Supply the strong ETag as received, including quotes and any non-text bytes.
pub fn download(url: &str, offset: u64, etag: impl HeaderInput) -> Result<Request> {
    pinned(url, offset, etag, None)
}
fn pinned(url: &str, offset: u64, etag: impl HeaderInput, total: Option<u64>) -> Result<Request> {
    let etag = etag
        .header_value()
        .ok()
        .filter(|v| straumr_http_core::EntityTag::strong(v.as_bytes()).is_some())
        .ok_or(Unbuilt::Invalid(InvalidRequest::EntityTag))?;
    let mut r = Request::get(url)?
        .range(offset, None)?
        .header(
            "accept-encoding",
            straumr_http_core::ContentCoding::Identity.token(),
        )?
        .header("if-range", &etag)?;
    r.url.set_fragment(None);
    r.resume = Some(Download {
        url: r.url.clone(),
        offset,
        etag,
        total,
    });
    r.redirects = Some(Redirect::Manual);
    Ok(r)
}
impl Download {
    pub(super) fn validate(&self, req: &Request) -> std::result::Result<(), InvalidRequest> {
        let range = range_field(self.offset, None).expect("an open range has no upper bound");
        let pinned = req.url == self.url
            && req.method == Method::GET
            && req.body.is_empty()
            && matches!(req.redirects, Some(Redirect::Manual))
            && single(&req.headers, IF_RANGE) == Some(self.etag.as_bytes())
            && single(&req.headers, RANGE) == Some(range.as_bytes())
            && is_identity(&req.headers, ACCEPT_ENCODING);
        if !pinned {
            return Err(InvalidRequest::ResumedDownload);
        }
        Ok(())
    }
    pub(super) fn expected(&self, status: straumr_http_core::Status, h: &HeaderMap) -> Result<u64> {
        self.length(status, h).map_err(failed)
    }
    fn length(
        &self,
        status: straumr_http_core::Status,
        h: &HeaderMap,
    ) -> std::result::Result<u64, ResumeError> {
        if status != straumr_http_core::status::PARTIAL_CONTENT {
            return Err(ResumeError::Status(status));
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
                Some((decimal(a)?, decimal(b)?, decimal(total)?))
            })
            .ok_or(ResumeError::ContentRange)?;
        let span = Span::bounds(a, b.checked_add(1).ok_or(ResumeError::ContentRange)?, total)
            .ok_or(ResumeError::ContentRange)?;
        if span.start != self.offset || span.end_exclusive != total {
            return Err(ResumeError::ContentRange);
        }
        if self.total.is_some_and(|n| n != total) {
            return Err(ResumeError::CompleteLength);
        }
        let len = span.end_exclusive - span.start;
        if h.contains_key(CONTENT_LENGTH) && text(h, CONTENT_LENGTH).and_then(decimal) != Some(len)
        {
            return Err(ResumeError::ContentLength);
        }
        Ok(len)
    }
}

/// A nonempty part of a representation of known size.
struct Span {
    start: u64,
    end_exclusive: u64,
}
impl Span {
    fn new(start: u64, size: u64, total: u64) -> Option<Self> {
        Self::bounds(start, start.checked_add(size)?, total)
    }
    fn bounds(start: u64, end_exclusive: u64, total: u64) -> Option<Self> {
        (start < end_exclusive && end_exclusive <= total).then_some(Self {
            start,
            end_exclusive,
        })
    }
}

pub(crate) struct Upload {
    url: Url,
    range: HeaderValue,
    body: Arc<()>,
}
impl Upload {
    pub(crate) fn validate(&self, req: &Request) -> std::result::Result<(), InvalidRequest> {
        if req.method == Method::PUT
            && req.url == self.url
            && req.redirects == Some(Redirect::Manual)
            && single(&req.headers, CONTENT_RANGE) == Some(self.range.as_bytes())
            && req
                .body
                .upload_pin
                .as_ref()
                .is_some_and(|pin| Arc::ptr_eq(pin, &self.body))
        {
            Ok(())
        } else {
            Err(InvalidRequest::ResumedUpload)
        }
    }
}
fn put(url: &str, range: String, mut body: Body) -> Result<Request> {
    let pin = Arc::new(());
    body.upload_pin = Some(Arc::clone(&pin));
    let mut r = Request::new(Method::PUT, url)?
        .header("content-range", range)?
        .body(body);
    r.url.set_fragment(None);
    r.upload = Some(Box::new(Upload {
        url: r.url.clone(),
        range: r.headers[CONTENT_RANGE].clone(),
        body: pin,
    }));
    r.redirects = Some(Redirect::Manual);
    Ok(r)
}
/// The target, method, chunk and Content-Range are checked again before dispatch.
/// Redirects must stay manual so a 308 can be interpreted by the caller.
pub fn upload(url: &str, offset: u64, total: u64, chunk: Body) -> Result<Request> {
    let span = chunk
        .length()
        .and_then(|size| Span::new(offset, size, total))
        .ok_or(Unbuilt::Invalid(InvalidRequest::UploadChunk))?;
    put(
        url,
        format!("bytes {}-{}/{total}", span.start, span.end_exclusive - 1),
        chunk,
    )
}
/// A pinned empty PUT asking how much the server has stored.
pub fn probe(url: &str, total: u64) -> Result<Request> {
    put(url, format!("bytes */{total}"), Body::empty())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prefix {
    Empty,
    Confirmed(NonZeroU64),
}
impl Prefix {
    pub fn next_offset(self) -> u64 {
        match self {
            Self::Empty => 0,
            Self::Confirmed(n) => n.get(),
        }
    }
}

/// Google Drive style acknowledgement. A missing Range on a 308 confirms
/// an empty prefix. Any other status is refused.
pub fn acknowledged(response: &Response, total: u64) -> Result<Prefix> {
    parse_acknowledgement(response.status, &response.headers, total)
}
/// The same check on the status and headers of a response held separately.
pub fn parse_acknowledgement(
    status: StatusCode,
    headers: &HeaderMap,
    total: u64,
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
        .filter(|n| *n <= total)
        .and_then(NonZeroU64::new)
        .map(Prefix::Confirmed)
        .ok_or_else(|| failed(ResumeError::Offset))
}
/// This says nothing about bytes after the first gap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EarliestGap {
    pub start: u64,
}

/// Graph can report multiple gaps. Resume at the earliest one.
pub fn next_expected(json: &serde_json::Value, total: u64) -> Result<EarliestGap> {
    let gaps = json["nextExpectedRanges"].as_array();
    let start = |gap: &serde_json::Value| {
        let (a, b) = gap.as_str()?.split_once('-')?;
        let start = decimal(a)?;
        let ends = b.is_empty() || (start..total).contains(&decimal(b)?);
        (start < total && ends).then_some(start)
    };
    gaps.and_then(|gaps| {
        gaps.iter().try_fold(None, |next: Option<u64>, gap| {
            let start = start(gap)?;
            Some(Some(next.map_or(start, |next| next.min(start))))
        })
    })
    .flatten()
    .map(|start| EarliestGap { start })
    .ok_or_else(|| failed(ResumeError::Offset))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn upload_pins_reject_edits_even_at_the_same_length() {
        for make in [
            || upload("https://a/", 0, 2, Body::bytes(b"a")),
            || probe("https://a/", 2),
        ] {
            for edit in 0..5 {
                let mut req = make().unwrap();
                let pin = req.upload.take().unwrap();
                pin.validate(&req).unwrap();
                match edit {
                    0 => {
                        req.body = Body::bytes(vec![
                            0;
                            usize::try_from(req.body.length().unwrap())
                                .unwrap()
                        ]);
                    }
                    1 => req.url.set_path("/other"),
                    2 => req.method = Method::POST,
                    3 => req.redirects = None,
                    _ => {
                        req.headers.remove(CONTENT_RANGE);
                    }
                }
                assert_eq!(pin.validate(&req), Err(InvalidRequest::ResumedUpload));
            }
        }
        assert!(parse_acknowledgement(StatusCode::OK, &HeaderMap::new(), 2).is_err());
        let last = upload("https://a/", u64::MAX - 1, u64::MAX, Body::bytes(b"x")).unwrap();
        assert_eq!(
            last.headers[CONTENT_RANGE],
            "bytes 18446744073709551614-18446744073709551614/18446744073709551615"
        );
    }

    #[test]
    fn open_range_and_acknowledgement_boundaries() {
        let req = download("https://a/", u64::MAX, "\"one\"").unwrap();
        req.resume.as_ref().unwrap().validate(&req).unwrap();
        assert_eq!(req.headers[RANGE], "bytes=18446744073709551615-");
        let mut h = HeaderMap::new();
        assert_eq!(
            parse_acknowledgement(StatusCode::PERMANENT_REDIRECT, &h, 3).unwrap(),
            Prefix::Empty
        );
        h.insert(RANGE, HeaderValue::from_static("bytes=0-1"));
        for other in ["bytes=0-1", "bytes=0-2"] {
            let mut pair = h.clone();
            pair.append(RANGE, other.parse().unwrap());
            assert!(parse_acknowledgement(StatusCode::PERMANENT_REDIRECT, &pair, 3).is_err());
        }
        h.insert(RANGE, HeaderValue::from_bytes(&[255]).unwrap());
        assert!(parse_acknowledgement(StatusCode::PERMANENT_REDIRECT, &h, 3).is_err());
    }
    #[test]
    fn resume_preserves_non_text_tags() {
        let raw = b"\"\x80\"";
        let req = download("https://a/", 1, raw).unwrap();
        let pin = req.resume.as_ref().unwrap();
        pin.validate(&req).unwrap();
        let mut fields = HeaderMap::new();
        fields.insert(ETAG, HeaderValue::from_bytes(raw).unwrap());
        fields.insert(CONTENT_RANGE, HeaderValue::from_static("bytes 1-2/3"));
        assert_eq!(
            pin.length(straumr_http_core::status::PARTIAL_CONTENT, &fields),
            Ok(2)
        );
        assert!(download("https://a/", 1, b"W/\"\x80\"").is_err());
    }

    proptest::proptest! {
        #[test]
        fn intervals_require_exact_coverage(a in 0u64..u64::MAX, b in proptest::num::u64::ANY,
            total in proptest::num::u64::ANY, offset in proptest::num::u64::ANY) {
            let req = download("https://a/",offset,"\"one\"").unwrap();
            let pin = req.resume.unwrap();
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
        let pin = download_sized("https://a/", 3, "\"\u{e9}\"", 6).unwrap();
        let pin = {
            pin.resume.as_ref().unwrap().validate(&pin).unwrap();
            pin.resume.unwrap()
        };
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
            Err(ResumeError::Status(straumr_http_core::status::OK))
        );
        let refused = straumr_http_core::status::RANGE_NOT_SATISFIABLE;
        assert_eq!(
            pin.length(refused, &whole),
            Err(ResumeError::Status(refused))
        );
        assert!(ResumeError::Status(refused).to_string().contains("416"));
        assert!(
            ResumeError::Multipart
                .to_string()
                .contains("multipart/byteranges")
        );
    }

    #[test]
    fn the_range_unit_is_case_insensitive_in_both_directions() {
        let pin = download_sized("https://a/", 3, "\"tag\"", 6)
            .unwrap()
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
                parse_acknowledgement(StatusCode::PERMANENT_REDIRECT, &headers, 6)
                    .ok()
                    .map(Prefix::next_offset),
                valid.then_some(3)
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
            let error = next_expected(&answer, 5).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Resume, "{ranges}");
        }
        let answer = json("{\"nextExpectedRanges\": [\"3-\", \"1-2\"]}");
        assert_eq!(next_expected(&answer, 5).unwrap().start, 1);
        let error = upload("https://a/", 0, 5, Body::empty()).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::Invalid);
    }
}
