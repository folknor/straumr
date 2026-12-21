//! Resume from server-confirmed offsets only. The application owns persistence,
//! retries, provider session creation and the identity of the local file.
use super::*;

fn tag(value: &[u8]) -> bool {
    value.len() >= 2
        && value[0] == b'"'
        && value[value.len() - 1] == b'"'
        && value[1..value.len() - 1]
            .iter()
            .all(|b| *b > 32 && *b != 127 && *b != b'"')
}
fn decimal(s: &str) -> Result<u64> {
    straumr_http_core::grammar::parse_decimal(s.as_bytes()).ok_or(Error::new(ErrorKind::Resume))
}
fn single(headers: &HeaderMap, name: HeaderName) -> Result<&str> {
    let mut values = headers.get_all(name).iter();
    let v = values.next().ok_or(Error::new(ErrorKind::Resume))?;
    if values.next().is_some() {
        return Err(Error::new(ErrorKind::Resume));
    }
    v.to_str().map_err(|_| Error::new(ErrorKind::Resume))
}
#[derive(Clone)]
pub(crate) struct Download {
    url: Url,
    offset: u64,
    etag: String,
    total: Option<u64>,
}
/// Also pin the complete length learned from the original response.
pub fn download_sized(url: &str, offset: u64, etag: &str, total: u64) -> Result<Request> {
    if offset >= total {
        return Err(Error::new(ErrorKind::Resume));
    }
    let mut req = download(url, offset, etag)?;
    req.resume.as_mut().unwrap().total = Some(total);
    Ok(req)
}
/// Reject a 200 restart before returning any bytes to an appending caller.
pub fn download(url: &str, offset: u64, etag: &str) -> Result<Request> {
    if !tag(etag.as_bytes()) {
        return Err(Error::new(ErrorKind::Resume));
    }
    let mut r = Request::get(url)?
        .range(offset, None)?
        .header(
            "accept-encoding",
            straumr_http_core::ContentCoding::Identity.token(),
        )?
        .header("if-range", etag)?;
    r.url.set_fragment(None);
    r.resume = Some(Download {
        url: r.url.clone(),
        offset,
        etag: etag.to_owned(),
        total: None,
    });
    r.redirects = Some(Redirect::Manual);
    Ok(r)
}
impl Download {
    pub(super) fn validate(&self, req: &Request) -> Result<()> {
        if req.url != self.url
            || req.method != Method::GET
            || !req.body.is_empty()
            || !matches!(req.redirects, Some(Redirect::Manual))
            || single(&req.headers, IF_RANGE)? != self.etag
            || single(&req.headers, RANGE)? != format!("bytes={}-", self.offset)
            || !single(&req.headers, ACCEPT_ENCODING)?
                .eq_ignore_ascii_case(straumr_http_core::ContentCoding::Identity.token())
        {
            return Err(Error::new(ErrorKind::Resume));
        }
        Ok(())
    }
    pub(super) fn expected(&self, status: straumr_http_core::Status, h: &HeaderMap) -> Result<u64> {
        if status != 206
            || single(h, ETAG)? != self.etag
            || h.contains_key(CONTENT_ENCODING)
                && !single(h, CONTENT_ENCODING)?
                    .eq_ignore_ascii_case(straumr_http_core::ContentCoding::Identity.token())
        {
            return Err(Error::new(ErrorKind::Resume));
        }
        let (range, total) = single(h, CONTENT_RANGE)?
            .strip_prefix("bytes ")
            .and_then(|s| s.split_once('/'))
            .ok_or(Error::new(ErrorKind::Resume))?;
        let (a, b) = range.split_once('-').ok_or(Error::new(ErrorKind::Resume))?;
        let (a, b, total) = (decimal(a)?, decimal(b)?, decimal(total)?);
        if a != self.offset || a > b || b.checked_add(1) != Some(total) {
            return Err(Error::new(ErrorKind::Resume));
        }
        if self.total.is_some_and(|n| n != total)
            || h.contains_key(CONTENT_TYPE)
                && single(h, CONTENT_TYPE)?
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .eq_ignore_ascii_case("multipart/byteranges")
        {
            return Err(Error::new(ErrorKind::Resume));
        }
        let len = total - a;
        if h.contains_key(CONTENT_LENGTH) && decimal(single(h, CONTENT_LENGTH)?)? != len {
            return Err(Error::new(ErrorKind::Resume));
        }
        Ok(len)
    }
}

fn put(url: &str, range: String, body: Body) -> Result<Request> {
    let mut r = Request::new(Method::PUT, url)?
        .header("content-range", range)?
        .body(body);
    r.redirects = Some(Redirect::Manual);
    Ok(r)
}
pub fn upload(url: &str, offset: u64, total: u64, chunk: Body) -> Result<Request> {
    let size = chunk.length.ok_or(Error::new(ErrorKind::Resume))?;
    let next = offset
        .checked_add(size)
        .filter(|n| *n <= total && *n > offset)
        .ok_or(Error::new(ErrorKind::Resume))?;
    put(url, format!("bytes {offset}-{}/{total}", next - 1), chunk)
}
pub fn probe(url: &str, total: u64) -> Result<Request> {
    put(url, format!("bytes */{total}"), Body::empty())
}
/// Google Drive style 308. A missing Range means no bytes persisted.
pub fn acknowledged(headers: &HeaderMap, total: u64) -> Result<u64> {
    if headers.contains_key(LOCATION) {
        return Err(Error::new(ErrorKind::Resume));
    }
    if !headers.contains_key(RANGE) {
        return Ok(0);
    }
    let end = decimal(
        single(headers, RANGE)?
            .strip_prefix("bytes=0-")
            .ok_or(Error::new(ErrorKind::Resume))?,
    )?;
    end.checked_add(1)
        .filter(|n| *n <= total)
        .ok_or(Error::new(ErrorKind::Resume))
}
/// Graph can report multiple gaps. Resume at the earliest one.
pub fn next_expected(json: &serde_json::Value, total: u64) -> Result<u64> {
    let mut next = total;
    for v in json["nextExpectedRanges"]
        .as_array()
        .ok_or(Error::new(ErrorKind::Resume))?
    {
        let (a, b) = v
            .as_str()
            .and_then(|s| s.split_once('-'))
            .ok_or(Error::new(ErrorKind::Resume))?;
        let start = decimal(a)?;
        if start >= total || !b.is_empty() && !(start..total).contains(&decimal(b)?) {
            return Err(Error::new(ErrorKind::Resume));
        }
        next = next.min(start);
    }
    if next == total {
        return Err(Error::new(ErrorKind::Resume));
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
