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
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Resume);
    }
    s.parse().map_err(|_| Error::Resume)
}
fn single(headers: &HeaderMap, name: HeaderName) -> Result<&str> {
    let mut values = headers.get_all(name).iter();
    let v = values.next().ok_or(Error::Resume)?;
    if values.next().is_some() {
        return Err(Error::Resume);
    }
    v.to_str().map_err(|_| Error::Resume)
}
/// Reject a 200 restart before returning any bytes to an appending caller.
pub fn download(url: &str, offset: u64, etag: &str) -> Result<Request> {
    if !tag(etag.as_bytes()) {
        return Err(Error::Resume);
    }
    let mut r = Request::get(url)?
        .range(offset, None)?
        .header("if-range", etag)?;
    r.redirects = Some(Redirect::Manual);
    Ok(r)
}
pub(super) fn check(sent: &HeaderMap, status: u16, h: &HeaderMap) -> Result<Option<u64>> {
    if !sent.contains_key(IF_RANGE) {
        return Ok(None);
    }
    let etag = single(sent, IF_RANGE)?;
    let offset = single(sent, RANGE)?
        .strip_prefix("bytes=")
        .and_then(|s| s.strip_suffix('-'))
        .ok_or(Error::Resume)?;
    if status != 206
        || !tag(etag.as_bytes())
        || single(h, ETAG)? != etag
        || h.contains_key(CONTENT_ENCODING)
            && !single(h, CONTENT_ENCODING)?.eq_ignore_ascii_case("identity")
    {
        return Err(Error::Resume);
    }
    let (range, total) = single(h, CONTENT_RANGE)?
        .strip_prefix("bytes ")
        .and_then(|s| s.split_once('/'))
        .ok_or(Error::Resume)?;
    let (a, b) = range.split_once('-').ok_or(Error::Resume)?;
    let (a, b, total) = (decimal(a)?, decimal(b)?, decimal(total)?);
    if a != decimal(offset)? || a > b || b.checked_add(1) != Some(total) {
        return Err(Error::Resume);
    }
    let len = total - a;
    if h.contains_key(CONTENT_LENGTH) && decimal(single(h, CONTENT_LENGTH)?)? != len {
        return Err(Error::Resume);
    }
    Ok(Some(len))
}

fn put(url: &str, range: String, body: Body) -> Result<Request> {
    let mut r = Request::new(Method::PUT, url)?
        .header("content-range", range)?
        .body(body);
    r.redirects = Some(Redirect::Manual);
    Ok(r)
}
pub fn upload(url: &str, offset: u64, total: u64, chunk: Body) -> Result<Request> {
    let size = chunk.length.ok_or(Error::Resume)?;
    let next = offset
        .checked_add(size)
        .filter(|n| *n <= total && *n > offset)
        .ok_or(Error::Resume)?;
    put(url, format!("bytes {offset}-{}/{total}", next - 1), chunk)
}
pub fn probe(url: &str, total: u64) -> Result<Request> {
    put(url, format!("bytes */{total}"), Body::empty())
}
/// Google Drive style 308. A missing Range means no bytes persisted.
pub fn acknowledged(headers: &HeaderMap, total: u64) -> Result<u64> {
    if headers.contains_key(LOCATION) {
        return Err(Error::Resume);
    }
    if !headers.contains_key(RANGE) {
        return Ok(0);
    }
    let end = decimal(
        single(headers, RANGE)?
            .strip_prefix("bytes=0-")
            .ok_or(Error::Resume)?,
    )?;
    end.checked_add(1)
        .filter(|n| *n <= total)
        .ok_or(Error::Resume)
}
/// Graph can report multiple gaps. Resume at the earliest one.
pub fn next_expected(json: &serde_json::Value, total: u64) -> Result<u64> {
    let mut next = total;
    for v in json["nextExpectedRanges"].as_array().ok_or(Error::Resume)? {
        let (a, b) = v
            .as_str()
            .and_then(|s| s.split_once('-'))
            .ok_or(Error::Resume)?;
        let start = decimal(a)?;
        if start >= total || !b.is_empty() && !(start..total).contains(&decimal(b)?) {
            return Err(Error::Resume);
        }
        next = next.min(start);
    }
    if next == total {
        return Err(Error::Resume);
    }
    Ok(next)
}
