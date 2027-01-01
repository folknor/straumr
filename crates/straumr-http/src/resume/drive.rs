use super::*;
/// A pinned empty PUT asking how much the server has stored.
pub fn probe(url: &str, total: CompleteLength) -> RequestBuilder<(), ResumeRequest> {
    put(
        url,
        ContentRange::unsatisfied(total.0).to_string(),
        Body::empty(),
    )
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
        .and_then(|range| {
            decimal(straumr_http_core::range::byte_set(range)?.strip_prefix("0-")?)?.checked_add(1)
        })
        .filter(|n| *n <= total.0)
        .and_then(NonZeroU64::new)
        .map(Prefix::Confirmed)
        .ok_or_else(|| failed(ResumeError::Offset))
}
