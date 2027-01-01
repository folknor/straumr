use super::*;
/// Also pin the complete length learned from the original response.
pub fn download_sized(
    url: &str,
    offset: ByteOffset,
    etag: impl HeaderInput,
    total: CompleteLength,
) -> RequestBuilder<(), ResumeRequest> {
    if offset.0 >= total.0 {
        return RequestBuilder::detached(Err(Unbuilt::Invalid(BuildError::ResumeOffset).into()));
    }
    RequestBuilder::detached(pinned(url, offset, etag, Some(total)))
}
/// Reject a 200 restart before returning any bytes to an appending caller.
/// Supply the strong ETag as received, including quotes and any non-text bytes.
pub fn download(
    url: &str,
    offset: ByteOffset,
    etag: impl HeaderInput,
) -> RequestBuilder<(), ResumeRequest> {
    RequestBuilder::detached(pinned(url, offset, etag, None))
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
        .filter(|v| straumr_http_core::StrongTag::parse(v.as_bytes()).is_some())
        .ok_or(Unbuilt::Invalid(BuildError::EntityTag))?;
    let r = Request::get(url)
        .range(offset.0, None)
        .header(
            "accept-encoding",
            straumr_http_core::ContentCoding::Identity.token(),
        )
        .header("if-range", &etag)
        .redirects(Redirect::Manual)
        .build()?;
    let resume = Some(Download {
        offset,
        etag,
        total,
    });
    Ok(ResumeRequest(Outgoing { request: r, resume }))
}
