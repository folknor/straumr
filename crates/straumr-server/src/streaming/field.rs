//! Reading fields that must occur at most once.
use crate::RequestMessage;

use crate::FieldError;
pub fn unique<'a>(h: &RequestMessage<'a>, name: &str) -> Result<Option<&'a str>, FieldError> {
    let mut fields = h.header_all(name);
    let first = fields.next();
    if fields.next().is_some() {
        return Err(FieldError::Duplicate);
    }
    first
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| FieldError::NonText)
}

/// Only the bytes before the first parameter. Callers choose their own
/// whitespace and validation policy for this view.
#[cfg(any(
    feature = "compression",
    feature = "files",
    feature = "json",
    feature = "form",
    feature = "multipart"
))]
pub(crate) fn essence(value: &[u8]) -> &[u8] {
    value.split(|b| *b == b';').next().unwrap_or_default()
}
