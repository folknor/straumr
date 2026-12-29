//! Reading fields that must occur at most once.
use crate::RequestHead;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FieldError {
    Duplicate,
    NonText,
    Malformed,
    Unsupported,
}
impl std::fmt::Display for FieldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Duplicate => "repeated HTTP field or parameter",
            Self::NonText => "HTTP field is not UTF-8",
            Self::Malformed => "malformed HTTP field",
            Self::Unsupported => "unsupported HTTP field value",
        })
    }
}
impl std::error::Error for FieldError {}

pub fn unique<'a>(h: &RequestHead<'a>, name: &str) -> Result<Option<&'a str>, FieldError> {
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
