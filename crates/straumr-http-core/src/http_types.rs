//! Conversion between borrowed wire fields and the owned HTTP API.
use crate::{
    Headers, Status,
    h2::hpack::{HeaderField, HeaderList},
};
use http::{
    HeaderMap, HeaderName, HeaderValue,
    header::{InvalidHeaderName, InvalidHeaderValue},
};

impl From<Status> for http::StatusCode {
    fn from(status: Status) -> Self {
        Self::from_u16(status.as_u16()).expect("HTTP status in 100..=599")
    }
}
impl TryFrom<http::StatusCode> for Status {
    type Error = crate::PeerError;
    fn try_from(code: http::StatusCode) -> Result<Self, Self::Error> {
        Self::new(code.as_u16()).ok_or(crate::PeerError::InvalidStatus)
    }
}

/// A wire field cannot be represented in an owned header map.
#[derive(Debug)]
#[non_exhaustive]
pub enum HeaderMapError {
    Name(InvalidHeaderName),
    Value(InvalidHeaderValue),
    /// There are more fields than a map holds.
    Capacity,
    /// The decode budget discarded part of the section.
    Incomplete,
}

impl std::fmt::Display for HeaderMapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Name(_) => "a header map does not take the name of a field",
            Self::Value(_) => "a header map does not take the value of a field",
            Self::Incomplete => "the field section exceeded the decode budget",
            Self::Capacity => "a header map does not hold so many fields",
        })
    }
}

impl std::error::Error for HeaderMapError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Name(error) => Some(error),
            Self::Value(error) => Some(error),
            Self::Capacity | Self::Incomplete => None,
        }
    }
}

impl<'a> From<(&'a HeaderName, &'a HeaderValue)> for HeaderField<'a> {
    fn from((name, value): (&'a HeaderName, &'a HeaderValue)) -> Self {
        Self {
            name: name.as_str().as_bytes(),
            value: value.as_bytes(),
            sensitive: value.is_sensitive(),
        }
    }
}

fn collect<'a>(fields: impl Iterator<Item = HeaderField<'a>>) -> Result<HeaderMap, HeaderMapError> {
    let mut map = HeaderMap::new();
    for field in fields {
        let name = HeaderName::from_bytes(field.name).map_err(HeaderMapError::Name)?;
        let mut value = HeaderValue::from_bytes(field.value).map_err(HeaderMapError::Value)?;
        value.set_sensitive(field.sensitive || crate::fields::is_credential(&name));
        map.try_append(name, value)
            .map_err(|_| HeaderMapError::Capacity)?;
    }
    Ok(map)
}

impl TryFrom<Headers<'_>> for HeaderMap {
    type Error = HeaderMapError;
    fn try_from(fields: Headers<'_>) -> Result<Self, Self::Error> {
        collect(fields.map(|(name, value)| HeaderField::new(name.as_bytes(), value)))
    }
}

/// Copy regular fields only. The connection engine validates pseudo-fields
/// separately and exposes their values on the corresponding event.
impl TryFrom<&HeaderList> for HeaderMap {
    type Error = HeaderMapError;
    fn try_from(fields: &HeaderList) -> Result<Self, Self::Error> {
        let fields = fields.complete().ok_or(HeaderMapError::Incomplete)?;
        collect(fields.iter().filter(|field| !field.name.starts_with(b":")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Whoever prints the chain reads nothing twice.
    #[test]
    fn a_field_that_a_map_refuses_is_said_once() {
        use std::error::Error;
        for error in [
            HeaderMapError::Name(HeaderName::from_bytes(b" ").unwrap_err()),
            HeaderMapError::Value(HeaderValue::from_bytes(b"\n").unwrap_err()),
        ] {
            let source = error.source().unwrap().to_string();
            assert!(!error.to_string().contains(&source), "{error} / {source}");
        }
    }
    #[test]
    fn regular_fields_keep_order_and_sensitivity_and_never_truncate() {
        let mut list = HeaderList::new(256);
        assert!(list.push(HeaderField::new(b":status", b"200")));
        assert!(list.push(HeaderField::new(b"set-cookie", b"a=1")));
        assert!(list.push(HeaderField::new(b"set-cookie", b"b=2")));
        assert!(list.push(HeaderField::sensitive(b"x-custom", b"private")));
        let map = HeaderMap::try_from(&list).unwrap();
        assert_eq!(map.len(), 3);
        let cookies = map.get_all("set-cookie").iter().collect::<Vec<_>>();
        assert_eq!(cookies, ["a=1", "b=2"]);
        assert!(cookies.iter().all(|v| v.is_sensitive()));
        let custom = map.iter().find(|(name, _)| *name == "x-custom").unwrap();
        assert!(HeaderField::from(custom).sensitive);
        assert!(!list.push(HeaderField::new(b"x", &[0; 256])));
        assert!(matches!(
            HeaderMap::try_from(&list),
            Err(HeaderMapError::Incomplete)
        ));
    }

    #[test]
    fn status_conversion_observes_the_narrower_wire_range() {
        for code in 100..=999 {
            let http = http::StatusCode::from_u16(code).unwrap();
            let status = Status::try_from(http);
            assert_eq!(status.is_ok(), code <= 599);
            if let Ok(status) = status {
                assert_eq!(http::StatusCode::from(status), http);
            }
            assert_eq!(
                crate::FinalStatus::new(code).is_some(),
                code == 101 || (200..=599).contains(&code)
            );
            assert_eq!(
                crate::InterimStatus::new(code).is_some(),
                (102..=199).contains(&code)
            );
            assert_eq!(
                crate::RefusalStatus::new(code).is_some(),
                (400..=599).contains(&code)
            );
        }
    }
}
