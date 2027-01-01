//! Conversion between borrowed wire fields and the owned HTTP API.
#[cfg(feature = "h2")]
use crate::h2::hpack::HeaderList;
use crate::{HeaderField, Headers, Status};
use http::{
    HeaderMap, HeaderName, HeaderValue,
    header::{InvalidHeaderName, InvalidHeaderValue},
};

/// A field value for an outgoing request.
/// Text and byte buffers are checked as HTTP field bytes. An existing
/// [`HeaderValue`] keeps its storage and its sensitivity.
pub trait HeaderInput: AsRef<[u8]> {
    /// Whether TRACE must refuse this value regardless of the field name.
    fn is_sensitive(&self) -> bool {
        false
    }

    /// Build the owned value with the same bytes and sensitivity.
    ///
    /// # Errors
    /// Returns an error if the bytes are invalid for an HTTP field value.
    fn header_value(&self) -> Result<HeaderValue, InvalidHeaderValue> {
        let mut value = HeaderValue::from_bytes(self.as_ref())?;
        value.set_sensitive(self.is_sensitive());
        Ok(value)
    }
}

impl HeaderInput for str {}
impl HeaderInput for String {}
impl HeaderInput for [u8] {}
impl HeaderInput for Vec<u8> {}
impl HeaderInput for bytes::Bytes {}
impl<const N: usize> HeaderInput for [u8; N] {}

impl HeaderInput for HeaderValue {
    fn is_sensitive(&self) -> bool {
        HeaderValue::is_sensitive(self)
    }

    fn header_value(&self) -> Result<HeaderValue, InvalidHeaderValue> {
        Ok(self.clone())
    }
}

impl<T: HeaderInput + ?Sized> HeaderInput for &T {
    fn is_sensitive(&self) -> bool {
        T::is_sensitive(*self)
    }

    fn header_value(&self) -> Result<HeaderValue, InvalidHeaderValue> {
        T::header_value(*self)
    }
}

impl From<Status> for http::StatusCode {
    fn from(status: Status) -> Self {
        Self::from_u16(status.as_u16()).expect("HTTP status in 100..=599")
    }
}
impl TryFrom<http::StatusCode> for Status {
    type Error = crate::HttpRule;
    fn try_from(code: http::StatusCode) -> Result<Self, Self::Error> {
        Self::new(code.as_u16()).ok_or(crate::HttpRule::InvalidStatus)
    }
}

/// A wire field cannot be represented in an owned header map.
pub enum HeaderMapError {
    Name {
        index: usize,
        source: InvalidHeaderName,
    },
    Value {
        index: usize,
        source: InvalidHeaderValue,
    },
    Capacity {
        index: usize,
    },
    Incomplete,
}
/// The errors of the `http` crate say no more than the variant does.
impl std::fmt::Debug for HeaderMapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (name, index) = match self {
            Self::Name { index, .. } => ("Name", index),
            Self::Value { index, .. } => ("Value", index),
            Self::Capacity { index } => ("Capacity", index),
            Self::Incomplete => return f.write_str("Incomplete"),
        };
        f.debug_struct(name).field("index", index).finish()
    }
}
impl std::fmt::Display for HeaderMapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Name { index, .. } => write!(f, "header map refused the name of field {index}"),
            Self::Value { index, .. } => write!(f, "header map refused the value of field {index}"),
            Self::Capacity { index } => write!(f, "header map filled before field {index}"),
            Self::Incomplete => f.write_str("the field section exceeded the decode budget"),
        }
    }
}
impl std::error::Error for HeaderMapError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Name { source, .. } => Some(source),
            Self::Value { source, .. } => Some(source),
            Self::Capacity { .. } | Self::Incomplete => None,
        }
    }
}
impl straumr_base::QuotesNobody for HeaderMapError {}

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
    for (index, field) in fields.enumerate() {
        if field.name.starts_with(b":") {
            continue;
        }
        let name = HeaderName::from_bytes(field.name)
            .map_err(|source| HeaderMapError::Name { index, source })?;
        let mut value = HeaderValue::from_bytes(field.value)
            .map_err(|source| HeaderMapError::Value { index, source })?;
        value.set_sensitive(field.sensitive || crate::fields::is_credential(&name));
        map.try_append(name, value)
            .map_err(|_| HeaderMapError::Capacity { index })?;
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
#[cfg(feature = "h2")]
impl TryFrom<crate::h2::hpack::CompleteSection<'_>> for HeaderMap {
    type Error = HeaderMapError;
    fn try_from(fields: crate::h2::hpack::CompleteSection<'_>) -> Result<Self, Self::Error> {
        collect(fields.iter())
    }
}
#[cfg(feature = "h2")]
impl TryFrom<&HeaderList> for HeaderMap {
    type Error = HeaderMapError;
    fn try_from(fields: &HeaderList) -> Result<Self, Self::Error> {
        let fields = fields.complete().ok_or(HeaderMapError::Incomplete)?;
        Self::try_from(fields)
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
            HeaderMapError::Name {
                index: 1,
                source: HeaderName::from_bytes(b" ").unwrap_err(),
            },
            HeaderMapError::Value {
                index: 1,
                source: HeaderValue::from_bytes(b"\n").unwrap_err(),
            },
        ] {
            let source = error.source().unwrap().to_string();
            assert!(!error.to_string().contains(&source), "{error} / {source}");
        }
    }
    #[test]
    #[cfg(feature = "h2")]
    fn map_errors_count_input_positions_including_pseudo_fields() {
        let mut fields = HeaderList::new(200);
        assert!(fields.push(HeaderField::new(b":status", b"200")));
        assert!(fields.push(HeaderField::new(b"bad name", b"secret")));
        let err = HeaderMap::try_from(&fields).unwrap_err();
        assert!(matches!(err, HeaderMapError::Name { index: 1, .. }));
        assert!(!format!("{err:?} {err}").contains("secret"));
    }
    #[test]
    #[cfg(feature = "h2")]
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
        assert!(cookies.iter().copied().all(HeaderValue::is_sensitive));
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
                (200..=599).contains(&code)
            );
            assert_eq!(
                crate::AnswerStatus::new(code).is_some(),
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
