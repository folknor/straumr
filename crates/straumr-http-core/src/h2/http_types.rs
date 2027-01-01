//! Conversion of decoded field sections to the owned HTTP API.

use super::hpack::{CompleteSection, HeaderList};
use crate::{HeaderMapError, http_types::collect};
use http::HeaderMap;

/// Copy regular fields only. The connection engine validates pseudo-fields
/// separately and exposes their values on the corresponding event.
impl TryFrom<CompleteSection<'_>> for HeaderMap {
    type Error = HeaderMapError;
    fn try_from(fields: CompleteSection<'_>) -> Result<Self, Self::Error> {
        collect(fields.iter())
    }
}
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
    use crate::HeaderField;
    use http::HeaderValue;

    #[test]
    fn map_errors_count_input_positions_including_pseudo_fields() {
        let mut fields = HeaderList::new(200);
        assert!(fields.push(HeaderField::new(b":status", b"200")));
        assert!(fields.push(HeaderField::new(b"bad name", b"secret")));
        let err = HeaderMap::try_from(&fields).unwrap_err();
        assert!(matches!(err, HeaderMapError::Name { index: 1, .. }));
        assert!(!format!("{err:?} {err}").contains("secret"));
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
        assert!(cookies.iter().copied().all(HeaderValue::is_sensitive));
        let custom = map.iter().find(|(name, _)| *name == "x-custom").unwrap();
        assert!(HeaderField::from(custom).sensitive);
        assert!(!list.push(HeaderField::new(b"x", &[0; 256])));
        assert!(matches!(
            HeaderMap::try_from(&list),
            Err(HeaderMapError::Incomplete)
        ));
    }
}
