use std::fmt;
use straumr_http_core::{Hidden, grammar::hex_value};

/// Raw path captures by their route parameter names, in the order of the path.
#[derive(Default)]
pub struct Params(Vec<(String, String)>);

/// Shows the names and the lengths of the captures.
impl fmt::Debug for Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let captures = self.0.iter().map(|(name, value)| (name, RawPath(value)));
        f.debug_map().entries(captures).finish()
    }
}

impl Params {
    pub(super) fn from_captures<'a>(
        captures: impl IntoIterator<Item = crate::router::Capture<'a>>,
    ) -> Self {
        // No route has a name twice.
        let owned =
            |capture: crate::router::Capture<'_>| (capture.name.to_owned(), capture.raw.to_owned());
        Self(captures.into_iter().map(owned).collect())
    }
    #[cfg(feature = "extract")]
    pub(super) fn iter(&self) -> impl Iterator<Item = (&str, RawPath<'_>)> {
        self.0.iter().map(|(name, value)| (&**name, RawPath(value)))
    }

    pub fn get(&self, key: &str) -> Option<RawPath<'_>> {
        let mut captures = self.0.iter();
        captures.find_map(|(name, value)| (name == key).then_some(RawPath(value)))
    }
}

/// A raw URL path capture, which may span several segments.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RawPath<'a>(&'a str);

/// Shows the length: a path can hold a token, that of a reset link for one.
impl fmt::Debug for RawPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Hidden(self.0.as_bytes()).fmt(f)
    }
}

impl<'a> RawPath<'a> {
    /// Mark text taken from a raw URL path as still percent-encoded.
    pub const fn new(raw: &'a str) -> Self {
        Self(raw)
    }

    pub const fn as_str(self) -> &'a str {
        self.0
    }

    /// Decode the capture once as UTF-8. A plus sign stays literal.
    /// Filesystem lookups must validate each decoded segment separately.
    pub fn decode(self) -> Option<String> {
        let mut bytes = self.0.bytes();
        let mut data = Vec::new();
        while let Some(b) = bytes.next() {
            data.push(if b == b'%' {
                hex_value(bytes.next()?)? * 16 + hex_value(bytes.next()?)?
            } else {
                b
            });
        }
        String::from_utf8(data).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_names_and_lengths() {
        let params = Params::from_captures([crate::router::Capture {
            name: "token",
            raw: "s3cret",
        }]);
        assert_eq!(params.get("token").unwrap().as_str(), "s3cret");
        assert_eq!(format!("{params:?}"), r#"{"token": <6 bytes>}"#);
        assert_eq!(format!("{:?}", params.get("token")), "Some(<6 bytes>)");
    }
}
