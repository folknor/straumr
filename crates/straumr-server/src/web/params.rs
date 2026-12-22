use std::{collections::HashMap, fmt};

/// Raw path captures keyed by their route parameter names.
#[derive(Default)]
pub struct Params(HashMap<String, String>);

/// Shows the names and the lengths of the captures.
impl fmt::Debug for Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let captures = self.0.iter().map(|(name, value)| (name, RawPath(value)));
        f.debug_map().entries(captures).finish()
    }
}

impl Params {
    pub(super) fn from_captures<'a>(
        captures: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Self {
        let mut params = HashMap::new();
        for (key, value) in captures {
            params
                .entry(key.to_owned())
                .or_insert_with(|| value.to_owned());
        }
        Self(params)
    }

    pub fn get(&self, key: &str) -> Option<RawPath<'_>> {
        self.0.get(key).map(|value| RawPath::new(value))
    }
}

/// A raw URL path capture, which may span several segments.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RawPath<'a>(&'a str);

/// Shows the length: a path can hold a token, that of a reset link for one.
impl fmt::Debug for RawPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} bytes>", self.0.len())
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
            let hex = |b: u8| (b as char).to_digit(16).and_then(|n| u8::try_from(n).ok());
            data.push(if b == b'%' {
                hex(bytes.next()?)? * 16 + hex(bytes.next()?)?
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
        let params = Params::from_captures([("token", "s3cret")]);
        assert_eq!(params.get("token").unwrap().as_str(), "s3cret");
        assert_eq!(format!("{params:?}"), r#"{"token": <6 bytes>}"#);
        assert_eq!(format!("{:?}", params.get("token")), "Some(<6 bytes>)");
    }
}
