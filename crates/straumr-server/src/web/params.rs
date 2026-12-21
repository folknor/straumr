use std::collections::HashMap;

/// Raw path captures keyed by their route parameter names.
#[derive(Debug, Default)]
pub struct Params(HashMap<String, String>);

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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawPath<'a>(&'a str);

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
