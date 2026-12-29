use crate::router::{Capture, CaptureKind};
use std::{fmt, sync::Arc};
use straumr_http_core::{Hidden, grammar::hex_value};

struct OwnedCapture {
    name: Arc<str>,
    kind: CaptureKind,
    raw: String,
}

#[cfg(feature = "extract")]
pub(super) struct Decoded {
    pub name: Arc<str>,
    pub value: String,
}

/// Raw path captures by their route parameter names, in the order of the path.
#[derive(Default)]
pub struct Params {
    captures: Vec<OwnedCapture>,
    #[cfg(feature = "extract")]
    decoded: std::sync::OnceLock<Option<Vec<Decoded>>>,
}

/// Shows the names and the lengths of the captures.
impl fmt::Debug for Params {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let captures = self.captures.iter().map(|c| (&c.name, RawPath(&c.raw)));
        f.debug_map().entries(captures).finish()
    }
}

impl Params {
    pub(super) fn from_captures<'a>(captures: impl IntoIterator<Item = Capture<'a>>) -> Self {
        let captures = captures
            .into_iter()
            .map(|c| OwnedCapture {
                name: Arc::clone(c.name),
                kind: c.kind,
                raw: c.raw.to_owned(),
            })
            .collect();
        Self {
            captures,
            #[cfg(feature = "extract")]
            decoded: Default::default(),
        }
    }

    #[cfg(feature = "extract")]
    pub(super) fn decoded(&self) -> Option<&[Decoded]> {
        self.decoded
            .get_or_init(|| {
                self.captures
                    .iter()
                    .map(|c| {
                        Some(Decoded {
                            name: Arc::clone(&c.name),
                            value: RawPath(&c.raw).decode()?,
                        })
                    })
                    .collect()
            })
            .as_deref()
    }

    fn capture(&self, key: &str) -> Option<&OwnedCapture> {
        self.captures.iter().find(|c| &*c.name == key)
    }
    pub fn get(&self, key: &str) -> Option<RawPath<'_>> {
        Some(RawPath(&self.capture(key)?.raw))
    }
    pub fn kind(&self, key: &str) -> Option<CaptureKind> {
        Some(self.capture(key)?.kind)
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
            name: &Arc::from("token"),
            kind: CaptureKind::Rest,
            raw: "s3cret",
        }]);
        assert_eq!(params.kind("token"), Some(CaptureKind::Rest));
        #[cfg(feature = "extract")]
        {
            let first = params.decoded().unwrap();
            assert_eq!(first[0].value, "s3cret");
            assert!(std::ptr::eq(first, params.decoded().unwrap()));
        }
        assert_eq!(params.get("token").unwrap().as_str(), "s3cret");
        assert_eq!(format!("{params:?}"), r#"{"token": <6 bytes>}"#);
        assert_eq!(format!("{:?}", params.get("token")), "Some(<6 bytes>)");
    }
}
