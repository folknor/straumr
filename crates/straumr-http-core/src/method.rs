//! Exact HTTP methods at the API boundary. The scanner keeps a compact
//! classification alongside the span, so parsing never allocates a token.
pub use http::Method;

// Review this fast path when updating http.
macro_rules! methods {
    ($($kind:ident $name:ident $length:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Kind { $($kind,)+ Other }
        #[cfg(test)]
        const REGISTERED: [Method; Kind::Other as usize] = [$(Method::$name,)+];

        impl Kind {
            pub(crate) fn from_bytes(token: &[u8]) -> Self {
                $(const $name: &[u8] = stringify!($name).as_bytes();)+
                match token {
                    $($name => Self::$kind,)+
                    _ => Self::Other,
                }
            }
            pub(crate) fn announce_empty(self) -> bool {
                match self {
                    $(Self::$kind => $length,)+
                    Self::Other => false,
                }
            }
        }
    }
}
methods! {
    Get GET false,
    Head HEAD false,
    Post POST true,
    Put PUT true,
    Delete DELETE false,
    Connect CONNECT false,
    Options OPTIONS false,
    Trace TRACE false,
    Patch PATCH true,
    Query QUERY true,
}

/// Conditional retrieval of a representation. QUERY selects the result of
/// the supplied content (RFC 10008 sections 2.6 and 2.8). Like POST it
/// expects content even when empty (Table 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retrieval {
    WithRanges,
    Metadata,
}
impl Retrieval {
    pub fn for_method(method: &Method) -> Option<Self> {
        match Kind::from(method) {
            Kind::Get | Kind::Query => Some(Self::WithRanges),
            Kind::Head => Some(Self::Metadata),
            _ => None,
        }
    }
}

impl Kind {
    /// RFC 9110 sections 9.3.6 and 9.3.8. A tunnel is not request content.
    pub(crate) fn content_refusal(self) -> Option<crate::HttpRule> {
        match self {
            Self::Connect => Some(crate::HttpRule::ConnectBody),
            Self::Trace => Some(crate::HttpRule::TraceBody),
            _ => None,
        }
    }
}

impl From<Method> for Kind {
    fn from(method: Method) -> Self {
        Self::from(&method)
    }
}
impl From<&Method> for Kind {
    fn from(method: &Method) -> Self {
        Self::from_bytes(method.as_str().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_kinds_are_those_of_the_registry() {
        for (at, m) in REGISTERED.iter().enumerate() {
            assert_eq!(Kind::from(m) as usize, at);
            assert_eq!(
                Kind::from(m).announce_empty(),
                matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "QUERY")
            );
        }
        for other in [&b"COPY"[..], b"get"] {
            assert_eq!(Kind::from_bytes(other), Kind::Other);
        }
    }
    #[test]
    fn method_tokens_match_wire_grammar() {
        for b in 0..=255 {
            assert_eq!(
                Method::from_bytes(&[b]).is_ok(),
                crate::grammar::is_tchar(b)
            );
        }
        assert!(Method::from_bytes(b"").is_err());
        for method in [b"GET\r\n".as_slice(), b"GET /x", b"G\nET"] {
            assert!(Method::from_bytes(method).is_err());
        }
    }
}
