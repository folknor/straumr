//! Exact HTTP methods at the API boundary. The scanner keeps a compact
//! classification alongside the span, so parsing never allocates a token.
pub use http::Method;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Get,
    Head,
    Post,
    Put,
    Delete,
    Connect,
    Options,
    Trace,
    Patch,
    Other,
}
impl Kind {
    pub(crate) fn from_bytes(token: &[u8]) -> Self {
        match token {
            b"GET" => Self::Get,
            b"HEAD" => Self::Head,
            b"POST" => Self::Post,
            b"PUT" => Self::Put,
            b"DELETE" => Self::Delete,
            b"CONNECT" => Self::Connect,
            b"OPTIONS" => Self::Options,
            b"TRACE" => Self::Trace,
            b"PATCH" => Self::Patch,
            _ => Self::Other,
        }
    }

    #[cfg(feature = "client")]
    pub(crate) fn is_idempotent(self) -> bool {
        matches!(
            self,
            Self::Get | Self::Head | Self::Options | Self::Trace | Self::Put | Self::Delete
        )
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

const REGISTERED: [Method; 9] = [
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::DELETE,
    Method::CONNECT,
    Method::OPTIONS,
    Method::TRACE,
    Method::PATCH,
];

/// Exact, case-sensitive membership, including extension methods.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MethodSet {
    bits: u16,
    extensions: Vec<Method>,
}
impl MethodSet {
    pub fn of(methods: &[Method]) -> Self {
        let mut set = Self::default();
        for m in methods {
            set.insert(m);
        }
        set
    }
    pub fn insert(&mut self, method: &Method) {
        if let Some(i) = REGISTERED.iter().position(|m| m == method) {
            self.bits |= 1 << i;
        } else if let Err(i) = self
            .extensions
            .binary_search_by(|m| m.as_str().cmp(method.as_str()))
        {
            self.extensions.insert(i, method.clone());
        }
    }
    pub fn contains(&self, method: &Method) -> bool {
        if let Some(i) = REGISTERED.iter().position(|m| m == method) {
            self.bits & (1 << i) != 0
        } else {
            self.extensions
                .binary_search_by(|m| m.as_str().cmp(method.as_str()))
                .is_ok()
        }
    }
    pub fn allows(&self, method: &Method) -> bool {
        self.contains(method) || (*method == Method::HEAD && self.contains(&Method::GET))
    }
    pub fn is_empty(&self) -> bool {
        self.bits == 0 && self.extensions.is_empty()
    }
    /// Registered methods in registry order, then sorted extensions.
    /// GET implies HEAD.
    pub fn write_allow(&self, out: &mut Vec<u8>) {
        let mut first = true;
        for m in REGISTERED
            .iter()
            .filter(|m| self.allows(m))
            .chain(&self.extensions)
        {
            if !first {
                out.extend_from_slice(b", ");
            }
            first = false;
            out.extend_from_slice(m.as_str().as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn precise_membership_and_allow() {
        let mut set = MethodSet::of(&REGISTERED);
        let extension = Method::from_bytes(b"PROPFIND").unwrap();
        for m in &REGISTERED {
            assert!(set.contains(m));
            assert!(!MethodSet::default().contains(m));
            assert_eq!(
                Kind::from(m) as usize,
                REGISTERED.iter().position(|x| x == m).unwrap()
            );
        }
        set.insert(&extension);
        set.insert(&extension);
        assert!(set.contains(&extension));
        assert!(!set.contains(&Method::from_bytes(b"propfind").unwrap()));
        let mut out = Vec::new();
        set.write_allow(&mut out);
        assert_eq!(
            out,
            b"GET, HEAD, POST, PUT, DELETE, CONNECT, OPTIONS, TRACE, PATCH, PROPFIND"
        );
        assert!(MethodSet::of(&[Method::GET]).allows(&Method::HEAD));
        assert!(!MethodSet::of(&[Method::HEAD]).allows(&Method::GET));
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
