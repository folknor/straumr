//! Exact HTTP methods at the API boundary. The scanner keeps a compact
//! classification alongside the span, so parsing never allocates a token.
pub use http::Method;

// Review this fast path when updating http. Order also determines Allow.
macro_rules! methods {
    ($($kind:ident $name:ident $length:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Kind { $($kind,)+ Other }
        const REGISTERED: [Method; Kind::Other as usize] = [$(Method::$name,)+];
        const _: () = assert!(REGISTERED.len() <= u16::BITS as usize);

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
            #[cfg(feature = "client")]
            pub(crate) fn is_idempotent(self) -> bool {
                match self {
                    $(Self::$kind => Method::$name.is_idempotent(),)+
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
    Query QUERY false,
}

/// Handler to try after an exact method match fails on the same path.
#[must_use]
pub fn fallback_method(method: &Method) -> Option<Method> {
    (*method == Method::HEAD).then_some(Method::GET)
}

impl Kind {
    /// RFC 9110 sections 9.3.6 and 9.3.8. A tunnel is not request content.
    pub(crate) fn content_refusal(self) -> Option<crate::PeerError> {
        match self {
            Self::Connect => Some(crate::PeerError::ConnectBody),
            Self::Trace => Some(crate::PeerError::TraceBody),
            _ => None,
        }
    }

    fn bit(self) -> Option<usize> {
        (self != Self::Other).then_some(self as usize)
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
        if let Some(i) = Kind::from(method).bit() {
            self.bits |= 1 << i;
        } else if let Err(i) = self
            .extensions
            .binary_search_by(|m| m.as_str().cmp(method.as_str()))
        {
            self.extensions.insert(i, method.clone());
        }
    }
    pub fn contains(&self, method: &Method) -> bool {
        if let Some(i) = Kind::from(method).bit() {
            self.bits & (1 << i) != 0
        } else {
            self.extensions
                .binary_search_by(|m| m.as_str().cmp(method.as_str()))
                .is_ok()
        }
    }
    pub fn allows(&self, method: &Method) -> bool {
        self.contains(method) || fallback_method(method).is_some_and(|m| self.contains(&m))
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
        let extension = Method::from_bytes(b"COPY").unwrap();
        for m in &REGISTERED {
            assert!(set.contains(m));
            assert_eq!(
                Kind::from(m).announce_empty(),
                matches!(m.as_str(), "POST" | "PUT" | "PATCH")
            );
            assert!(!MethodSet::default().contains(m));
            assert_eq!(
                Kind::from(m) as usize,
                REGISTERED.iter().position(|x| x == m).unwrap()
            );
        }
        set.insert(&extension);
        set.insert(&extension);
        assert!(set.contains(&extension));
        assert!(!set.contains(&Method::from_bytes(b"copy").unwrap()));
        let mut out = Vec::new();
        set.write_allow(&mut out);
        assert_eq!(
            out,
            b"GET, HEAD, POST, PUT, DELETE, CONNECT, OPTIONS, TRACE, PATCH, QUERY, COPY"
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
