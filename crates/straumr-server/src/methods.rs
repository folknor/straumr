//! Which methods a path takes, and how that is told to a client.
use crate::Method;

/// The server uses this order for Allow and this membership for redaction in the stub.
/// The HTTP scanner classifies wire tokens independently for framing rules.
pub(crate) const REGISTERED: &[Method] = &[
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::DELETE,
    Method::CONNECT,
    Method::OPTIONS,
    Method::TRACE,
    Method::PATCH,
    Method::QUERY,
];
const _: () = assert!(REGISTERED.len() <= u16::BITS as usize);

#[cfg(feature = "web")]
pub(crate) use routing::{MethodSet, fallback_method};
#[cfg(feature = "web")]
mod routing {
    use super::{Method, REGISTERED};
    fn bit(method: &Method) -> Option<u16> {
        let at = REGISTERED.iter().position(|m| m == method)?;
        Some(1 << at)
    }

    /// The method whose handler answers on the same path if there is none for `method` itself.
    pub(crate) fn fallback_method(method: &Method) -> Option<Method> {
        (*method == Method::HEAD).then_some(Method::GET)
    }

    /// Exact, case-sensitive membership, including extension methods.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(crate) struct MethodSet {
        bits: u16,
        extensions: Vec<Method>,
    }
    impl MethodSet {
        #[cfg(any(test, feature = "files"))]
        pub(crate) fn of(methods: &[Method]) -> Self {
            let mut set = Self::default();
            for m in methods {
                set.insert(m);
            }
            set
        }
        pub(crate) fn insert(&mut self, method: &Method) {
            if let Some(bit) = bit(method) {
                self.bits |= bit;
            } else if let Err(i) = self.extension(method) {
                self.extensions.insert(i, method.clone());
            }
        }
        fn extension(&self, method: &Method) -> Result<usize, usize> {
            self.extensions
                .binary_search_by(|m| m.as_str().cmp(method.as_str()))
        }
        fn contains(&self, method: &Method) -> bool {
            match bit(method) {
                Some(bit) => self.bits & bit != 0,
                None => self.extension(method).is_ok(),
            }
        }
        pub(crate) fn allows(&self, method: &Method) -> bool {
            self.contains(method) || fallback_method(method).is_some_and(|m| self.contains(&m))
        }
        pub(crate) fn is_empty(&self) -> bool {
            self.bits == 0 && self.extensions.is_empty()
        }
        /// The value of `Allow`: registered methods in the order of the table, then sorted
        /// extensions. GET implies HEAD.
        pub(crate) fn allow(&self) -> String {
            let all = REGISTERED
                .iter()
                .filter(|m| self.allows(m))
                .chain(&self.extensions);
            all.map(Method::as_str).collect::<Vec<_>>().join(", ")
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn precise_membership_and_allow() {
            let mut set = MethodSet::of(REGISTERED);
            let extension = Method::from_bytes(b"COPY").unwrap();
            for m in REGISTERED {
                assert!(set.contains(m));
                assert!(!MethodSet::default().contains(m));
            }
            set.insert(&extension);
            set.insert(&extension);
            assert!(set.contains(&extension));
            assert!(!set.contains(&Method::from_bytes(b"copy").unwrap()));
            assert_eq!(
                set.allow(),
                "GET, HEAD, POST, PUT, DELETE, CONNECT, OPTIONS, TRACE, PATCH, QUERY, COPY"
            );
            assert!(MethodSet::of(&[Method::GET]).allows(&Method::HEAD));
            assert!(!MethodSet::of(&[Method::HEAD]).allows(&Method::GET));
        }
    }
}
