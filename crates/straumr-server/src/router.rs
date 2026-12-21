//! Method and raw path matching, with named segment captures.

use crate::{Method, MethodSet, RequestHead, Response};
use std::collections::BTreeSet;

/// A route table with literal segments and `:name` captures.
/// Literal segments take precedence over captures from left to right.
#[derive(Debug)]
pub struct Router<T> {
    routes: Vec<Route<T>>,
}

#[derive(Debug)]
struct Route<T> {
    method: String,
    pattern: Vec<Segment>,
    value: T,
}

#[derive(Debug)]
enum Segment {
    Literal(String),
    Param(String),
    Rest(String),
}

impl Segment {
    fn same_shape(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Literal(a), Self::Literal(b)) => a == b,
            (Self::Param(_), Self::Param(_)) | (Self::Rest(_), Self::Rest(_)) => true,
            _ => false,
        }
    }
}

impl<T> Default for Router<T> {
    fn default() -> Self {
        Self { routes: Vec::new() }
    }
}

/// A route match with named, percent-encoded parameter values.
pub struct Matched<'a, T> {
    pub value: &'a T,
    pub params: Vec<(&'a str, &'a str)>,
}

impl<T> Router<T> {
    /// Add a route. A duplicate method and path shape replaces the prior route.
    pub fn insert(&mut self, method: &str, pattern: &str, value: T) {
        self.add(method, pattern, value, false);
    }

    // Only App supports terminal rest captures and rejects duplicate routes.
    #[cfg(feature = "web")]
    pub(crate) fn insert_app(&mut self, method: &str, pattern: &str, value: T) {
        self.add(method, pattern, value, true);
    }

    fn add(&mut self, method: &str, pattern: &str, value: T, app: bool) {
        assert!(
            straumr_http_core::grammar::is_token(method.as_bytes()),
            "invalid route method"
        );
        assert!(
            pattern.starts_with('/')
                && straumr_http_core::grammar::is_target_chars(pattern.as_bytes())
                && !pattern.contains('?'),
            "invalid route pattern"
        );
        assert!(
            pattern.split('/').all(|part| part != ":"),
            "empty route parameter name"
        );
        let mut parts = pattern.split('/').peekable();
        let mut pattern = Vec::new();
        while let Some(part) = parts.next() {
            pattern.push(if let Some(name) = part.strip_prefix(':') {
                Segment::Param(name.into())
            } else if app && let Some(name) = part.strip_prefix('*') {
                assert!(
                    !name.is_empty() && parts.peek().is_none(),
                    "invalid rest capture"
                );
                Segment::Rest(name.into())
            } else {
                Segment::Literal(part.into())
            });
        }
        if let Some(i) = self.routes.iter().position(|route| {
            route.method == method
                && route.pattern.len() == pattern.len()
                && route
                    .pattern
                    .iter()
                    .zip(&pattern)
                    .all(|(a, b)| a.same_shape(b))
        }) {
            assert!(!app, "duplicate route");
            self.routes.remove(i);
        }
        self.routes.push(Route {
            method: method.into(),
            pattern,
            value,
        });
    }

    /// Match the request, or produce the 404 or 405 response.
    #[allow(clippy::result_large_err)]
    pub fn resolve<'a>(&'a self, request: &RequestHead<'a>) -> Result<Matched<'a, T>, Response> {
        let mut allowed = MethodSet::EMPTY;
        let mut extensions = BTreeSet::new();
        let mut best = None;
        for route in &self.routes {
            let mut path = request.path();
            let mut params = Vec::new();
            let mut rank = Vec::new();
            let mut done = false;
            let matches = route.pattern.iter().all(|segment| {
                if done {
                    return false;
                }
                if let Segment::Rest(name) = segment {
                    params.push((name.as_str(), path));
                    rank.push(0);
                    done = true;
                    return true;
                }
                let value = if let Some((v, rest)) = path.split_once('/') {
                    path = rest;
                    v
                } else {
                    done = true;
                    path
                };
                match segment {
                    Segment::Param(name) => {
                        params.push((name.as_str(), value));
                        rank.push(1);
                        !value.is_empty()
                    }
                    Segment::Literal(literal) => {
                        rank.push(2);
                        literal == value
                    }
                    Segment::Rest(_) => unreachable!(),
                }
            }) && done;
            if matches {
                let method = Method::from_bytes(route.method.as_bytes());
                let methods = MethodSet::EMPTY.with(method);
                if method == Method::Other {
                    extensions.insert(route.method.as_str());
                } else {
                    allowed = allowed.union(methods);
                }
                let exact = request.method_str() == route.method;
                let rank = (rank, exact);
                if (exact || (method != Method::Other && methods.allows(request.method())))
                    && best.as_ref().is_none_or(|(previous, _)| rank > *previous)
                {
                    best = Some((
                        rank,
                        Matched {
                            value: &route.value,
                            params,
                        },
                    ));
                }
            }
        }
        if let Some((_, matched)) = best {
            return Ok(matched);
        }
        if allowed.is_empty() && extensions.is_empty() {
            return Err(Response::new(404));
        }
        let mut value = Vec::new();
        allowed.write_allow(&mut value);
        for name in extensions {
            if !value.is_empty() {
                value.extend_from_slice(b", ");
            }
            value.extend_from_slice(name.as_bytes());
        }
        Err(Response::new(405).header("allow", value))
    }
}
