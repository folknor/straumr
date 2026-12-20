//! Method and raw path matching, with named segment captures.

use crate::{RequestHead, Response};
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
    pattern: String,
    value: T,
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
        assert!(
            crate::scan::is_token(method.as_bytes()),
            "invalid route method"
        );
        assert!(
            pattern.starts_with('/')
                && crate::scan::is_target_chars(pattern.as_bytes())
                && !pattern.contains('?'),
            "invalid route pattern"
        );
        assert!(
            pattern.split('/').all(|part| part != ":"),
            "empty route parameter name"
        );
        let parts = |part: &str| part.starts_with(':');
        self.routes.retain(|route| {
            route.method != method
                || route.pattern.split('/').count() != pattern.split('/').count()
                || !route
                    .pattern
                    .split('/')
                    .zip(pattern.split('/'))
                    .all(|(a, b)| a == b || (parts(a) && parts(b)))
        });
        self.routes.push(Route {
            method: method.into(),
            pattern: pattern.into(),
            value,
        });
    }

    /// Match the request, or produce the 404 or 405 response.
    #[allow(clippy::result_large_err)]
    pub fn resolve<'a>(&'a self, request: &RequestHead<'a>) -> Result<Matched<'a, T>, Response> {
        let mut allowed = BTreeSet::new();
        let mut best = None;
        for route in &self.routes {
            let pattern = route.pattern.split('/');
            let path = request.path().split('/');
            if pattern.clone().count() != path.clone().count() {
                continue;
            }
            let mut params = Vec::new();
            let mut rank = Vec::new();
            let matches = pattern.zip(path).all(|(segment, value)| {
                if let Some(name) = segment.strip_prefix(':') {
                    params.push((name, value));
                    rank.push(false);
                    !value.is_empty()
                } else {
                    rank.push(true);
                    segment == value
                }
            });
            if matches {
                allowed.insert(route.method.as_str());
                if request.method_str() == route.method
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
        if allowed.is_empty() {
            return Err(Response::new(404));
        }
        Err(Response::new(405).header("allow", allowed.into_iter().collect::<Vec<_>>().join(", ")))
    }
}
