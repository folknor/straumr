//! Method and raw path matching, with named segment captures.

use crate::{Method, MethodSet, RequestHead, Response};

/// A route table with literal segments and `:name` captures.
/// Literal segments take precedence over captures from left to right.
#[derive(Debug)]
pub struct Router<T> {
    routes: Vec<Route<T>>,
}

#[derive(Debug)]
struct Route<T> {
    pattern: Vec<Segment>,
    handlers: Vec<(Method, T)>,
}

#[derive(Debug, PartialEq, Eq)]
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

/// A rejected route registration.
#[derive(Debug, PartialEq, Eq)]
pub struct RouteError {
    pub method: Method,
    pub pattern: String,
    pub reason: &'static str,
}

impl std::fmt::Display for RouteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {:?}: {}", self.method, self.pattern, self.reason)
    }
}

impl std::error::Error for RouteError {}

impl<T> Router<T> {
    /// Add a route. A duplicate method and path shape replaces the prior route.
    ///
    /// # Panics
    /// Panics on an invalid path or an empty or repeated capture name.
    #[track_caller]
    pub fn insert(&mut self, method: Method, pattern: &str, value: T) {
        if let Err(error) = self.try_insert(method, pattern, value) {
            panic!("{error}");
        }
    }

    /// Like [`insert`](Self::insert), returning the registration error on failure.
    pub fn try_insert(
        &mut self,
        method: Method,
        pattern: &str,
        value: T,
    ) -> Result<(), RouteError> {
        self.add(method, pattern, value, false)
    }

    // Only App supports terminal rest captures and rejects duplicate routes.
    #[cfg(feature = "web")]
    pub(crate) fn insert_app(
        &mut self,
        method: Method,
        pattern: &str,
        value: T,
    ) -> Result<(), RouteError> {
        self.add(method, pattern, value, true)
    }

    fn add(
        &mut self,
        method: Method,
        pattern: &str,
        value: T,
        app: bool,
    ) -> Result<(), RouteError> {
        let error = |reason| RouteError {
            method: method.clone(),
            pattern: pattern.to_owned(),
            reason,
        };
        if !pattern.starts_with('/')
            || !straumr_http_core::grammar::is_target_chars(pattern.as_bytes())
            || pattern.contains('?')
        {
            return Err(error("invalid route pattern"));
        }
        let mut names = std::collections::BTreeSet::new();
        let mut parts = pattern.split('/').peekable();
        let mut pattern = Vec::new();
        while let Some(part) = parts.next() {
            let capture: fn(String) -> Segment;
            let name = if let Some(name) = part.strip_prefix(':') {
                capture = Segment::Param;
                name
            } else if app && let Some(name) = part.strip_prefix('*') {
                if name.is_empty() || parts.peek().is_some() {
                    return Err(error("invalid rest capture"));
                }
                capture = Segment::Rest;
                name
            } else {
                pattern.push(Segment::Literal(part.into()));
                continue;
            };
            if name.is_empty() {
                return Err(error("empty route parameter name"));
            }
            if !names.insert(name) {
                return Err(error("duplicate capture name"));
            }
            pattern.push(capture(name.into()));
        }
        // Duplicate detection ignores capture names. Group only identical
        // patterns so each method still gets its own parameter names.
        for route in &mut self.routes {
            if route.pattern.len() == pattern.len()
                && route
                    .pattern
                    .iter()
                    .zip(&pattern)
                    .all(|(a, b)| a.same_shape(b))
                && let Some(i) = route.handlers.iter().position(|(m, _)| *m == method)
            {
                if app {
                    return Err(error("duplicate route"));
                }
                route.handlers.swap_remove(i);
                break;
            }
        }
        self.routes.retain(|route| !route.handlers.is_empty());
        if let Some(route) = self.routes.iter_mut().find(|r| r.pattern == pattern) {
            route.handlers.push((method, value));
        } else {
            self.routes.push(Route {
                pattern,
                handlers: vec![(method, value)],
            });
        }
        Ok(())
    }

    /// Match the request, or produce the 404 or 405 response.
    #[allow(clippy::result_large_err)]
    pub fn resolve<'a>(&'a self, request: &RequestHead<'a>) -> Result<Matched<'a, T>, Response> {
        let mut allowed = MethodSet::default();
        let requested = request.method();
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
                let mut selected = None;
                for (method, value) in &route.handlers {
                    allowed.insert(method);
                    if *method == requested {
                        selected = Some((true, value));
                    } else if requested == Method::HEAD
                        && *method == Method::GET
                        && selected.is_none()
                    {
                        selected = Some((false, value));
                    }
                }
                if let Some((exact, value)) = selected {
                    let rank = (rank, exact);
                    if best.as_ref().is_none_or(|(previous, _)| rank > *previous) {
                        best = Some((rank, Matched { value, params }));
                    }
                }
            }
        }
        if let Some((_, matched)) = best {
            return Ok(matched);
        }
        if allowed.is_empty() {
            return Err(Response::new(crate::FinalStatus::NOT_FOUND));
        }
        let mut value = Vec::new();
        allowed.write_allow(&mut value);
        Err(Response::new(crate::FinalStatus::METHOD_NOT_ALLOWED).header("allow", value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_capture_names_are_ambiguous() {
        let mut routes = Router::default();
        let error = routes.try_insert(Method::GET, "/:id/:id", ()).unwrap_err();
        assert_eq!(
            error.to_string(),
            "GET \"/:id/:id\": duplicate capture name"
        );
        assert!(routes.routes.is_empty());
        #[cfg(feature = "web")]
        assert!(routes.insert_app(Method::GET, "/:id/*id", ()).is_err());
    }

    #[test]
    #[should_panic(expected = "POST \"bad\": invalid route pattern")]
    fn panic_names_the_registration() {
        Router::default().insert(Method::POST, "bad", ());
    }
}
