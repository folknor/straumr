//! Method and raw path matching, with named segment captures.

use crate::{Method, MethodSet, RequestHead, Response};

/// A route table with literal segments, `:name` captures and terminal `*rest` captures.
///
/// Of the routes that match the path and have the method, the one with the most
/// specific path is taken: segment by segment from the left, a literal comes before
/// a `:name` and that before a `*rest`. A more specific route that lacks the method does
/// not count. With `GET /news/all` and `POST /news/:id`, a `POST /news/all` is the second
/// route. Only if no route that matches has the method is the answer 405, and its `allow` has
/// the methods of all that match. If none matches, it is 404.
///
/// `GET` routes answer `HEAD` as well. A route for `HEAD` itself is taken before the `GET`
/// route of the same shape, but not before one that is more specific: with `GET /news/all`
/// and `HEAD /news/:id`, a `HEAD /news/all` is the first route.
///
/// Paths are compared as they were sent, without decoding, and a slash at the end counts:
/// `/news` and `/news/` are two paths. A `*rest` can be empty, so `/news/*rest` matches the
/// second and not the first.
#[derive(Debug)]
pub struct Router<T> {
    routes: Vec<Route<T>>,
}

#[derive(Debug)]
struct Route<T> {
    pattern: Vec<Segment>,
    handlers: Vec<(Method, T)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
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

impl std::fmt::Display for Segment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (mark, text) = match self {
            Self::Literal(text) => ("", text),
            Self::Param(name) => (":", name),
            Self::Rest(name) => ("*", name),
        };
        write!(f, "{mark}{text}")
    }
}

/// Whether a request can have this path.
pub(crate) fn is_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains('?')
        && straumr_http_core::grammar::is_target_chars(path.as_bytes())
}

/// What is between the slashes. The first segment is the empty one before the first
/// slash.
fn parse(pattern: &str) -> Result<Vec<Segment>, &'static str> {
    if !is_path(pattern) {
        return Err("invalid route pattern");
    }
    let mut parts = pattern.split('/').peekable();
    let mut pattern = Vec::new();
    while let Some(part) = parts.next() {
        pattern.push(if let Some(name) = part.strip_prefix(':') {
            if name.is_empty() {
                return Err("empty route parameter name");
            }
            Segment::Param(name.into())
        } else if let Some(name) = part.strip_prefix('*') {
            if name.is_empty() || parts.peek().is_some() {
                return Err("invalid rest capture");
            }
            Segment::Rest(name.into())
        } else {
            Segment::Literal(part.into())
        });
    }
    distinct_names(&pattern)?;
    Ok(pattern)
}

/// Like [`parse`], with nothing for `/`, which adds nothing to a path.
fn parse_prefix(prefix: &str) -> Result<Vec<Segment>, &'static str> {
    let pattern = parse(prefix)?;
    if is_root(&pattern) {
        return Ok(Vec::new());
    }
    match pattern.last() {
        Some(Segment::Rest(_)) => Err("rest capture in a prefix"),
        Some(Segment::Literal(last)) if last.is_empty() => Err("slash at the end of a prefix"),
        _ => Ok(pattern),
    }
}

fn is_root(pattern: &[Segment]) -> bool {
    matches!(pattern, [_, Segment::Literal(last)] if last.is_empty())
}

fn distinct_names(pattern: &[Segment]) -> Result<(), &'static str> {
    let mut names = std::collections::BTreeSet::new();
    let distinct = pattern.iter().all(|segment| match segment {
        Segment::Param(name) | Segment::Rest(name) => names.insert(name),
        Segment::Literal(_) => true,
    });
    if distinct {
        Ok(())
    } else {
        Err("duplicate capture name")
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
///
/// To identify the failed registration, this error keeps and prints the pattern,
/// even when invalid. Keep secrets out of route patterns.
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

impl std::error::Error for RouteError where Self: Send + Sync + 'static {}

/// Why a table of routes was not added to another.
///
/// This error keeps and prints the rejected prefix or the full pattern of the
/// failed registration. Keep secrets out of prefixes and route patterns.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MountError {
    /// The prefix is none, whatever the routes are.
    Prefix {
        prefix: String,
        reason: &'static str,
    },
    /// This route cannot be added, with the prefix in its pattern.
    Route(RouteError),
}

impl std::fmt::Display for MountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Prefix { prefix, reason } => write!(f, "{prefix:?}: {reason}"),
            Self::Route(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for MountError where Self: Send + Sync + 'static {}

impl<T> Router<T> {
    /// Add a route, and return its value. Capture names do not distinguish route shapes.
    ///
    /// # Panics
    /// Panics on an invalid pattern, a repeated capture name or a duplicate method and shape.
    #[track_caller]
    pub fn insert(&mut self, method: Method, pattern: &str, value: T) -> &mut T {
        match self.try_insert(method, pattern, value) {
            Ok(value) => value,
            Err(error) => panic!("{error}"),
        }
    }

    /// Like [`insert`](Self::insert), returning the registration error on failure.
    pub fn try_insert(
        &mut self,
        method: Method,
        pattern: &str,
        value: T,
    ) -> Result<&mut T, RouteError> {
        let parsed = parse(pattern).and_then(|parsed| {
            self.vacant(&method, &parsed)?;
            Ok(parsed)
        });
        match parsed {
            Ok(parsed) => Ok(self.add(method, parsed, value)),
            Err(reason) => Err(RouteError {
                method,
                pattern: pattern.to_owned(),
                reason,
            }),
        }
    }

    /// Add all routes of another table below `prefix`, a path that can have `:name`
    /// captures. The route `/` of the other table is then the prefix itself, without a
    /// slash at the end, and any other has its path behind the prefix. The prefix `/`
    /// adds the routes as they are.
    ///
    /// # Panics
    /// Panics where [`try_mount`](Self::try_mount) fails.
    #[track_caller]
    pub fn mount(&mut self, prefix: &str, routes: Self) {
        if let Err(error) = self.try_mount(prefix, routes) {
            panic!("{error}");
        }
    }

    /// Like [`mount`](Self::mount), returning the error on failure. This table is then as
    /// it was, and the other is gone.
    pub fn try_mount(&mut self, prefix: &str, routes: Self) -> Result<(), MountError> {
        let prefix = parse_prefix(prefix).map_err(|reason| MountError::Prefix {
            prefix: prefix.to_owned(),
            reason,
        })?;
        // Shapes that differ still do behind the same prefix, so it is enough to
        // compare each with what was here before.
        let mut mounted = Vec::new();
        for route in routes.routes {
            let mut pattern = prefix.clone();
            if pattern.is_empty() {
                pattern = route.pattern;
            } else if !is_root(&route.pattern) {
                pattern.extend(route.pattern.into_iter().skip(1));
            }
            for (method, value) in route.handlers {
                let checked =
                    distinct_names(&pattern).and_then(|()| self.vacant(&method, &pattern));
                if let Err(reason) = checked {
                    let segments: Vec<_> = pattern.iter().map(ToString::to_string).collect();
                    return Err(MountError::Route(RouteError {
                        method,
                        pattern: segments.join("/"),
                        reason,
                    }));
                }
                mounted.push((method, pattern.clone(), value));
            }
        }
        for (method, pattern, value) in mounted {
            self.add(method, pattern, value);
        }
        Ok(())
    }

    #[cfg(feature = "web")]
    pub(crate) fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        let handlers = self.routes.iter_mut().flat_map(|route| &mut route.handlers);
        handlers.map(|(_, value)| value)
    }

    /// Duplicate detection ignores capture names.
    fn vacant(&self, method: &Method, pattern: &[Segment]) -> Result<(), &'static str> {
        let taken = self.routes.iter().any(|route| {
            route.pattern.len() == pattern.len()
                && route
                    .pattern
                    .iter()
                    .zip(pattern)
                    .all(|(a, b)| a.same_shape(b))
                && route.handlers.iter().any(|(m, _)| m == method)
        });
        if taken {
            Err("duplicate route")
        } else {
            Ok(())
        }
    }

    /// Group only identical patterns so each method still gets its own parameter
    /// names.
    fn add(&mut self, method: Method, pattern: Vec<Segment>, value: T) -> &mut T {
        let known = self.routes.iter().position(|r| r.pattern == pattern);
        let at = known.unwrap_or_else(|| {
            self.routes.push(Route {
                pattern,
                handlers: Vec::new(),
            });
            self.routes.len() - 1
        });
        let handlers = &mut self.routes[at].handlers;
        handlers.push((method, value));
        let last = handlers.len() - 1;
        &mut handlers[last].1
    }

    /// Match the request, or produce the 404 or 405 response.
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
                    } else if straumr_http_core::fallback_method(&requested).as_ref()
                        == Some(method)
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
        assert!(routes.try_insert(Method::GET, "/:id/*id", ()).is_err());
    }

    #[test]
    #[should_panic(expected = "POST \"bad\": invalid route pattern")]
    fn panic_names_the_registration() {
        Router::default().insert(Method::POST, "bad", ());
    }
}
