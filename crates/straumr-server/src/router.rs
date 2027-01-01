//! Method and raw path matching, with named segment captures.

use crate::{Method, MethodSet, RequestMessage, Response};
use std::sync::Arc;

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
    pattern: Pattern,
    handlers: Vec<(Method, T)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Param(Arc<str>),
    Rest(Arc<str>),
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
        let (mark, text): (&str, &str) = match self {
            Self::Literal(text) => ("", text),
            Self::Param(name) => (":", name),
            Self::Rest(name) => ("*", name),
        };
        write!(f, "{mark}{text}")
    }
}

/// Whether a request can have this path.
pub(crate) fn is_path(path: &str) -> bool {
    straumr_http_core::grammar::RequestPath::parse(path).is_some()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Pattern(Vec<Segment>);
struct Prefix(Vec<Segment>);
impl Prefix {
    fn compose(&self, route: Pattern) -> Pattern {
        if self.0.is_empty() {
            return route;
        }
        let mut parts = self.0.clone();
        if !is_root(&route.0) {
            parts.extend(route.0.into_iter().skip(1));
        }
        Pattern(parts)
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Specificity {
    Rest,
    Parameter,
    Literal,
}

/// What is between the slashes. The first segment is the empty one before the first
/// slash.
fn parse(pattern: &str) -> Result<Pattern, RouteProblem> {
    if !is_path(pattern) {
        return Err(RouteProblem::InvalidPath);
    }
    let mut parts = pattern.split('/').peekable();
    let mut pattern = Vec::new();
    while let Some(part) = parts.next() {
        pattern.push(if let Some(name) = part.strip_prefix(':') {
            if name.is_empty() {
                return Err(RouteProblem::UnnamedCapture);
            }
            Segment::Param(name.into())
        } else if let Some(name) = part.strip_prefix('*') {
            if name.is_empty() {
                return Err(RouteProblem::UnnamedCapture);
            }
            if parts.peek().is_some() {
                return Err(RouteProblem::RestNotLast);
            }
            Segment::Rest(name.into())
        } else {
            Segment::Literal(part.into())
        });
    }
    distinct_names(&pattern)?;
    Ok(Pattern(pattern))
}

/// Like [`parse`], with nothing for `/`, which adds nothing to a path.
fn parse_prefix(prefix: &str) -> Result<Prefix, RouteProblem> {
    let Pattern(pattern) = parse(prefix)?;
    if is_root(&pattern) {
        return Ok(Prefix(Vec::new()));
    }
    match pattern.last() {
        Some(Segment::Rest(_)) => Err(RouteProblem::RestInPrefix),
        Some(Segment::Literal(last)) if last.is_empty() => Err(RouteProblem::TrailingSlash),
        _ => Ok(Prefix(pattern)),
    }
}

fn is_root(pattern: &[Segment]) -> bool {
    matches!(pattern, [_, Segment::Literal(last)] if last.is_empty())
}

fn distinct_names(pattern: &[Segment]) -> Result<(), RouteProblem> {
    let mut names = std::collections::BTreeSet::new();
    let distinct = pattern.iter().all(|segment| match segment {
        Segment::Param(name) | Segment::Rest(name) => names.insert(name),
        Segment::Literal(_) => true,
    });
    if distinct {
        Ok(())
    } else {
        Err(RouteProblem::DuplicateName)
    }
}

impl<T> Default for Router<T> {
    fn default() -> Self {
        Self { routes: Vec::new() }
    }
}

/// Why a route or mount prefix was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteProblem {
    InvalidPath,
    UnnamedCapture,
    RestNotLast,
    RestInPrefix,
    TrailingSlash,
    DuplicateName,
    Occupied,
}
impl std::fmt::Display for RouteProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidPath => "invalid route pattern",
            Self::UnnamedCapture => "empty route parameter name",
            Self::RestNotLast => "invalid rest capture",
            Self::RestInPrefix => "rest capture in a prefix",
            Self::TrailingSlash => "slash at the end of a prefix",
            Self::DuplicateName => "duplicate capture name",
            Self::Occupied => "duplicate route",
        })
    }
}

/// Whether a capture consumes one segment or the remaining path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureKind {
    Segment,
    Rest,
}

/// A capture with the original percent encoding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Capture<'a> {
    pub(crate) name: &'a Arc<str>,
    pub kind: CaptureKind,
    pub raw: &'a str,
}
impl<'a> Capture<'a> {
    pub fn name(self) -> &'a str {
        self.name
    }
}

/// A route match with named, percent-encoded parameter values.
pub struct Matched<'a, T> {
    pub value: &'a T,
    pub params: Vec<Capture<'a>>,
}

/// A rejected route registration.
///
/// Inspect the method and pattern explicitly. Formatting prints only the reason.
#[derive(PartialEq, Eq)]
pub struct RouteError {
    pub method: Method,
    pub pattern: String,
    pub reason: RouteProblem,
}

impl std::fmt::Debug for RouteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::fmt::Display for RouteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.reason, f)
    }
}

impl std::error::Error for RouteError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for RouteError {}

/// Why a table of routes was not added to another.
///
/// Inspect the prefix or pattern explicitly. Formatting prints only the reason.
#[derive(PartialEq, Eq)]
#[non_exhaustive]
pub enum MountError {
    /// The prefix is none, whatever the routes are.
    Prefix {
        prefix: String,
        reason: RouteProblem,
    },
    /// This route cannot be added, with the prefix in its pattern.
    Route(RouteError),
}

impl std::fmt::Debug for MountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::fmt::Display for MountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Prefix { reason, .. } => std::fmt::Display::fmt(reason, f),
            Self::Route(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for MountError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for MountError {}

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
            self.vacant(&method, &parsed.0)?;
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
            let pattern = prefix.compose(route.pattern);
            for (method, value) in route.handlers {
                let checked =
                    distinct_names(&pattern.0).and_then(|()| self.vacant(&method, &pattern.0));
                if let Err(reason) = checked {
                    let segments: Vec<_> = pattern.0.iter().map(ToString::to_string).collect();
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
    fn vacant(&self, method: &Method, pattern: &[Segment]) -> Result<(), RouteProblem> {
        let taken = self.routes.iter().any(|route| {
            route.pattern.0.len() == pattern.len()
                && route
                    .pattern
                    .0
                    .iter()
                    .zip(pattern)
                    .all(|(a, b)| a.same_shape(b))
                && route.handlers.iter().any(|(m, _)| m == method)
        });
        if taken {
            Err(RouteProblem::Occupied)
        } else {
            Ok(())
        }
    }

    /// Group only identical patterns so each method still gets its own parameter
    /// names.
    fn add(&mut self, method: Method, pattern: Pattern, value: T) -> &mut T {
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
    pub fn resolve<'a>(&'a self, request: &RequestMessage<'a>) -> Result<Matched<'a, T>, Response> {
        let mut allowed = MethodSet::default();
        let requested = request.method();
        let mut best = None;
        for route in &self.routes {
            let mut path = request.path();
            let mut params = Vec::new();
            let mut rank = Vec::new();
            let mut done = false;
            let matches = route.pattern.0.iter().all(|segment| {
                if done {
                    return false;
                }
                if let Segment::Rest(name) = segment {
                    params.push(Capture {
                        name,
                        kind: CaptureKind::Rest,
                        raw: path,
                    });
                    rank.push(Specificity::Rest);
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
                        params.push(Capture {
                            name,
                            kind: CaptureKind::Segment,
                            raw: value,
                        });
                        rank.push(Specificity::Parameter);
                        !value.is_empty()
                    }
                    Segment::Literal(literal) => {
                        rank.push(Specificity::Literal);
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
        Err(method_not_allowed(&allowed))
    }
}

pub(crate) fn method_not_allowed(allowed: &MethodSet) -> Response {
    let mut value = Vec::new();
    allowed.write_allow(&mut value);
    Response::new(crate::FinalStatus::METHOD_NOT_ALLOWED).header("allow", value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_capture_names_are_ambiguous() {
        let mut routes = Router::default();
        let error = routes.try_insert(Method::GET, "/:id/:id", ()).unwrap_err();
        assert_eq!(error.pattern, "/:id/:id");
        assert_eq!(error.reason, RouteProblem::DuplicateName);
        assert_eq!(error.to_string(), "duplicate capture name");
        assert!(routes.routes.is_empty());
        assert!(routes.try_insert(Method::GET, "/:id/*id", ()).is_err());
    }

    #[test]
    fn route_errors_and_panics_omit_rejected_text() {
        let pattern = "private".repeat(8192);
        let method = Method::from_bytes(b"SECRET").unwrap();
        let error = Router::default()
            .try_insert(method.clone(), &pattern, ())
            .unwrap_err();
        assert_eq!(error.pattern, pattern);
        assert_eq!(error.method, method);
        let mount = Router::<()>::default()
            .try_mount(&pattern, Router::default())
            .unwrap_err();
        for text in [
            format!("{error:?}"),
            error.to_string(),
            format!("{mount:?}"),
            mount.to_string(),
        ] {
            assert_eq!(text, "invalid route pattern");
        }
        let panic = std::panic::catch_unwind(|| {
            Router::default().insert(method, &pattern, ());
        })
        .unwrap_err();
        assert_eq!(
            panic.downcast_ref::<String>().unwrap(),
            "invalid route pattern"
        );
    }
}
