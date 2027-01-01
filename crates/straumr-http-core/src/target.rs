//! The target of a request: its form, and where its parts are.

use crate::{
    HttpRule, Span,
    grammar::{
        PathAndQuery, is_host_value, is_scheme, is_target_chars, is_token, is_tunnel_target,
    },
    memchr::find_byte,
    method::Kind,
};

/// The form of a request target (RFC 9112 section 3.2).
///
/// # Examples
///
/// ```
/// use straumr_http_core::{TargetForm, h1::{ServerConn, ServerEvent}};
///
/// let mut conn = ServerConn::new();
/// let _ = conn.feed(b"OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n");
/// let ServerEvent::Request(req) = conn.poll().unwrap() else { panic!() };
/// assert_eq!(req.target_form(), TargetForm::Asterisk);
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetForm {
    /// `/path?query`: the usual form for requests to an origin server.
    Origin,
    /// `scheme://authority/path?query`: requests to a proxy (and, per RFC
    /// 9112 section 3.2.2, acceptable to origin servers too).
    Absolute,
    /// `host:port`: only with `CONNECT`.
    Authority,
    /// `*`: only with `OPTIONS`, for the server as a whole.
    Asterisk,
}

impl TargetForm {
    /// A route rewrite can replace the path of these forms.
    #[must_use]
    pub const fn has_path(self) -> bool {
        matches!(self, Self::Origin | Self::Absolute)
    }
    pub(crate) fn allows_path(method: Kind, bytes: &[u8]) -> bool {
        bytes.starts_with(b"/") || (method == Kind::Options && bytes == b"*")
    }
    /// Pick the grammar for a target. A star in a host is a sub-delimiter.
    pub(crate) fn classify(method: Kind, target: &[u8]) -> Self {
        match target {
            b"*" => Self::Asterisk,
            _ if method == Kind::Connect => Self::Authority,
            [b'/', ..] => Self::Origin,
            _ => Self::Absolute,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Destination {
    pub(crate) method: Kind,
    pub(crate) method_span: Span,
    pub(crate) target: Span,
    checked: CheckedTarget,
}
impl Destination {
    pub(crate) fn method(token: &[u8]) -> Result<Kind, HttpRule> {
        if !is_token(token) {
            return Err(HttpRule::InvalidMethod);
        }
        Ok(Kind::from_bytes(token))
    }

    pub(crate) fn check(
        bytes: &[u8],
        method_span: Span,
        method: Kind,
        target: Span,
        extended: bool,
    ) -> Result<Self, HttpRule> {
        let value = target.of(bytes);
        let checked = if extended {
            if method != Kind::Connect || !PathAndQuery::valid(value) {
                return Err(HttpRule::InvalidTarget);
            }
            CheckedTarget::Origin
        } else {
            check_target(method, value)?
        };
        Ok(Self {
            method_span,
            method,
            target,
            checked,
        })
    }
    pub(crate) fn form(&self) -> TargetForm {
        self.checked.form()
    }
    pub(crate) fn origin(&self) -> Span {
        self.checked.spans(self.target).1
    }
    pub(crate) fn authority(&self) -> Option<Span> {
        self.checked.spans(self.target).0
    }
}

/// The form and, for absolute form, the authority offsets within the target.
/// Outgoing targets need validation before they have a location in a head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckedTarget {
    Origin,
    Asterisk,
    Authority,
    Absolute(usize, usize),
}
impl CheckedTarget {
    pub(crate) fn form(&self) -> TargetForm {
        match self {
            Self::Origin => TargetForm::Origin,
            Self::Absolute(..) => TargetForm::Absolute,
            Self::Authority => TargetForm::Authority,
            Self::Asterisk => TargetForm::Asterisk,
        }
    }
    /// Locate the effective authority and path-and-query in the head.
    pub(crate) fn spans(&self, target: Span) -> (Option<Span>, Span) {
        if let Self::Absolute(a, b) = *self {
            let start = target.start as usize;
            (
                Some(Span::new(start + a, start + b)),
                Span::new(start + b, target.end as usize),
            )
        } else {
            (
                (self.form() == TargetForm::Authority).then_some(target),
                target,
            )
        }
    }
}

/// Validates a request target against the forms its method allows.
pub(crate) fn check_target(method: Kind, target: &[u8]) -> Result<CheckedTarget, HttpRule> {
    let form = TargetForm::classify(method, target);
    let checked = match form {
        TargetForm::Origin if PathAndQuery::valid(target) => CheckedTarget::Origin,
        TargetForm::Asterisk if TargetForm::allows_path(method, target) => CheckedTarget::Asterisk,
        TargetForm::Authority => {
            if !is_tunnel_target(target) {
                return Err(HttpRule::InvalidTarget);
            }
            CheckedTarget::Authority
        }
        TargetForm::Absolute => {
            let (a, b) = split_absolute_form(target).ok_or(HttpRule::InvalidTarget)?;
            CheckedTarget::Absolute(a, b)
        }
        _ => return Err(HttpRule::InvalidTarget),
    };
    Ok(checked)
}

/// `host [":" port]` with a non-empty host: RFC 9110 section 4.2.1 makes an
/// empty host in an `http` URI invalid.
fn is_authority(s: &[u8]) -> bool {
    !s.is_empty() && is_host_value(s)
}

/// Splits an absolute-form target, `scheme "://" authority path-abempty
/// [ "?" query ]`, returning the authority's range within it.
///
/// Only the hierarchical form with an authority is accepted: it is the form
/// RFC 9112 section 3.2.2 describes (requests to proxies, and future
/// requests to origin servers), and it is the only one that names the host
/// the request is for. Userinfo is refused (RFC 9110 section 4.2.4 says to
/// treat it as an error), as is an empty host.
fn split_absolute_form(target: &[u8]) -> Option<(usize, usize)> {
    let colon = find_byte(b':', target)?;
    let scheme = &target[..colon];
    if !is_scheme(scheme) || !target[colon..].starts_with(b"://") {
        return None;
    }
    let auth_start = colon + 3;
    let after = &target[auth_start..];
    let auth_len = after
        .iter()
        .position(|&b| b == b'/' || b == b'?')
        .unwrap_or(after.len());
    let authority = &after[..auth_len];
    let rest = &after[auth_len..];
    (is_authority(authority) && is_target_chars(rest))
        .then_some((auth_start, auth_start + auth_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_authority_targets_refuse_empty_host_and_bad_escapes() {
        assert!(check_target(Kind::Connect, b"a%41:443").is_ok());
        assert!(check_target(Kind::Connect, b"a%4:443").is_err());
        assert!(check_target(Kind::Get, b"http://a%zz/").is_err());
        assert!(check_target(Kind::Get, b"http://a%41b/").is_ok());
        assert!(check_target(Kind::Get, b"ftp://h/").is_ok());
    }

    #[test]
    fn test_target_forms_follow_method() {
        assert!(check_target(Kind::Get, b"/").is_ok());
        assert!(check_target(Kind::Options, b"*").is_ok());
        assert!(check_target(Kind::Get, b"*").is_err());
        assert!(check_target(Kind::Connect, b"example.com:443").is_ok());
        assert!(check_target(Kind::Connect, b"[::1]:443").is_ok());
        assert!(check_target(Kind::Connect, b"example.com").is_err());
        assert!(check_target(Kind::Connect, b"/").is_err());
        assert!(check_target(Kind::Get, b"http://example.com/a?b").is_ok());
        assert!(check_target(Kind::Get, b"http://[::1]:80/").is_ok());
        assert!(check_target(Kind::Get, b"http://x").is_ok());
        assert!(check_target(Kind::Get, b"http://x?q").is_ok());
        assert!(check_target(Kind::Get, b"http://u@x/").is_err());
        assert!(check_target(Kind::Get, b"http:x").is_err());
        assert!(check_target(Kind::Get, b"http://:80/").is_err());
        assert!(check_target(Kind::Get, b"http://x/[a]").is_err());
        for (target, ok) in [
            (&b"a:1"[..], true),
            (b"a:65535", true),
            (b"a:000000443", true),
            (b"a..:443", true),
            (b"[v1.a:b]:443", true),
            (b"a", false),
            (b"a:", false),
            (b"a:0", false),
            (b"a:000", false),
            (b"a:65536", false),
            (b"a:99999999999999999999999", false),
            (b"a:+443", false),
            (b"[::1]", false),
            (b":443", false),
        ] {
            let text = String::from_utf8_lossy(target);
            assert_eq!(check_target(Kind::Connect, target).is_ok(), ok, "{text}");
        }
        // Nobody opens a tunnel to these.
        assert!(check_target(Kind::Get, b"http://a:99999/").is_ok());
        assert!(check_target(Kind::Get, b"http://a:/").is_ok());
        assert!(check_target(Kind::Get, b"1http://x").is_err());
        assert!(check_target(Kind::Get, b"example.com").is_err());
        assert!(check_target(Kind::Get, b"").is_err());
    }
}
