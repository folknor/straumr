//! Complete declarations for body readers, compression and files.
//! Resume and proxy autoconfiguration inspect the essence of *any* field,
//! even with malformed parameters. Requiring this strict parser there would
//! change what a client can reject or recognize.
#[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
use super::Body;
use crate::FieldError;
#[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
use crate::{BodyError, BodyFormat, DeclarationError};
use straumr_http_core::grammar::is_token;

/// Nobody may take content in a coding for what it is before that.
#[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
pub(super) fn uncoded(body: &Body) -> Result<(), BodyError> {
    if body.is_coded() {
        return Err(BodyError::UnsupportedCoding);
    }
    Ok(())
}

/// The parameters of the `content-type`, if that names a type which `format` is read
/// from. Anything else is a [`BodyError::UnsupportedType`]: another type, none, more
/// than one field, or a field that is malformed anywhere or no UTF-8. Nobody then guesses which
/// part of it was meant, as in `application/json; charset=utf-8, text/plain`. Content in a
/// coding is refused for that first.
#[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
pub(super) fn declared(body: &Body, format: BodyFormat) -> Result<Vec<(&str, String)>, BodyError> {
    uncoded(body)?;
    let refused = |reason| {
        BodyError::UnsupportedType(DeclarationError {
            requested: format,
            reason,
        })
    };
    let field = body
        .media_type()
        .map_err(refused)?
        .ok_or_else(|| refused(FieldError::Missing))?;
    let (media, parameters) = MediaType::parse(field, format == BodyFormat::Multipart)
        .ok_or_else(|| refused(FieldError::Malformed))?;
    let is = |a: &str, b: &str| media.is(a, b);
    let fits = match format {
        BodyFormat::Json => {
            // RFC 6839 section 3.1.
            is("application", "json")
                || (media.kind().eq_ignore_ascii_case("application")
                    && media
                        .suffix()
                        .is_some_and(|v| v.eq_ignore_ascii_case("json")))
        }
        BodyFormat::Form => is("application", "x-www-form-urlencoded"),
        BodyFormat::Multipart => is("multipart", "form-data"),
    };
    if !fits {
        return Err(refused(FieldError::Unsupported));
    }
    Ok(parameters)
}

/// One complete Content-Type field. Accessors preserve the original spelling.
/// Compare the two tokens with [Self::is] to ignore ASCII case.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MediaType<'a> {
    field: &'a str,
    kind: &'a str,
    subtype: &'a str,
    parameters: &'a str,
}
impl std::fmt::Debug for MediaType<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MediaType(..)")
    }
}
type Parameters<'a> = Vec<(&'a str, String)>;
impl<'a> MediaType<'a> {
    pub const JSON: Self = Self {
        field: "application/json",
        kind: "application",
        subtype: "json",
        parameters: "",
    };
    pub fn new(field: &'a str) -> Result<Self, FieldError> {
        Self::parse(field, false)
            .map(|(media, _)| media)
            .ok_or(FieldError::Malformed)
    }
    fn parse(field: &'a str, retain: bool) -> Option<(Self, Parameters<'a>)> {
        if !straumr_http_core::grammar::is_field_value(field.as_bytes())
            || field.trim_ascii() != field
        {
            return None;
        }
        let (essence, parameters) = field.split_at(super::field::essence(field.as_bytes()).len());
        let (kind, subtype) = essence.trim_ascii_end().split_once('/')?;
        if !is_token(kind.as_bytes()) || !is_token(subtype.as_bytes()) {
            return None;
        }
        let pairs = parse_params(parameters, retain, Backslash::Escape)?;
        Some((
            Self {
                field,
                kind,
                subtype,
                parameters,
            },
            pairs,
        ))
    }
    pub fn as_str(self) -> &'a str {
        self.field
    }
    pub fn kind(self) -> &'a str {
        self.kind
    }
    pub fn subtype(self) -> &'a str {
        self.subtype
    }
    pub fn suffix(self) -> Option<&'a str> {
        self.subtype
            .rsplit_once('+')
            .and_then(|(name, suffix)| (!name.is_empty() && !suffix.is_empty()).then_some(suffix))
    }
    /// The checked parameter list as written, including its first semicolon if present.
    pub fn parameters(self) -> &'a str {
        self.parameters
    }
    pub fn is(self, kind: &str, subtype: &str) -> bool {
        self.kind.eq_ignore_ascii_case(kind) && self.subtype.eq_ignore_ascii_case(subtype)
    }
}

/// What a backslash between quotes is.
#[derive(Clone, Copy)]
enum Backslash {
    /// It has the next character stand for itself (RFC 9110 section 5.6.4).
    Escape,
    /// A character as any other. So browsers mean it in a form, where a quote is `%22`.
    #[cfg(feature = "multipart")]
    Itself,
}

/// The parameters behind the disposition of a part of a form, from the first semicolon on. A name
/// can be there twice. Empty ones are allowed and left out.
#[cfg(feature = "multipart")]
pub(super) fn form_params(rest: &str) -> Option<Vec<(&str, String)>> {
    parse_params(rest, true, Backslash::Itself)
}
/// Of a media type, empty ones are left out as well (RFC 9110 section 5.6.6).
fn parse_params(mut rest: &str, retain: bool, backslash: Backslash) -> Option<Vec<(&str, String)>> {
    let mut pairs = Vec::new();
    loop {
        rest = rest.trim_ascii_start();
        if rest.is_empty() {
            return Some(pairs);
        }
        rest = rest.strip_prefix(';')?.trim_ascii_start();
        if rest.is_empty() || rest.starts_with(';') {
            continue;
        }
        let (key, value) = rest.split_once('=')?;
        if !is_token(key.as_bytes()) {
            return None;
        }
        let (text, tail) = if let Some(quoted) = value.strip_prefix('"') {
            let mut text = String::new();
            let mut chars = quoted.chars();
            loop {
                let c = match (chars.next()?, backslash) {
                    ('"', _) => break,
                    ('\\', Backslash::Escape) => chars.next()?,
                    (c, _) => c,
                };
                if c.is_ascii_control() && c != '\t' {
                    return None;
                }
                if retain {
                    text.push(c);
                }
            }
            (text, chars.as_str())
        } else {
            let (token, tail) = value.split_at(value.find(';').unwrap_or(value.len()));
            let token = token.trim_ascii_end();
            if !is_token(token.as_bytes()) {
                return None;
            }
            (
                if retain {
                    token.to_owned()
                } else {
                    String::new()
                },
                tail,
            )
        };
        if retain {
            pairs.push((key, text));
        }
        rest = tail;
    }
}

#[cfg(all(test, any(feature = "json", feature = "form", feature = "multipart")))]
mod tests {
    use super::*;
    use crate::web::test_head;

    fn refused(format: BodyFormat, fields: &str) -> Result<bool, BodyError> {
        let owned = test_head(&crate::Method::POST, fields);
        let head = owned.view();
        match declared(&Body::from(Vec::new()).described(&head), format) {
            Ok(_) => Ok(false),
            Err(BodyError::UnsupportedType(named)) => {
                assert_eq!(named.requested, format);
                Ok(true)
            }
            Err(other) => Err(other),
        }
    }

    #[test]
    fn declarations_retain_the_refusal_without_the_value() {
        for (fields, reason) in [
            ("", FieldError::Missing),
            ("Content-Type: sentinel\r\n", FieldError::Malformed),
            ("Content-Type: text/sentinel\r\n", FieldError::Unsupported),
            (
                "Content-Type: text/sentinel\r\nContent-Type: text/sentinel\r\n",
                FieldError::Duplicate,
            ),
        ] {
            let owned = test_head(&crate::Method::POST, fields);
            let head = owned.view();
            let error =
                declared(&Body::from(Vec::new()).described(&head), BodyFormat::Json).unwrap_err();
            assert_eq!(error.status(), 415);
            assert!(!format!("{error:?} {error}").contains("sentinel"));
            assert!(
                matches!(error, BodyError::UnsupportedType(problem) if problem.reason == reason)
            );
        }
    }

    #[test]
    fn only_a_well_formed_field_of_the_right_type_passes() {
        for kind in [
            "application/json",
            "Application/JSON",
            "application/json;",
            "application/json ; ; charset=utf-8;",
            "application/json; charset=\"a;b, \\\"c\"",
            "application/json; x=\"a\tb\"\t; y=\"\u{85}\"",
            "application/problem+json",
            "application/vnd.api+JSON; v=1",
            // A token as any other, and not the sender's word for something else.
            "application/*+json",
        ] {
            let field = format!("Content-Type: {kind}\r\n");
            assert!(!refused(BodyFormat::Json, &field).unwrap(), "{kind}");
            assert!(refused(BodyFormat::Form, &field).unwrap(), "{kind}");
            assert!(refused(BodyFormat::Multipart, &field).unwrap(), "{kind}");
        }
        for kind in [
            "",
            "json",
            "text/json",
            "text/plain",
            "text/problem+json",
            "application/+json",
            "application/jsonp",
            "application/a/b+json",
            "application/a b+json",
            "application/json, text/plain",
            "text/plain, application/json",
            "application/json; charset=utf-8, text/plain",
            "application/json; charset",
            "application/json; charset=",
            "application/json; charset = utf-8",
            "application/json; charset= utf-8",
            "application/json; charset=\"utf-8",
            "application/json; charset=\"utf-8\" x",
            "application/x-www-form-urlencoded",
        ] {
            let field = format!("Content-Type: {kind}\r\n");
            assert!(refused(BodyFormat::Json, &field).unwrap(), "{kind}");
        }
        assert!(refused(BodyFormat::Json, "").unwrap());
        // HTTP allows any byte above ASCII between quotes, and this does not.
        let req = crate::web::Request::build(crate::Method::POST, "/")
            .header("host", "a")
            .header("content-type", b"application/json; x=\"\xff\"")
            .body("")
            .unwrap();
        let head = req.head();
        assert!(matches!(
            declared(&Body::from(Vec::new()).described(&head), BodyFormat::Json),
            Err(BodyError::UnsupportedType(DeclarationError {
                reason: FieldError::NonText,
                ..
            }))
        ));
        let twice = "Content-Type: application/json\r\n".repeat(2);
        assert!(refused(BodyFormat::Json, &twice).unwrap());
        let form = "Content-Type: application/x-www-form-urlencoded; charset=UTF-8\r\n";
        assert!(!refused(BodyFormat::Form, form).unwrap());
        let multipart = "Content-Type: multipart/form-data; boundary=a\r\n";
        assert!(!refused(BodyFormat::Multipart, multipart).unwrap());
        // Query and path formats are unrepresentable here.
    }
}

#[test]
fn a_content_type_is_one_well_formed_media_type() {
    for value in [
        "",
        "  ",
        "text",
        "text/",
        "/plain",
        "text/plain ",
        "text/plain, text/html",
        "text/plain; charset",
        "text/plain; x=\"open",
        "text/plain\r\nx: y",
        "text/plain; x=\"\0\"",
    ] {
        assert_eq!(
            MediaType::new(value),
            Err(crate::FieldError::Malformed),
            "{value:?}"
        );
    }
    for value in [
        "text/plain",
        "text/plain; charset=utf-8",
        "a/b+c; d=\"e, f\"",
    ] {
        assert_eq!(MediaType::new(value).map(MediaType::as_str), Ok(value));
    }
}
