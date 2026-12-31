//! Media types: what a request says its body is, and what the application says of a file.
#[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
use super::Body;
#[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
use crate::{BodyError, BodyFormat, DeclarationError, FieldError};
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
    let (kind, subtype, rest) = split(field).ok_or_else(|| refused(FieldError::Malformed))?;
    let is = |a: &str, b: &str| kind.eq_ignore_ascii_case(a) && subtype.eq_ignore_ascii_case(b);
    let fits = match format {
        BodyFormat::Json => {
            // RFC 6839 section 3.1.
            let suffixed = subtype.rsplit_once('+').is_some_and(|(name, suffix)| {
                is_token(name.as_bytes()) && suffix.eq_ignore_ascii_case("json")
            });
            is("application", "json") || (kind.eq_ignore_ascii_case("application") && suffixed)
        }
        BodyFormat::Form => is("application", "x-www-form-urlencoded"),
        BodyFormat::Multipart => is("multipart", "form-data"),
    };
    let parameters = parse_params(rest, format == BodyFormat::Multipart, Backslash::Escape)
        .ok_or_else(|| refused(FieldError::Malformed))?;
    if !fits {
        return Err(refused(FieldError::Unsupported));
    }
    Ok(parameters)
}

/// The type, the subtype, and the parameters from the first semicolon on, which nobody has
/// looked at.
fn split(field: &str) -> Option<(&str, &str, &str)> {
    let (essence, rest) = field.split_at(super::field::essence(field.as_bytes()).len());
    let (kind, subtype) = essence.trim_ascii().split_once('/')?;
    (is_token(kind.as_bytes()) && is_token(subtype.as_bytes())).then_some((kind, subtype, rest))
}

/// Whether this is a media type (RFC 9110 section 8.3.1), its parameters included.
#[cfg(feature = "files")]
pub(super) fn is_media_type(field: &str) -> bool {
    split(field).is_some_and(|(_, _, rest)| parse_params(rest, false, Backslash::Escape).is_some())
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
fn parse_params(
    mut rest: &str,
    retain: bool,
    backslash: Backslash,
) -> Option<Vec<(&str, String)>> {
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
                match (chars.next()?, backslash) {
                    ('"', _) => break,
                    ('\\', Backslash::Escape) => text.push(chars.next()?),
                    (c, _) => text.push(c),
                }
            }
            (text, chars.as_str())
        } else {
            let (token, tail) = value.split_at(value.find(';').unwrap_or(value.len()));
            let token = token.trim_ascii_end();
            if !is_token(token.as_bytes()) {
                return None;
            }
            (token.to_owned(), tail)
        };
        // A tab is allowed between quotes (RFC 9110 section 5.6.4).
        if text.chars().any(|c| c.is_ascii_control() && c != '\t') {
            return None;
        }
        if retain {
            pairs.push((key, text));
        }
        rest = tail;
    }
}

#[cfg(all(test, any(feature = "json", feature = "form", feature = "multipart")))]
mod tests {
    use super::*;
    use crate::{ServerConn, ServerEvent};

    fn refused(format: BodyFormat, fields: &str) -> bool {
        let wire = format!("POST / HTTP/1.1\r\nHost: a\r\n{fields}\r\n");
        let mut conn = ServerConn::new();
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("expected request");
        };
        match declared(&Body::from(Vec::new()).described(&head), format) {
            Ok(_) => false,
            Err(BodyError::UnsupportedType(named)) => {
                assert_eq!(named.requested, format);
                true
            }
            Err(other) => panic!("{other:?}"),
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
            let wire = format!("POST / HTTP/1.1\r\nHost: a\r\n{fields}\r\n");
            let mut conn = ServerConn::new();
            assert_eq!(conn.feed(wire.as_bytes()), wire.len());
            let ServerEvent::Request(head) = conn.poll().unwrap() else {
                panic!("request")
            };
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
            assert!(!refused(BodyFormat::Json, &field), "{kind}");
            assert!(refused(BodyFormat::Form, &field), "{kind}");
            assert!(refused(BodyFormat::Multipart, &field), "{kind}");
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
            assert!(refused(BodyFormat::Json, &field), "{kind}");
        }
        assert!(refused(BodyFormat::Json, ""));
        // HTTP allows any byte above ASCII between quotes, and this does not.
        let wire =
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/json; x=\"\xff\"\r\n\r\n";
        let mut conn = ServerConn::new();
        assert_eq!(conn.feed(wire), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("expected request");
        };
        assert!(matches!(
            declared(&Body::from(Vec::new()).described(&head), BodyFormat::Json),
            Err(BodyError::UnsupportedType(DeclarationError {
                reason: FieldError::NonText,
                ..
            }))
        ));
        let twice = "Content-Type: application/json\r\n".repeat(2);
        assert!(refused(BodyFormat::Json, &twice));
        let form = "Content-Type: application/x-www-form-urlencoded; charset=UTF-8\r\n";
        assert!(!refused(BodyFormat::Form, form));
        let multipart = "Content-Type: multipart/form-data; boundary=a\r\n";
        assert!(!refused(BodyFormat::Multipart, multipart));
        // Query and path formats are unrepresentable here.
    }
}
