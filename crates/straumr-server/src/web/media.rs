//! What a request says its body is.
use super::{headers::unique, is_coded};
use crate::{BodyError, Format, RequestHead};
use straumr_http_core::grammar::is_token;

/// Nobody may take content in a coding for what it is before that.
pub(super) fn uncoded(head: &RequestHead<'_>) -> Result<(), BodyError> {
    if is_coded(head) {
        return Err(BodyError::UnsupportedCoding);
    }
    Ok(())
}

/// The parameters of the `content-type`, if that names a type which `format` is read
/// from. Anything else is a [`BodyError::UnsupportedType`]: another type, none, more
/// than one field, or a field that is malformed anywhere or no UTF-8. Nobody then guesses which
/// part of it was meant, as in `application/json; charset=utf-8, text/plain`. Content in a
/// coding is refused for that first.
pub(super) fn declared<'a>(
    head: &RequestHead<'a>,
    format: Format,
) -> Result<Vec<(&'a str, String)>, BodyError> {
    uncoded(head)?;
    let field = unique(head, "content-type").ok().flatten();
    let parsed = field.and_then(|field| {
        let (essence, rest) = field.split_at(field.find(';').unwrap_or(field.len()));
        let (kind, subtype) = essence.trim_ascii().split_once('/')?;
        let is = |a: &str, b: &str| kind.eq_ignore_ascii_case(a) && subtype.eq_ignore_ascii_case(b);
        let fits = match format {
            Format::Json => {
                // RFC 6839 section 3.1.
                let suffixed = subtype.rsplit_once('+').is_some_and(|(name, suffix)| {
                    is_token(name.as_bytes()) && suffix.eq_ignore_ascii_case("json")
                });
                is("application", "json") || (kind.eq_ignore_ascii_case("application") && suffixed)
            }
            Format::Form => is("application", "x-www-form-urlencoded"),
            Format::Multipart => is("multipart", "form-data"),
            Format::Query | Format::Path => false,
        };
        fits.then(|| params(rest)).flatten()
    });
    parsed.ok_or(BodyError::UnsupportedType(format))
}

/// The parameters behind a type or a disposition, from the first semicolon on. A name
/// can be there twice. Empty ones are allowed and left out (RFC 9110 section 5.6.6).
pub(super) fn params(mut rest: &str) -> Option<Vec<(&str, String)>> {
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
                match chars.next()? {
                    '"' => break,
                    '\\' => text.push(chars.next()?),
                    c => text.push(c),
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
        pairs.push((key, text));
        rest = tail;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ServerConn, ServerEvent};

    fn refused(format: Format, fields: &str) -> bool {
        let wire = format!("POST / HTTP/1.1\r\nHost: a\r\n{fields}\r\n");
        let mut conn = ServerConn::new();
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("expected request");
        };
        match declared(&head, format) {
            Ok(_) => false,
            Err(BodyError::UnsupportedType(named)) => {
                assert_eq!(named, format);
                true
            }
            Err(other) => panic!("{other:?}"),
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
            assert!(!refused(Format::Json, &field), "{kind}");
            assert!(refused(Format::Form, &field), "{kind}");
            assert!(refused(Format::Multipart, &field), "{kind}");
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
            assert!(refused(Format::Json, &field), "{kind}");
        }
        assert!(refused(Format::Json, ""));
        // HTTP allows any byte above ASCII between quotes, and this does not.
        let wire =
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Type: application/json; x=\"\xff\"\r\n\r\n";
        let mut conn = ServerConn::new();
        assert_eq!(conn.feed(wire), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("expected request");
        };
        assert!(declared(&head, Format::Json).is_err());
        let twice = "Content-Type: application/json\r\n".repeat(2);
        assert!(refused(Format::Json, &twice));
        let form = "Content-Type: application/x-www-form-urlencoded; charset=UTF-8\r\n";
        assert!(!refused(Format::Form, form));
        let multipart = "Content-Type: multipart/form-data; boundary=a\r\n";
        assert!(!refused(Format::Multipart, multipart));
        assert!(refused(Format::Query, form));
    }
}
