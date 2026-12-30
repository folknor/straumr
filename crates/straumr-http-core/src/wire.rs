//! Primitive HTTP/1 wire writers.
use crate::{Output, UsageError, body::Encoder, fields::check_trailers};

pub(crate) const CLOSE: &[u8] = b"connection: close\r\n";

/// Write a GET line for an upgrade. Reject an invalid path and query before writing.
pub fn upgrade_get(out: &mut impl Output, path: &str) -> Result<(), UsageError> {
    if crate::grammar::PathAndQuery::parse(path).is_none() {
        return Err(UsageError::InvalidTarget);
    }
    write_request_line(out, b"GET", path.as_bytes());
    Ok(())
}

/// Write one syntactically valid field. The handshake owns reserved names.
pub fn upgrade_field(
    out: &mut impl Output,
    name: &str,
    value: &[u8],
) -> Result<(), crate::FieldRule> {
    crate::fields::validate_field(name, value)?;
    write_field(out, name, value);
    Ok(())
}

/// Write a nonempty comma-separated list of tokens without joining them in memory.
pub fn upgrade_tokens(
    out: &mut impl Output,
    name: &str,
    tokens: &[&str],
) -> Result<(), crate::FieldRule> {
    crate::fields::validate_field(name, b"")?;
    if tokens.is_empty()
        || tokens
            .iter()
            .any(|t| !crate::grammar::is_token(t.as_bytes()))
    {
        return Err(crate::FieldRule::InvalidHeaderValue);
    }
    write_field_parts(out, name.as_bytes(), |out| {
        for (index, token) in tokens.iter().enumerate() {
            if index != 0 {
                out.put(b", ");
            }
            out.put(token.as_bytes());
        }
    });
    Ok(())
}

#[test]
fn invalid_upgrade_lines_write_nothing() {
    let mut out = Vec::new();
    assert!(upgrade_get(&mut out, "/ HTTP/1.1\r\n").is_err());
    assert!(upgrade_field(&mut out, "x", b"a\r\nb").is_err());
    assert!(upgrade_tokens(&mut out, "x", &["good", "bad\n"]).is_err());
    assert!(out.is_empty());
}

/// Writes `n` in lowercase hexadecimal.
pub(crate) fn push_hex<O: Output + ?Sized>(out: &mut O, n: u64) {
    let mut digits = [0u8; crate::tuning::MAX_CHUNK_DIGITS];
    let mut i = digits.len();
    let mut v = n;
    loop {
        i -= 1;
        digits[i] = b"0123456789abcdef"[(v & 0xf) as usize];
        v >>= 4;
        if v == 0 {
            break;
        }
    }
    out.put(&digits[i..]);
}

/// Writes `n` in decimal.
pub(crate) fn push_decimal<O: Output + ?Sized>(out: &mut O, n: u64) {
    out.put(decimal(n, &mut Digits::default()));
}

/// Room for any number in decimal.
pub(crate) type Digits = [u8; u64::MAX.ilog10() as usize + 1];

/// `n` in decimal, at the end of `digits`.
pub(crate) fn decimal(n: u64, digits: &mut Digits) -> &[u8] {
    let mut i = digits.len();
    let mut v = n;
    loop {
        i -= 1;
        digits[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    &digits[i..]
}

/// Writes the framing header line(s) for a body.
pub(crate) fn push_framing<O: Output + ?Sized>(out: &mut O, encoder: Encoder) {
    match encoder {
        Encoder::Chunked => out.put(b"transfer-encoding: chunked\r\n"),
        Encoder::Length(length) => {
            out.put(b"content-length: ");
            push_decimal(out, length.remaining());
            out.put(b"\r\n");
        }
        _ => {}
    }
}

/// Components without CRLF for adapters that index the start line separately.
pub(crate) fn request_line<'a>(method: &'a [u8], target: &'a [u8]) -> [&'a [u8]; 4] {
    [method, b" ", target, b" HTTP/1.1"]
}

pub(crate) fn write_request_line<O: Output + ?Sized>(out: &mut O, method: &[u8], target: &[u8]) {
    for part in request_line(method, target) {
        out.put(part);
    }
    out.put(b"\r\n");
}

/// How long the line of [`write_request_line`] is, by the lengths of the two.
#[cfg(any(feature = "client", test))]
pub(crate) fn request_line_len(method: usize, target: usize) -> usize {
    let rest: usize = request_line(b"", b"").iter().map(|part| part.len()).sum();
    method
        .saturating_add(target)
        .saturating_add(rest + b"\r\n".len())
}

/// How long the line of [`write_field`] is.
pub(crate) fn field_line_len(name: &[u8], value: &[u8]) -> usize {
    name.len()
        .saturating_add(value.len())
        .saturating_add(FIELD_OVERHEAD)
}

const SEPARATOR: &[u8] = b": ";
const END: &[u8] = b"\r\n";
pub(crate) const FIELD_OVERHEAD: usize = SEPARATOR.len() + END.len();

/// Canonical line offsets are representable both in spans and in a byte Vec.
pub(crate) fn field_layout(
    start: usize,
    name: usize,
    value: usize,
    limit: usize,
) -> Result<(crate::parse::scanner::Field, usize), crate::FieldRule> {
    let end = start
        .checked_add(name)
        .and_then(|n| n.checked_add(value))
        .and_then(|n| n.checked_add(FIELD_OVERHEAD))
        .filter(|&n| n <= limit && n <= u32::MAX as usize && n <= isize::MAX as usize)
        .ok_or(crate::FieldRule::HeadersTooLarge)?;
    Ok((
        crate::parse::scanner::Field {
            name: crate::Span::new(start, start + name),
            value: crate::Span::new(start + name + SEPARATOR.len(), end - END.len()),
        },
        end,
    ))
}

#[test]
fn canonical_line_bounds() {
    let cap = (isize::MAX as usize).min(u32::MAX as usize);
    assert_eq!(field_layout(cap - 5, 1, 0, usize::MAX).unwrap().1, cap);
    for n in [cap - 4, u32::MAX as usize, isize::MAX as usize, usize::MAX] {
        assert!(field_layout(n, 1, 0, usize::MAX).is_err());
        assert!(field_layout(0, 1, n, usize::MAX).is_err());
    }
}

pub(crate) fn write_field<O: Output + ?Sized>(out: &mut O, name: impl AsRef<[u8]>, value: &[u8]) {
    write_field_parts(out, name.as_ref(), |out| out.put(value));
}

pub(crate) fn write_field_parts<O: Output + ?Sized>(
    out: &mut O,
    name: &[u8],
    write_value: impl FnOnce(&mut O),
) {
    out.put(name);
    out.put(SEPARATOR);
    write_value(out);
    out.put(END);
}

/// Validates outgoing trailer fields (all of them, before anything is
/// written), then appends the last chunk and the trailer section:
/// `0\r\n`, the fields, and the blank line.
pub(crate) fn push_last_chunk_with_trailers<O: Output + ?Sized>(
    out: &mut O,
    trailers: &[(&str, &[u8])],
) -> Result<(), UsageError> {
    check_trailers(trailers)?;
    out.put(b"0\r\n");
    for &(name, value) in trailers {
        write_field(out, name, value);
    }
    out.put(b"\r\n");
    Ok(())
}

pub(crate) fn write_upgrade(out: &mut (impl Output + ?Sized), protocol: &[u8]) {
    write_field(out, "connection", b"upgrade");
    write_field(out, "upgrade", protocol);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_lengths_of_lines_are_those_that_are_written() {
        let mut line = Vec::new();
        write_request_line(&mut line, b"GET", b"/a?b");
        assert_eq!(line.len(), request_line_len(3, 4));
        line.clear();
        write_field(&mut line, "name", b"value");
        assert_eq!(line.len(), field_line_len(b"name", b"value"));
    }
    #[test]
    fn test_number_formatting() {
        let mut out = Vec::new();
        push_hex(&mut out, 0);
        out.push(b' ');
        push_hex(&mut out, 0xdead_beef);
        out.push(b' ');
        push_decimal(&mut out, 0);
        out.push(b' ');
        push_decimal(&mut out, u64::MAX);
        assert_eq!(out, b"0 deadbeef 0 18446744073709551615");
    }
}
