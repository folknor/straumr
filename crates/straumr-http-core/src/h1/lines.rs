//! The lines that only HTTP/1 writes.

use super::encoder::StreamFraming;
use crate::{
    Output, Status, UsageError,
    field_line::{push_decimal, write_field},
    fields::check_trailers,
    status::status_line,
    tuning::MAX_CHUNK_DIGITS,
};

pub(crate) const CLOSE: &[u8] = b"connection: close\r\n";

/// Writes `HTTP/1.1 <code> <phrase>` CRLF: one copy from the compile-time
/// table for a registered code, the parts otherwise (an unregistered code
/// still gets the space after it, RFC 9112 section 4).
#[inline]
pub(crate) fn write_status_line<O: Output + ?Sized>(out: &mut O, status: Status) {
    if let Some(line) = status_line(status) {
        out.put(line);
    } else {
        out.put(b"HTTP/1.1 ");
        push_decimal(out, u64::from(status.as_u16()));
        out.put(b" \r\n");
    }
}

/// Writes `n` in lowercase hexadecimal.
pub(crate) fn push_hex<O: Output + ?Sized>(out: &mut O, n: u64) {
    let mut digits = [0u8; MAX_CHUNK_DIGITS];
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

/// Writes the framing header line(s) for a body.
pub(super) fn push_framing<O: Output + ?Sized>(out: &mut O, framing: Option<StreamFraming>) {
    match framing {
        Some(StreamFraming::Chunked) => out.put(b"transfer-encoding: chunked\r\n"),
        Some(StreamFraming::Length(length)) => {
            out.put(b"content-length: ");
            push_decimal(out, length);
            out.put(b"\r\n");
        }
        Some(StreamFraming::UntilClose) | None => {}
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
    use crate::field_line::field_line_len;

    #[test]
    fn the_lengths_of_lines_are_those_that_are_written() {
        let mut line = Vec::new();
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

    #[test]
    fn test_status_line_table_matches_the_parts_for_every_code() {
        for code in 100..=599u16 {
            let status = Status::new(code).unwrap();
            let mut out = Vec::new();
            write_status_line(&mut out, status);
            let expected = format!("HTTP/1.1 {status} {}\r\n", status.reason());
            assert_eq!(out, expected.as_bytes(), "status {status}");
            assert_eq!(status_line(status).is_some(), !status.reason().is_empty());
        }
    }
}
