//! Primitive HTTP/1 wire writers.
use crate::{Output, UsageError, body::Encoder, fields::check_trailers};

/// Writes `n` in lowercase hexadecimal.
pub(crate) fn push_hex<O: Output + ?Sized>(out: &mut O, n: u64) {
    let mut digits = [0u8; 16];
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
    let mut digits = [0u8; 20];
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
    out.put(&digits[i..]);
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

pub(crate) fn write_field<O: Output + ?Sized>(out: &mut O, name: impl AsRef<[u8]>, value: &[u8]) {
    write_field_parts(out, name.as_ref(), |out| out.put(value));
}

pub(crate) fn write_field_parts<O: Output + ?Sized>(
    out: &mut O,
    name: &[u8],
    write_value: impl FnOnce(&mut O),
) {
    out.put(name);
    out.put(b": ");
    write_value(out);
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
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
