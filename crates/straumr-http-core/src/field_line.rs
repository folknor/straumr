//! Field lines in the one form that this crate writes: `name: value`, CR LF. The builders keep
//! their fields so for either protocol.

use crate::{FieldRule, FieldSpan, Output, Span};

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
) -> Result<(FieldSpan, usize), FieldRule> {
    let end = start
        .checked_add(name)
        .and_then(|n| n.checked_add(value))
        .and_then(|n| n.checked_add(FIELD_OVERHEAD))
        .filter(|&n| n <= limit && n <= u32::MAX as usize && n <= isize::MAX as usize)
        .ok_or(FieldRule::HeadersTooLarge)?;
    Ok((
        FieldSpan {
            name: Span::new(start, start + name),
            value: Span::new(start + name + SEPARATOR.len(), end - END.len()),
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
