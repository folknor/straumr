//! HPACK literals for the bench peers and decoder inputs.

use straumr_http_core::h2::hpack::huffman;

/// An integer of HPACK with a `bits`-bit prefix (RFC 7541 section 5.1).
pub(crate) fn integer(out: &mut Vec<u8>, taken: u8, bits: u32, n: usize) {
    let most = (1usize << bits) - 1;
    let byte = |n: usize| u8::try_from(n).unwrap_or(u8::MAX);
    if n < most {
        out.push(taken | byte(n));
        return;
    }
    out.push(taken | byte(most));
    let mut rest = n - most;
    while rest >= 128 {
        out.push(byte(rest % 128) | 0x80);
        rest /= 128;
    }
    out.push(byte(rest));
}

/// A string literal (RFC 7541 section 5.2).
pub(crate) fn string(out: &mut Vec<u8>, text: &[u8], coded: bool) {
    let len = if coded {
        huffman::encoded_len(text)
    } else {
        text.len()
    };
    let kind = if coded { 0x80 } else { 0 };
    integer(out, kind, 7, len);
    if coded {
        huffman::encode(text, out);
    } else {
        out.extend_from_slice(text);
    }
}

#[test]
fn raw_lengths_at_prefix_and_continuation_boundaries() {
    for (len, prefix) in [
        (126, &[126][..]),
        (127, &[127, 0]),
        (128, &[127, 1]),
        (254, &[127, 127]),
        (255, &[127, 128, 1]),
        (256, &[127, 129, 1]),
    ] {
        let value = vec![b'x'; len];
        let mut block = Vec::new();
        string(&mut block, &value, false);
        assert_eq!(block.strip_prefix(prefix), Some(value.as_slice()));
    }
}
