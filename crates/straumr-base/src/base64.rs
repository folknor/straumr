//! Base64 with the standard alphabet and padding (RFC 4648 section 4). Nothing here allocates but
//! [`encode`], so whoever has a secret decides what buffers it is in.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const fn encoded(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

/// The length of the text for `data`. For what is in memory it fits in a `usize`.
#[must_use]
pub const fn encoded_len(data: &[u8]) -> usize {
    encoded(data.len())
}

/// The text for `data`, four characters at a time.
pub fn groups(data: &[u8]) -> impl ExactSizeIterator<Item = [u8; 4]> + '_ {
    data.chunks(3).map(|bytes| {
        let at = |i: usize| bytes.get(i).copied().unwrap_or(0);
        let (a, b, c) = (at(0), at(1), at(2));
        let sextets = [
            a >> 2,
            (a & 3) << 4 | b >> 4,
            (b & 15) << 2 | c >> 6,
            c & 63,
        ];
        let mut text = sextets.map(|sextet| ALPHABET[usize::from(sextet)]);
        // One byte has two characters, two have three.
        text[bytes.len() + 1..].fill(b'=');
        text
    })
}

/// The text for `data`. It is in one allocation of just that size.
#[must_use]
pub fn encode(data: &[u8]) -> String {
    let mut text = String::with_capacity(encoded_len(data));
    text.extend(groups(data).flatten().map(char::from));
    text
}

/// The text for data of a fixed size. Any other `M` than its length does not compile.
#[must_use]
pub fn encode_array<const N: usize, const M: usize>(data: &[u8; N]) -> [u8; M] {
    const { assert!(N <= usize::MAX / 2 && M == encoded(N)) };
    let mut text = [0; M];
    for (part, group) in text.as_chunks_mut().0.iter_mut().zip(groups(data)) {
        *part = group;
    }
    text
}

/// The text is not Base64 in its one canonical form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

/// Reads a text, and gives each byte to `push`. It has to be padded to a multiple of four
/// characters, with nothing after the padding, and the bits that the last character has to spare
/// have to be zero. So there is one text for any data. Whitespace is refused: whoever allows it
/// leaves it out of `text`.
///
/// After an error nothing counts that was pushed before it.
pub fn decode(
    text: impl IntoIterator<Item = u8>,
    mut push: impl FnMut(u8),
) -> Result<(), Malformed> {
    let (mut acc, mut bits) = (0_u32, 0_u32);
    let (mut characters, mut padding) = (0_usize, 0_u32);
    for c in text {
        // Only a remainder of it counts, which survives this.
        characters = characters.wrapping_add(1);
        if c == b'=' {
            padding += 1;
            if padding > 2 {
                return Err(Malformed);
            }
            continue;
        }
        if padding > 0 {
            return Err(Malformed);
        }
        acc = acc << 6 | u32::from(sextet(c).ok_or(Malformed)?);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            push((acc >> bits).to_le_bytes()[0]);
        }
    }
    // One '=' leaves two low bits, two leave four, and no padding leaves none.
    let spare = acc & ((1 << bits) - 1);
    if !characters.is_multiple_of(4) || spare != 0 {
        return Err(Malformed);
    }
    Ok(())
}

const INVALID: u8 = u8::MAX;
const INVERSE: [u8; 256] = {
    let mut table = [INVALID; 256];
    let mut i = 0;
    while i < ALPHABET.len() {
        let byte = ALPHABET[i];
        assert!(byte != b'=' && table[byte as usize] == INVALID);
        table[byte as usize] = i as u8;
        i += 1;
    }
    table
};

fn sextet(c: u8) -> Option<u8> {
    let value = INVERSE[usize::from(c)];
    (value != INVALID).then_some(value)
}

/// Validates the entire input before delivering any bytes to an irreversible sink.
/// Use [`decode`] for a single pass into disposable scratch storage.
pub fn decode_checked(text: &[u8], push: impl FnMut(u8)) -> Result<(), Malformed> {
    decode(text.iter().copied(), |_| {})?;
    decode(text.iter().copied(), push)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::base64::{Engine, engine::general_purpose::STANDARD};

    fn decoded(text: &[u8]) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        decode(text.iter().copied(), |byte| bytes.push(byte)).ok()?;
        Some(bytes)
    }

    #[test]
    fn checked_sink_sees_only_complete_input() {
        let mut output = Vec::new();
        for text in [b"Zm9vZh==".as_slice(), b"Zm9vZg=", b"Zm9vZg=a"] {
            assert_eq!(decode_checked(text, |b| output.push(b)), Err(Malformed));
            assert!(output.is_empty());
        }
        decode_checked(b"Zm9vZg==", |b| output.push(b)).unwrap();
        assert_eq!(output, b"foof");
    }

    #[test]
    fn the_vectors_of_rfc_4648() {
        for (data, text) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(data.as_bytes()), text);
            assert_eq!(decoded(text.as_bytes()).unwrap(), data.as_bytes());
        }
        assert_eq!(encode_array(b"foob"), *b"Zm9vYg==");
        assert_eq!(encode_array::<0, 0>(&[]), [0; 0]);
    }

    /// The crate `base64` is somebody else's reading of the same rules.
    #[test]
    fn another_implementation_writes_the_same() {
        let data: Vec<u8> = (0..=255).chain((0..=255).rev()).collect();
        for start in 0..3 {
            for end in start..data.len() {
                let data = &data[start..end];
                let text = encode(data);
                assert_eq!(text, STANDARD.encode(data));
                assert_eq!(
                    (text.len(), text.capacity()),
                    (encoded_len(data), text.len())
                );
                assert_eq!(decoded(text.as_bytes()).unwrap(), data);
            }
        }
    }

    /// Every short text over an alphabet that has one of each kind: with spare
    /// bits and without, both that only this alphabet has, padding, and what is none of them.
    #[test]
    fn another_implementation_reads_the_same() {
        const KINDS: &[u8] = b"AQB/= -";
        for len in 0..=6 {
            let mut text = vec![KINDS[0]; len];
            for mut n in 0..KINDS.len().pow(u32::try_from(len).unwrap()) {
                for c in &mut text {
                    *c = KINDS[n % KINDS.len()];
                    n /= KINDS.len();
                }
                // And behind a whole group.
                for text in [text.clone(), [b"Zm9v", &text[..]].concat()] {
                    let shown = String::from_utf8_lossy(&text);
                    assert_eq!(decoded(&text), STANDARD.decode(&text).ok(), "{shown}");
                }
            }
        }
        for c in 0..=255 {
            let text = [b'A', c, b'A', b'A'];
            assert_eq!(decoded(&text), STANDARD.decode(text).ok(), "{c}");
        }
    }
}
