//! Base64 and PEM encoding (RFC 4648 / RFC 7468).

use super::Error;
use crate::zeroize::{SecretBytes, SecretPem, Zeroizing};
use alloc::string::String;
use alloc::vec::Vec;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64-encodes `data` (standard alphabet, with `=` padding).
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(encoded_len(data.len()));
    push_base64(&mut out, data);
    out
}

fn encoded_len(bytes: usize) -> usize {
    bytes.div_ceil(3) * 4
}

fn push_base64(out: &mut String, data: &[u8]) {
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);

        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(b2 & 0x3f) as usize] as char
        } else {
            '='
        });
    }
}

/// Maps a Base64 character to its 6-bit value.
fn decode_char(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Base64-decodes `s`, treating ASCII whitespace as transparent and `=` only
/// as trailing padding (RFC 4648 §3.2). Enforces:
///   * the total non-whitespace character count is a multiple of 4 (canonical
///     padded form),
///   * `=` characters appear only at the end of the stream, in a count of
///     0, 1, or 2,
///   * the dropped low bits of the final non-padding group are all zero
///     (no spurious bits riding inside a padded final group).
///
/// These checks make the decoder strict-DER-friendly: an encoder that
/// emits a slightly different but technically valid Base64 form (e.g. no
/// padding) is rejected, so two parsers reading the same PEM document
/// agree on byte boundaries.
///
/// What is returned is an ordinary buffer. For a secret there is
/// [`base64_decode_secret`].
pub fn base64_decode(s: &str) -> Result<Vec<u8>, Error> {
    Ok(core::mem::take(&mut *decode(s)?))
}

/// [`base64_decode`] for a secret, by the same rules. It leaves no copy behind,
/// also if it fails.
pub fn base64_decode_secret(s: &str) -> Result<SecretBytes, Error> {
    decode(s).map(SecretBytes::new)
}

/// The buffer is as large as the bytes can become, so it never grows. It is
/// guarded for everybody: what fails here can be a private key all the same.
fn decode(s: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len().div_ceil(4) * 3));
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut total_data: usize = 0;
    let mut padding: u32 = 0;
    for &c in s.as_bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            padding += 1;
            // No data after padding.
            total_data += 1;
            continue;
        }
        if padding > 0 {
            return Err(Error::Pem); // data byte after padding
        }
        let v = decode_char(c).ok_or(Error::Pem)?;
        total_data += 1;
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits).to_le_bytes()[0]);
        }
    }
    if !total_data.is_multiple_of(4) {
        return Err(Error::Pem); // not aligned to a Base64 quartet
    }
    if padding > 2 {
        return Err(Error::Pem);
    }
    // One '=' leaves two low bits in `acc`, two leave four, and no padding
    // leaves none. All remaining bits must be zero.
    if bits > 0 {
        let mask = (1u32 << bits) - 1;
        if acc & mask != 0 {
            return Err(Error::Pem);
        }
    }
    Ok(out)
}

/// Wraps DER `der` bytes in a PEM document with the given `label`, e.g.
/// `pem_encode("CERTIFICATE", &der)`. For a secret there is
/// [`pem_encode_secret`], and the keys have writers of their own.
pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let mut out = String::with_capacity(document_len(label, der));
    push_document(&mut out, label, der);
    out
}

/// [`pem_encode`] for a secret, such as a private key in a format of your own.
/// The document that is returned is the only copy it makes.
pub fn pem_encode_secret(label: &str, der: &[u8]) -> SecretPem {
    let mut out = Zeroizing::new(String::with_capacity(document_len(label, der)));
    push_document(&mut out, label, der);
    SecretPem::new(out)
}

/// What makes a line of 64 characters.
const LINE: usize = 48;

fn document_len(label: &str, der: &[u8]) -> usize {
    /// The two boundaries with their line ends and without the label.
    const BOUNDARIES: usize = "-----BEGIN -----\n-----END -----\n".len();
    BOUNDARIES + 2 * label.len() + encoded_len(der.len()) + der.len().div_ceil(LINE)
}

/// Writes exactly [`document_len`] bytes into `out` and nothing anywhere else.
fn push_document(out: &mut String, label: &str, der: &[u8]) {
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for line in der.chunks(LINE) {
        push_base64(out, line);
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
}

/// Decodes a PEM document, verifying the `expected_label`, and returns the
/// inner DER bytes. Rejects documents containing more than one `BEGIN
/// <expected_label>` marker (so CA bundles with multiple entries of the same
/// label can't silently be truncated to the first) and validates the trailer
/// matches the leader.
///
/// What is returned is an ordinary buffer. For a secret there is
/// [`pem_decode_secret`].
pub fn pem_decode(pem: &str, expected_label: &str) -> Result<Vec<u8>, Error> {
    base64_decode(pem_body(pem, expected_label)?)
}

/// [`pem_decode`] for a secret, by the same rules. It leaves no copy behind, also
/// if it fails. A label says what somebody called the document, so take this also
/// for `ENCRYPTED PRIVATE KEY`: there can be a key in the open under it.
pub fn pem_decode_secret(pem: &str, expected_label: &str) -> Result<SecretBytes, Error> {
    base64_decode_secret(pem_body(pem, expected_label)?)
}

/// What is between the boundaries.
fn pem_body<'a>(pem: &'a str, expected_label: &str) -> Result<&'a str, Error> {
    let begin = {
        let mut s = String::from("-----BEGIN ");
        s.push_str(expected_label);
        s.push_str("-----");
        s
    };
    let end = {
        let mut s = String::from("-----END ");
        s.push_str(expected_label);
        s.push_str("-----");
        s
    };

    let start = pem.find(&begin).ok_or(Error::Pem)? + begin.len();
    // Reject a second BEGIN of the same label - otherwise multi-block bundles
    // are silently truncated to the first entry.
    if pem[start..].contains(&begin) {
        return Err(Error::Pem);
    }
    let stop = pem[start..].find(&end).ok_or(Error::Pem)? + start;
    Ok(&pem[start..stop])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_rfc4648_vectors() {
        for (input, expected) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(input), expected);
            assert_eq!(base64_decode(expected).unwrap(), input);
            assert_eq!(&base64_decode_secret(expected).unwrap()[..], input);
        }
    }

    #[test]
    fn base64_rejects_invalid() {
        assert_eq!(base64_decode("****"), Err(Error::Pem));
        assert_eq!(base64_decode_secret("****").err(), Some(Error::Pem));
    }

    #[test]
    fn pem_roundtrip() {
        let der = [0x30u8, 0x03, 0x02, 0x01, 0x2a]; // SEQUENCE { INTEGER 42 }
        let pem = pem_encode("TEST KEY", &der);
        assert!(pem.starts_with("-----BEGIN TEST KEY-----\n"));
        assert!(pem.trim_end().ends_with("-----END TEST KEY-----"));
        assert_eq!(pem_decode(&pem, "TEST KEY").unwrap(), der);
        // Wrong label is rejected.
        assert_eq!(pem_decode(&pem, "OTHER").unwrap_err(), Error::Pem);

        // The same for a secret.
        assert_eq!(pem_encode_secret("TEST KEY", &der).as_str(), pem);
        assert_eq!(pem_decode_secret(&pem, "TEST KEY").unwrap()[..], der);
        let twice = [&pem[..], &pem].concat();
        for (pem, label) in [(&pem, "OTHER"), (&twice, "TEST KEY")] {
            assert_eq!(pem_decode_secret(pem, label).err(), Some(Error::Pem));
            assert_eq!(pem_decode(pem, label), Err(Error::Pem));
        }
    }

    /// A buffer that grows leaves its old contents to the allocator, and they
    /// can be a private key.
    #[test]
    fn pem_documents_are_allocated_at_their_size() {
        for len in [0, 1, 47, 48, 49, 96, 1200, 2400, 5000] {
            let der = alloc::vec![0x5a; len];
            let pem = pem_encode("PRIVATE KEY", &der);
            assert_eq!(pem.capacity(), pem.len(), "{len}");
            assert_eq!(pem_decode(&pem, "PRIVATE KEY").unwrap(), der);
        }
        // Not a whole number of groups: more bytes come out than of the last
        // whole one, and all of it is an error.
        assert_eq!(base64_decode("AAAAAAA"), Err(Error::Pem));
    }

    #[test]
    fn pem_line_wrapping() {
        // 120 bytes -> 160 base64 chars -> wrapped into 64-char lines.
        let der = [0xabu8; 120];
        let pem = pem_encode("DATA", &der);
        for line in pem.lines() {
            assert!(line.len() <= 64, "line too long: {}", line.len());
        }
        assert_eq!(pem_decode(&pem, "DATA").unwrap(), der);
    }
}
