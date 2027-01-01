//! Detection of the HTTP/2 connection preface (RFC 9113 section 3.4).

/// The 24 bytes an HTTP/2 client sends first when it knows the server
/// speaks HTTP/2 ("prior knowledge").
pub const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefaceMatch {
    Matches,
    Differs,
    Undecided,
}

/// Whether `input` starts with the HTTP/2 connection preface:
/// `PrefaceMatch::Matches` when the first 24 bytes are the preface, `PrefaceMatch::Differs` as
/// soon as a byte differs from it, and `PrefaceMatch::Undecided` while `input` is a shorter,
/// so far matching prefix (read more to decide). At most 24 compares.
///
/// [`ServerConn`](crate::h1::ServerConn) checks this at the start of every
/// connection and refuses the preface with
/// [`HttpRule::Http2Preface`](crate::HttpRule::Http2Preface); a driver
/// that accepts HTTP/2 with prior knowledge routes the connection to an HTTP/2
/// engine, beginning with these bytes.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{h2_preface, PrefaceMatch};
///
/// assert_eq!(h2_preface(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00"), PrefaceMatch::Matches);
/// assert_eq!(h2_preface(b"PRI * HTTP/2"), PrefaceMatch::Undecided);
/// assert_eq!(h2_preface(b"GET / HTTP/1.1\r\n"), PrefaceMatch::Differs);
/// assert_eq!(h2_preface(b""), PrefaceMatch::Undecided);
/// ```
#[must_use]
pub fn h2_preface(input: &[u8]) -> PrefaceMatch {
    let n = input.len().min(H2_PREFACE.len());
    if input[..n] != H2_PREFACE[..n] {
        return PrefaceMatch::Differs;
    }
    if n == H2_PREFACE.len() {
        PrefaceMatch::Matches
    } else {
        PrefaceMatch::Undecided
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn test_h2_preface_every_prefix_length() {
        for len in 0..H2_PREFACE.len() {
            assert_eq!(
                h2_preface(&H2_PREFACE[..len]),
                PrefaceMatch::Undecided,
                "{len}"
            );
        }
        assert_eq!(h2_preface(H2_PREFACE), PrefaceMatch::Matches);
        let mut more = H2_PREFACE.to_vec();
        more.extend_from_slice(b"\x00\x00\x12\x04");
        assert_eq!(h2_preface(&more), PrefaceMatch::Matches);
    }

    #[test]
    fn test_h2_preface_any_differing_byte_is_false() {
        for at in 0..H2_PREFACE.len() {
            let mut bad: Vec<u8> = H2_PREFACE.to_vec();
            bad[at] ^= 0x20;
            assert_eq!(h2_preface(&bad), PrefaceMatch::Differs, "{at}");
            // Decided as soon as the differing byte is seen.
            assert_eq!(h2_preface(&bad[..=at]), PrefaceMatch::Differs, "{at}");
        }
        assert_eq!(h2_preface(b"PRI * HTTP/1.1\r\n\r\n"), PrefaceMatch::Differs);
    }
}
