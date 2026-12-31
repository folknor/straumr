//! Which protocol a connection speaks, and what TLS calls it.

/// A version of HTTP as a connection speaks it from its first byte on, or as both ends agree on
/// it in the ALPN of TLS.
///
/// Both are here in every build. The feature `h2` of a crate says whether that crate speaks
/// HTTP/2, and one that does can be built together with one that does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HttpProtocol {
    Http1,
    Http2,
}

impl HttpProtocol {
    /// Its name in ALPN.
    #[must_use]
    pub const fn alpn(self) -> &'static [u8] {
        match self {
            Self::Http1 => b"http/1.1",
            Self::Http2 => b"h2",
        }
    }

    /// The protocol of this name in ALPN. `None` for any other, which is no word for HTTP/1.1:
    /// only a handshake that selected [nothing](Self::negotiated) means that.
    #[must_use]
    pub fn from_alpn(name: &[u8]) -> Option<Self> {
        [Self::Http1, Self::Http2]
            .into_iter()
            .find(|protocol| protocol.alpn() == name)
    }

    /// What whoever would rather speak this one offers, best first. HTTP/1.1 is always there.
    #[must_use]
    pub const fn offer(self) -> &'static [Self] {
        match self {
            Self::Http1 => &[Self::Http1],
            Self::Http2 => &[Self::Http2, Self::Http1],
        }
    }

    /// What a connection speaks after a handshake with this `selection` of ALPN, by an end that
    /// can speak what is `offered`. If nothing was selected it is HTTP/1.1.
    ///
    /// `None` if that was not offered, or is no protocol of HTTP. Whose fault it is depends on
    /// who selects, so the caller says that.
    #[must_use]
    pub fn negotiated(offered: &[Self], selection: Option<&[u8]>) -> Option<Self> {
        let selected = match selection {
            None => Self::Http1,
            Some(name) => Self::from_alpn(name)?,
        };
        offered.contains(&selected).then_some(selected)
    }
}

#[test]
fn a_selection_is_one_of_what_was_offered() {
    use HttpProtocol::{Http1, Http2};
    for protocol in [Http1, Http2] {
        assert_eq!(HttpProtocol::from_alpn(protocol.alpn()), Some(protocol));
        assert_eq!(protocol.offer().first(), Some(&protocol));
        assert_eq!(protocol.offer().last(), Some(&Http1));
    }
    for (offered, selection, expected) in [
        (Http1.offer(), None, Some(Http1)),
        (Http1.offer(), Some(&b"http/1.1"[..]), Some(Http1)),
        (Http1.offer(), Some(b"h2"), None),
        (Http2.offer(), None, Some(Http1)),
        (Http2.offer(), Some(b"http/1.1"), Some(Http1)),
        (Http2.offer(), Some(b"h2"), Some(Http2)),
        (&[Http2], None, None),
        (&[], None, None),
    ] {
        assert_eq!(HttpProtocol::negotiated(offered, selection), expected);
    }
    for unknown in [&b""[..], b"h3", b"H2", b"h2c", b"http/1.0", b"http/1.1 "] {
        assert_eq!(HttpProtocol::from_alpn(unknown), None);
        assert_eq!(HttpProtocol::negotiated(Http2.offer(), Some(unknown)), None);
    }
}
