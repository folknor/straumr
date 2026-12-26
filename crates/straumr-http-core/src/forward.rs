//! A proxy must remove hop-by-hop fields before forwarding a message
//! (RFC 9110 section 7.6.1).
#![cfg_attr(
    feature = "client",
    doc = "[`Request::forward_from`](crate::Request::forward_from) applies this rule."
)]
//!
//! A head's `Connection` options are read once into a sorted list, and each
//! field is then looked up in it. Reading the options again for every field
//! would cost fields times options, both of which a client controls.

use std::borrow::Cow;
use std::cmp::Ordering;

use crate::{Headers, ListElements, RequestHead};

use crate::fields::is_standard_hop_by_hop;

#[cfg(all(test, feature = "client"))]
std::thread_local! {
    static COMPARISONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// ASCII case-insensitive order, for the sorted option list.
fn cmp_ignore_case(a: &[u8], b: &[u8]) -> Ordering {
    #[cfg(all(test, feature = "client"))]
    COMPARISONS.with(|count| count.set(count.get() + 1));
    a.iter()
        .map(u8::to_ascii_lowercase)
        .cmp(b.iter().map(u8::to_ascii_lowercase))
}

/// The hop-by-hop names of one message: `connection`, `keep-alive`,
/// `proxy-connection`, `te`, `transfer-encoding`, `upgrade`, `trailer`, and
/// every name the message's `Connection` fields list (RFC 9110 section
/// 7.6.1). A proxy removes these fields before forwarding a message.
///
/// From [`RequestHead::hop_by_hop`](crate::RequestHead::hop_by_hop) and, with
/// the `client` feature, `ResponseHead::hop_by_hop`. To forward a head, use
/// its `end_to_end_headers`, which filters by this set. Ask the set itself
/// about names that are not in the head: a trailer field the sender listed,
/// or a field the proxy relies on that the client must not strip.
///
/// The options are read once, sorted, and deduplicated, so a lookup is a
/// binary search. A head without `Connection` allocates nothing.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{ServerConn, ServerEvent};
///
/// let mut conn = ServerConn::new();
/// conn.set_report_trailers(true);
/// let _ = conn.feed(b"POST / HTTP/1.1\r\nHost: a\r\nConnection: X-Trace\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trace: 1\r\nX-Sum: 2\r\n\r\n");
/// let ServerEvent::Request(req) = conn.poll()? else { panic!() };
/// // Its own copy: the head's borrow ends at the next poll.
/// let hop = req.hop_by_hop().into_owned();
/// assert!(hop.contains("Keep-Alive"));
/// let ServerEvent::Trailers(trailers) = conn.poll()? else { panic!() };
/// let kept: Vec<&str> = trailers.map(|(name, _)| name).filter(|name| !hop.contains(name)).collect();
/// assert_eq!(kept, ["X-Sum"]);
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Clone)]
pub struct HopByHop<'a> {
    listed: Vec<Cow<'a, [u8]>>,
}

/// Shows how many names the message listed.
impl std::fmt::Debug for HopByHop<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HopByHop")
            .field("listed", &self.listed.len())
            .finish()
    }
}

impl<'a> HopByHop<'a> {
    pub(crate) fn new(options: ListElements<'a, '_>) -> Self {
        let mut listed: Vec<Cow<'a, [u8]>> = options.map(Cow::Borrowed).collect();
        listed.sort_unstable_by(|a, b| cmp_ignore_case(a, b));
        listed.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        Self { listed }
    }

    /// The same set with its own copy of the listed names, to keep after the
    /// head is gone.
    #[must_use]
    pub fn into_owned(self) -> HopByHop<'static> {
        HopByHop {
            listed: self
                .listed
                .into_iter()
                .map(|name| Cow::Owned(name.into_owned()))
                .collect(),
        }
    }

    /// The proxy regenerates Host from the authority and Content-Length
    /// from the body. Proxy-Authorization belongs to the incoming hop.
    #[cfg(feature = "client")]
    pub(crate) fn forward_request_field(&self, name: &str) -> bool {
        !self.contains(name)
            && !matches!(
                crate::fields::ReservedHeader::for_name(name),
                Some(
                    crate::fields::ReservedHeader::Routing
                        | crate::fields::ReservedHeader::Framing
                        | crate::fields::ReservedHeader::ProxyCredential
                )
            )
    }

    /// Whether a field named `name` is hop-by-hop for this message. Names
    /// compare ASCII case-insensitively.
    #[must_use]
    pub fn contains(&self, name: &str) -> bool {
        is_standard_hop_by_hop(name.as_bytes())
            || self
                .listed
                .binary_search_by(|o| cmp_ignore_case(o, name.as_bytes()))
                .is_ok()
    }
}

/// The fields of `headers` that `hop` does not name.
pub(crate) fn end_to_end<'a>(
    headers: Headers<'a>,
    hop: HopByHop<'a>,
) -> impl Iterator<Item = (&'a str, &'a [u8])> + use<'a> {
    headers.filter(move |(name, _)| !hop.contains(name))
}

impl<'a> RequestHead<'a> {
    /// The names that are hop-by-hop for this request, those its
    /// `Connection` fields list included.
    #[must_use]
    pub fn hop_by_hop(&self) -> HopByHop<'a> {
        HopByHop::new(self.connection_options())
    }

    /// The fields a proxy forwards: every field except the hop-by-hop ones
    /// ([`hop_by_hop`](Self::hop_by_hop)), in order. The `Connection`
    /// options are read and sorted once, and each field takes at most one
    /// binary search among them, never a pass over all of them.
    ///
    /// Framing (`content-length`), `host`, and `proxy-authorization` are
    /// end-to-end by this rule and are kept unless `Connection` lists them.
    /// A proxy rebuilds or drops them before forwarding the request.
    #[cfg_attr(
        feature = "client",
        doc = "[`Request::forward_from`](crate::Request::forward_from) handles these fields."
    )]
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: X-Trace\r\nX-Trace: 1\r\nKeep-Alive: 5\r\nAccept: */*\r\n\r\n");
    /// let ServerEvent::Request(req) = conn.poll()? else { panic!() };
    /// let names: Vec<&str> = req.end_to_end_headers().map(|(name, _)| name).collect();
    /// assert_eq!(names, ["Host", "Accept"]);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn end_to_end_headers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> + use<'a> {
        end_to_end(self.headers(), self.hop_by_hop())
    }
}

#[cfg(test)]
mod tests {
    use crate::{ServerConn, ServerEvent};

    #[cfg(feature = "client")]
    #[test]
    fn test_forward_from_bounds_connection_option_comparisons() {
        use std::fmt::Write;

        use super::COMPARISONS;
        use crate::{Limits, Request};

        let sizes = [(1_000, 0usize), (8_000, 0), (250, 500), (2_000, 4_000)];
        for (fields, options) in sizes {
            let limits = Limits::new()
                .try_with_max_headers(20_000)
                .unwrap()
                .try_with_max_header_bytes(1 << 20)
                .unwrap()
                .try_with_max_field_line(64 * 1024)
                .unwrap();
            let mut wire = String::from("GET / HTTP/1.1\r\nHost: a\r\n");
            if options > 0 {
                let names: Vec<_> = (0..options).map(|i| format!("o{i}")).collect();
                wire.push_str("Connection: ");
                wire.push_str(&names.join(","));
                wire.push_str("\r\n");
            }
            for i in 0..fields {
                write!(wire, "x{i:05}: v\r\n").unwrap();
            }
            wire.push_str("\r\n");
            let mut conn = ServerConn::with_limits(limits);
            assert_eq!(conn.feed(wire.as_bytes()), wire.len());
            let Ok(ServerEvent::Request(head)) = conn.poll() else {
                panic!("request");
            };
            COMPARISONS.with(|count| count.set(0));
            let request = Request::forward_from(&head);
            assert!(request.header_value("x00000").is_some());
            // Allow sorting plus one binary search per field, including Host
            // and Connection. A scan of all options per field exceeds this.
            let comparisons = COMPARISONS.with(std::cell::Cell::get);
            let depth = options.checked_ilog2().map_or(0, |n| n as usize + 1);
            assert!(comparisons >= fields * usize::from(options > 0));
            assert!(comparisons <= (4 * options + fields + 2) * (depth + 1));
        }
    }

    #[test]
    fn test_hop_by_hop_is_the_fixed_set_and_every_connection_option() {
        let mut conn = ServerConn::new();
        let _taken = conn.feed(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close, X-A, x-a, Zed\r\nConnection: x-b, , \"q\"\r\n\r\n",
        );
        let Ok(ServerEvent::Request(req)) = conn.poll() else {
            panic!("request");
        };
        let borrowed = req.hop_by_hop();
        assert_eq!(borrowed.listed.len(), 5);
        for hop in [borrowed.clone(), borrowed.into_owned()] {
            for name in crate::fields::HOP_BY_HOP {
                assert!(hop.contains(name), "{name}");
                let upper = name.to_ascii_uppercase();
                assert!(hop.contains(&upper), "{upper}");
            }
            // None of the listed names is a field of this head. `close` is an
            // option that names no field anyone sends; it counts as listed.
            for name in ["X-A", "x-a", "zed", "ZED", "x-b", "close", "\"q\""] {
                assert!(hop.contains(name), "{name}");
            }
            for name in [
                "",
                "accept",
                "content-length",
                "host",
                "q",
                "trailers",
                "x",
                "x-a2",
                "x-c",
                "zee",
            ] {
                assert!(!hop.contains(name), "{name}");
            }
        }
    }
}
