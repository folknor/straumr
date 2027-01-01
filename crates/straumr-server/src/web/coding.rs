//! Accept-Encoding preferences in thousandths. Explicit exclusions win.
//! The server ranks available representations. Clients that advertise what
//! they can decode need the coding vocabulary but do no such ranking.
use crate::RequestMessage;
fn quality(s: &str) -> Option<u16> {
    let (whole, f) = s.split_once('.').unwrap_or((s, ""));
    if f.len() > 3 || !f.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = f.bytes().chain(std::iter::repeat(b'0')).take(3);
    let n = digits.fold(0u16, |v, b| v * 10 + u16::from(b - b'0'));
    match whole {
        "1" if n == 0 => Some(1000),
        "0" => Some(n),
        _ => None,
    }
}
use straumr_http_core::ContentCoding;

/// The order for a client that has no `Accept-Encoding`. It accepts any coding (RFC 9110 section
/// 12.5.3), but it may not know that, so the plain form comes first, and then the
/// coding that the most clients can read.
const UNASKED: [ContentCoding; ContentCoding::ALL.len()] = [
    ContentCoding::Identity,
    ContentCoding::Gzip,
    ContentCoding::Br,
    ContentCoding::Zstd,
];

const TIES: [ContentCoding; ContentCoding::ALL.len()] = [
    ContentCoding::Zstd,
    ContentCoding::Br,
    ContentCoding::Gzip,
    ContentCoding::Identity,
];
const _: () = assert!(ContentCoding::permutation(TIES) && ContentCoding::permutation(UNASKED));
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Quality(u16);

/// What a request accepts, kept without its head.
#[derive(Clone, Copy)]
pub(super) enum Negotiated {
    /// It has no such field. An empty one is something else: it asks for no coding.
    Unasked,
    Weights([Quality; ContentCoding::ALL.len()]),
}
impl Negotiated {
    pub fn of(h: &RequestMessage<'_>) -> Self {
        // The list has no empty elements, so it does not tell an empty field from none.
        if h.header_all("accept-encoding").next().is_none() {
            return Self::Unasked;
        }
        Self::Weights(weights(h))
    }
    #[cfg(feature = "compression")]
    pub fn accept(self, coding: ContentCoding) -> bool {
        match self {
            Self::Unasked => true,
            Self::Weights(weights) => weights[coding as usize].0 != 0,
        }
    }
    pub fn ranked(self) -> impl Iterator<Item = ContentCoding> {
        let choices = match self {
            Self::Unasked => UNASKED.map(Some),
            Self::Weights(weights) => {
                let mut choices = TIES.map(|c| (weights[c as usize], c));
                choices.sort_by_key(|(q, _)| std::cmp::Reverse(*q));
                choices.map(|(q, c)| (q.0 != 0).then_some(c))
            }
        };
        choices.into_iter().flatten()
    }
}

/// The codings that a client accepts, the one to send first. Take the first that you have, and
/// identity is one of those whenever you have the plain form. That a coding is in the list
/// does not say that the client wants it, or that it can read it.
///
/// Equal weights favor zstd, br, gzip, then identity. A request without `Accept-Encoding`
/// accepts everything, and gets identity, gzip, br, zstd: what is stored only compressed is
/// sent as it is, and all else plain. An empty field accepts identity alone.
///
/// ```
/// use straumr_http_core::ContentCoding;
/// use straumr_server::web::coding::ranked;
/// # let req=straumr_server::web::Request::build(straumr_server::Method::GET,"/").header("host","a").body("").unwrap();
/// # let head=req.head();
/// // The request has no such field, and this is there as gzip and br only.
/// let stored = [ContentCoding::Br, ContentCoding::Gzip];
/// let sent = ranked(&head).find(|coding| stored.contains(coding));
/// assert_eq!(sent, Some(ContentCoding::Gzip));
/// ```
pub fn ranked(h: &RequestMessage<'_>) -> impl Iterator<Item = ContentCoding> + use<> {
    Negotiated::of(h).ranked()
}

#[cfg(any(feature = "files", feature = "compression"))]
fn copy_vary(response: &crate::AnswerHead, replacement: super::Reply) -> super::Reply {
    response
        .header_fields()
        .filter(|(name, _)| name.eq_ignore_ascii_case(b"vary"))
        .fold(replacement, |r, (_, value)| r.header("vary", value))
}

impl Negotiated {
    /// Preserve repeated lines and the spelling of existing list members.
    #[cfg(any(feature = "files", feature = "compression"))]
    pub(super) fn vary<S: Copy>(response: crate::Head<S>) -> crate::Head<S> {
        let name = "Accept-Encoding";
        if response
            .header_list("vary")
            .any(|item| item == b"*" || item.eq_ignore_ascii_case(name.as_bytes()))
        {
            response
        } else {
            response.header("vary", name)
        }
    }

    /// The same 406 whether the missing representation was on disk,
    /// embedded or to be made by an encoder.
    #[cfg(any(feature = "files", feature = "compression"))]
    pub(super) fn unavailable(self, original: Option<&crate::AnswerHead>) -> super::Reply {
        let reply = super::Reply::from(crate::FinalStatus::NOT_ACCEPTABLE);
        Self::replacement(original, reply)
    }

    #[cfg(any(feature = "files", feature = "compression"))]
    fn replacement(original: Option<&crate::AnswerHead>, reply: super::Reply) -> super::Reply {
        let reply = match original {
            Some(head) => copy_vary(head, reply),
            None => reply,
        };
        reply.map_head(Self::vary)
    }

    /// Only a refusal constructs a 503. Keep its reason when it takes
    /// the place of a representation the client cannot accept as is.
    #[cfg(feature = "compression")]
    pub(super) fn refused(self, reply: &mut super::Reply, reason: super::Refusal) {
        if !self.accept(ContentCoding::Identity) {
            reply.replace_refused(Self::replacement(Some(reply.response()), reason.into()));
        }
    }
}

fn weights(h: &RequestMessage<'_>) -> [Quality; ContentCoding::ALL.len()] {
    let mut wildcard = None;
    let mut exact = [None; ContentCoding::ALL.len()];
    for element in h.header_list("accept-encoding") {
        // This grammar permits only coding tokens and weights. A quote
        // could hide an explicit exclusion inside one list element.
        if element.contains(&b'"') {
            return [Quality(0); ContentCoding::ALL.len()];
        }
        let Ok(part) = std::str::from_utf8(element) else {
            return [Quality(0); ContentCoding::ALL.len()];
        };
        let mut p = part.split(';');
        let coding = p.next().unwrap_or_default().trim_ascii();
        let q = match p.next() {
            None => 1000,
            Some(v) => v
                .trim_ascii()
                .split_once('=')
                .filter(|(k, _)| k.eq_ignore_ascii_case("q") && p.next().is_none())
                .and_then(|(_, v)| quality(v))
                .unwrap_or(0),
        };
        let slot = if coding == "*" {
            &mut wildcard
        } else if let Some(name) = ContentCoding::parse(coding) {
            &mut exact[name as usize]
        } else {
            continue;
        };
        *slot = Some(slot.unwrap_or(1000u16).min(q));
    }
    ContentCoding::ALL.map(|name| {
        Quality(exact[name as usize].unwrap_or_else(|| {
            if name == ContentCoding::Identity && wildcard != Some(0) {
                1
            } else {
                wildcard.unwrap_or(0)
            }
        }))
    })
}
