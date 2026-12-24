//! Accept-Encoding preferences in thousandths. Explicit exclusions win.
use crate::RequestHead;
fn quality(s: &str) -> Option<u16> {
    let (whole, f) = s.split_once('.').unwrap_or((s, ""));
    if f.len() > 3 || !f.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = f.bytes().fold(0u16, |v, b| v * 10 + u16::from(b - b'0'))
        * 10u16.pow(3 - u32::try_from(f.len()).expect("quality fraction has at most three digits"));
    match whole {
        "1" if n == 0 => Some(1000),
        "0" => Some(n),
        _ => None,
    }
}
use straumr_http_core::ContentCoding;

/// What a request accepts, kept without its head.
#[derive(Clone, Copy)]
pub(super) struct Preferences([u16; ContentCoding::ALL.len()]);
impl Preferences {
    pub fn of(h: &RequestHead<'_>) -> Self {
        Self(weights(h))
    }
    #[cfg(feature = "compression")]
    pub fn accept(self, coding: ContentCoding) -> bool {
        self.0[coding as usize] != 0
    }
    pub fn ranked(self) -> impl Iterator<Item = ContentCoding> {
        let mut choices = ContentCoding::ALL.map(|c| (self.0[c as usize], c));
        choices.sort_by_key(|(q, _)| std::cmp::Reverse(*q));
        choices
            .into_iter()
            .filter_map(|(q, c)| (q != 0).then_some(c))
    }
}

/// Equal weights favor zstd, br, gzip, then identity.
/// Walk acceptable choices in preference order so disk variants can
/// be checked lazily, including their freshness.
pub fn ranked(h: &RequestHead<'_>) -> impl Iterator<Item = ContentCoding> + use<> {
    Preferences::of(h).ranked()
}

#[cfg(feature = "files")]
pub(super) fn unavailable() -> super::Reply {
    crate::Response::new(crate::FinalStatus::NOT_ACCEPTABLE)
        .header("vary", "Accept-Encoding")
        .into()
}

fn weights(h: &RequestHead<'_>) -> [u16; ContentCoding::ALL.len()] {
    let mut wildcard = None;
    let mut exact = [None; ContentCoding::ALL.len()];
    for element in h.header_list("accept-encoding") {
        // This grammar permits only coding tokens and weights. A quote
        // could hide an explicit exclusion inside one list element.
        if element.contains(&b'"') {
            return [0; ContentCoding::ALL.len()];
        }
        let Ok(part) = std::str::from_utf8(element) else {
            return [0; ContentCoding::ALL.len()];
        };
        let mut p = part.split(';');
        let coding = p.next().unwrap().trim_ascii();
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
        exact[name as usize].unwrap_or_else(|| {
            if name == ContentCoding::Identity && wildcard != Some(0) {
                1
            } else {
                wildcard.unwrap_or(0)
            }
        })
    })
}
