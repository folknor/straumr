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
pub fn score(h: &RequestHead<'_>, name: &str) -> u16 {
    let mut wildcard = None;
    let mut exact = None;
    for element in h.header_list("accept-encoding") {
        // This grammar permits only coding tokens and weights. A quote
        // could hide an explicit exclusion inside one list element.
        if element.contains(&b'"') {
            return 0;
        }
        let Ok(part) = std::str::from_utf8(element) else {
            return 0;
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
        if coding.eq_ignore_ascii_case(name) {
            exact = Some(exact.unwrap_or(1000u16).min(q));
        }
        if coding == "*" {
            wildcard = Some(wildcard.unwrap_or(1000u16).min(q));
        }
    }
    exact.unwrap_or_else(|| {
        if name == "identity" && wildcard != Some(0) {
            1
        } else {
            wildcard.unwrap_or(0)
        }
    })
}
