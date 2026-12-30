//! What a PAC script has answered, such as `PROXY a:1; DIRECT`. The second reading says which
//! entries stand, and what the route of each is. Names outside of ASCII, those that begin with
//! `xn--` and numbers in the place of a name are for the crate `url` alone, so an answer with one
//! of them is only read.
use std::net::{Ipv4Addr, Ipv6Addr};

use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_proxy::{PacRejection, Route, decode_pac_result, parse_pac_result};

/// So many routes count.
const ROUTES: usize = 32;
/// The longest place of a proxy.
const PLACE: usize = 300;

#[derive(Clone, Debug, PartialEq)]
enum Entry {
    Direct,
    Proxy(&'static str, String, u16),
    Rejected(PacRejection),
}

/// `None` for a host that is for the crate `url`.
fn host(text: &str) -> Option<Result<String, PacRejection>> {
    let refused = Some(Err(PacRejection::Endpoint));
    let bracketed = text
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'));
    if let Ok(v6) = bracketed.unwrap_or(text).parse::<Ipv6Addr>() {
        return Some(Ok(v6.to_string()));
    }
    if text.contains(['[', ']', ':']) {
        return refused;
    }
    let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    let last = name.rsplit('.').next().unwrap_or_default();
    if last.starts_with(|c: char| c.is_ascii_digit()) {
        // Shorter and octal forms are addresses as well.
        let v4 = text.parse::<Ipv4Addr>().ok()?;
        return Some(Ok(v4.to_string()));
    }
    if name.split('.').any(|label| label.starts_with("xn--")) {
        return None;
    }
    let fits = name.len() <= 253 && name.split('.').all(|label| (1..=63).contains(&label.len()));
    if fits { Some(Ok(name)) } else { refused }
}

fn entry(text: &str) -> Option<Entry> {
    let rejected = |why| Some(Entry::Rejected(why));
    let word = text.split(char::is_whitespace).next().unwrap_or_default();
    let place = text[word.len()..].trim();
    let (scheme, usual) = match &word.to_ascii_lowercase()[..] {
        "direct" if place.is_empty() => return Some(Entry::Direct),
        "direct" => return rejected(PacRejection::Endpoint),
        "proxy" | "http" => ("http", 80),
        "https" => ("https", 443),
        "socks" | "socks4" => ("socks4", 1080),
        "socks5" => ("socks5h", 1080),
        _ => return rejected(PacRejection::Unsupported),
    };
    if place.len() > PLACE {
        return rejected(PacRejection::Endpoint);
    }
    if !place.is_ascii() {
        return None;
    }
    if place.contains(|c: char| !c.is_ascii_alphanumeric() && !".-_:[]".contains(c)) {
        return rejected(PacRejection::Endpoint);
    }
    // A colon in brackets, or in an address without them, is no port's.
    let behind = place.rfind(']').map_or(0, |at| at + 1);
    let colon = place[behind..].rfind(':').map(|at| behind + at);
    let colon = colon.filter(|_| place.parse::<Ipv6Addr>().is_err());
    let (own, port) = match colon {
        None => (place, usual),
        Some(at) => {
            let digits = place[at + 1..].trim_start_matches('0');
            let number = digits.bytes().all(|b| b.is_ascii_digit());
            match digits.parse::<u16>() {
                Ok(port) if number => (&place[..at], port),
                _ => return rejected(PacRejection::Port),
            }
        }
    };
    Some(match host(own)? {
        Ok(host) => Entry::Proxy(scheme, host, port),
        Err(why) => Entry::Rejected(why),
    })
}

fn seen(route: &Route) -> Entry {
    match route {
        Route::Direct => Entry::Direct,
        Route::Proxy(proxy) => {
            let shown = proxy.to_string();
            let scheme = ["https", "http", "socks4", "socks5h"]
                .into_iter()
                .find(|scheme| shown.starts_with(&format!("{scheme}://")))
                .expect("a scheme that PAC has");
            Entry::Proxy(scheme, proxy.host(), proxy.port())
        }
    }
}

fn pac_answer(data: &[u8], marks: &mut Marks) {
    let text = crate::text::text(data);
    let answer = decode_pac_result(text);
    let routes = parse_pac_result(text).ok();
    let given = answer.as_ref().ok().map(|answer| answer.routes().to_vec());
    let shown = |routes: &Vec<Route>| routes.iter().map(seen).collect::<Vec<_>>();
    assert_eq!(routes.as_ref().map(shown), given.as_ref().map(shown));

    let texts = text
        .split(';')
        .map(str::trim)
        .filter(|text| !text.is_empty());
    let Some(mut entries) = texts.map(entry).collect::<Option<Vec<_>>>() else {
        return;
    };
    if text.trim().is_empty() {
        entries.push(Entry::Direct);
    }
    let stands = |entry: &&Entry| !matches!(entry, Entry::Rejected(_));
    // Nothing behind the last route that counts is looked at, but whether there is something.
    let mut count = 0;
    let end = entries.iter().position(|entry| {
        count += usize::from(stands(&entry));
        count == ROUTES
    });
    let (looked_at, rest) = entries.split_at(end.map_or(entries.len(), |at| at + 1));
    let first = looked_at.iter().position(|entry| stands(&entry));
    // A direct route in the place of a proxy that nobody can read would be a way around it.
    let Some(first) = first.filter(|&at| at == 0 || looked_at[at] != Entry::Direct) else {
        assert!(answer.is_err(), "nothing of it stands");
        return marks.reached("unusable");
    };
    let answer = answer.expect("something of it stands");
    let expected: Vec<_> = looked_at.iter().filter(stands).cloned().collect();
    assert_eq!(shown(&answer.routes().to_vec()), expected);
    assert_eq!(answer.skipped(), looked_at.len() - expected.len());
    assert_eq!(answer.truncated, !rest.is_empty());
    let rejected = looked_at
        .iter()
        .enumerate()
        .find_map(|(at, entry)| match entry {
            Entry::Rejected(why) => Some((at, *why)),
            _ => None,
        });
    let told = answer.first_rejected();
    assert_eq!(told.map(|(at, why)| (at.get(), why)), rejected);
    if matches!(looked_at[first], Entry::Proxy(..)) {
        marks.reached("proxy");
    }
    if answer.truncated {
        marks.reached("truncated");
    }
    if rejected.is_some() {
        marks.reached("skipped");
    }
}

pub const TARGETS: &[Target] =
    &[Target {
        name: "pac_answer",
        run: pac_answer,
        words: &[
            b"PROXY ",
            b"HTTPS ",
            b"SOCKS ",
            b"socks4 ",
            b"SOCKS5\t",
            b"DIRECT",
            b"; ",
            b"[::1]",
            b":8080",
            b":0",
            b":65535",
            b":65536",
            b"[::ffff:10.0.0.1]:1",
            b"127.1",
            b"a.example",
            b"xn--",
            b"\xc2\xa0",
            b"\xc3\xa5",
            b"_-.",
            b"PROXY a:1;PROXY a:1;PROXY a:1;PROXY a:1;",
        ],
        seeds: || {
            vec![
            Seed::new(
                "every scheme",
                b"PROXY a.example:8080; HTTPS b;SOCKS c ; socks4 [::1]:1; SOCKS5 10.0.0.1; DIRECT",
                &["proxy"],
            ),
            Seed::new("nothing", b" \t", &[]),
            Seed::new("direct", b"direct", &[]),
            Seed::new("some that are none", b"FTP a; PROXY b:0; PROXY c", &["proxy", "skipped"]),
            Seed::new("direct behind what is none", b"PROXY b:0; DIRECT", &["unusable"]),
            Seed::new("no entry", b";;", &["unusable"]),
            Seed::new("too many", b"PROXY a;".repeat(33), &["proxy", "truncated"]),
            Seed::new("a short address", b"PROXY 127.1:80", &[]),
        ]
        },
        mutate: None,
    }];
