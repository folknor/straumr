//! What a proxy answers, and how proxies and the hosts that go without one are written.

use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_proxy::{Bypass, Dialect, Handshake, Proxy, Route, Step, parse_pac_result};

use crate::text::text;

/// A proxy's replies, for each scheme, read as the driver would: never more
/// than the handshake asks for.
fn proxy_reply(data: &[u8], marks: &mut Marks) {
    drive_reply(data, marks, 10_000);
}

fn drive_reply(data: &[u8], marks: &mut Marks, mut allowance: usize) {
    let Some((&which, mut reply)) = data.split_first() else {
        return;
    };
    let (proxy, target) = match which % 5 {
        0 => ("http://p.example:3128", "https://t.example/"),
        1 => ("http://u:pw@p.example:3128", "https://t.example/"),
        2 => ("socks4://p.example:1080", "https://192.0.2.1/"),
        3 => ("socks5h://p.example:1080", "https://t.example/"),
        _ => ("socks5h://u:pw@p.example:1080", "https://t.example/"),
    };
    let (Ok(proxy), Ok(target)) = (Proxy::parse(proxy), straumr_proxy::Target::parse(target))
    else {
        return;
    };
    let Ok(mut h) = Handshake::new(&proxy, &target) else {
        return;
    };
    // CONNECT may ask for as little as one byte at a time. Each receive
    // consumes input or returns. Bound the other steps independently.
    loop {
        let step = h.step();
        if !matches!(step, Step::Receive(_)) {
            allowance = allowance
                .checked_sub(1)
                .expect("proxy handshake exhausted its step budget");
        }
        match step {
            Step::Send(bytes) => {
                let n = bytes.len();
                h.sent(n).unwrap();
            }
            Step::Flush => h.flushed().unwrap(),
            Step::Login => {
                if h.log_in().is_err() {
                    return;
                }
            }
            Step::Receive(max) => {
                assert!(max > 0);
                if reply.is_empty() {
                    let _ = h.eof();
                    return;
                }
                let n = max.min(reply.len());
                if h.received(&reply[..n]).is_err() {
                    return;
                }
                reply = &reply[n..];
            }
            Step::Reconnect => h.reconnected().unwrap(),
            Step::Open => {
                marks.reached("open");
                return;
            }
            Step::Failed => return,
        }
    }
}

#[test]
#[should_panic(expected = "proxy handshake exhausted its step budget")]
fn unfinished_handshake_fails() {
    // One send, with no budget left for the flush.
    drive_reply(&[0], &mut Marks::default(), 1);
}

/// A proxy URL that parses prints as one that parses to the same proxy.
fn proxy_url(data: &[u8], marks: &mut Marks) {
    let s = text(data);
    if let Ok(p) = Proxy::parse(s) {
        let shown = p.to_string();
        let again = Proxy::parse(&shown).expect("a printed proxy parses");
        assert_eq!(again.to_string(), shown);
        marks.reached("proxy");
    }
    // Nothing at all is an answer too.
    let proxy = |route: &Route| !matches!(route, Route::Direct);
    if parse_pac_result(s).is_ok_and(|routes| routes.iter().any(proxy)) {
        marks.reached("pac");
    }
}

/// Bypass lists from the environment and the OS settings, matched against a
/// target named by the same bytes.
fn bypass(data: &[u8], marks: &mut Marks) {
    let s = text(data);
    let (list, host) = s.split_once('\n').unwrap_or((s, "a.example"));
    let Ok(target) = straumr_proxy::Target::new("https", host, 443) else {
        return;
    };
    for dialect in [
        Dialect::NoProxy,
        Dialect::WinInet,
        Dialect::MacOs,
        Dialect::GSettings,
    ] {
        if Bypass::parse(list, dialect).matches(&target) {
            marks.reached("bypassed");
        }
    }
}

const PROXY_WORDS: &[&[u8]] = &[
    b"HTTP/1.1 200 OK\r\n\r\n",
    b"HTTP/1.1 407 x\r\n",
    b"Proxy-Authenticate: Basic\r\n",
    b"Content-Length: 5\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"\r\n",
    b"\x05\x00",
    b"\x05\x02",
    b"\x01\x00",
    b"\x00\x5a",
    b"\x05\x00\x00\x01",
    b"\x05\x00\x00\x03",
];
const URL_WORDS: &[&[u8]] = &[
    b"http://",
    b"https://",
    b"socks5h://",
    b"socks4a://",
    b"@",
    b":",
    b"[::1]",
    b"%40",
    b"PROXY ",
    b"DIRECT",
    b";",
    b"*",
    b".",
    b"<local>",
    b"<-loopback>",
    b"/8",
    b"\n",
];

/// One reply that opens the tunnel for each of the ways to ask.
fn proxy_replies() -> Vec<Seed> {
    let replies: [(_, &[u8]); 5] = [
        ("HTTP", b"\x00HTTP/1.1 200 OK\r\n\r\n"),
        ("HTTP with a password", b"\x01HTTP/1.1 200 OK\r\n\r\n"),
        ("SOCKS4", b"\x02\x00\x5a\0\0\0\0\0\0"),
        ("SOCKS5", b"\x03\x05\x00\x05\x00\x00\x01\0\0\0\0\0\0"),
        (
            "SOCKS5 with a password",
            b"\x04\x05\x02\x01\x00\x05\x00\x00\x03\x01a\0\0",
        ),
    ];
    replies
        .into_iter()
        .map(|(name, reply)| Seed::new(name, reply, &["open"]))
        .collect()
}

pub const TARGETS: &[Target] = &[
    Target {
        name: "proxy_reply",
        run: proxy_reply,
        words: PROXY_WORDS,
        seeds: proxy_replies,
        mutate: None,
    },
    Target {
        name: "proxy_url",
        run: proxy_url,
        words: URL_WORDS,
        seeds: || {
            vec![
                Seed::new("URL", b"socks5h://u:p@[::1]:1080", &["proxy"]),
                Seed::new("PAC", b"PROXY p.example:8080; DIRECT", &["pac"]),
            ]
        },
        mutate: None,
    },
    Target {
        name: "bypass",
        run: bypass,
        words: URL_WORDS,
        seeds: || {
            let list = b".example.com, 10.0.0.0/8, *.corp\na.corp";
            vec![Seed::new("list", list, &["bypassed"])]
        },
        mutate: None,
    },
];
