//! The URL of a WebSocket. The target is ws-net's, adapted.

use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_ws::{ClientHandshake, ServerHandshake, WsUrl};

use crate::drivers;

/// What a URL gives back parses to the same URL, and can be asked for.
fn url(data: &[u8], marks: &mut Marks) {
    let text = String::from_utf8_lossy(data);
    let u = match WsUrl::parse(&text) {
        Ok(u) => u,
        Err(straumr_ws::UrlError::InvalidPort) => return marks.reached("port"),
        Err(_) => return,
    };
    // At most one colon goes before a port, and an empty one is none.
    let written = text.split("://").nth(1).unwrap();
    let written = written.split(['/', '?']).next().unwrap();
    let after = written.rsplit(']').next().unwrap();
    assert!(after.matches(':').count() < 2, "{text}");
    let scheme = match u.transport() {
        straumr_ws::Transport::Tls => "wss",
        straumr_ws::Transport::Plain => "ws",
    };
    let again = format!("{scheme}://{}{}", u.authority(), u.target());
    assert_eq!(WsUrl::parse(&again), Ok(u.clone()), "{again}");
    // Only dialing needs an origin that the HTTP connector can represent.
    if let Err(error) = drivers::route(&again, u.host()) {
        assert!(matches!(error, straumr_ws::UrlError::Connector), "{error}");
        drivers::refused(&again);
        marks.reached("connector");
    }
    let mut request = Vec::new();
    ClientHandshake::with_nonce([0; 16])
        .write_request(
            straumr_ws::Destination::new(u.authority(), u.target()).unwrap(),
            &mut request,
        )
        .expect("a parsed URL can be requested");
    // A server reads the same, but for a path like an authority.
    match ServerHandshake::from_head(&request) {
        Ok(Some((h, _))) => assert_eq!((h.host(), h.target()), (u.authority(), u.target())),
        other => assert!(u.target().starts_with("//"), "{other:?}"),
    }
    marks.reached("url");
}

pub const WORDS: &[&[u8]] = &[
    b"ws://",
    b"wss://",
    b"http://",
    b"https://",
    b"[::1]",
    b":80",
    b":443",
    b"127.0.0.1",
    b"%20",
    b"/",
    b"?",
    b"a.example",
    b"\n",
    b"@",
    b"null",
];

pub const TARGETS: &[Target] = &[Target {
    name: "url",
    run: url,
    words: WORDS,
    seeds: || {
        vec![
            Seed::new("wss", b"wss://a.example:8443/x?y=%20", &["url"]),
            Seed::new("bad name", b"ws://xn--a:80/x", &["connector", "url"]),
            Seed::new("port zero", b"wss://[::]:0", &["port"]),
            Seed::new("empty port", b"ws://a.example:/", &["url"]),
        ]
    },
    mutate: None,
}];
