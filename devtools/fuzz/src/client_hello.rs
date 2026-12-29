//! The look at a ClientHello that comes before a server has chosen its configuration.

use straumr_fuzz_engine::{Marks, Seed, Target};
use straumr_tls::tls::peek_client_hello;

use crate::fixtures;

/// A ClientHello that is complete stays complete with more bytes behind it,
/// and no prefix of it is an error: a split never changes the verdict.
fn client_hello(data: &[u8], marks: &mut Marks) {
    let Ok(Some(_)) = peek_client_hello(data) else {
        return;
    };
    let mut more = data.to_vec();
    more.extend_from_slice(&[0x17, 3, 3, 0, 0]);
    assert!(matches!(peek_client_hello(&more), Ok(Some(_))));
    for cut in 0..data.len() {
        assert!(peek_client_hello(&data[..cut]).is_ok(), "prefix {cut}");
    }
    marks.reached("hello");
}

/// Of the messages of a handshake.
pub const WORDS: &[&[u8]] = &[
    b"\x16\x03\x01",
    b"\x16\x03\x03",
    b"\x01\x00\x00",
    b"\x00\x00",
    b"\x00\x10",
    b"\x00\x2b",
    b"\x00\x0d",
    b"\x00\x0a",
    b"\x03\x04",
    b"\x13\x01",
    b"\x02h2",
];

pub const TARGETS: &[Target] = &[Target {
    name: "client_hello",
    run: client_hello,
    words: WORDS,
    seeds: || vec![Seed::new("RFC 8448", fixtures::client_hello(), &["hello"])],
    mutate: None,
}];
