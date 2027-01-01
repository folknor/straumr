//! Socket scripts for the first request and later streams.
use std::io::Read;
pub use straumr_test_wire::http2::built as frame;
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
pub fn preface(s: &mut impl Read) {
    let mut magic = [0; PREFACE.len()];
    s.read_exact(&mut magic).unwrap();
    assert_eq!(magic.as_slice(), PREFACE);
}
pub fn read(s: &mut impl Read) -> (u8, u32, Vec<u8>) {
    let (kind, _, id, body) = read_flags(s);
    (kind, id, body)
}
pub fn read_flags(s: &mut impl Read) -> (u8, u8, u32, Vec<u8>) {
    let mut h = [0; 9];
    s.read_exact(&mut h).unwrap();
    let mut body = vec![0; usize::try_from(u32::from_be_bytes([0, h[0], h[1], h[2]])).unwrap()];
    s.read_exact(&mut body).unwrap();
    (
        h[3],
        h[4],
        u32::from_be_bytes([h[5], h[6], h[7], h[8]]),
        body,
    )
}
pub fn request(s: &mut impl Read) -> u32 {
    loop {
        if let (straumr_test_wire::http2::HEADERS, id, _) = read(s) {
            return id;
        }
    }
}
