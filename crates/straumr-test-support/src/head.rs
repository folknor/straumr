//! Heads of HTTP/1.1, read a byte at a time so that nothing behind them is taken.

use std::io::Read;

/// Up to the empty line and with it. Fails the test if the stream ends or breaks before.
#[track_caller]
pub fn read_head(stream: &mut impl Read) -> String {
    let (mut head, mut byte) = (Vec::new(), [0]);
    while !head.ends_with(b"\r\n\r\n") {
        if let Err(error) = stream.read_exact(&mut byte) {
            panic!("{error} behind {:?}", String::from_utf8_lossy(&head));
        }
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

/// The same, or what there is of it if the stream ends or breaks before.
pub fn head_so_far(stream: &mut impl Read) -> Vec<u8> {
    let (mut head, mut byte) = (Vec::new(), [0]);
    while !head.ends_with(b"\r\n\r\n") && matches!(stream.read(&mut byte), Ok(1)) {
        head.push(byte[0]);
    }
    head
}

#[test]
fn a_head_takes_nothing_of_what_follows() {
    let mut stream = &b"GET / HTTP/1.1\r\n\r\nbodyHEAD"[..];
    assert_eq!(read_head(&mut stream), "GET / HTTP/1.1\r\n\r\n");
    assert_eq!(stream, b"bodyHEAD");
    assert_eq!(head_so_far(&mut stream), b"bodyHEAD");
}

#[test]
#[should_panic(expected = "behind \"GET\"")]
fn a_head_that_is_cut_off_fails_the_test() {
    read_head(&mut &b"GET"[..]);
}
