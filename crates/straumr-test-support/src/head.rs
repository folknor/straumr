//! Heads of HTTP/1.1, read a byte at a time so that nothing behind them is taken.

use std::io::{self, Read};

#[derive(Clone, Copy)]
enum Mode {
    Required,
    Optional,
    Partial,
}

#[derive(Default)]
struct Head {
    bytes: Vec<u8>,
    byte: [u8; 1],
}

impl Head {
    fn more(&mut self, read: io::Result<usize>, mode: Mode) -> bool {
        match read {
            Ok(1) => {
                self.bytes.push(self.byte[0]);
                !self.bytes.ends_with(b"\r\n\r\n")
            }
            Ok(0) if self.bytes.is_empty() && matches!(mode, Mode::Optional) => false,
            _ if matches!(mode, Mode::Partial) => false,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => true,
            other => panic!(
                "read {other:?} behind {:?}",
                String::from_utf8_lossy(&self.bytes)
            ),
        }
    }

    fn read(stream: &mut impl Read, mode: Mode) -> Vec<u8> {
        let mut head = Self::default();
        loop {
            let read = stream.read(&mut head.byte);
            if !head.more(read, mode) {
                return head.bytes;
            }
        }
    }
}

/// Through the empty line. Any premature end fails the test.
pub fn read_head(stream: &mut impl Read) -> String {
    String::from_utf8(Head::read(stream, Mode::Required)).unwrap()
}

/// A clean EOF between requests is allowed.
pub fn next_head(stream: &mut impl Read) -> Option<String> {
    let bytes = Head::read(stream, Mode::Optional);
    (!bytes.is_empty()).then(|| String::from_utf8(bytes).unwrap())
}

/// Keep what arrived before the first EOF or error.
pub fn head_so_far(stream: &mut impl Read) -> Vec<u8> {
    Head::read(stream, Mode::Partial)
}

/// Like read_head for a byte reader that can wait asynchronously.
pub async fn read_head_async(mut read: impl AsyncFnMut(&mut [u8]) -> io::Result<usize>) -> Vec<u8> {
    let mut head = Head::default();
    loop {
        let result = read(&mut head.byte).await;
        if !head.more(result, Mode::Required) {
            return head.bytes;
        }
    }
}

#[test]
fn a_head_may_be_absent_but_never_cut_or_broken() {
    assert_eq!(next_head(&mut io::empty()), None);
    assert!(std::panic::catch_unwind(|| next_head(&mut &b"GET"[..])).is_err());
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::ConnectionReset.into())
        }
    }
    assert!(std::panic::catch_unwind(|| next_head(&mut Broken)).is_err());
    assert_eq!(head_so_far(&mut (&b"GET"[..]).chain(Broken)), b"GET");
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
