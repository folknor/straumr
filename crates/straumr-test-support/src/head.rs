//! Heads of HTTP/1.1, read a byte at a time so that nothing behind them is taken.

use std::io::{self, Read};

/// Generous even for the large-field tests. Never include a field value,
/// a request target or the invalid UTF-8 bytes in a failure message.
const MAX_HEAD: usize = 1024 * 1024;

#[derive(Default)]
pub struct Head {
    pub bytes: Vec<u8>,
    pub error: Option<io::Error>,
}

impl Head {
    fn more(&mut self, read: io::Result<usize>, byte: u8) -> bool {
        match read {
            Ok(1) => {
                self.bytes.push(byte);
                if self.bytes.ends_with(b"\r\n\r\n") {
                    return false;
                }
                if self.bytes.len() < MAX_HEAD {
                    return true;
                }
                self.error = Some(io::Error::new(io::ErrorKind::InvalidData, "head too large"));
            }
            Ok(0) => self.error = Some(io::ErrorKind::UnexpectedEof.into()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => return true,
            Err(e) => self.error = Some(e),
            Ok(_) => unreachable!("a one-byte read returned more than one byte"),
        }
        false
    }

    pub fn complete(self) -> io::Result<Vec<u8>> {
        if let Some(error) = self.error {
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "reading HTTP head after {} bytes: {}",
                    self.bytes.len(),
                    error.kind()
                ),
            ));
        }
        Ok(self.bytes)
    }

    fn text(self) -> String {
        String::from_utf8(self.complete().unwrap()).unwrap_or_else(|e| {
            panic!(
                "HTTP head is not UTF-8 after {} bytes",
                e.utf8_error().valid_up_to()
            )
        })
    }
}

/// The bytes received and how the read ended. A clean end between
/// requests is an empty buffer with UnexpectedEof.
pub fn receive_head(stream: &mut impl Read) -> Head {
    let mut head = Head::default();
    let mut byte = [0];
    while head.more(stream.read(&mut byte), byte[0]) {}
    head
}

/// Through the empty line. Any premature end fails the test.
pub fn read_head(stream: &mut impl Read) -> String {
    receive_head(stream).text()
}

/// A clean EOF between requests is allowed.
pub fn next_head(stream: &mut impl Read) -> Option<String> {
    let head = receive_head(stream);
    if head.bytes.is_empty()
        && head
            .error
            .as_ref()
            .is_some_and(|e| e.kind() == io::ErrorKind::UnexpectedEof)
    {
        return None;
    }
    Some(head.text())
}

/// Return a complete head or the prefix before a disconnect.
/// A deadline or any other read failure still fails the test.
pub fn head_so_far(stream: &mut impl Read) -> Vec<u8> {
    let head = receive_head(stream);
    if head.error.as_ref().is_some_and(|error| {
        matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::BrokenPipe
        )
    }) {
        return head.bytes;
    }
    head.complete().unwrap()
}

/// Like read_head for a byte reader that can wait asynchronously.
pub async fn read_head_async(mut read: impl AsyncFnMut(&mut [u8]) -> io::Result<usize>) -> Vec<u8> {
    let mut head = Head::default();
    let mut byte = [0];
    while head.more(read(&mut byte).await, byte[0]) {}
    head.complete().unwrap()
}

#[test]
fn a_head_retries_interruptions_and_never_prints_values() {
    let mut head = Head::default();
    assert!(head.more(Err(io::ErrorKind::Interrupted.into()), 0));
    let data = b"Authorization: sentinel\xff";
    let mut input = &data[..];
    let partial = receive_head(&mut input);
    assert_eq!(partial.bytes, data);
    let error = partial.complete().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert!(!format!("{error:?}").contains("sentinel"));
    let mut stream = io::repeat(b'x');
    let head = receive_head(&mut stream);
    assert_eq!(head.bytes.len(), MAX_HEAD);
    assert_eq!(head.error.unwrap().kind(), io::ErrorKind::InvalidData);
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
#[should_panic(expected = "after 3 bytes")]
fn a_head_that_is_cut_off_fails_the_test() {
    read_head(&mut &b"GET"[..]);
}

#[test]
fn a_deadline_is_never_a_disconnect() {
    struct Deadline(io::ErrorKind);
    impl Read for Deadline {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(self.0.into())
        }
    }
    for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
        for prefix in [&b""[..], &b"GET"[..]] {
            assert!(
                std::panic::catch_unwind(|| { head_so_far(&mut prefix.chain(Deadline(kind))) })
                    .is_err()
            );
        }
    }
}
