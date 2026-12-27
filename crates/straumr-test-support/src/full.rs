//! Sockets without room.

use crate::{eventually, patience};
use std::{
    io::{ErrorKind, Write},
    net::TcpStream,
    thread,
    time::{Duration, Instant},
};

/// How long the system has to refuse a byte. It hands on what it has by its own, and finds room for
/// more by that although the peer reads nothing.
const QUIET: Duration = Duration::from_millis(300);

/// Fill a non-blocking socket whose peer reads nothing, until its system takes no more either, not
/// even one byte: macOS refuses a large write while there is still room for a small one.
///
/// Room can turn up again if the peer sends something: its system acknowledges with that what it
/// has taken, and may offer more. A test in which the peer sends waits until that has
/// [`arrived`], and fills the socket then.
#[track_caller]
pub fn fill(mut socket: &TcpStream) {
    let start = Instant::now();
    let mut quiet = start;
    loop {
        assert!(start.elapsed() < patience(), "it never fills");
        let written = match socket.write(&[0; 1 << 16]) {
            Err(error) if error.kind() == ErrorKind::WouldBlock => socket.write(&[0]),
            result => result,
        };
        match written {
            // Only a refusal ends it, however late that comes.
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                if quiet.elapsed() >= QUIET {
                    return;
                }
                // real-time: nothing tells when the system has room.
                thread::sleep(Duration::from_millis(1));
            }
            result => {
                assert!(result.unwrap() > 0);
                quiet = Instant::now();
            }
        }
    }
}

/// Wait until what a non-blocking socket has to read is `all` that is meant to come, and leave it there.
#[track_caller]
pub fn arrived(what: &str, socket: &TcpStream, all: impl Fn(&[u8]) -> bool) {
    let mut data = [0; 1 << 10];
    eventually(what, || match socket.peek(&mut data) {
        Ok(0) => panic!("the end in place of {what}"),
        Ok(n) => all(&data[..n]),
        Err(error) if error.kind() == ErrorKind::WouldBlock => false,
        Err(error) => panic!("{error} in place of {what}"),
    });
}

#[test]
fn a_full_socket_takes_no_byte_and_keeps_its_input() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let near = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut far = listener.accept().unwrap().0;
    near.set_nonblocking(true).unwrap();
    far.write_all(b"input").unwrap();
    arrived("the input", &near, |data| data == b"input");
    fill(&near);
    assert_eq!(
        (&near).write(&[0]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
    arrived("the same again", &near, |data| data == b"input");
}
