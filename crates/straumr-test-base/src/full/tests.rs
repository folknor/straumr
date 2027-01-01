use super::*;

/// More than the first look has room for.
#[test]
fn whatever_has_come_is_seen_whole() {
    for Connection { near, mut far, .. } in Connection::each() {
        for size in [1 << 10, (1 << 12) + 1] {
            let sent = vec![7; size];
            far.write_all(&sent).unwrap();
            arrived("a long message", &near, |data| data == sent);
            std::io::Read::read_exact(&mut &near, &mut vec![0; size]).unwrap();
        }
    }
}

#[test]
fn a_full_socket_keeps_its_input() {
    for Connection {
        near,
        mut far,
        room,
    } in Connection::each()
    {
        far.write_all(b"input").unwrap();
        arrived("the input", &near, |data| data == b"input");
        fill(&near);
        arrived(&format!("the same again, {room:?}"), &near, |data| {
            data == b"input"
        });
    }
}

/// What the other tests take for granted of it.
#[cfg(unix)]
#[test]
fn a_held_connection_stays_full_until_the_other_end_reads() {
    use std::{io::Read, net::Shutdown};
    let Connection { near, mut far, .. } = Connection::held();
    fill(&near);
    let full = |size| {
        let refused = (&near).write(&vec![0; size]).unwrap_err();
        assert_eq!(refused.kind(), ErrorKind::WouldBlock);
    };
    let all_full = || [1, 100, 1 << 16].into_iter().for_each(full);
    all_full();
    // Nor does it matter what comes the other way, and that this ends.
    far.write_all(b"input").unwrap();
    (&near).read_exact(&mut [0; 5]).unwrap();
    all_full();
    far.shutdown(Shutdown::Write).unwrap();
    assert_eq!((&near).read(&mut [0]).unwrap(), 0);
    all_full();
    far.set_nonblocking(true).unwrap();
    while far.read(&mut [0; 1 << 16]).is_ok() {}
    assert_eq!((&near).write(b"x").unwrap(), 1);
}
