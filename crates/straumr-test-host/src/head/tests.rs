use super::*;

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
}

#[test]
fn a_head_takes_nothing_of_what_follows() {
    let mut stream = &b"GET / HTTP/1.1\r\n\r\nbodyHEAD"[..];
    assert_eq!(read_head(&mut stream), "GET / HTTP/1.1\r\n\r\n");
    assert_eq!(stream, b"bodyHEAD");
    assert_eq!(receive_head(&mut stream).bytes, b"bodyHEAD");
}

#[test]
#[should_panic(expected = "after 3 bytes")]
fn a_head_that_is_cut_off_fails_the_test() {
    read_head(&mut &b"GET"[..]);
}
