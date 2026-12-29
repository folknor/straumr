use super::*;

#[cfg(feature = "ureq")]
#[test]
fn reuse_requires_every_input_buffer_to_be_empty() {
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        assert!(s.reusable_client());
        s.get_mut().say(b"ab");
        let wire = core::mem::take(&mut s.get_mut().inbox);
        s.feed(&wire[..1]).unwrap();
        assert!(!s.reusable_client(), "partial record");
        s.feed(&wire[1..]).unwrap();
        assert!(!s.reusable_client(), "application data in the engine");
        let mut byte = [0];
        s.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [b'a']);
        assert!(!s.reusable_client(), "application data in the stream");
        s.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [b'b']);
        assert!(s.reusable_client());
    }
}

/// A driver can hand off the session before its first read, or partway through a record.
#[test]
fn into_parts_returns_all_unread_plaintext_once() {
    for version in [TLS12, TLS13] {
        for taken in 0..=3 {
            let mut s = open(version);
            s.get_mut().say(b"abc");
            let wire = core::mem::take(&mut s.get_mut().inbox);
            s.feed(&wire).unwrap();
            let mut prefix = [0; 3];
            s.read_exact(&mut prefix[..taken]).unwrap();
            assert_eq!(&prefix[..taken], &b"abc"[..taken]);
            let (_, mut conn, rest) = s.into_parts().unwrap();
            assert_eq!(rest, &b"abc"[taken..]);
            assert!(conn.recv().is_empty());
        }
    }
}

/// The next driver knows that nothing more can be written.
#[test]
fn a_goodbye_is_remembered_across_drivers() {
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        s.close().unwrap();
        let (pipe, conn, rest) = s.into_parts().unwrap();
        assert!(rest.is_empty());
        let mut s = TlsStream::new(pipe, conn).unwrap();
        assert_eq!(kind(s.write(b"x")), ErrorKind::BrokenPipe);
        // Before TLS 1.3 the peer may send nothing after it.
        if version == TLS13 {
            s.get_mut().say(b"!");
            assert_eq!(s.read(&mut [0]).unwrap(), 1);
        }
        assert!(remembers(&s));
        s.get_mut().silence = ErrorKind::ConnectionReset;
        assert_eq!(kind(s.read(&mut [0])), ErrorKind::ConnectionReset);
        assert!(!remembers(&s));
        s.close().unwrap();
    }
}

#[test]
fn handoff_returns_plaintext_before_the_peers_goodbye() {
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        s.get_mut().say(b"abc");
        say_goodbye(&mut s);
        let wire = core::mem::take(&mut s.get_mut().inbox);
        s.feed(&wire).unwrap();
        let mut first = [0];
        s.read_exact(&mut first).unwrap();
        assert_eq!(&first, b"a");
        s.flush().unwrap();
        let (pipe, conn, remaining) = s.into_parts().unwrap();
        assert_eq!(remaining, b"bc");
        assert!(conn.received_close_notify());
        let mut resumed = TlsStream::new(pipe, conn).unwrap();
        assert_eq!(resumed.read(&mut first).unwrap(), 0);
    }
}
