use super::*;

#[test]
fn reuse_requires_every_input_buffer_to_be_empty() {
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        assert!(s.is_quiescent());
        s.get_mut().say(b"ab");
        let rest = s.get_mut().inbox.split_off(1);
        take_in(&mut s).unwrap();
        assert!(!s.is_quiescent(), "partial record");
        s.get_mut().inbox = rest;
        take_in(&mut s).unwrap();
        assert!(!s.is_quiescent(), "application data in the engine");
        let mut byte = [0];
        s.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [b'a']);
        assert!(!s.is_quiescent(), "application data in the stream");
        s.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [b'b']);
        assert!(s.is_quiescent());
    }
}

#[test]
fn both_roles_need_open_directions_and_drained_output() {
    for version in [TLS12, TLS13] {
        let (mut client, server) = ends(version, Arc::new(Silent));
        let hello = client.pop();
        let mut pipe = Pipe::new(client);
        pipe.inbox = hello;
        let mut s = TlsStream::new(pipe, server).unwrap();
        assert!(s.is_quiescent());
        s.get_mut().room = 0;
        assert_eq!(s.write(b"x").unwrap(), 1);
        assert!(!s.is_quiescent());
        s.get_mut().room = usize::MAX;
        s.flush().unwrap();
        assert!(s.is_quiescent());
        s.close().unwrap();
        assert!(!s.is_quiescent());
        let mut s = open(version);
        say_goodbye(&mut s);
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
        assert!(!s.is_quiescent());
    }
}

/// A driver can hand off the session before its first read, or partway through a record.
#[test]
fn into_parts_returns_all_unread_plaintext_once() {
    for version in [TLS12, TLS13] {
        for taken in 0..=3 {
            let mut s = open(version);
            s.get_mut().say(b"abc");
            take_in(&mut s).unwrap();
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
        take_in(&mut s).unwrap();
        assert!(s.connection().received_close_notify());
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

#[test]
fn changing_transport_preserves_quiet_room_and_plaintext_order() {
    for short in [0, 1] {
        for change in [false, true] {
            let mut s = at_quiet_limit(short);
            let rest = s.get_mut().inbox.split_off(3);
            assert_eq!(kind(s.read(&mut [0])), ErrorKind::WouldBlock);
            if change {
                s = s.try_map_transport(Ok).unwrap();
            }
            s.get_mut().inbox = rest;
            let mut bytes = [0; 2];
            let read = s.read_exact(&mut bytes);
            if short == 0 {
                read.unwrap();
                assert_eq!(&bytes, b"ab");
                assert_eq!(s.quiet.0, 0);
            } else {
                assert_eq!(
                    Error::of(&read.unwrap_err()),
                    Some(&Error::Limit(crate::tls::TlsLimit::QuietBytes))
                );
            }
        }
    }
    for taken in 0..=1 {
        let mut s = open(TLS13);
        s.get_mut().say(b"abc");
        take_in(&mut s).unwrap();
        s.quiet.0 = MAX_QUIET.max();
        s.read_exact(&mut [0; 1][..taken]).unwrap();
        let mut s = s.try_map_transport(Ok).unwrap();
        s.get_mut().say(b"d");
        let mut rest = [0; 4];
        s.read_exact(&mut rest[taken..]).unwrap();
        assert_eq!(&rest[taken..], &b"abcd"[taken..]);
    }
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "the conversion gives the transport back"
)]
fn conversion_can_return_the_original_stream_with_its_unread_bytes() {
    for version in [TLS12, TLS13] {
        let mut stream = open(version);
        stream.get_mut().say(b"abc");
        stream.read_exact(&mut [0]).unwrap();
        assert_eq!(&stream.plain[..stream.offset], &[0]);
        let (error, stream) = stream
            .try_convert_transport::<()>(|pipe| Err((ErrorKind::Unsupported.into(), Some(pipe))))
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Unsupported);
        let mut stream = (*stream.unwrap()).try_convert_transport(Ok).unwrap();
        let mut rest = [0; 2];
        stream.read_exact(&mut rest).unwrap();
        assert_eq!(&rest, b"bc");
        let (_, stream) = stream
            .try_convert_transport::<()>(|_| Err((ErrorKind::Unsupported.into(), None)))
            .unwrap_err();
        assert!(stream.is_none());
    }
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "the conversion gives the transport back"
)]
fn a_detached_goodbye_is_only_a_fresh_alert_after_flushed_output() {
    for version in [TLS12, TLS13] {
        let (mut pipe, alert) = open(version).into_goodbye().unwrap();
        pipe.peer.feed(&alert).unwrap();
        assert!(pipe.peer.received_close_notify());
        assert!(pipe.peer.recv().is_empty());

        let mut stream = open(version);
        stream.close().unwrap();
        assert!(stream.into_goodbye().is_none());

        for partial in [false, true] {
            let mut stream = open(version);
            if partial {
                stream.get_mut().room = 7;
            } else {
                stream.get_mut().flushes.push_back(ErrorKind::WouldBlock);
            }
            assert_eq!(stream.write(b"secret").unwrap(), 6);
            assert!(stream.output_owed());
            let (_, stream) = stream
                .try_convert_transport::<()>(|_| panic!("converted"))
                .unwrap_err();
            assert!(stream.unwrap().into_goodbye().is_none());
        }
    }
}

#[test]
fn the_first_close_survives_a_reply_and_a_change_of_driver() {
    for peer_first in [true, false] {
        let mut stream = open(TLS12);
        if !peer_first {
            stream.close().unwrap();
        }
        say_goodbye(&mut stream);
        take_in(&mut stream).unwrap();
        let check = |stream: &mut TlsStream<Pipe>| {
            let error = stream.write(b"x").unwrap_err();
            assert_eq!(error.kind(), ErrorKind::BrokenPipe);
            let origin = StreamFailure::of(&error);
            assert_eq!(origin.transport_loss(), peer_first);
            assert_eq!(origin.local(), !peer_first);
            assert_eq!(stream.connection().peer_closed_writes(), peer_first);
        };
        check(&mut stream);
        stream.close().unwrap();
        assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        check(&mut stream);
        let mut stream = stream.try_map_transport(Ok).unwrap();
        check(&mut stream);
        let (pipe, conn, _) = stream.into_parts().unwrap();
        check(&mut TlsStream::new(pipe, conn).unwrap());
    }
}

#[test]
fn a_pending_local_close_precedes_a_peer_goodbye() {
    let mut stream = open(TLS12);
    stream.get_mut().room = 0;
    stream.write_all(b"queued").unwrap();
    assert_eq!(kind(stream.close()), ErrorKind::WouldBlock);
    say_goodbye(&mut stream);
    assert_eq!(stream.read_past_output(&mut [0]).unwrap(), 0);
    assert!(stream.connection().received_close_notify());
    assert!(matches!(
        StreamFailure::of(&stream.write(b"x").unwrap_err()),
        StreamFailure::Closed
    ));
}
