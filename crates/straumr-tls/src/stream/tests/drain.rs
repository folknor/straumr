use super::*;

#[test]
fn a_write_is_bounded_in_plaintext_across_record_limits() {
    let small = crate::tls::RecordSizeLimit::new(64).unwrap();
    for (limit, expected) in [(None, 1), (Some(small), 261)] {
        let (client, server) = ends_with_limit(TLS13, Arc::new(Silent), limit);
        let mut stream = TlsStream::new(Pipe::new(server), client).unwrap();
        assert_eq!(kind(stream.read(&mut [0])), ErrorKind::WouldBlock);
        stream.get_mut().room = 0;
        let data = vec![7; DRIVER_WRITE_CHUNK + 1];
        assert_eq!(stream.write(&data).unwrap(), DRIVER_WRITE_CHUNK);
        assert_eq!(kind(stream.write(b"later")), ErrorKind::WouldBlock);
        let mut wire = stream.wire.pending();
        let mut count = 0;
        while !wire.is_empty() {
            let record = crate::tls::codec::read_record(wire).unwrap().unwrap();
            assert_eq!(
                record.content_type,
                crate::tls::ContentType::ApplicationData
            );
            wire = &wire[record.len..];
            count += 1;
        }
        assert_eq!(count, expected);
        stream.get_mut().room = usize::MAX;
        stream.flush().unwrap();
        assert_eq!(stream.get_mut().peer.recv(), &data[..DRIVER_WRITE_CHUNK]);
    }
}

#[test]
fn a_tls_failure_is_repeated_with_its_cause() {
    for (kind, cause) in [
        (ErrorKind::UnexpectedEof, Error::Truncated),
        (ErrorKind::InvalidData, Error::Limit(TlsLimit::QuietBytes)),
        (
            ErrorKind::InvalidData,
            Error::Certificate(crate::tls::CertificateReason::Purpose.into()),
        ),
        (ErrorKind::Other, Error::NoVerificationTime),
    ] {
        let mut stream = open(TLS13);
        let first = match cause {
            Error::Truncated => {
                stream.get_mut().ended = true;
                take_in(&mut stream)
            }
            Error::Limit(TlsLimit::QuietBytes) => {
                let result = stream.quiet.charge(MAX_QUIET.max() + 1).map(|_| 0);
                stream.fed(result)
            }
            _ => stream.fed(Err(StreamStop::send(cause.clone()))),
        };
        for e in [
            first.unwrap_err(),
            stream.read(&mut [0]).unwrap_err(),
            stream.write(b"x").unwrap_err(),
            stream.flush().unwrap_err(),
            stream.close().unwrap_err(),
        ] {
            assert_eq!(e.kind(), kind);
            assert_eq!(Error::of(&e), Some(&cause));
        }
    }
}

#[test]
fn a_write_without_room_goes_on_where_it_stopped() {
    for version in [TLS12, TLS13] {
        let mut stream = open(version);
        stream.get_mut().room = 7;
        assert_eq!(stream.write(b"first").unwrap(), 5);
        assert!(stream.output_owed());
        for _ in 0..3 {
            assert_eq!(kind(stream.write(b"never")), ErrorKind::WouldBlock);
            assert_eq!(kind(stream.flush()), ErrorKind::WouldBlock);
        }
        assert!(stream.get_mut().peer.recv().is_empty());
        stream.get_mut().room = usize::MAX;
        assert_eq!(stream.write(b"second").unwrap(), 6);
        assert!(!stream.output_owed());
        assert_eq!(stream.get_mut().peer.recv(), b"firstsecond");
    }
}

/// The peer answers only once it has the request, so waiting for the answer
/// before that would be for ever.
#[test]
fn a_read_first_finishes_a_flush_that_is_owed() {
    let mut stream = open(TLS13);
    let again = ErrorKind::WouldBlock;
    stream.get_mut().flushes = VecDeque::from([again, again, again]);
    let reads = stream.get_ref().reads;
    assert_eq!(stream.write(b"request").unwrap(), 7);
    assert!(stream.output_owed());
    for _ in 0..2 {
        assert_eq!(kind(stream.read(&mut [0; 8])), again);
    }
    assert_eq!(stream.get_ref().reads, reads, "waited for input");
    assert_eq!(kind(stream.read(&mut [0; 8])), again);
    assert_eq!(stream.get_mut().peer.recv(), b"request");
    stream.get_mut().say(b"reply");
    let mut out = [0; 8];
    assert_eq!(stream.read(&mut out).unwrap(), 5);
    assert_eq!(&out[..5], b"reply");
}

#[test]
fn what_is_decrypted_comes_before_whatever_is_wrong_with_the_output() {
    for full in [ErrorKind::WouldBlock, ErrorKind::BrokenPipe] {
        let mut stream = open(TLS13);
        stream.get_mut().say(b"abc");
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte).unwrap(), 1);
        stream.get_mut().full = full;
        stream.get_mut().room = 3;
        assert_eq!(stream.write(b"lost").unwrap(), 4);
        for expected in b"bc" {
            assert_eq!(stream.read(&mut byte).unwrap(), 1);
            assert_eq!(byte[0], *expected);
        }
        // The transport could wait, and the peer for what it did not get.
        let reads = stream.get_ref().reads;
        assert_eq!(kind(stream.read(&mut byte)), full);
        assert_eq!(kind(stream.read(&mut byte)), full);
        assert_eq!(stream.get_ref().reads, reads);
    }
}

#[test]
fn the_quiet_limit_is_independent_of_read_ahead() {
    let mut s = at_quiet_limit(0);
    let mut bytes = [0; 2];
    s.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"ab");

    let mut s = at_quiet_limit(1);
    let error = s.read(&mut bytes).unwrap_err();
    assert_eq!(Error::of(&error), Some(&Error::Limit(TlsLimit::QuietBytes)));
}

/// No alert goes out for the quiet limit, and what was queued before stays where it is. A fault
/// that the engine finds takes both along.
#[test]
fn a_quiet_peer_is_not_told() {
    for version in [TLS12, TLS13] {
        for quiet in [true, false] {
            let mut s = open(version);
            let pipe = s.get_mut();
            pipe.room = 0;
            pipe.room_after_read = Some(usize::MAX);
            // So that the read looks for input though the output is stuck.
            pipe.waits = Some(TransportWaits::default());
            pipe.inbox.extend_from_slice(&[23, 3, 3, 0xff, 0xff]);
            assert_eq!(s.write(b"x").unwrap(), 1);
            if quiet {
                s.quiet.0 = MAX_QUIET.max();
            }
            let error = s.read(&mut [0]).unwrap_err();
            let pipe = s.get_mut();
            if quiet {
                assert_eq!(Error::of(&error), Some(&Error::Limit(TlsLimit::QuietBytes)));
                assert!(pipe.unflushed.is_empty());
                assert_eq!((pipe.peer.recv(), pipe.alert), (vec![], None));
            } else {
                let length = crate::tls::RecordRule::FragmentLength.into();
                assert_eq!(Error::of(&error), Some(&length));
                let told = Some(AlertDescription::RecordOverflow);
                assert_eq!((pipe.peer.recv(), pipe.alert), (b"x".to_vec(), told));
            }
        }
    }
}

/// The data in front of a failure is there whether or not both arrived at once.
#[test]
fn data_comes_before_a_failure_that_arrived_with_it() {
    for version in [TLS12, TLS13] {
        for together in [true, false] {
            let mut stream = open(version);
            stream.get_mut().say(b"abc");
            let mut byte = [0];
            if !together {
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
            }
            // A record that no key can open.
            let bad = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
            stream.get_mut().inbox.extend(bad);
            // Our alert about it is nothing the peer here expects.
            stream.get_mut().room = 0;
            for expected in &b"abc"[usize::from(!together)..] {
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                assert_eq!(byte[0], *expected);
                // Writes are over as soon as it is known.
                assert_eq!(stream.output.is_set(), together);
            }
            for _ in 0..2 {
                let error = stream.read(&mut byte).unwrap_err();
                assert_eq!(Error::of(&error), Some(&Error::BadRecordMac));
            }
        }
    }
}

#[test]
fn a_close_and_a_key_update_are_taken_once() {
    let mut stream = open(TLS13);
    stream.get_mut().room = 0;
    stream.request_key_update().unwrap();
    for _ in 0..3 {
        assert_eq!(kind(stream.request_key_update()), ErrorKind::WouldBlock);
        assert_eq!(kind(stream.flush()), ErrorKind::WouldBlock);
    }
    stream.get_mut().room = usize::MAX;
    stream.flush().unwrap();
    assert_eq!(stream.connection().sent_key_updates(), 1);
    assert_eq!(stream.get_ref().peer.peer_key_updates(), 1);

    stream.get_mut().room = 9;
    assert_eq!(stream.write(b"last").unwrap(), 4);
    for _ in 0..3 {
        assert_eq!(kind(stream.close()), ErrorKind::WouldBlock);
        assert_eq!(kind(stream.write(b"late")), ErrorKind::BrokenPipe);
        assert_eq!(kind(stream.request_key_update()), ErrorKind::BrokenPipe);
    }
    assert!(!stream.get_ref().peer.received_close_notify());
    stream.get_mut().room = usize::MAX;
    // Whoever sends next finishes it.
    stream.flush().unwrap();
    assert!(!stream.output_owed());
    assert_eq!(stream.get_mut().peer.recv(), b"last");
    assert!(stream.get_ref().peer.received_close_notify());
    stream.close().unwrap();
    // The other direction is still open.
    stream.get_mut().say(b"!");
    assert_eq!(stream.read(&mut [0]).unwrap(), 1);
}

#[test]
fn a_timeout_of_a_write_ends_the_stream_and_is_its_cause() {
    let mut stream = open(TLS13);
    stream.get_mut().full = ErrorKind::TimedOut;
    stream.get_mut().room = 4;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    stream.get_mut().room = usize::MAX;
    assert!(!stream.output_owed());
    for e in [
        stream.read(&mut [0]).unwrap_err(),
        stream.write(b"x").unwrap_err(),
        stream.flush().unwrap_err(),
        stream.close().unwrap_err(),
    ] {
        assert_eq!(e.kind(), ErrorKind::ConnectionAborted);
        assert_eq!(transport_error(&e).unwrap().kind(), ErrorKind::TimedOut);
        assert!(e.to_string().contains("timed out"));
    }
    assert!(stream.into_parts().is_err());
}
