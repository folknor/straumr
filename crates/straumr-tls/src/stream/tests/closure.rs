use super::*;

#[test]
fn a_failed_read_is_repeated_and_leaves_the_output_alone() {
    let mut stream = open(TLS13);
    for again in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
        stream.get_mut().silence = again;
        assert_eq!(kind(stream.read(&mut [0])), again);
    }
    stream.get_mut().silence = ErrorKind::ConnectionReset;
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::ConnectionReset);
    // It would even get something now.
    stream.get_mut().say(b"late");
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::ConnectionReset);
    stream.write_all(b"bye").unwrap();
    stream.close().unwrap();
    assert_eq!(stream.get_mut().peer.recv(), b"bye");
    assert!(stream.get_ref().peer.received_close_notify());
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::ConnectionReset);
}

/// Model the record limit at close without sending a full key's worth of records.
/// The session has ended, so no read can ask it to process another record.
#[test]
fn a_goodbye_that_cannot_be_sealed_ends_input_too() {
    for ended in [false, true] {
        let mut s = open(TLS12);
        s.get_mut().say(b"ab");
        if ended {
            say_goodbye(&mut s);
        }
        assert_eq!(s.read(&mut [0]).unwrap(), 1);
        let reads = s.get_ref().reads;
        s.ask_goodbye();
        s.conn.forget();
        let limit = Error::Limit(TlsLimit::WriteKeyRecords(23_726_566));
        let error = s.end_output(Failure::Own(limit.clone()));
        assert_eq!(Error::of(&error), Some(&limit));
        let mut byte = [0];
        assert_eq!(s.read_past_output(&mut byte).unwrap(), 1);
        assert_eq!(byte, [b'b']);
        for _ in 0..2 {
            let read = s.read_past_output(&mut byte);
            if ended {
                assert_eq!(read.unwrap(), 0);
            } else {
                assert_eq!(Error::of(&read.unwrap_err()), Some(&limit));
            }
        }
        assert_eq!(s.get_ref().reads, reads);
    }
}

/// Unless an earlier write is lost with it.
#[test]
fn a_goodbye_that_fails_does_not_end_the_reads() {
    for lost in [false, true] {
        let mut stream = open(TLS13);
        stream.get_mut().room = 0;
        if lost {
            assert_eq!(stream.write(b"x").unwrap(), 1);
        }
        assert_eq!(kind(stream.close()), ErrorKind::WouldBlock);
        stream.get_mut().full = ErrorKind::BrokenPipe;
        assert_eq!(kind(stream.close()), ErrorKind::BrokenPipe);
        stream.get_mut().say(b"!");
        let read = stream.read(&mut [0]);
        if lost {
            assert_eq!(kind(read), ErrorKind::BrokenPipe);
        } else {
            assert_eq!(read.unwrap(), 1);
        }
    }
}

/// TLS 1.2 owes the peer an answer to its goodbye.
#[test]
fn the_answer_to_a_goodbye_waits_behind_what_was_written() {
    let mut stream = open(TLS12);
    stream.get_mut().room = 6;
    assert_eq!(stream.write(b"late").unwrap(), 4);
    let peer = &mut stream.get_mut().peer;
    peer.send(b"!").unwrap();
    peer.close().unwrap();
    stream.get_mut().collect();
    let mut out = [0; 2];
    assert_eq!(kind(stream.read(&mut out)), ErrorKind::WouldBlock);
    assert_eq!(stream.read_past_output(&mut out).unwrap(), 1);
    assert_eq!(stream.read_past_output(&mut out).unwrap(), 0);
    assert_eq!(stream.read(&mut out).unwrap(), 0);
    assert!(stream.output_owed());
    assert_eq!(kind(stream.write(b"x")), ErrorKind::BrokenPipe);
    stream.get_mut().room = usize::MAX;
    // The end of the stream sends what it can.
    assert_eq!(stream.read(&mut out).unwrap(), 0);
    assert!(!stream.output_owed());
    assert_eq!(stream.get_mut().peer.recv(), b"late");
}

/// Two peers that write until neither has room.
#[test]
fn input_can_be_read_past_blocked_output() {
    let mut stream = open(TLS13);
    stream.get_mut().room = 100;
    assert_eq!(stream.write(&[7; 1000]).unwrap(), 1000);
    stream.get_mut().say(b"theirs");
    let mut out = [0; 8];
    assert_eq!(kind(stream.read(&mut out)), ErrorKind::WouldBlock);
    assert_eq!(stream.read_past_output(&mut out).unwrap(), 6);
    assert_eq!(
        kind(stream.read_past_output(&mut out)),
        ErrorKind::WouldBlock
    );
    // There is one answer to all of these, so what is owed stays as it is.
    ask(stream.get_mut());
    assert_eq!(stream.read_past_output(&mut out).unwrap(), 1);
    let owed = stream.backlog();
    for _ in 1..1000 {
        ask(stream.get_mut());
        assert_eq!(stream.read_past_output(&mut out).unwrap(), 1);
        assert_eq!(stream.backlog(), owed, "the answers pile up");
    }
    stream.get_mut().room = usize::MAX;
    stream.flush().unwrap();
    // The peer goes on, and data has the newest key.
    assert_eq!(stream.write(b"on").unwrap(), 2);
    let peer = &mut stream.get_mut().peer;
    assert_eq!(peer.recv().len(), 1002);
    assert!(peer.peer_key_updates() <= 2);
}

/// TLS 1.3 leaves our side open, and the end of theirs stays the end.
#[test]
fn an_end_that_was_told_does_not_wait_for_later_writes() {
    let mut stream = open(TLS13);
    stream.get_mut().peer.close().unwrap();
    stream.get_mut().collect();
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    stream.get_mut().room = 0;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    assert!(stream.output_owed());
    assert!(remembers(&stream));
    stream.get_mut().full = ErrorKind::BrokenPipe;
    assert_eq!(kind(stream.flush()), ErrorKind::BrokenPipe);
    assert!(!remembers(&stream));
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
}

/// The secrets go with the last direction, whichever that is, and not before: the other
/// one still needs them.
#[test]
fn a_stream_that_failed_and_is_over_has_no_secrets_left() {
    let mut out = [0; 8];
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        s.get_mut().ended = true;
        let error = s.read(&mut out).unwrap_err();
        assert_eq!(Error::of(&error), Some(&Error::Truncated));
        assert!(!remembers(&s));
        assert_eq!(s.connection().pending_output(), 0, "nobody is told");

        let mut s = open(version);
        s.quiet.0 = MAX_QUIET.max();
        s.get_mut().say(b"a");
        let error = s.read(&mut out).unwrap_err();
        assert_eq!(Error::of(&error), Some(&Error::Limit(TlsLimit::QuietBytes)));
        assert!(!remembers(&s));
        assert_eq!(s.connection().pending_output(), 0, "nobody is told");

        // First the input, then the output.
        let mut s = open(version);
        s.get_mut().silence = ErrorKind::ConnectionReset;
        assert_eq!(kind(s.read(&mut out)), ErrorKind::ConnectionReset);
        assert_eq!(s.write(b"on").unwrap(), 2);
        assert_eq!(s.get_mut().peer.recv(), b"on");
        assert!(remembers(&s));
        hang_up(&mut s);
        assert_eq!(s.write(b"x").unwrap(), 1);
        assert!(!remembers(&s));
        assert_eq!(kind(s.read(&mut out)), ErrorKind::ConnectionReset);
        assert_eq!(kind(s.write(b"x")), ErrorKind::BrokenPipe);

        // The other way round.
        let mut s = open(version);
        s.get_mut().say(b"answer");
        hang_up(&mut s);
        assert_eq!(s.write(b"x").unwrap(), 1);
        assert_eq!(kind(s.read(&mut out)), ErrorKind::BrokenPipe);
        assert!(remembers(&s));
        assert_eq!(s.read_past_output(&mut out).unwrap(), 6);
        assert_eq!(&out[..6], b"answer");
        assert!(remembers(&s));
        assert_eq!(kind(s.read_past_output(&mut out)), ErrorKind::BrokenPipe);
        assert!(!remembers(&s));

        // The peer had said its last, and that is still read, piece by piece.
        let mut s = open(version);
        s.get_mut().say(b"theirs");
        say_goodbye(&mut s);
        hang_up(&mut s);
        assert_eq!(s.write(b"x").unwrap(), 1);
        assert!(remembers(&s));
        assert_eq!(s.read_past_output(&mut out[..4]).unwrap(), 4);
        assert!(!remembers(&s));
        assert_eq!(s.read_past_output(&mut out[4..]).unwrap(), 2);
        assert_eq!(&out[..6], b"theirs");
        for _ in 0..2 {
            assert_eq!(s.read_past_output(&mut out).unwrap(), 0);
        }
        assert_eq!(kind(s.close()), ErrorKind::BrokenPipe);
    }
}

/// Our own goodbye is the last thing that needs a key. It still goes out.
#[test]
fn a_goodbye_after_a_failed_read_needs_no_secrets_once_it_is_said() {
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        s.get_mut().silence = ErrorKind::ConnectionReset;
        assert_eq!(kind(s.read(&mut [0])), ErrorKind::ConnectionReset);
        s.get_mut().room = 9;
        assert_eq!(s.write(b"last").unwrap(), 4);
        assert_eq!(kind(s.close()), ErrorKind::WouldBlock);
        assert!(remembers(&s), "it is asked for and not said");
        // Room for the rest of the record and a part of the goodbye.
        s.get_mut().room = s.wire.pending().len() + 3;
        assert_eq!(kind(s.close()), ErrorKind::WouldBlock);
        assert!(!remembers(&s));
        assert!(s.output_owed());
        s.get_mut().room = usize::MAX;
        s.close().unwrap();
        assert!(!s.output_owed());
        assert_eq!(s.get_mut().peer.recv(), b"last");
        assert!(s.get_ref().peer.received_close_notify());

        // The read fails while the goodbye is still to be sealed.
        let mut s = open(version);
        s.get_mut().room = 9;
        assert_eq!(s.write(b"last").unwrap(), 4);
        assert_eq!(kind(s.close()), ErrorKind::WouldBlock);
        s.get_mut().silence = ErrorKind::ConnectionReset;
        assert_eq!(
            kind(s.read_past_output(&mut [0])),
            ErrorKind::ConnectionReset
        );
        assert!(remembers(&s));
        s.get_mut().room = usize::MAX;
        s.close().unwrap();
        assert!(!remembers(&s));
        assert_eq!(s.get_mut().peer.recv(), b"last");
        assert!(s.get_ref().peer.received_close_notify());
    }
}

/// Two goodbyes are no failure, unless ours or a flush behind it is lost.
#[test]
fn a_stream_that_ended_well_can_still_export() {
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        say_goodbye(&mut s);
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
        s.close().unwrap();
        assert!(remembers(&s));
        s.get_mut().flushes = VecDeque::from([ErrorKind::BrokenPipe]);
        assert_eq!(kind(s.flush()), ErrorKind::BrokenPipe);
        assert!(!remembers(&s));
        assert_eq!(s.read(&mut [0]).unwrap(), 0);

        let mut s = open(version);
        say_goodbye(&mut s);
        hang_up(&mut s);
        // Before TLS 1.3 the read tries to answer.
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
        assert_eq!(remembers(&s), version == TLS13);
        assert_eq!(kind(s.close()), ErrorKind::BrokenPipe);
        assert!(!remembers(&s));
        assert_eq!(s.read(&mut [0]).unwrap(), 0);
    }
}
