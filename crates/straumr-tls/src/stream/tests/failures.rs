use super::*;

#[test]
fn a_panicking_log_cannot_take_the_openings_alert() {
    use crate::tls::AlertOutcome;
    let (cert, key) = Certificate::loopback_server(&validity(), &[]).unwrap();
    let identity = Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap();
    for malformed in [false, true] {
        let drops = Arc::new(AtomicUsize::new(0));
        let config = ServerConfig::builder(ServerPolicy::public(), identity.clone())
            .key_log(Arc::new(Brittle(Arc::clone(&drops))))
            .build()
            .unwrap();
        let mut server = Connection::server(&config);
        drop(config);
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if malformed {
                // An empty ClientHello reaches selection and fails to decode.
                server.feed(&[22, 3, 3, 0, 4, 1, 0, 0, 0]).unwrap_err();
            } else {
                server.abort_with_alert(AlertDescription::InternalError);
            }
        }));
        assert_eq!(panic.unwrap_err().downcast_ref(), Some(&"the key log"));
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        let AlertOutcome::Queued(alert) = server.fatal_alert_outcome() else {
            panic!("lost the fatal alert");
        };
        if !malformed {
            assert_eq!(alert, AlertDescription::InternalError);
        }
        let wire = server.pop();
        assert_eq!(wire.len(), 7);
        assert_eq!((wire[0], wire[5]), (21, 2));
        assert!(server.pop().is_empty());
        assert_eq!(server.feed(&[]), Err(Error::InappropriateState));
    }
}

#[test]
fn local_closure_and_transport_broken_pipe_are_distinct() {
    use crate::{StreamDirection, StreamFailure};
    let mut stream = open(TLS13);
    stream.ask_goodbye();
    let error = stream.writable().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    assert!(matches!(StreamFailure::of(&error), StreamFailure::Closed));
    assert_eq!(stream.write_status(), StreamDirection::Closed);
    assert_eq!(stream.read_status(), StreamDirection::Open);
    assert!(matches!(
        StreamFailure::of(&io::Error::from(ErrorKind::BrokenPipe)),
        StreamFailure::Unmarked
    ));
    let nested = failure::opening(error);
    assert!(matches!(
        StreamFailure::of(&nested),
        StreamFailure::Transport(_)
    ));
}

/// The peer answered, or said what was wrong, and closed. The write that ran into
/// that must not hide it from whoever can look without waiting.
#[test]
fn what_the_peer_said_before_it_closed_is_read_after_a_failed_write() {
    for version in [TLS12, TLS13] {
        for (end, expected) in endings() {
            let mut stream = open(version);
            stream.get_mut().say(b"answer");
            end(stream.get_mut());
            stream.get_mut().room = 0;
            stream.get_mut().full = ErrorKind::BrokenPipe;
            assert_eq!(stream.write(b"upload").unwrap(), 6);
            assert_eq!(kind(stream.write(b"more")), ErrorKind::BrokenPipe);
            let mut out = [0; 8];
            assert_eq!(kind(stream.read(&mut out)), ErrorKind::BrokenPipe);
            assert_eq!(stream.read_past_output(&mut out).unwrap(), 6);
            assert_eq!(&out[..6], b"answer");
            for _ in 0..2 {
                let last = stream.read_past_output(&mut out);
                match expected {
                    Ok(()) => assert_eq!(last.unwrap(), 0),
                    Err((kind, tls)) => {
                        let error = last.unwrap_err();
                        assert_eq!((error.kind(), Error::of(&error).is_some()), (kind, tls));
                    }
                }
            }
            assert_eq!(kind(stream.write(b"more")), ErrorKind::BrokenPipe);
        }
    }
}

#[test]
fn a_read_past_output_that_failed_stays_failed() {
    for silence in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
        let mut s = open(TLS13);
        s.get_mut().silence = silence;
        s.get_mut().room = 0;
        s.get_mut().full = ErrorKind::BrokenPipe;
        assert_eq!(s.write(b"x").unwrap(), 1);
        let first = s.read_past_output(&mut [0]).unwrap_err();
        assert_eq!(first.kind(), ErrorKind::BrokenPipe);
        let reads = s.get_ref().reads;
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        let repeat = s.read_past_output(&mut [0]).unwrap_err();
        assert!(core::ptr::eq(
            transport_error(&first).unwrap(),
            transport_error(&repeat).unwrap()
        ));
        assert_eq!(s.get_ref().reads, reads);
    }
}

/// It is known before the error that brought it out is let go of.
#[test]
fn a_lost_write_is_kept_before_anything_of_the_transport_is_dropped() {
    let mut s = open(TLS13);
    hang_up(&mut s);
    assert_eq!(s.write(b"x").unwrap(), 1);
    s.get_mut().brittle = true;
    panics(|| s.read_past_output(&mut [0]));
    assert_eq!(kind(s.read_past_output(&mut [0])), ErrorKind::BrokenPipe);
}

#[test]
fn a_write_that_takes_nothing_is_the_end_of_the_output() {
    let mut s = open(TLS13);
    s.get_mut().write_piece = 0;
    assert_eq!(s.write(b"x").unwrap(), 1);
    s.get_mut().write_piece = usize::MAX;
    for _ in 0..2 {
        assert_eq!(kind(s.write(b"x")), ErrorKind::WriteZero);
        assert_eq!(kind(s.flush()), ErrorKind::WriteZero);
    }
    assert!(s.get_ref().unflushed.is_empty());
}

/// A goodbye that could not be delivered is no reason to doubt what the peer says
/// about itself.
#[test]
fn an_undelivered_goodbye_does_not_explain_an_end_of_the_peer() {
    let mut stream = open(TLS13);
    stream.get_mut().room = 0;
    assert_eq!(kind(stream.close()), ErrorKind::WouldBlock);
    stream.get_mut().full = ErrorKind::BrokenPipe;
    assert_eq!(kind(stream.close()), ErrorKind::BrokenPipe);
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::WouldBlock);
    stream.get_mut().ended = true;
    let error = stream.read(&mut [0]).unwrap_err();
    assert_eq!(Error::of(&error), Some(&Error::Truncated));
}

/// The session drops what is the caller's, and the transport has no part in a panic there.
#[test]
fn a_panic_as_the_secrets_go_changes_nothing() {
    for version in [TLS12, TLS13] {
        let dropped = Arc::default();
        let mut s = open_logged(version, Arc::new(Brittle(Arc::clone(&dropped))));
        s.get_mut().silence = ErrorKind::ConnectionReset;
        assert_eq!(kind(s.read(&mut [0])), ErrorKind::ConnectionReset);
        s.get_mut().room = 0;
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
        assert_eq!(kind(s.close()), ErrorKind::WouldBlock);
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        s.get_mut().room = usize::MAX;
        s.close().unwrap();
        assert!(s.get_ref().peer.received_close_notify());
    }
}

/// The transport passed on a part of a record, or took input, and that is not known here.
/// The next call would send the part again, or go on behind the gap.
#[test]
fn a_blocking_transport_that_panics_ends_both_directions() {
    type Call = fn(&mut TlsStream<Pipe>);
    let calls: [(&str, Call); 6] = [
        ("write", |s| drop(s.write(b"x"))),
        ("flush", |s| drop(s.flush())),
        ("close", |s| drop(s.close())),
        ("key update", |s| drop(s.request_key_update())),
        ("read", |s| drop(s.read(&mut [0]))),
        ("read past output", |s| drop(s.read_past_output(&mut [0]))),
    ];
    for version in [TLS12, TLS13] {
        for (name, call) in calls {
            if name == "key update" && version == TLS12 {
                continue;
            }
            let dropped = Arc::default();
            // The session drops that, and a second panic must not get in the way of the first.
            let mut s = open_logged(version, Arc::new(Brittle(Arc::clone(&dropped))));
            s.get_mut().say(b"theirs");
            s.get_mut().room = 7;
            s.get_mut().broken = true;
            assert!(remembers(&s));
            panics(|| call(&mut s));
            assert_eq!(dropped.load(Ordering::Relaxed), 1, "{name}");
            assert!(!remembers(&s), "{name}");
            assert!(!s.output_owed(), "{name}");

            // It works again, and is left alone.
            s.get_mut().broken = false;
            s.get_mut().room = usize::MAX;
            let (reads, sent) = (s.get_ref().reads, s.get_ref().unflushed.len());
            for _ in 0..2 {
                for error in [
                    s.write(b"x").unwrap_err(),
                    s.flush().unwrap_err(),
                    s.close().unwrap_err(),
                    s.request_key_update().unwrap_err(),
                    s.read(&mut [0]).unwrap_err(),
                    s.read_past_output(&mut [0]).unwrap_err(),
                ] {
                    assert_eq!(error.kind(), ErrorKind::Other, "{name}");
                    assert!(transport_error(&error).is_none(), "nobody said it");
                }
            }
            assert_eq!(s.get_ref().reads, reads, "{name}");
            assert_eq!(s.get_ref().unflushed.len(), sent, "{name}");
            assert!(s.into_parts().is_err(), "{name}");
        }
    }
}

/// What was read before the panic is still handed out, with the end behind it if the peer
/// had said one.
#[test]
fn a_blocking_transport_that_panics_does_not_hide_what_came_before() {
    for version in [TLS12, TLS13] {
        for ended in [false, true] {
            let mut s = open(version);
            s.get_mut().say(b"data");
            if ended {
                say_goodbye(&mut s);
            }
            assert_eq!(s.read(&mut [0]).unwrap(), 1);
            assert_eq!(s.connection().received_close_notify(), ended);
            s.get_mut().broken = true;
            panics(|| s.flush());
            assert!(!remembers(&s));
            let mut rest = [0; 8];
            assert_eq!(s.read(&mut rest).unwrap(), 3);
            assert_eq!(&rest[..3], b"ata");
            for _ in 0..2 {
                match s.read(&mut rest) {
                    Ok(n) => assert!(ended && n == 0),
                    Err(error) => assert!(!ended && error.kind() == ErrorKind::Other),
                }
            }
            assert_eq!(kind(s.write(b"x")), ErrorKind::Other);
        }
    }
}

/// The first failure of a direction stays what it was.
#[test]
fn a_panic_replaces_no_failure_from_before() {
    let mut s = open(TLS13);
    s.get_mut().silence = ErrorKind::ConnectionReset;
    assert_eq!(kind(s.read(&mut [0])), ErrorKind::ConnectionReset);
    s.get_mut().broken = true;
    panics(|| s.flush());
    assert_eq!(kind(s.read(&mut [0])), ErrorKind::ConnectionReset);
    assert_eq!(kind(s.flush()), ErrorKind::Other);
}

/// A refusal is an answer to one call. A session that has ended takes the stream with it.
#[test]
fn a_record_that_cannot_be_sealed_ends_the_stream() {
    use crate::tls::{InternalFault, WriteLimit};
    for version in [TLS12, TLS13] {
        let mut s = open(version);
        let refusal = Error::WriteRefused(WriteLimit::Records(1));
        let refused = s.submit(&mut Blocking::default(), |_| Err(refusal.clone()));
        assert!(
            matches!(refused, Err(super::drive::Stop::Failed(e)) if Error::of(&e) == Some(&refusal))
        );
        assert_eq!(s.write(b"x").unwrap(), 1);

        s.get_mut().say(b"answer");
        assert_eq!(s.read(&mut [0]).unwrap(), 1);
        let fault = Error::Internal(InternalFault::RecordEpoch);
        let failed = s.submit(&mut Blocking::default(), |conn| {
            conn.abort_with_alert(fault.alert());
            Err(fault.clone())
        });
        assert!(failed.is_err());
        assert_eq!(s.get_ref().alert, Some(AlertDescription::InternalError));
        assert!(!remembers(&s));
        assert_eq!(s.read(&mut [0; 8]).unwrap(), 5);
        for error in [
            s.write(b"x").unwrap_err(),
            s.flush().unwrap_err(),
            s.read(&mut [0]).unwrap_err(),
        ] {
            assert_eq!(Error::of(&error), Some(&fault));
        }
    }
}

#[test]
fn impossible_transport_counts_do_not_advance_tls() {
    let bad = |error: io::Error| {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains("impossible byte count"));
        let count = transport_error(&error).unwrap().get_ref().unwrap();
        *count.downcast_ref::<straumr_base::BadCount>().unwrap()
    };
    let mut reading = open(TLS13);
    reading.get_mut().excess = true;
    let count = bad(reading.read(&mut [0]).unwrap_err());
    assert_eq!(count.transfer, straumr_base::Transfer::Read);
    assert_eq!(count.reported, count.offered + 1);

    let mut writing = open(TLS13);
    writing.get_mut().excess = true;
    let sent = writing.write_all(b"one").and_then(|()| writing.flush());
    let count = bad(sent.unwrap_err());
    assert_eq!(count.transfer, straumr_base::Transfer::Write);
    assert_eq!(count.reported, usize::MAX);
}
