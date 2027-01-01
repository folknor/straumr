use super::*;

#[test]
fn a_blocking_handshake_that_is_not_signed_says_so() {
    ends_unsigned(
        |io, c| TlsStream::new(io, c).map_err(StreamError::into_io),
        false,
    );
}

#[test]
fn a_blocking_wait_for_a_signer_hears_the_peer_leave() {
    for at_server in [true, false] {
        for (leave, expected) in leavings() {
            let watch = Arc::default();
            let (conn, pipe) = watched(Fault::Waits, at_server, false, &watch);
            let pipe = Lent(Rc::new(RefCell::new(pipe)));
            let mut room = None;
            let error = TlsStream::new_awaiting(pipe.clone(), conn, |pipe, signer, buf| {
                if room.is_none() {
                    room = Some(pipe.0.borrow().room);
                    leave(&mut pipe.0.borrow_mut());
                }
                look(pipe, signer, buf)
            });
            let error = error.unwrap_err();
            nobody_signed(&error, expected, &watch, &pipe.0.borrow(), room.unwrap());
        }
    }
}

/// The caller's own reason to give up is the error of the handshake.
#[test]
fn a_blocking_wait_for_a_signer_can_be_given_up() {
    let watch = Arc::default();
    let (conn, pipe) = watched(Fault::Waits, false, false, &watch);
    let error = TlsStream::new_awaiting(pipe, conn, |_, _, _| {
        Err(io::Error::new(ErrorKind::TimedOut, "enough"))
    });
    let error = error.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::TimedOut);
    let StreamFailure::Wait(reason) = error.origin() else {
        panic!("caller stopped the wait")
    };
    assert_eq!(reason.to_string(), "enough");
    // Each cause is told once.
    assert_eq!(
        crate::WithCauses(&error).to_string(),
        "the wait for a TLS signature ended: enough"
    );
    assert_eq!(watch.dropped.load(Ordering::Relaxed), 1);

    let (conn, pipe) = unsigned(Fault::Waits, false, false);
    let error = TlsStream::new_awaiting(pipe, conn, |_, _, _| {
        Ok(Awaited::Failed(ErrorKind::TimedOut.into()))
    });
    let error = error.unwrap_err();
    assert!(matches!(Error::of(&error), Some(Error::SignerFailed(_))));
}

/// A server that goes on while its client signs is held back by the transport. A byte at
/// a time does not have the device asked again.
#[test]
fn what_comes_beside_a_signer_is_bounded() {
    let watch: Arc<Watch> = Arc::default();
    let (conn, pipe) = watched(Fault::Waits, false, false, &watch);
    let (mut calls, mut pieces) = (0, 0);
    let clock = HandClock::new();
    let mut stream =
        TlsStream::new_awaiting_on(Lent(Rc::new(RefCell::new(pipe))), conn, clock.as_ref(), {
            |pipe, _, buf| {
                if calls == 0 {
                    pipe.0.borrow_mut().go_on();
                }
                calls += 1;
                let Some(slot) = buf else {
                    watch.go.store(true, Ordering::Relaxed);
                    return Ok(Awaited::Ready);
                };
                pieces += 1;
                slot.read_with(|buf| {
                    let limit = if pieces < 100 { 1 } else { buf.len() };
                    pipe.read(&mut buf[..limit])
                })?;
                Ok(Awaited::Waiting)
            }
        })
        .unwrap();
    assert_eq!(stream.connection().wire_received(), SIGNER_LISTEN_BYTES);
    assert!(pieces > 100);
    assert_eq!(watch.resumed.load(Ordering::Relaxed), 2);
    let mut data = vec![0; EARLY];
    stream.read_exact(&mut data).unwrap();
    assert!(data.iter().all(|byte| *byte == 7));
}

/// A handshake gives back what stopped it as the transport said it, and does not read on when
/// there is no room.
#[test]
fn a_blocking_handshake_ends_with_the_error_of_its_transport() {
    for error in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
        for output in [true, false] {
            let (conn, mut pipe) = unsigned(Fault::Waits, false, false);
            pipe.inbox.clear();
            (pipe.full, pipe.silence) = (error, error);
            if output {
                pipe.room = 0;
            } else {
                pipe.flushes = VecDeque::from([error]);
            }
            let pipe = Lent(Rc::new(RefCell::new(pipe)));
            let failed = TlsStream::new(pipe.clone(), conn).unwrap_err();
            assert_eq!(failed.kind(), error);
            assert_eq!(transport_error(&failed).unwrap().kind(), failed.kind());
            assert_eq!(pipe.0.borrow().reads, 0);
        }
        // The other end has said nothing yet.
        let (conn, mut pipe) = unsigned(Fault::Waits, true, false);
        pipe.inbox.clear();
        pipe.silence = error;
        assert_eq!(
            kind(TlsStream::new(pipe, conn).map_err(StreamError::into_io)),
            error
        );
    }
}

/// A constructor can run inside a read. Its failure ends the handshake outright,
/// so the listener has no lost write of an open stream to wait past.
#[test]
fn a_loss_listener_does_not_change_a_handshake_timeout() {
    for flush in [false, true] {
        let (client, server) = ends(TLS13, Arc::new(Silent));
        let mut pipe = Pipe::new(server);
        if flush {
            pipe.flushes.push_back(ErrorKind::TimedOut);
        } else {
            (pipe.room, pipe.full) = (0, ErrorKind::TimedOut);
        }
        let (result, lost) = straumr_host::stream::read_until_loss(|| TlsStream::new(pipe, client));
        let error = result.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::TimedOut);
        assert_eq!(transport_error(&error).unwrap().kind(), error.kind());
        assert!(lost.is_none());
    }
}

/// Whoever waits can report both, and an alert ends the handshake whatever became of the signer.
#[test]
fn a_blocking_wait_hears_an_alert_beside_the_signer() {
    for lost in [false, true] {
        for at_server in [true, false] {
            let watch: Arc<Watch> = Arc::default();
            let (conn, pipe) = watched(Fault::Waits, at_server, false, &watch);
            let pipe = Lent(Rc::new(RefCell::new(pipe)));
            let mut before = None;
            let error = TlsStream::new_awaiting(pipe.clone(), conn, |pipe, _, buf| {
                // One that is interrupted has not looked yet, and is asked again.
                if before.is_none() {
                    let resumed = watch.resumed.load(Ordering::Relaxed);
                    before = Some((pipe.0.borrow().room, resumed));
                    return Err(ErrorKind::Interrupted.into());
                }
                watch.go.store(true, Ordering::Relaxed);
                let alert = AlertDescription::HandshakeFailure;
                pipe.0.borrow_mut().peer.abort_with_alert(alert);
                pipe.0.borrow_mut().collect();
                buf.unwrap().read_with(|buf| pipe.read(buf))?;
                Ok(if lost {
                    Awaited::Failed(ErrorKind::TimedOut.into())
                } else {
                    Awaited::Ready
                })
            });
            let (error, (room, resumed)) = (error.unwrap_err(), before.unwrap());
            let told = Ok(AlertDescription::HandshakeFailure);
            nobody_signed(&error, told, &watch, &pipe.0.borrow(), room);
            assert_eq!(watch.resumed.load(Ordering::Relaxed), resumed);
        }
    }
}

#[test]
fn a_read_beside_the_signer_reports_the_transport() {
    let (conn, pipe) = unsigned(Fault::Waits, true, false);
    let error = TlsStream::new_awaiting(pipe, conn, |_, _, buf| {
        buf.unwrap()
            .read_with(|_| Err(ErrorKind::ConnectionReset.into()))?;
        Ok(Awaited::Waiting)
    })
    .unwrap_err();
    assert!(
        matches!(error.origin(), StreamFailure::Transport(e) if e.kind() == ErrorKind::ConnectionReset)
    );
}

/// An interruption behind a read takes nothing from it.
#[test]
fn what_was_read_before_an_interruption_is_kept() {
    let watch: Arc<Watch> = Arc::default();
    let (conn, pipe) = watched(Fault::Waits, false, false, &watch);
    let pipe = Lent(Rc::new(RefCell::new(pipe)));
    let mut stream = TlsStream::new_awaiting(pipe, conn, |pipe, _, buf| {
        if watch.go.swap(true, Ordering::Relaxed) {
            return Ok(Awaited::Ready);
        }
        pipe.0.borrow_mut().go_on();
        buf.unwrap().read_with(|buf| pipe.read(buf))?;
        Err(ErrorKind::Interrupted.into())
    })
    .unwrap();
    let mut data = vec![0; EARLY];
    stream.read_exact(&mut data).unwrap();
    assert!(data.iter().all(|byte| *byte == 7));
}

/// Whoever waits for a signer is not shown what the peer sent before.
#[test]
fn a_wait_for_a_signer_begins_with_an_empty_buffer() {
    let (conn, pipe) = unsigned(Fault::Waits, true, false);
    let failed = TlsStream::new_awaiting(pipe, conn, |_, _, buf| {
        buf.unwrap().read_with(|buf| {
            assert!(!buf.is_empty() && buf.iter().all(|byte| *byte == 0));
            Ok(0)
        })?;
        Err(io::Error::new(ErrorKind::TimedOut, "seen"))
    });
    let failure = failed.unwrap_err();
    assert!(matches!(failure.origin(),StreamFailure::Wait(e) if e.to_string()=="seen"));
}

/// The peer takes only a part, or is gone. That is not what went wrong.
#[test]
fn an_alert_that_does_not_arrive_changes_nothing() {
    for full in [ErrorKind::WouldBlock, ErrorKind::BrokenPipe] {
        for at_server in [true, false] {
            let (conn, mut pipe) = unsigned(Fault::Refuses, at_server, false);
            (pipe.room, pipe.full) = (conn.pending_output() + 10, full);
            let pipe = Lent(Rc::new(RefCell::new(pipe)));
            let error = TlsStream::new(pipe.clone(), conn).unwrap_err();
            assert!(matches!(Error::of(&error), Some(Error::SignerFailed(_))));
            assert!(pipe.0.borrow().refusals > 0, "all of it was tried");
        }
    }
}

/// The error of the wait would be taken for the transport's, and this one for a timeout.
#[test]
fn a_signer_that_nobody_can_wait_for_has_failed() {
    use core::error::Error as _;
    for at_server in [true, false] {
        let (conn, pipe) = unsigned(Fault::Refuses, at_server, false);
        let mut stream = parked(pipe, conn);
        let mut port = Blocking::default();
        let sent = stream.get_ref().room;
        let error = stream.signer_lost(ErrorKind::WouldBlock.into());
        let error = stream.unsigned(&mut port, StreamStop::send(error));
        assert_eq!(error.kind(), ErrorKind::Other);
        let error = Error::of(&error).unwrap();
        assert!(matches!(error, Error::SignerFailed(_)));
        let cause = error.source().unwrap().downcast_ref::<io::Error>();
        assert_eq!(cause.unwrap().kind(), ErrorKind::WouldBlock);
        let pipe = stream.get_ref();
        assert_eq!(pipe.alert, Some(AlertDescription::InternalError));
        assert!(at_server || sent - pipe.room == REFUSAL);
    }
}
