use super::*;

#[test]
fn the_last_poll_drops_the_read_error_apart() {
    let mut stream = open(TLS13);
    hang_up(&mut stream);
    assert_eq!(stream.write(b"x").unwrap(), 1);
    let seen = Arc::new(apart::Seen::default());
    stream.get_mut().silence = ErrorKind::ConnectionReset;
    stream.get_mut().intruder = Some(Arc::clone(&seen));
    let (result, deferred) = straumr_base::ambient::poll(|| Tasks::new().read(&mut stream));
    assert_eq!(failed(result), ErrorKind::BrokenPipe);
    assert!(!deferred);
    seen.saw_nothing(&["read error"]);
}
/// Every flush of this transport takes two polls. The reader is always
/// first, and finishes the flush of what was written.
#[test]
fn a_reader_does_not_keep_a_flush_from_its_end() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().slow = Some(false);
    assert!(tasks.write(&mut s, b"x").is_ready());
    let mut polls = 0;
    loop {
        // There is always something to read as well.
        s.get_mut().say(b"!");
        assert!(tasks.read(&mut s).is_ready());
        polls += 1;
        if tasks.flush(&mut s).is_ready() {
            break;
        }
        assert!(polls < 5, "it begins again and again");
    }
    assert_eq!(polls, 2);
}

/// The reader's answer completes the flush that the writer waits for, and
/// the transport has nobody to wake after that.
#[test]
fn a_reader_that_flushes_wakes_a_writer_that_does() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().slow = Some(false);
    assert!(tasks.flush(&mut s).is_pending());
    let peer = &mut s.get_mut().peer;
    peer.request_key_update().unwrap();
    peer.send(b"!").unwrap();
    s.get_mut().collect();
    tasks.woken();
    assert!(tasks.read(&mut s).is_ready());
    assert!(!s.output_owed());
    assert!(tasks.woken().1);
}

/// TLS under TLS fails to answer a key update, which only a flush tells.
#[test]
fn a_flush_that_was_given_up_covers_no_later_one() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().flushes = VecDeque::from([ErrorKind::WouldBlock]);
    assert!(tasks.flush(&mut s).is_pending());
    assert!(tasks.read(&mut s).is_pending());
    s.get_mut().flushes = VecDeque::from([ErrorKind::BrokenPipe]);
    assert_eq!(failed(tasks.flush(&mut s)), ErrorKind::BrokenPipe);
    assert_eq!(failed(tasks.flush(&mut s)), ErrorKind::BrokenPipe);
}

/// However much is written since, on the side that TLS 1.3 leaves open.
#[test]
fn a_reader_that_heard_the_end_sends_nothing_more() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    assert!(tasks.read(&mut s).is_ready());
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.read(&mut s).is_ready());
    s.get_mut().room = usize::MAX;
    assert!(tasks.read(&mut s).is_ready());
    assert!(s.output_owed());
    assert!(tasks.flush(&mut s).is_ready());
}

#[test]
fn a_transport_is_not_closed_after_a_failure() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().closing = ErrorKind::TimedOut;
    for _ in 0..2 {
        assert_eq!(failed(tasks.close(&mut s)), ErrorKind::ConnectionAborted);
    }
    assert_eq!(s.get_ref().closes, 1);

    // A transport that was closed already may still have lost output of its
    // own, and then its flush fails.
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().lost = vec![ErrorKind::WouldBlock, ErrorKind::NotConnected];
    assert!(tasks.close(&mut s).is_pending());
    s.get_mut().closing = ErrorKind::BrokenPipe;
    for _ in 0..2 {
        assert_eq!(failed(tasks.close(&mut s)), ErrorKind::NotConnected);
    }
    assert_eq!(s.get_ref().closes, 1);

    // Closing could send what it holds of a record that was given up.
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().flushes = VecDeque::from([ErrorKind::TimedOut]);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert_eq!(failed(tasks.close(&mut s)), ErrorKind::ConnectionAborted);
    assert_eq!(s.get_ref().closes, 0);
}

#[test]
fn a_failure_wakes_whoever_would_hear_of_it() {
    // A write that fails, while the reader waits for input alone.
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    assert!(tasks.read(&mut s).is_pending());
    s.get_mut().full = ErrorKind::TimedOut;
    room(&mut s, 0);
    tasks.woken();
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.woken().0);
    assert!(tasks.read(&mut s).is_pending());
    assert!(tasks.woken().0);
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::ConnectionAborted);

    // A record that no key can open, while the writer waits for room.
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.flush(&mut s).is_pending());
    s.get_mut().inbox = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::InvalidData);
    assert!(tasks.woken().1);
    assert_eq!(failed(tasks.flush(&mut s)), ErrorKind::InvalidData);
}

/// Whoever sleeps on the other side is told, and the transport is left alone: it
/// would panic again.
#[test]
fn a_transport_that_panics_ends_both_sides() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    assert!(tasks.read(&mut s).is_pending());
    s.get_mut().broken = true;
    panics(|| tasks.flush(&mut s));
    assert_eq!(tasks.woken(), (true, false));
    for _ in 0..2 {
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::Other);
        assert_eq!(failed(tasks.write(&mut s, b"x")), ErrorKind::Other);
        assert_eq!(failed(tasks.close(&mut s)), ErrorKind::Other);
    }
    assert_eq!(s.get_ref().closes, 0);
    assert!(!remembers(&s));

    // The reader panics as it sends for the writer, or as it reads, while the
    // writer waits for a flush of the transport's own.
    for owed in [true, false] {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        if owed {
            room(&mut s, 0);
            assert!(tasks.write(&mut s, b"x").is_ready());
        } else {
            s.get_mut().flushes = VecDeque::from([ErrorKind::WouldBlock]);
        }
        assert!(tasks.flush(&mut s).is_pending());
        assert_eq!(s.output_owed(), owed);
        s.get_mut().broken = true;
        panics(|| tasks.read(&mut s));
        assert_eq!(tasks.woken(), (false, true));
        assert_eq!(failed(tasks.flush(&mut s)), ErrorKind::Other);
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::Other);
        assert!(!s.output_owed());
    }
}

/// The peer's last data and its close_notify are both in, and neither is lost to
/// what happens to the writer.
#[test]
fn a_transport_that_panics_does_not_hide_an_end_that_was_there() {
    for version in [TLS12, TLS13] {
        let (tasks, mut s) = (Tasks::new(), open(version));
        s.get_mut().say(b"data");
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(s.poll_plain::<Lone>(&mut cx, |_| 1).is_ready());
        assert!(s.connection().received_close_notify());
        s.get_mut().broken = true;
        assert!(remembers(&s));
        panics(|| tasks.close(&mut s));
        assert!(!remembers(&s));
        let mut rest = Vec::new();
        for _ in 0..3 {
            let read = s.poll_plain::<Lone>(&mut cx, |data| {
                rest.extend_from_slice(data);
                data.len()
            });
            assert!(matches!(read, Poll::Ready(Ok(()))));
        }
        assert_eq!(rest, b"ata");
    }
}

/// The transport is as good as before, so the goodbye still goes out.
#[test]
fn a_panic_as_the_secrets_go_is_not_one_of_the_transport() {
    let dropped = Arc::default();
    let log = Arc::new(Brittle(Arc::clone(&dropped)));
    let (tasks, mut s) = (Tasks::new(), open_logged(TLS13, log));
    s.get_mut().silence = ErrorKind::ConnectionReset;
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::ConnectionReset);
    room(&mut s, 0);
    assert!(tasks.close(&mut s).is_pending());
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    room(&mut s, usize::MAX);
    assert!(matches!(tasks.close(&mut s), Poll::Ready(Ok(()))));
    assert!(s.get_ref().peer.received_close_notify());

    // One of the transport itself goes on, and the other side hears of it.
    let log = Arc::new(Brittle(Arc::clone(&dropped)));
    let (tasks, mut s) = (Tasks::new(), open_logged(TLS13, log));
    assert!(tasks.read(&mut s).is_pending());
    s.get_mut().broken = true;
    panics(|| tasks.flush(&mut s));
    assert_eq!(dropped.load(Ordering::Relaxed), 2);
    assert_eq!(tasks.woken(), (true, false));
}

/// A read that fails and a write that does, in either order.
#[test]
fn an_asynchronous_stream_that_is_over_has_no_secrets_left() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().silence = ErrorKind::TimedOut;
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::ConnectionAborted);
    assert!(matches!(tasks.write(&mut s, b"on"), Poll::Ready(Ok(2))));
    assert!(remembers(&s));
    hang_up(&mut s);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    assert!(!remembers(&s));

    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    hang_up(&mut s);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    assert!(tasks.read(&mut s).is_pending());
    assert!(remembers(&s), "an answer may still come");
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
    assert!(!remembers(&s));
}

/// Nothing leaves and nothing fails, but no write is possible any more.
#[test]
fn a_goodbye_of_the_peer_wakes_a_writer() {
    let (tasks, mut s) = (Tasks::new(), open(TLS12));
    s.wait_for_answer();
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.write(&mut s, b"y").is_pending());
    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    assert!(tasks.read(&mut s).is_pending(), "the answer is owed");
    assert!(tasks.woken().1);
    assert_eq!(failed(tasks.write(&mut s, b"y")), ErrorKind::BrokenPipe);
    room(&mut s, usize::MAX);
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(!s.output_owed());
}

/// Whoever asks for that hears of the end although the peer takes nothing, and the
/// answer goes with the shutdown.
#[test]
fn an_end_can_be_told_before_the_answer_to_it() {
    for written in [false, true] {
        let (tasks, mut s) = (Tasks::new(), open(TLS12));

        room(&mut s, 0);
        if written {
            assert!(tasks.write(&mut s, b"x").is_ready());
            assert!(tasks.flush(&mut s).is_pending());
        }
        s.get_mut().say(b"!");
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        assert!(tasks.read(&mut s).is_ready());
        assert_eq!(tasks.woken().1, written, "no more can be written");
        for _ in 0..2 {
            assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        }
        assert!(s.output_owed());
        if written {
            assert!(tasks.flush(&mut s).is_pending());
        }
        tasks.woken();
        room(&mut s, usize::MAX);
        assert_eq!(tasks.woken().1, written, "the writer sleeps on");
        assert!(tasks.close(&mut s).is_ready());
        assert!(!s.output_owed());
        assert!(s.get_ref().peer.received_close_notify());
    }
    // If there is room it is out with the end.
    let (tasks, mut s) = (Tasks::new(), open(TLS12));

    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    assert!(tasks.read(&mut s).is_ready());
    assert!(s.get_ref().peer.received_close_notify());
}

#[test]
fn a_close_that_was_given_up_goes_out_with_a_read() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.close(&mut s).is_pending());
    assert!(tasks.read(&mut s).is_pending());
    assert_eq!(failed(tasks.write(&mut s, b"x")), ErrorKind::BrokenPipe);
    room(&mut s, usize::MAX);
    assert!(tasks.read(&mut s).is_pending());
    assert!(s.get_ref().peer.received_close_notify());
    // The transport has nothing left to close.
    assert!(matches!(tasks.close(&mut s), Poll::Ready(Ok(()))));
}

/// What the stream owes is everybody's. A flush of the transport's own and its close are
/// the writer's, and nothing in them is news for a reader.
#[test]
fn only_the_writer_hears_of_a_flush_or_a_close_of_the_transport() {
    /// The transport has the waker that it is given in this poll, while a reader waits.
    fn hears(
        s: &mut TlsStream<Pipe>,
        tasks: &Tasks,
        poll: impl FnOnce(&mut TlsStream<Pipe>) -> Poll<io::Result<()>>,
    ) -> (bool, bool) {
        assert!(tasks.read(s).is_pending());
        s.get_mut().wakers[1] = None;
        assert!(poll(s).is_pending());
        tasks.woken();
        let waker = s.get_mut().wakers[1].take();
        waker.expect("nobody listens").wake();
        tasks.woken()
    }
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    let shared = hears(&mut s, &tasks, |s| tasks.flush(s));
    assert_eq!(shared, (true, true), "it is still what was written");
    // That goes out first in the same poll, with the waker for both.
    let own = hears(&mut s, &tasks, |s| {
        s.get_mut().room = usize::MAX;
        s.get_mut()
            .cues(Direction::Write, [(2, Cue::Go), (1, Cue::Nothing)]);
        tasks.flush(s)
    });
    assert_eq!(own, (false, true));
    assert_eq!(s.get_mut().peer.recv(), b"x");
    let again = hears(&mut s, &tasks, |s| {
        s.get_mut().cues(Direction::Write, [(1, Cue::Nothing)]);
        tasks.flush(s)
    });
    assert_eq!(again, (false, true));

    // So does the goodbye.
    let close = hears(&mut s, &tasks, |s| {
        s.get_mut().cues(Direction::Close, [(1, Cue::Nothing)]);
        tasks.close(s)
    });
    assert_eq!(close, (false, true));
    assert!(s.get_ref().peer.received_close_notify());
    // The transport says that it was closed before, and is flushed.
    let after = hears(&mut s, &tasks, |s| {
        s.get_mut().lost = vec![ErrorKind::WouldBlock];
        tasks.close(s)
    });
    assert_eq!((after, s.get_ref().closes), ((false, true), 1));
    let again = hears(&mut s, &tasks, |s| {
        s.get_mut().flushes = [ErrorKind::WouldBlock].into();
        tasks.close(s)
    });
    assert_eq!(again, (false, true));
    assert!(matches!(tasks.close(&mut s), Poll::Ready(Ok(()))));
    assert_eq!(s.get_ref().closes, 1);
}

/// What is owed, the transport's own flush, its close and the flush after that. A poll puts up with
/// so many interruptions of all of them together, and goes on if the next call is not one.
#[test]
fn the_calls_of_one_flush_or_close_share_their_attempts() {
    use Cue::{Go, Interrupted};
    #[derive(Clone, Copy, Debug)]
    enum Last {
        Flush,
        Close,
        FlushAfterClose,
    }
    const SOME: usize = 10;
    for last in [Last::Flush, Last::Close, Last::FlushAfterClose] {
        for over in [0, 1] {
            let (tasks, mut s) = (Tasks::new(), open(TLS13));
            room(&mut s, 0);
            assert!(tasks.write(&mut s, b"x").is_ready());
            let first = (SOME, Interrupted);
            let rest = (ONCE - 1 - SOME + over, Interrupted);
            let pipe = s.get_mut();
            pipe.room = usize::MAX;
            // Two calls send what is written, and two more the goodbye.
            match last {
                Last::Flush => pipe.cues(Direction::Write, [first, (2, Go), rest]),
                Last::Close => {
                    pipe.cues(Direction::Write, [first]);
                    pipe.cues(Direction::Close, [rest]);
                }
                Last::FlushAfterClose => {
                    pipe.cues(Direction::Close, [first]);
                    pipe.cues(Direction::Write, [(4, Go), rest]);
                }
            }
            let poll = |s: &mut TlsStream<Pipe>| match last {
                Last::Flush => tasks.flush(s),
                Last::Close | Last::FlushAfterClose => tasks.close(s),
            };
            if over == 1 {
                assert!(poll(&mut s).is_pending(), "{last:?}");
                assert_eq!(tasks.woken(), (false, true));
                assert_eq!(cuts(&mut s).iter().sum::<usize>(), ONCE);
                assert!(!s.output_owed(), "{last:?}");
                let closes = usize::from(matches!(last, Last::FlushAfterClose));
                assert_eq!(s.get_ref().closes, closes);
            }
            assert!(
                matches!(poll(&mut s), Poll::Ready(Ok(()))),
                "{last:?}, {over}"
            );
            assert!(s.get_ref().script.iter().all(VecDeque::is_empty));
            assert_eq!(
                s.get_ref().closes,
                usize::from(!matches!(last, Last::Flush))
            );
            assert_eq!(s.get_mut().peer.recv(), b"x");
        }
    }
}

/// Switch adapters halfway through a record. The input already charged
/// against the silence limit is still charged when the second driver reads.
#[test]
fn the_quiet_limit_follows_a_partial_read_across_drivers() {
    for blocking_first in [false, true] {
        for short in [0, 1] {
            let tasks = Tasks::new();
            let mut stream = at_quiet_limit(short);
            let rest = stream.get_mut().inbox.split_off(3);
            if blocking_first {
                assert_eq!(kind(stream.read(&mut [0])), ErrorKind::WouldBlock);
            } else {
                assert!(tasks.read(&mut stream).is_pending());
            }
            stream.get_mut().inbox = rest;
            let result = if blocking_first {
                let Poll::Ready(result) = tasks.read(&mut stream) else {
                    panic!("record complete")
                };
                result
            } else {
                stream.read_exact(&mut [0])
            };
            if short == 0 {
                result.unwrap();
            } else {
                assert_eq!(
                    Error::of(&result.unwrap_err()),
                    Some(&Error::Limit(TlsLimit::QuietBytes))
                );
            }
        }
    }
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "the conversion gives the transport back"
)]
fn handoff_refuses_pending_and_completed_transport_shutdown() {
    for pending in [true, false] {
        let mut stream = open(TLS13);
        if pending {
            stream.get_mut().closing = ErrorKind::WouldBlock;
        }
        assert_eq!(Tasks::new().close(&mut stream).is_pending(), pending);
        assert!(!stream.output_owed());
        let (error, original) = stream
            .try_convert_transport::<()>(|_| panic!("converted"))
            .unwrap_err();
        assert!(matches!(StreamFailure::of(&error), StreamFailure::Closed));
        let stream = *original.unwrap();
        let error = stream
            .try_map_transport::<()>(|_| panic!("converted"))
            .unwrap_err();
        assert!(matches!(StreamFailure::of(&error), StreamFailure::Closed));
    }
}

#[test]
fn shutdown_prevents_detaching_parts_or_a_final_alert() {
    use straumr_host::stream::OutputEnd as TransportEnd;
    for ending in [
        TransportEnd::Shutdown,
        TransportEnd::Flush,
        TransportEnd::Complete(straumr_host::stream::Delivery::Sent),
    ] {
        let mut stream = open(TLS13);
        stream.output = Output::Transport(ending);
        assert!(stream.into_goodbye().is_none());
        let mut stream = open(TLS13);
        stream.output = Output::Transport(ending);
        assert!(stream.into_parts().is_err());
    }
}

#[test]
fn a_disconnected_transport_is_distinct_even_after_a_successful_flush() {
    let mut s = open(TLS13);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..2 {
        assert!(matches!(
            s.attempt_end::<Lone>(&mut cx),
            Attempt::Done(straumr_host::stream::Delivery::Disconnected)
        ));
    }
    assert_eq!(s.get_ref().closes, 1);
}
