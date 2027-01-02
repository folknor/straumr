use super::*;
#[test]
fn an_interrupted_flush_is_made_again() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    let interrupted = ErrorKind::Interrupted;
    s.get_mut().flushes = VecDeque::from([interrupted, interrupted]);
    assert!(matches!(tasks.flush(&mut s), Poll::Ready(Ok(()))));
}

#[test]
fn successful_short_writes_yield_without_repeating_the_record() {
    use crate::stream::limits::WRITES;
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().write_piece = 1;
    let data = vec![9; WRITES * 3];
    assert!(matches!(tasks.write(&mut s, &data), Poll::Ready(Ok(n)) if n == data.len()));
    assert_eq!(s.get_ref().unflushed.len(), WRITES);
    tasks.woken();
    assert!(tasks.flush(&mut s).is_pending());
    assert!(tasks.woken().1);
    assert_eq!(s.get_ref().unflushed.len(), WRITES * 2);
    s.get_mut().write_piece = usize::MAX;
    assert!(matches!(tasks.flush(&mut s), Poll::Ready(Ok(()))));
    assert_eq!(s.get_mut().peer.recv(), data);
}

/// One poll ends, and asks for the next one.
#[test]
fn interruptions_without_end_give_others_a_turn() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().script = [(); 3].map(|()| [(usize::MAX, Cue::Interrupted)].into());
    for _ in 0..3 {
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
        assert_eq!(cuts(&mut s), [ONCE, 0, 0]);
        assert!(tasks.flush(&mut s).is_pending());
        assert!(tasks.woken().1);
        assert_eq!(cuts(&mut s), [0, ONCE, 0]);
    }
    // The engine has it, so it is taken, and nobody may offer it again.
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    assert_eq!(cuts(&mut s), [0, ONCE, 0]);
    assert!(tasks.write(&mut s, b"y").is_pending());
    tasks.woken();
    // A reader has it to send as well, and looks for input all the same. Both hear.
    assert!(tasks.read(&mut s).is_pending());
    assert_eq!(tasks.woken(), (true, true));
    assert_eq!(cuts(&mut s)[0], ONCE);
    s.get_mut().cues(Direction::Write, []);
    assert!(tasks.close(&mut s).is_pending());
    assert!(tasks.woken().1);
    assert_eq!(cuts(&mut s), [0, 0, ONCE]);
    s.get_mut().script = Default::default();
    assert!(tasks.close(&mut s).is_ready());
    assert!(s.get_ref().peer.received_close_notify());
}

/// Whoever asks hears that a read was put off, for whatever reason that was, and of nothing
/// else that is pending meanwhile.
#[test]
fn a_read_says_whether_it_found_nothing_or_was_put_off() {
    use straumr_host::stream::{Asked, ask};
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    let put_off = |s: &mut TlsStream<Pipe>| {
        let mut cx = Context::from_waker(Waker::noop());
        tasks.woken();
        match ask(&mut cx, |_| tasks.read(s)) {
            Asked::Ready(result) => panic!("{result:?}"),
            Asked::Nothing => false,
            Asked::PutOff => {
                assert!(tasks.woken().0);
                true
            }
        }
    };
    assert!(!put_off(&mut s));
    s.get_mut()
        .cues(Direction::Read, [(ONCE, Cue::Interrupted)]);
    assert!(put_off(&mut s));
    assert!(!put_off(&mut s));
    // The transport itself puts it off, as our sockets do.
    s.get_mut().cues(Direction::Read, [(1, Cue::PutOff)]);
    assert!(put_off(&mut s));
    assert!(!put_off(&mut s));
    // One byte for each read.
    s.get_mut().say(&[7; 100]);
    s.get_mut().piece = 1;
    assert!(put_off(&mut s));
    s.get_mut().piece = usize::MAX;
    assert!(tasks.read(&mut s).is_ready());
    // Output that cannot leave is no answer about the input.
    s.get_mut()
        .cues(Direction::Write, [(usize::MAX, Cue::Interrupted)]);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(!put_off(&mut s));
    // It is lost, and the reactor gets a turn to find out why.
    s.get_mut().cues(Direction::Write, []);
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(put_off(&mut s));
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
}

/// Nor does the end of a peer that said goodbye put anything off, while our answer waits.
#[test]
fn an_end_that_waits_for_its_answer_is_not_put_off() {
    use straumr_host::stream::{Asked, ask};
    let (tasks, mut s) = (Tasks::new(), open(TLS12));
    s.wait_for_answer();
    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    room(&mut s, 0);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        ask(&mut cx, |_| tasks.read(&mut s)),
        Asked::Nothing
    ));
    room(&mut s, usize::MAX);
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
}

/// Every record costs another look for room, and each of these has one attempt left.
#[test]
fn interrupted_output_does_not_multiply_with_the_input() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut()
        .cues(Direction::Write, [(usize::MAX, Cue::Interrupted)]);
    assert!(tasks.write(&mut s, b"x").is_ready());
    cuts(&mut s);
    s.get_mut().say(b"answer");
    s.get_mut().piece = 1;
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(cuts(&mut s)[1] <= ONCE * 2);
}

/// Nobody comes back to send it, so there is nothing to wake for. It has attempts of its own,
/// also after the output before it has used up all others.
#[test]
fn a_last_alert_has_its_own_attempts_and_wakes_nobody() {
    let bad = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut()
        .cues(Direction::Write, [(usize::MAX, Cue::Interrupted)]);
    s.get_mut().inbox.clone_from(&bad);
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::InvalidData);
    assert_eq!(tasks.woken(), (false, false));
    assert_eq!(cuts(&mut s), [0, ONCE, 0]);

    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut()
        .cues(Direction::Write, [(usize::MAX, Cue::Interrupted)]);
    assert!(tasks.write(&mut s, b"x").is_ready());
    s.get_mut()
        .cues(Direction::Write, [(ONCE + 5, Cue::Interrupted)]);
    s.get_mut().inbox = bad;
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::InvalidData);
    assert_eq!(s.get_ref().alert, Some(AlertDescription::BadRecordMac));
}

#[test]
fn a_fatal_alert_after_short_writes_on_an_open_stream() {
    use crate::stream::limits::WRITES;
    // TLS 1.3 adds 22 bytes to the application data. After a full turn of
    // one-byte writes, the suffix and the 24-byte alert share one last turn.
    for suffix in [0, WRITES - 24, WRITES - 24 + 1] {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        room(&mut s, 0);
        let data = vec![9; WRITES - 22 + suffix];
        assert!(matches!(tasks.write(&mut s, &data), Poll::Ready(Ok(n)) if n == data.len()));
        assert!(tasks.flush(&mut s).is_pending());

        room(&mut s, usize::MAX);
        s.get_mut().write_piece = 1;
        s.get_mut().say(b"bad");
        *s.get_mut().inbox.last_mut().unwrap() ^= 1;
        let check = |result: Poll<io::Result<()>>| {
            let Poll::Ready(Err(error)) = result else {
                panic!("expected a terminal TLS error");
            };
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            assert_eq!(Error::of(&error), Some(&Error::BadRecordMac));
        };
        check(tasks.read(&mut s));
        if suffix + 24 <= WRITES {
            assert_eq!(s.get_mut().peer.recv(), data);
            assert_eq!(s.get_ref().alert, Some(AlertDescription::BadRecordMac));
        } else {
            assert_eq!(s.get_ref().alert, None);
            assert_eq!(s.get_ref().unflushed.len(), 2 * WRITES);
        }
        check(tasks.read(&mut s));
        check(tasks.flush(&mut s));
        check(tasks.close(&mut s));
    }
}

/// A flush of the transport's own is the writer's, and sends nothing that a reader waits for.
#[test]
fn a_reader_hears_nothing_of_a_flush_that_owed_nothing() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.read(&mut s).is_pending());
    // It is sent without any of the two.
    s.get_mut().room = usize::MAX;
    Write::flush(&mut s).unwrap();
    tasks.woken();
    assert!(tasks.flush(&mut s).is_ready());
    assert_eq!(tasks.woken(), (false, false));
}

/// The end of the peer's output comes with an answer to send.
#[test]
fn an_end_waits_for_an_answer_that_is_interrupted() {
    let (tasks, mut s) = (Tasks::new(), open(TLS12));
    s.wait_for_answer();
    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    s.get_mut()
        .cues(Direction::Write, [(ONCE * 2, Cue::Interrupted)]);
    for _ in 0..2 {
        let mut cx = Context::from_waker(Waker::noop());
        // It says nothing about the input, and the reader is woken all the same.
        let asked = straumr_host::stream::ask(&mut cx, |_| tasks.read(&mut s));
        assert!(matches!(asked, straumr_host::stream::Asked::Nothing));
        assert!(tasks.woken().0);
    }
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(s.get_ref().peer.received_close_notify());
}

#[test]
fn a_reader_goes_on_while_nothing_is_taken() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    ask(s.get_mut());
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    let owed = s.backlog();
    for _ in 1..1000 {
        ask(s.get_mut());
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        assert_eq!(s.backlog(), owed, "the answers pile up");
    }
    room(&mut s, usize::MAX);
    Write::flush(&mut s).unwrap();
    assert_eq!(s.get_ref().peer.peer_key_updates(), 1);
}

#[test]
fn the_async_quiet_limit_is_independent_of_read_ahead() {
    let (tasks, mut s) = (Tasks::new(), at_quiet_limit(0));
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    let mut s = at_quiet_limit(1);
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::InvalidData);
}

/// A system reports a peer that is gone as a timeout. To a reader that would
/// say to go on.
#[test]
fn a_timeout_of_an_asynchronous_transport_ends_the_reads() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().silence = ErrorKind::TimedOut;
    let before = s.get_ref().reads;
    for _ in 0..2 {
        let Poll::Ready(Err(e)) = tasks.read(&mut s) else {
            panic!("missing failure")
        };
        assert_eq!(e.kind(), ErrorKind::ConnectionAborted);
        assert_eq!(transport_error(&e).unwrap().kind(), ErrorKind::TimedOut);
    }
    assert_eq!(s.get_ref().reads, before + 1, "it was asked again");
}

/// The budget for reads is spent on the last piece of a record. What it
/// completes is handed out, and nobody is told to come again for it.
#[test]
fn an_answer_does_not_wait_for_the_next_poll() {
    let budget = crate::stream::limits::READS;
    for over in [0, 1] {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        // A header, the content type and a tag are around the data.
        let said = vec![7; budget + over - 22];
        s.get_mut().say(&said);
        assert_eq!(s.get_ref().inbox.len(), budget + over);
        s.get_mut().piece = 1;
        let mut got = Vec::new();
        let mut read = || {
            let waker = Waker::from(Arc::clone(&tasks.reader));
            s.poll_plain::<Lone>(&mut Context::from_waker(&waker), |data| {
                got.extend_from_slice(data);
                data.len()
            })
        };
        if over == 1 {
            assert!(read().is_pending());
            assert!(tasks.woken().0);
        }
        assert!(matches!(read(), Poll::Ready(Ok(()))));
        assert!(!tasks.woken().0);
        assert_eq!(got, said);
    }
}

/// Polls once with nothing left of what Tokio gives a task for one turn.
#[cfg(feature = "tokio")]
fn without_budget<T>(poll: impl FnOnce() -> T) -> T {
    use core::pin::pin;
    use tokio::task::coop;
    let mut poll = Some(poll);
    let runtime = tokio::runtime::Builder::new_current_thread().build();
    runtime.unwrap().block_on(core::future::poll_fn(|cx| {
        while coop::has_budget_remaining() {
            assert!(pin!(coop::consume_budget()).poll(cx).is_ready());
        }
        Poll::Ready(poll.take().unwrap()())
    }))
}

/// The transport is not Tokio's, so nobody knows whether it has looked. It is the reader that
/// asks, and the writer has no part in that. Both hear once there is room.
#[cfg(feature = "tokio")]
#[test]
fn a_reader_that_tokio_holds_back_wakes_no_writer() {
    for ended in [false, true] {
        let (tasks, mut s) = (Tasks::new(), open(if ended { TLS12 } else { TLS13 }));
        room(&mut s, 0);
        if ended {
            s.wait_for_answer();
            // The reader waits only for the answer to leave, and looks for no input any more.
            say_goodbye(&mut s);
            assert!(tasks.read(&mut s).is_pending());
        } else {
            assert!(tasks.write(&mut s, b"x").is_ready());
        }
        assert!(tasks.flush(&mut s).is_pending());
        tasks.woken();
        s.get_mut().wakers[1] = None;
        let (reads, refusals) = (s.get_ref().reads, s.get_ref().refusals);
        assert!(without_budget(|| tasks.read(&mut s)).is_pending());
        assert_eq!(tasks.woken(), (true, false));
        assert_eq!(s.get_ref().refusals, refusals + 1);
        assert_eq!(s.get_ref().reads == reads, ended);
        room(&mut s, 1);
        assert_eq!(tasks.woken(), (true, true));
    }
}
