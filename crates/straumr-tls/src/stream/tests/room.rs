//! A blocking read while the output has no room.
use super::*;
use straumr_host::stream::{Bound, Exchanged, Look, Operation, Step, exchange, without_waiting};

#[test]
fn deferred_calls_leave_both_directions_open() {
    let mut stream = open(TLS13);
    stream.get_mut().say(b"answer");
    stream.get_mut().cues(Direction::Read, [(1, Cue::Deferred)]);
    let mut buf = [0; 6];
    let error = stream.read(&mut buf).unwrap_err();
    assert!(matches!(
        straumr_host::stream::after_read(&error),
        straumr_host::stream::AfterRead::Deferred
    ));
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"answer");

    stream.get_mut().room = 0;
    assert_eq!(stream.write(b"once").unwrap(), 4);
    stream.get_mut().room = usize::MAX;
    stream
        .get_mut()
        .cues(Direction::Write, [(1, Cue::Deferred)]);
    assert!(matches!(
        straumr_host::stream::after_write(&stream.flush().unwrap_err()),
        straumr_host::stream::AfterWrite::Deferred
    ));
    stream.flush().unwrap();
    assert_eq!(stream.get_mut().peer.recv(), b"once");
}

fn recalled(read: &Attempt<Received>) -> bool {
    matches!(read, Attempt::Later { needs: Needs::Recalled, reason }
        if matches!(straumr_host::stream::after_read(reason), straumr_host::stream::AfterRead::Recalled))
}

/// The transport says it once and has not looked for input, so the loss does not end that.
#[test]
fn a_recall_after_lost_output_ends_no_input() {
    let mut s = open(TLS13);
    s.get_mut().say(b"answer");
    hang_up(&mut s);
    assert_eq!(s.write(b"x").unwrap(), 1);
    s.get_mut().cues(Direction::Read, [(1, Cue::Recalled)]);
    let mut out = [0; 8];
    assert!(recalled(&s.try_read_past_output(&mut out)));
    assert_eq!(s.read_past_output(&mut out).unwrap(), 6);
    assert_eq!(&out[..6], b"answer");
}

/// Whatever would become of the output, which is not offered before the caller has heard.
#[test]
fn a_recall_comes_before_output_that_is_owed() {
    for lost in [false, true] {
        let mut s = open(TLS13);
        s.get_mut().room = 0;
        assert_eq!(s.write(b"x").unwrap(), 1);
        if lost {
            hang_up(&mut s);
        } else {
            s.get_mut().room = usize::MAX;
        }
        s.get_mut().say(b"answer");
        s.get_mut().cues(Direction::Read, [(1, Cue::Recalled)]);
        let mut out = [0; 8];
        assert!(recalled(&s.read_immediate(&mut out)));
        assert!(s.output_owed());
        assert!(
            matches!(s.read_immediate(&mut out), Attempt::Done(Received::Data(n)) if n.get() == 6)
        );
    }
}

/// Whatever the peer sends, one wait for room is all there is, and none for input.
#[test]
fn a_read_without_room_takes_what_is_there_and_does_not_wait() {
    let mut stream = open(TLS13);
    stream.get_mut().waits = Some(TransportWaits::default());
    stream.get_mut().room = 100;
    stream.get_mut().piece = 3;
    assert_eq!(stream.write(&[7; 1000]).unwrap(), 1000);
    let mut out = [0; 8];
    let mut read = |stream: &mut TlsStream<Pipe>| {
        stream.get_mut().waited = [0; 2];
        let read = stream.read(&mut out);
        assert_eq!(stream.get_ref().waited, [0, 1]);
        read.map(|n| out[..n].to_vec())
            .map_err(|error| error.kind())
    };
    assert_eq!(read(&mut stream), Err(ErrorKind::WouldBlock));
    for _ in 0..3 {
        // New keys to answer for, in records that hold no data.
        stream.get_mut().peer.insist_on_key_update().unwrap();
        stream.get_mut().collect();
    }
    assert_eq!(read(&mut stream), Err(ErrorKind::WouldBlock));
    // A record of which the end is still missing.
    stream.get_mut().say(b"theirs");
    let missing = stream.get_mut().inbox.split_off(9);
    assert_eq!(read(&mut stream), Err(ErrorKind::WouldBlock));
    stream.get_mut().inbox = missing;
    assert_eq!(read(&mut stream).unwrap(), b"theirs");
    stream.get_mut().room = usize::MAX;
    stream.flush().unwrap();
    assert_eq!(stream.get_mut().peer.recv().len(), 1000);
}

/// The first try finds no room, and the next one is put off. That ends the read, which may not go
/// on to say that nothing had come.
#[test]
fn a_deferral_of_output_that_was_stuck_ends_the_read() {
    let mut s = open(TLS13);
    s.get_mut().waits = Some(TransportWaits::default());
    s.get_mut().room = 0;
    assert_eq!(s.write(b"x").unwrap(), 1);
    // It is no data, and there is more behind it.
    s.get_mut().peer.insist_on_key_update().unwrap();
    s.get_mut().collect();
    s.get_mut().piece = s.get_ref().inbox.len();
    s.get_mut().say(b"theirs");
    let refused = s.get_ref().refusals;
    s.get_mut()
        .cues(Direction::Write, [(1, Cue::Go), (1, Cue::Deferred)]);
    let mut out = [0; 8];
    let read = s.try_read(&mut out);
    let Attempt::Later { needs, reason } = read else {
        panic!("{read:?}")
    };
    assert_eq!(s.get_ref().refusals, refused + 1);
    assert_eq!(needs, Needs::Retry);
    assert!(matches!(
        straumr_host::stream::after_read(&reason),
        straumr_host::stream::AfterRead::Deferred
    ));
    assert_eq!(s.read(&mut out).unwrap(), 6);
}

/// Then the peer may answer to what it got, and the read is one like any other.
#[test]
fn a_read_waits_again_once_there_was_room() {
    let mut stream = open(TLS13);
    stream.get_mut().waits = Some(TransportWaits::default());
    stream.get_mut().room = 0;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    stream.get_mut().peer.insist_on_key_update().unwrap();
    stream.get_mut().collect();
    stream.get_mut().waited = [0; 2];
    stream.get_mut().room_after_read = Some(usize::MAX);
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::WouldBlock);
    assert_eq!(stream.get_ref().waited, [1, 1]);
    assert!(!stream.output_owed());
    assert_eq!(stream.get_mut().peer.recv(), b"x");
}

/// The room is enough for what was written and not for the answer to the peer's end, which is
/// no reason to wait a second time.
#[test]
fn an_answer_to_the_end_does_not_wait_for_room_again() {
    let mut stream = open(TLS12);
    stream.get_mut().waits = Some(TransportWaits::default());
    stream.get_mut().room = 0;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    let record = stream.wire.pending().len();
    say_goodbye(&mut stream);
    stream.get_mut().waited = [0; 2];
    stream.get_mut().room_after_read = Some(record);
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    assert_eq!(stream.get_ref().waited, [0, 1]);
    assert_eq!(stream.get_mut().peer.recv(), b"x");
    assert!(stream.output_owed(), "the answer is left for later");
    stream.get_mut().room = usize::MAX;
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    assert!(stream.get_ref().peer.received_close_notify());
}

/// As if a TLS stream above had no room: that all is sent here frees nobody to wait.
#[test]
fn a_read_for_a_stream_without_room_does_not_wait() {
    let mut stream = open(TLS13);
    let waits = TransportWaits::default();
    let above = waits.no_room();
    stream.get_mut().waits = Some(waits);
    stream.get_mut().room = 0;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    stream.get_mut().peer.insist_on_key_update().unwrap();
    stream.get_mut().collect();
    stream.get_mut().waited = [0; 2];
    stream.get_mut().room_after_read = Some(usize::MAX);
    let reads = stream.get_ref().reads;
    let read = straumr_host::stream::without_waiting(&above, || kind(stream.read(&mut [0])));
    assert_eq!(read, Some(ErrorKind::WouldBlock));
    assert_eq!(stream.get_ref().reads, reads + 2, "it looked again");
    assert!(!stream.output_owed());
    assert_eq!(stream.get_ref().waited, [0; 2]);
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::WouldBlock);
    assert_eq!(stream.get_ref().waited, [1, 0]);
}

/// Nothing was owed when the read began.
#[test]
fn an_answer_without_room_does_not_hide_what_comes_after_the_question() {
    let mut stream = open(TLS13);
    stream.get_mut().waits = Some(TransportWaits::default());
    stream.get_mut().room = 0;
    stream.get_mut().peer.insist_on_key_update().unwrap();
    stream.get_mut().collect();
    stream.get_mut().piece = stream.get_ref().inbox.len();
    stream.get_mut().say(b"theirs");
    stream.get_mut().waited = [0; 2];
    let mut out = [0; 8];
    assert!(!stream.output_owed());
    assert_eq!(stream.read(&mut out).unwrap(), 6);
    assert!(stream.output_owed());
    assert_eq!(stream.get_ref().waited, [0, 1]);
}

/// What has gone wrong for good is said as before.
#[test]
fn a_failure_ends_a_read_without_room() {
    for input in [false, true] {
        let mut stream = open(TLS13);
        stream.get_mut().waits = Some(TransportWaits::default());
        stream.get_mut().room = 0;
        assert_eq!(stream.write(b"x").unwrap(), 1);
        stream.get_mut().waited = [0; 2];
        let expected = if input {
            stream.get_mut().ended = true;
            ErrorKind::UnexpectedEof
        } else {
            stream.get_mut().peer.insist_on_key_update().unwrap();
            stream.get_mut().collect();
            stream.get_mut().full_after_read = Some(ErrorKind::BrokenPipe);
            ErrorKind::BrokenPipe
        };
        for _ in 0..2 {
            assert_eq!(kind(stream.read(&mut [0])), expected);
        }
        assert_eq!(stream.get_ref().waited[0], 0);
    }
}

/// The wait for input is allowed again after a panic in a read that had no room.
#[test]
fn a_panic_in_a_read_without_room_leaves_no_wait_suspended() {
    let mut s = open(TLS13);
    s.get_mut().waits = Some(TransportWaits::default());
    s.get_mut().room = 0;
    assert_eq!(s.write(b"x").unwrap(), 1);
    s.get_mut().say(b"theirs");
    s.get_mut().broken = true;
    panics(|| s.read(&mut [0]));
    assert_eq!(s.get_ref().suspended, Some(true), "it could have waited");
    assert!(!s.get_ref().waits.as_ref().unwrap().suspended());
    assert_eq!(kind(s.read(&mut [0])), ErrorKind::Other);
}

/// It is over in ten seconds.
fn bound(pipe: &Pipe) -> Bound {
    Bound {
        cutoff: straumr_base::time::Cutoff::from_engine(
            pipe.clock.handle(),
            Deadline::after(pipe.clock.time(), Duration::from_secs(10)),
        ),
        write: straumr_host::stream::WritePolicy::FinalAttempt,
        transport: straumr_host::stream::TransportTimeout::Keep,
    }
}

/// The input that is there comes in small parts and is no data, so the output is tried again and
/// again. Only the first error of it has the mark of the operation around the read.
fn is_cut_by_its_operation<S: Read + Write>(
    mut stream: TlsStream<S>,
    pipe: fn(&mut TlsStream<S>) -> &mut Pipe,
) {
    let below = pipe(&mut stream);
    below.waited = [0; 2];
    below.refusals = 0;
    below.piece = 3;
    let bound = bound(below);
    let mut operation = Operation::default();
    let read = operation
        .within(Some(bound), || stream.read(&mut [0]))
        .unwrap();
    let error = read.unwrap_err();
    assert!(operation.resume(&error));
    let of_output = without_waiting(&error, || ()).is_some();
    assert!(!of_output, "nobody has looked for input");
    let below = pipe(&mut stream);
    assert!(below.inbox.is_empty());
    assert_eq!(below.waited, [0, 1]);
    assert!(below.refusals > 3, "{}", below.refusals);
}

#[test]
fn an_operation_knows_its_mark_after_more_attempts_to_send() {
    let mut stream = open(TLS13);
    let pipe = stream.get_mut();
    pipe.waits = Some(TransportWaits::default());
    pipe.room = 0;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    stream.get_mut().peer.insist_on_key_update().unwrap();
    stream.get_mut().collect();
    is_cut_by_its_operation(stream, TlsStream::get_mut);
}

/// The stream below has taken the whole record, and only its flush says that there is no room.
#[test]
fn an_operation_knows_its_mark_through_two_streams() {
    let (client, server) = ends(TLS13, Arc::new(Silent));
    let mut below = open(TLS13);
    below.get_mut().above = Some(server);
    let mut stream = TlsStream::new(below, client).unwrap();
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::WouldBlock);
    let pipe = stream.get_mut().get_mut();
    pipe.waits = Some(TransportWaits::default());
    pipe.room = 0;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    assert!(stream.wire.drained() && stream.wire.flush_owed);
    let pipe = stream.get_mut().get_mut();
    let above = pipe.above.as_mut().unwrap();
    above.insist_on_key_update().unwrap();
    for part in above.pop().chunks(5) {
        pipe.say(part);
    }
    is_cut_by_its_operation(stream, |stream| stream.get_mut().get_mut());
}

/// TLS hands the error of the transport to whoever makes the exchange, and its reads get as far as
/// the transport, which says how to wait and until when.
#[test]
fn an_exchange_waits_for_the_transport_below() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Comes {
        Room,
        Input,
        /// Until the end of the bound around it, or of the transport's own.
        Nothing(usize),
    }
    for (comes, waits) in [
        (Comes::Room, 3),
        (Comes::Input, 3),
        (Comes::Nothing(60), 10),
        (Comes::Nothing(5), 5),
    ] {
        let mut stream = open(TLS13);
        let pipe = stream.get_mut();
        pipe.waits = Some(TransportWaits::default());
        pipe.room = 0;
        if let Comes::Nothing(seconds) = comes {
            let own = Duration::from_secs(seconds as u64);
            pipe.ends = Deadline::after(pipe.clock.time(), own);
        }
        assert_eq!(stream.write(b"x").unwrap(), 1);
        let no_room = stream.write(b"y").unwrap_err();
        stream.get_mut().waited = [0; 2];
        let bound = bound(stream.get_ref());
        let mut operation = Operation::default();
        let ended = operation
            .within(Some(bound), || {
                exchange(&no_room, |look| {
                    let pipe = stream.get_mut();
                    if pipe.watches.get() == 3 {
                        match comes {
                            Comes::Room => pipe.room = usize::MAX,
                            Comes::Input => pipe.say(b"!"),
                            Comes::Nothing(_) => {}
                        }
                    }
                    if look == Look::BothWays {
                        match stream.write(b"y") {
                            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                            written => return Step::Done(written),
                        }
                    }
                    match stream.read(&mut [0]) {
                        Err(error) if error.kind() == ErrorKind::WouldBlock => Step::Blocked,
                        read => Step::Done(read),
                    }
                })
            })
            .unwrap();
        match ended {
            Exchanged::Done(Ok(1)) => assert!(!matches!(comes, Comes::Nothing(_))),
            Exchanged::NotNow(error) => {
                assert!(matches!(comes, Comes::Nothing(_)), "{comes:?}");
                assert_eq!(operation.resume(&error), waits == 10, "{comes:?}");
            }
            ended => panic!("{comes:?}: {ended:?}"),
        }
        let pipe = stream.get_mut();
        assert_eq!(pipe.watches.get(), waits, "{comes:?}");
        assert_eq!(pipe.waited, [0; 2], "{comes:?}");
        let sent: &[u8] = if comes == Comes::Room { b"xy" } else { b"" };
        assert_eq!(pipe.peer.recv(), sent, "{comes:?}");
    }
}

/// Nobody can look for input without waiting, so the read is over with what the transport said of
/// the output, as it said it. The next one asks again.
#[test]
fn want_of_room_is_told_in_the_words_of_a_transport_that_only_waits() {
    for flush in [false, true] {
        let mut stream = open(TLS13);
        let pipe = stream.get_mut();
        pipe.numbered = true;
        if flush {
            pipe.flushes = [ErrorKind::WouldBlock; 3].into();
        } else {
            pipe.room = 0;
        }
        assert_eq!(stream.write(b"x").unwrap(), 1);
        stream.get_mut().say(b"theirs");
        let reads = stream.get_ref().reads;
        let mut out = [0; 8];
        for refusal in [2, 3] {
            stream
                .get_mut()
                .cues(Direction::Write, [(2, Cue::Interrupted)]);
            let error = stream.read(&mut out).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::WouldBlock);
            let payload = error.get_ref().unwrap().downcast_ref::<Refusal>();
            assert_eq!(payload.unwrap().0, refusal);
        }
        assert_eq!(
            (stream.get_ref().refusals, stream.get_ref().reads),
            (3, reads)
        );
        stream.get_mut().room = usize::MAX;
        assert_eq!(stream.read(&mut out).unwrap(), 6);
        assert_eq!(&out[..6], b"theirs");
        assert_eq!(stream.get_mut().peer.recv(), b"x");
    }
}

#[test]
fn typed_reads_distinguish_room_input_retry_data_end_and_truncation() {
    let mut s = open(TLS13);
    let mut buf = [0; 1];
    assert!(matches!(
        s.try_read(&mut []),
        Attempt::Done(Received::EmptyBuffer)
    ));
    assert!(matches!(
        s.try_read(&mut buf),
        Attempt::Later {
            needs: Needs::Input,
            ..
        }
    ));
    s.get_mut().room = 0;
    assert!(matches!(s.try_write(b"a"), Attempt::Done(1)));
    assert!(matches!(
        s.try_read(&mut buf),
        Attempt::Later {
            needs: Needs::Room,
            ..
        }
    ));
    s.get_mut().waits = Some(TransportWaits::default());
    assert!(matches!(
        s.try_read(&mut buf),
        Attempt::Later {
            needs: Needs::Either,
            ..
        }
    ));
    s.get_mut().room = usize::MAX;
    s.get_mut().cues(Direction::Write, [(1, Cue::Deferred)]);
    assert!(matches!(
        s.read_immediate(&mut []),
        Attempt::Done(Received::EmptyBuffer)
    ));
    assert!(matches!(
        s.try_flush(),
        Attempt::Later {
            needs: Needs::Retry,
            ..
        }
    ));
    s.get_mut().say(b"b");
    say_goodbye(&mut s);
    assert!(matches!(s.try_read(&mut buf),Attempt::Done(Received::Data(n)) if n.get()==1));
    assert_eq!(buf, *b"b");
    assert!(matches!(s.try_read(&mut buf), Attempt::Done(Received::End)));
    let mut s = open(TLS13);
    s.get_mut().ended = true;
    for _ in 0..2 {
        let Attempt::Failed(error) = s.try_read(&mut buf) else {
            panic!("missing close_notify")
        };
        assert!(matches!(error.origin(), StreamFailure::Truncated(_)));
    }
}

#[test]
fn a_suspended_read_keeps_its_token_until_release() {
    let mut stream = open(TLS13);
    stream.get_mut().brittle = true;
    let Attempt::Later {
        needs: Needs::Input,
        reason,
    } = stream.try_read(&mut [0])
    else {
        panic!("expected a suspended read")
    };
    assert!(reason.get_ref().unwrap().is::<BrittleError>());
    drop(reason);
}
