//! What a reader still hears once output was lost.
use super::*;

/// A reader that waits hears of the failure from the writer, then takes what
/// is there, and never waits again.
#[test]
fn a_reader_takes_what_is_ready_after_a_failed_write() {
    for (end, expected) in endings() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        assert!(tasks.read(&mut s).is_pending());
        s.get_mut().say(b"answer");
        end(s.get_mut());
        s.get_mut().full = ErrorKind::BrokenPipe;
        room(&mut s, 0);
        tasks.woken();
        assert!(tasks.write(&mut s, b"x").is_ready());
        assert!(tasks.woken().0);
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        if expected == Err((ErrorKind::BrokenPipe, false))
            && !s.get_ref().ended
            && s.get_ref().silence == ErrorKind::WouldBlock
        {
            assert!(tasks.read(&mut s).is_pending());
            assert!(tasks.woken().0);
        }
        for _ in 0..2 {
            let Poll::Ready(last) = tasks.read(&mut s) else {
                panic!("it waits")
            };
            match expected {
                Ok(()) => last.unwrap(),
                Err((kind, tls)) => {
                    let error = last.unwrap_err();
                    assert_eq!((error.kind(), Error::of(&error).is_some()), (kind, tls));
                }
            }
        }
    }
}

#[test]
fn a_pending_read_after_a_failed_write_can_still_find_an_alert() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    assert!(tasks.read(&mut s).is_pending());
    assert!(tasks.woken().0);
    let alert = crate::tls::AlertDescription::CertificateRequired;
    s.get_mut().peer.abort_with_alert(alert);
    s.get_mut().collect();
    for _ in 0..2 {
        let Poll::Ready(Err(e)) = tasks.read(&mut s) else {
            panic!("missing alert")
        };
        assert_eq!(Error::of(&e), Some(&Error::AlertReceived(alert)));
    }
}

/// The transport puts a read off between any two parts of what it has, as
/// Tokio does to a task that has used its share of a turn.
#[test]
fn a_read_that_is_put_off_again_after_a_failed_write_is_not_the_end() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    for _ in 0..3 {
        tasks.woken();
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
        s.get_mut().say(b"part");
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    }
    // Nothing comes any more, and one turn is all there is for that.
    assert!(tasks.read(&mut s).is_pending());
    assert!(tasks.woken().0);
    for _ in 0..2 {
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
    }
}

/// It does not say that nothing has come, so what was lost is not told yet.
#[test]
fn an_interrupted_read_after_a_failed_write_is_not_the_end() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    s.get_mut()
        .cues(Direction::Read, [(ONCE * 3, Cue::Interrupted)]);
    for _ in 0..3 {
        tasks.woken();
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
    }
    s.get_mut().say(b"answer");
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(tasks.read(&mut s).is_pending());
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
}

/// A socket that puts reads off has not said that it is empty, and lost output is not told
/// before what may lie there.
#[test]
fn a_transport_that_puts_reads_off_hides_no_answer_and_no_failed_write() {
    for found in [true, false] {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().full = ErrorKind::BrokenPipe;
        room(&mut s, 0);
        assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
        s.get_mut()
            .cues(Direction::Read, [(usize::MAX, Cue::PutOff)]);
        for _ in 1..ONCE {
            tasks.woken();
            assert!(tasks.read(&mut s).is_pending());
            assert!(tasks.woken().0);
        }
        if found {
            s.get_mut().cues(Direction::Read, []);
            s.get_mut().say(b"answer");
            assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        } else {
            assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
        }
    }
}

/// The reader has read much and gives others a turn. That is no look for input, so all the looks
/// there are for the peer's last words are still to come.
#[test]
fn a_turn_for_others_is_no_look_after_a_failed_write() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    s.get_mut().say(&[7; 100]);
    s.get_mut().piece = 1;
    assert!(tasks.read(&mut s).is_pending());
    s.get_mut().piece = usize::MAX;
    s.get_mut().cues(Direction::Read, [(ONCE - 1, Cue::PutOff)]);
    for _ in 1..ONCE {
        assert!(tasks.read(&mut s).is_pending());
    }
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
}

#[test]
fn an_async_read_that_failed_stays_failed() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    assert!(tasks.read(&mut s).is_pending());
    assert!(tasks.woken().0);
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
    let reads = s.get_ref().reads;
    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
    assert_eq!(s.get_ref().reads, reads);
}

/// One read for a caller that ends the wait by itself, and what it is told beside it.
fn read_on(tasks: &Tasks, s: &mut TlsStream<Pipe>) -> (Poll<io::Result<()>>, Option<ErrorKind>) {
    let (read, lost) = straumr_host::stream::read_past_loss(|| tasks.read(s));
    (read, lost.map(|error| error.kind()))
}

const LOST: Option<ErrorKind> = Some(ErrorKind::BrokenPipe);

/// Whoever found out, and as long as the caller likes. The transport wakes it.
#[test]
fn a_caller_with_a_limit_of_its_own_waits_past_lost_output() {
    for written in [true, false] {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        hang_up(&mut s);
        if written {
            assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
        } else {
            // The reader has an answer to send, and gives what came with the question.
            super::super::ask(s.get_mut());
            let (read, lost) = read_on(&tasks, &mut s);
            assert!(matches!(read, Poll::Ready(Ok(()))));
            assert_eq!(lost, LOST);
        }
        for _ in 0..ONCE * 2 {
            tasks.woken();
            let (read, lost) = read_on(&tasks, &mut s);
            assert!(read.is_pending());
            assert_eq!(lost, LOST);
            assert!(!tasks.woken().0 && s.get_ref().wakers[0].is_some());
        }
        s.get_mut().cues(Direction::Read, [(1, Cue::PutOff)]);
        let mut cx = Context::from_waker(Waker::noop());
        let asked = straumr_host::stream::ask(&mut cx, |_| read_on(&tasks, &mut s).0);
        assert!(matches!(asked, straumr_host::stream::Asked::PutOff));
        s.get_mut().say(b"answer");
        let (read, lost) = read_on(&tasks, &mut s);
        assert!(matches!(read, Poll::Ready(Ok(()))));
        assert_eq!(lost, LOST);
        assert!(read_on(&tasks, &mut s).0.is_pending());
        // Anybody else has the search as before, all of it.
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
        assert_eq!(failed(read_on(&tasks, &mut s).0), ErrorKind::BrokenPipe);
    }
}

/// The transport has nothing more, and the first failure stays the one that is told.
#[test]
fn the_end_of_the_transport_ends_a_wait_past_lost_output() {
    for (end, expected) in endings().into_iter().skip(1) {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        hang_up(&mut s);
        assert!(tasks.write(&mut s, b"x").is_ready());
        assert!(read_on(&tasks, &mut s).0.is_pending());
        end(s.get_mut());
        for _ in 0..2 {
            let Poll::Ready(last) = read_on(&tasks, &mut s).0 else {
                panic!("it waits")
            };
            let last = last.map_err(|e| (e.kind(), Error::of(&e).is_some()));
            assert_eq!(last, expected);
        }
    }
}

/// Such a failure can be that of another TLS than the caller thinks. It comes behind the data, as
/// for everybody.
#[test]
fn a_failure_of_tls_is_no_loss_of_the_transport() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().say(b"data");
    let bad = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
    s.get_mut().inbox.extend(bad);
    let (read, lost) = read_on(&tasks, &mut s);
    assert!(matches!(read, Poll::Ready(Ok(()))));
    assert!(s.output.is_set());
    assert_eq!(lost, None);
    let (read, lost) = read_on(&tasks, &mut s);
    assert_eq!((failed(read), lost), (ErrorKind::InvalidData, None));
}

/// The end of the peer is one in any case. Only what was lost before our answer to it is told.
#[test]
fn an_end_beside_lost_output_tells_of_it() {
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Lost {
        Before,
        /// It was stuck, and lost once the peer had said goodbye.
        Then,
        Answer,
    }
    for what in [Lost::Before, Lost::Then, Lost::Answer] {
        let (tasks, mut s) = (Tasks::new(), open(TLS12));
        hang_up(&mut s);
        if what == Lost::Then {
            s.get_mut().full = ErrorKind::WouldBlock;
            s.get_mut().full_after_read = Some(ErrorKind::BrokenPipe);
        }
        if what != Lost::Answer {
            assert!(tasks.write(&mut s, b"x").is_ready());
        }
        s.get_mut().refusals = 0;
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        let (read, lost) = read_on(&tasks, &mut s);
        assert!(matches!(read, Poll::Ready(Ok(()))), "{what:?}");
        // It has tried to send something, unless it knew better.
        assert_eq!(s.get_ref().refusals > 0, what != Lost::Before, "{what:?}");
        assert_eq!(lost, LOST.filter(|_| what != Lost::Answer), "{what:?}");
    }
}

/// A waker can run any code, and that has no part in the read.
#[test]
fn a_waker_that_is_called_in_a_read_is_not_a_part_of_it() {
    /// How often it was called apart from a read, and within one.
    type Looks = Arc<[AtomicUsize; 2]>;
    struct Looking(Looks);
    impl Looking {
        fn look(&self) {
            self.0[usize::from(straumr_host::stream::waits_past_loss())]
                .fetch_add(1, Ordering::Relaxed);
            straumr_host::stream::say_loss(|| ErrorKind::WriteZero.into());
        }
    }
    impl Wake for Looking {
        fn wake(self: Arc<Self>) {
            self.look();
        }
    }
    impl Drop for Looking {
        fn drop(&mut self) {
            self.look();
        }
    }
    let looks = Looks::default();
    let waker = || Waker::from(Arc::new(Looking(Arc::clone(&looks))));
    let seen = || [0, 1].map(|n| looks[n].swap(0, Ordering::Relaxed));

    // The two sides are different tasks, and the transport has one waker for both.
    let (reader, writer) = (waker(), waker());
    let mut s = open(TLS13);
    room(&mut s, 0);
    let mut cx = Context::from_waker(&writer);
    assert!(s.poll_send::<Lone>(&mut cx, b"x").is_ready());
    assert!(s.poll_flush_all::<Lone>(&mut cx).is_pending());
    let mut cx = Context::from_waker(&reader);
    assert!(s.poll_plain::<Lone>(&mut cx, <[u8]>::len).is_pending());
    assert_eq!(seen(), [0, 0]);
    let ((), lost) = straumr_host::stream::read_past_loss(|| room(&mut s, 1));
    assert!(lost.is_none());
    assert_eq!(seen(), [2, 0]);
    drop((s, reader, writer));
    assert_eq!(seen(), [2, 0]);
    // The transport can be the last that has them.
    for wakes in [false, true] {
        let kept = Both::of(&waker(), &waker()).clone();
        assert_eq!(seen(), [0, 0]);
        let ((), lost) = straumr_host::stream::read_past_loss(|| {
            if wakes {
                kept.wake();
            } else {
                drop(kept);
            }
        });
        assert!(lost.is_none());
        assert_eq!(seen(), [if wakes { 4 } else { 2 }, 0]);
    }

    let waker = waker();
    let mut cx = Context::from_waker(&waker);
    let mut s = open(TLS13);
    room(&mut s, 0);
    assert!(s.poll_send::<Lone>(&mut cx, b"x").is_ready());
    assert!(s.poll_flush_all::<Lone>(&mut cx).is_pending());
    // The reader gives others a turn, and wakes the writer.
    s.get_mut().say(&[7; 100]);
    s.get_mut().piece = 1;
    s.get_mut().room = usize::MAX;
    let read = || s.poll_plain::<Lone>(&mut cx, <[u8]>::len);
    let (read, lost) = straumr_host::stream::read_past_loss(read);
    assert!(read.is_pending() && lost.is_none());
    assert_eq!(seen(), [2, 0]);
}

/// One look that finds nothing gets the reactor a turn, and so many can be put off. Neither
/// makes up for the other, and only input gives both again, be it one byte of a record. It is
/// the search of the stream, whoever reads.
#[test]
fn the_search_for_last_words_is_as_long_as_since_the_last_byte() {
    use Cue::{Go, Interrupted, Nothing, PutOff};
    use straumr_host::stream::{Asked, ask};
    const LOOKS: usize = ONCE - 1;
    // A byte that comes is read within a poll that goes on with what is behind it.
    let sequences: [(&[(usize, Cue)], usize); 8] = [
        (&[(1, Nothing), (1, Nothing)], 1),
        (&[(1, Nothing), (1, Go), (1, Nothing), (1, Nothing)], 2),
        (
            &[(LOOKS, PutOff), (1, Go), (LOOKS, PutOff), (1, PutOff)],
            LOOKS * 2,
        ),
        (&[(1, Nothing), (1, PutOff), (1, Nothing)], 2),
        (&[(LOOKS, PutOff), (1, Nothing), (1, PutOff)], ONCE),
        (
            &[
                (1, Nothing),
                (LOOKS, PutOff),
                (1, Go),
                (1, Nothing),
                (LOOKS, PutOff),
                (1, PutOff),
            ],
            ONCE * 2,
        ),
        // Each of these polls ends with an interruption too many.
        (&[(ONCE * ONCE, Interrupted)], LOOKS),
        (
            &[
                (ONCE * 2, Interrupted),
                (LOOKS - 2, PutOff),
                (1, Go),
                (LOOKS - 1, PutOff),
                (ONCE, Interrupted),
                (1, PutOff),
            ],
            LOOKS * 2,
        ),
    ];
    // The other task has every other read, or only the last.
    let whose: [fn(usize, usize) -> usize; 3] =
        [|_, _| 0, |n, _| n % 2, |n, last| usize::from(n == last)];
    for (row, (runs, pending)) in sequences.into_iter().enumerate() {
        for whose in whose {
            let (tasks, mut s) = ([Tasks::new(), Tasks::new()], open(TLS13));
            hang_up(&mut s);
            assert!(matches!(tasks[0].write(&mut s, b"x"), Poll::Ready(Ok(1))));
            // The rest of the record does not come.
            s.get_mut().say(b"late");
            s.get_mut().inbox.truncate(1);
            let runs: VecDeque<_> = runs.iter().copied().collect();
            let bytes = runs.iter().filter(|(_, cue)| *cue == Go).count();
            s.get_mut().script[Direction::Read as usize] = runs;
            for n in 0..pending {
                let task = &tasks[whose(n, pending)];
                task.woken();
                let mut cx = Context::from_waker(Waker::noop());
                let asked = ask(&mut cx, |_| task.read(&mut s));
                assert!(matches!(asked, Asked::PutOff), "{row}, {n}: {asked:?}");
                assert!(task.woken().0, "{row}, {n}");
            }
            let task = &tasks[whose(pending, pending)];
            assert_eq!(failed(task.read(&mut s)), ErrorKind::BrokenPipe, "{row}");
            assert!(
                s.get_ref().script[Direction::Read as usize].is_empty(),
                "{row}"
            );
            assert_eq!(s.get_ref().inbox.is_empty(), bytes == 1, "{row}");
        }
    }
}

/// The byte that began the search again is the first of the words.
#[test]
fn last_words_can_come_in_parts() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    hang_up(&mut s);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    let alert = AlertDescription::CertificateRequired;
    s.get_mut().peer.abort_with_alert(alert);
    s.get_mut().collect();
    for byte in core::mem::take(&mut s.get_mut().inbox) {
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
        s.get_mut().inbox.push(byte);
    }
    let Poll::Ready(Err(error)) = tasks.read(&mut s) else {
        panic!("missing alert")
    };
    assert_eq!(Error::of(&error), Some(&Error::AlertReceived(alert)));
}
