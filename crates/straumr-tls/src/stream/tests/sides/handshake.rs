//! The asynchronous handshake, with and without a signer that takes its time.
use super::*;
use crate::stream::asynchronous::Turn;
use core::{future::poll_fn, pin::pin};

/// Coalesce wakes but never poll just because time passed.
fn finish<T>(shaking: impl Future<Output = T>, mut meanwhile: impl FnMut()) -> T {
    struct Ready(std::sync::mpsc::SyncSender<()>);
    impl Wake for Ready {
        fn wake(self: Arc<Self>) {
            let _result = self.0.try_send(());
        }
    }
    let mut shaking = core::pin::pin!(shaking);
    let (send, wakes) = std::sync::mpsc::sync_channel(1);
    let waker = Waker::from(Arc::new(Ready(send)));
    let mut cx = Context::from_waker(&waker);
    // real-time: a hang guard for the executor, independent of the device.
    let end = std::time::Instant::now() + straumr_test_support::patience();
    loop {
        if let Poll::Ready(result) = shaking.as_mut().poll(&mut cx) {
            return result;
        }
        meanwhile();
        let left = end.saturating_duration_since(std::time::Instant::now());
        assert!(!left.is_zero(), "handshake did not finish");
        // real-time: Only a real wake may repoll. The remaining watchdog budget bounds each wait.
        wakes.recv_timeout(left).expect("handshake lost a wake");
    }
}

/// The transport tells whoever read last.
fn arrived(pipe: &Lent) {
    let waker = pipe.0.borrow_mut().wakers[0].take();
    waker.expect("nobody listens").wake();
}

/// Whether the verifier keeps the handshake on the executor or not.
#[test]
fn an_asynchronous_handshake_that_is_not_signed_says_so() {
    fn handshake(pipe: Lent, conn: Connection) -> io::Result<TlsStream<Lent>> {
        finish(TlsStream::handshake::<Lone>(pipe, conn), || ())
    }
    for blocks in [false, true] {
        ends_unsigned(handshake, blocks);
    }
}

#[test]
fn an_asynchronous_wait_for_a_signer_hears_the_peer_leave() {
    for blocks in [false, true] {
        for at_server in [true, false] {
            for (leave, expected) in leavings() {
                let watch = Arc::new(Watch::idle());
                let (conn, pipe) = watched(Fault::Waits, at_server, blocks, &watch);
                let pipe = Lent(Rc::new(RefCell::new(pipe)));
                let mut room = None;
                let shaking = TlsStream::handshake::<Lone>(pipe.clone(), conn);
                let error = finish(shaking, || {
                    // It has been asked, so the handshake waits for it. Only the
                    // transport can wake that.
                    if room.is_none() && watch.resumed.load(Ordering::Relaxed) > 0 {
                        room = Some(pipe.0.borrow().room);
                        leave(&mut pipe.0.borrow_mut());
                        arrived(&pipe);
                    }
                });
                let error = error.unwrap_err();
                nobody_signed(&error, expected, &watch, &pipe.0.borrow(), room.unwrap());
            }
        }
    }
}

#[test]
fn a_server_that_goes_on_is_held_back_until_the_client_has_signed() {
    for blocks in [false, true] {
        let watch: Arc<Watch> = Arc::default();
        let (conn, pipe) = watched(Fault::Waits, false, blocks, &watch);
        let pipe = Lent(Rc::new(RefCell::new(pipe)));
        let shaking = TlsStream::handshake::<Lone>(pipe.clone(), conn);
        let (mut all, mut left) = (0, 0);
        let mut stopped = None;
        let mut s = finish(shaking, || {
            if watch.resumed.load(Ordering::Relaxed) == 0 {
                return;
            }
            if all == 0 {
                pipe.0.borrow_mut().go_on();
                all = pipe.0.borrow().inbox.len();
                left = all;
                return arrived(&pipe);
            }
            let pipe = pipe.0.borrow();
            if watch.go.load(Ordering::Relaxed) {
                return;
            }
            if let Some((reads, resumed)) = stopped {
                assert_eq!((pipe.reads, pipe.inbox.len()), (reads, left));
                if watch.resumed.load(Ordering::Relaxed) > resumed {
                    watch.go.store(true, Ordering::Relaxed);
                }
            } else if pipe.bytes_read == SIGNER_LISTEN_BYTES {
                left = pipe.inbox.len();
                stopped = Some((pipe.reads, watch.resumed.load(Ordering::Relaxed)));
            }
        })
        .unwrap();
        let taken = all - left;
        assert!(taken >= SIGNER_LISTEN_BYTES / 2, "{taken}");
        assert!(taken <= SIGNER_LISTEN_BYTES, "{taken}");
        let mut got = 0;
        finish(
            poll_fn(|cx| {
                loop {
                    let before = got;
                    match s.poll_plain::<Lone>(cx, |data| {
                        got += data.len();
                        data.len()
                    }) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(())) if got == EARLY => return Poll::Ready(()),
                        Poll::Ready(Ok(())) => assert!(got > before && got < EARLY),
                        Poll::Ready(Err(error)) => panic!("{error}"),
                    }
                }
            }),
            || (),
        );
        assert_eq!(got, EARLY);
    }
}

/// One step of the engine is one part of a turn, and so many of them make one: the hello that is
/// sent, and then a byte each.
#[test]
fn a_handshake_gives_others_a_turn() {
    let (conn, mut pipe) = unsigned(Fault::Waits, false, false);
    pipe.piece = 1;
    let pipe = Lent(Rc::new(RefCell::new(pipe)));
    let mut shaking = core::pin::pin!(TlsStream::handshake::<Lone>(pipe.clone(), conn));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(shaking.as_mut().poll(&mut cx).is_pending());
    assert_eq!(pipe.0.borrow().reads, crate::stream::limits::STEPS - 1);
}

/// The session has ended and given all it had to say. The engine is not asked again before that
/// is out, or its last alert would be cut off.
#[test]
fn a_handshake_finishes_what_the_transport_has_stopped() {
    let (mut conn, mut pipe) = unsigned(Fault::Waits, false, false);
    conn.abort_with_alert(AlertDescription::HandshakeFailure);
    let owed = conn.pending_output();
    assert!(owed > 3);
    pipe.room = 3;
    pipe.inbox.clear();
    let pipe = Lent(Rc::new(RefCell::new(pipe)));
    let mut shaking = core::pin::pin!(TlsStream::handshake::<Lone>(pipe.clone(), conn));
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..ONCE * 2 {
        assert!(shaking.as_mut().poll(&mut cx).is_pending());
    }
    pipe.0.borrow_mut().room = usize::MAX;
    let Poll::Ready(result) = shaking.as_mut().poll(&mut cx) else {
        panic!("it goes on");
    };
    let error = result.unwrap_err();
    assert_eq!(Error::of(&error), Some(&Error::InappropriateState));
    assert_eq!(
        pipe.0.borrow().alert,
        Some(AlertDescription::HandshakeFailure)
    );
}

/// The client sent its goodbye right behind its last flight. All that is left is ours, and to read
/// on for want of room would only find the end of the connection.
#[test]
fn a_handshake_does_not_read_past_a_goodbye() {
    let (mut client, mut server) = ends(TLS12, Arc::new(Silent));
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    client.close().unwrap();
    server.feed(&client.pop()).unwrap();
    assert!(server.is_handshake_complete() && server.received_close_notify());
    assert!(server.pending_output() > 0);
    let mut pipe = Pipe::new(client);
    (pipe.room, pipe.ended) = (0, true);
    let pipe = Lent(Rc::new(RefCell::new(pipe)));
    let mut shaking = core::pin::pin!(TlsStream::handshake::<Lone>(pipe.clone(), server));
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..3 {
        assert!(shaking.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(pipe.0.borrow().reads, 0);
}

/// The transport's own error, whichever call it was. A stream that is open would call a
/// timeout the end of the connection.
#[test]
fn an_asynchronous_handshake_ends_with_the_error_of_its_transport() {
    for output in [true, false] {
        let (conn, mut pipe) = unsigned(Fault::Waits, false, false);
        pipe.inbox.clear();
        if output {
            (pipe.room, pipe.full) = (0, ErrorKind::TimedOut);
        } else {
            pipe.silence = ErrorKind::TimedOut;
        }
        let failed = finish(TlsStream::handshake::<Lone>(pipe, conn), || ());
        let failed = failed.unwrap_err();
        assert_eq!(failed.kind(), ErrorKind::TimedOut);
        assert_eq!(transport_error(&failed).unwrap().kind(), failed.kind());
    }
}

/// Interruptions of every call are nobody's business. Only the last alert is given up after
/// too many of them, since nobody polls again who could send it.
#[test]
fn an_interrupted_handshake_goes_on() {
    for cuts in [5, 100] {
        let (conn, mut pipe) = unsigned(Fault::Refuses, true, false);
        pipe.script = [(); 3].map(|()| [(cuts, Cue::Interrupted)].into());
        let pipe = Lent(Rc::new(RefCell::new(pipe)));
        let shaking = TlsStream::handshake::<Lone>(pipe.clone(), conn);
        let error = finish(shaking, || ()).unwrap_err();
        let error = Error::of(&error).unwrap();
        assert!(matches!(error, Error::SignerFailed(_)), "{error:?}");
        let told = (cuts < ONCE).then_some(AlertDescription::InternalError);
        assert_eq!(pipe.0.borrow().alert, told);
    }
}

/// A share of a turn is that of one poll. A handshake that waits after each byte has given
/// others their turn already, and wakes nobody, however long it has been going on.
#[test]
fn a_handshake_that_waits_gives_no_turn_away() {
    let (conn, mut pipe) = unsigned(Fault::Waits, false, false);
    // The hello is out, and the answer to it is held back.
    pipe.cues(Direction::Read, [(1, Cue::Nothing)]);
    let pipe = Lent(Rc::new(RefCell::new(pipe)));
    let mut shaking = pin!(TlsStream::handshake::<Lone>(pipe.clone(), conn));
    let task = Arc::new(Task::default());
    let waker = Waker::from(Arc::clone(&task));
    let mut poll = || {
        let pending = shaking.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(pending.is_pending());
        task.0.swap(0, Ordering::Relaxed)
    };
    assert_eq!(poll(), 0);
    let answer = core::mem::take(&mut pipe.0.borrow_mut().inbox);
    assert!(answer.len() > ONCE * 5);
    let mut answer = answer.into_iter();
    for _ in 0..ONCE * 2 {
        assert_eq!(poll(), 0, "it waits for the same input");
    }
    for byte in answer.by_ref().take(ONCE * 2) {
        pipe.0.borrow_mut().inbox.push(byte);
        assert_eq!(poll(), 0);
        assert!(pipe.0.borrow().inbox.is_empty());
    }
    // From here on there is always more. The step that waited is one of the poll that goes on
    // with it, and every poll has as many.
    pipe.0.borrow_mut().inbox.extend(answer);
    pipe.0.borrow_mut().piece = 1;
    for _ in 0..2 {
        let reads = pipe.0.borrow().reads;
        assert_eq!(poll(), 1);
        assert_eq!(pipe.0.borrow().reads - reads, ONCE - 1);
    }
}

/// Ready once, and not to be polled after that.
fn signer(result: Result<(), Error>) -> impl Future<Output = Result<(), Error>> {
    let mut result = Some(result);
    poll_fn(move |_| Poll::Ready(result.take().expect("it was ready")))
}

/// The transport is read in the same poll as the descriptor is waited for.
#[cfg(unix)]
#[test]
fn a_wait_of_the_application_has_no_part_in_the_poll() {
    use super::super::apart::{Nosy, Seen};

    /// Ready when it is told, by what it returned before.
    struct Waiting(Nosy, Arc<Watch>);
    impl Future for Waiting {
        type Output = io::Result<()>;
        fn poll(self: core::pin::Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
            self.0.asked("the poll of a wait");
            if self.1.go.load(Ordering::Relaxed) {
                Poll::Ready(Ok(()))
            } else {
                Poll::Pending
            }
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum End {
        Signed,
        GivenUp,
        PeerLeft,
        NeverAsked,
    }
    for end in [End::Signed, End::GivenUp, End::PeerLeft, End::NeverAsked] {
        let seen = Arc::new(Seen::default());
        let nosy = |name| Nosy(Arc::clone(&seen), name);
        let watch = Arc::new(Watch::idle());
        let (conn, pipe) = watched(Fault::Waits, true, false, &watch);
        let pipe = Lent(Rc::new(RefCell::new(pipe)));
        let owner = nosy("the end of the callback");
        let go = Arc::clone(&watch);
        let wait = move |_: Readiness| {
            owner.asked("the callback");
            Waiting(
                Nosy(Arc::clone(&owner.0), "the end of a wait"),
                Arc::clone(&go),
            )
        };
        let clock = straumr_host::SystemClock;
        let mut shaking = Box::pin(TlsStream::handshake_awaiting::<Lone, _>(
            pipe.clone(),
            conn,
            &clock,
            wait,
        ));
        let mut poll = || {
            let mut cx = Context::from_waker(Waker::noop());
            seen.beside(|| shaking.as_mut().poll(&mut cx).map(|done| done.is_ok()))
        };
        if end != End::NeverAsked {
            assert!(poll().is_pending());
            assert!(poll().is_pending());
        }
        match end {
            End::Signed => {
                watch.go.store(true, Ordering::Relaxed);
                assert_eq!(poll(), Poll::Ready(true));
            }
            End::PeerLeft => {
                pipe.0.borrow_mut().ended = true;
                assert_eq!(poll(), Poll::Ready(false));
            }
            End::GivenUp | End::NeverAsked => {}
        }
        seen.beside(|| drop(shaking));
        let mut expected = vec!["the end of the callback"];
        if end != End::NeverAsked {
            expected.extend(["the callback", "the end of a wait", "the poll of a wait"]);
        }
        seen.saw_nothing(&expected);
    }
}

/// The signer has an answer, and the transport panics in the same poll.
#[test]
fn an_answer_beside_a_transport_that_panics_goes_apart() {
    use super::super::apart::{Nosy, Seen};

    struct Loud(#[expect(dead_code, reason = "only for its drop")] Nosy);
    impl fmt::Debug for Loud {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("Loud")
        }
    }
    impl fmt::Display for Loud {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("loud")
        }
    }
    impl core::error::Error for Loud {}

    let seen = Arc::new(Seen::default());
    let (conn, pipe) = unsigned(Fault::Waits, false, false);
    let mut stream = parked(pipe, conn);
    stream.get_mut().go_on();
    stream.get_mut().broken = true;
    let said = SignerFailure::new(Loud(Nosy(Arc::clone(&seen), "the answer")));
    let (turn, mut storage) = (Turn::default(), Vec::new());
    let mut wait =
        Box::pin(stream.await_signer_async::<Lone>(signer(Err(said.into())), &turn, &mut storage));
    seen.beside(|| {
        panics(|| {
            wait.as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        });
    });
    seen.saw_nothing(&["the answer"]);
}

/// That says nothing, so there is nothing to wait for. One attempt is all it gets in a poll.
#[test]
fn an_interrupted_read_does_not_hold_up_a_signer() {
    for at_server in [true, false] {
        let watch: Arc<Watch> = Arc::default();
        let (conn, pipe) = watched(Fault::Waits, at_server, false, &watch);
        let mut stream = parked(pipe, conn);
        stream
            .get_mut()
            .cues(Direction::Read, [(usize::MAX, Cue::Interrupted)]);
        let (turn, mut storage) = (Turn::default(), Vec::new());
        let mut wait = pin!(stream.await_signer_async::<Lone>(signer(Ok(())), &turn, &mut storage));
        let polled = wait.as_mut().poll(&mut Context::from_waker(Waker::noop()));
        let Poll::Ready(Ok((mut stream, Ok(())))) = polled else {
            panic!("it goes on");
        };
        assert_eq!(cuts(&mut stream), [1, 0, 0]);
        let resumed = watch.resumed.load(Ordering::Relaxed);
        watch.go.store(true, Ordering::Relaxed);
        assert!(stream.conn.drive().is_ok());
        assert_eq!(watch.resumed.load(Ordering::Relaxed), resumed + 1);
    }
}

/// Both are there in the same poll. The peer has given up, so nobody needs the signature.
#[test]
fn an_alert_beside_a_signature_ends_the_handshake() {
    for blocks in [false, true] {
        for at_server in [true, false] {
            for (leave, expected) in leavings() {
                let watch: Arc<Watch> = Arc::default();
                let (conn, pipe) = watched(Fault::Waits, at_server, blocks, &watch);
                let pipe = Lent(Rc::new(RefCell::new(pipe)));
                let stream = parked(pipe.clone(), conn);
                let room = pipe.0.borrow().room;
                let resumed = watch.resumed.load(Ordering::Relaxed);
                watch.go.store(true, Ordering::Relaxed);
                leave(&mut pipe.0.borrow_mut());
                let (turn, mut storage) = (Turn::default(), Vec::new());
                let wait = stream.await_signer_async::<Lone>(signer(Ok(())), &turn, &mut storage);
                let error = finish(wait, || ()).unwrap_err();
                nobody_signed(&error, expected, &watch, &pipe.0.borrow(), room);
                assert_eq!(watch.resumed.load(Ordering::Relaxed), resumed);
            }
        }
    }
}

/// It is the server that goes on. What came is kept, and so is what became of the signer, also
/// if the engine takes the input on another thread.
#[test]
fn input_beside_a_signature_loses_neither() {
    for blocks in [false, true] {
        for result in [
            Ok(()),
            Err(Error::SignerFailed(SignerFailure::new(io::Error::from(
                ErrorKind::TimedOut,
            )))),
            Err(Error::Worker(crate::model::TlsWorkerFailure::SignerWaits)),
        ] {
            let (conn, pipe) = unsigned(Fault::Waits, false, blocks);
            let mut stream = parked(pipe, conn);
            stream.get_mut().go_on();
            stream.get_mut().piece = 100;
            let (heard, reads) = (stream.conn.wire_received(), stream.get_ref().reads);
            let (turn, mut storage) = (Turn::default(), Vec::new());
            let wait =
                stream.await_signer_async::<Lone>(signer(result.clone()), &turn, &mut storage);
            let (stream, signed) = finish(wait, || ()).unwrap();
            assert_eq!(signed, result);
            assert_eq!(stream.conn.wire_received(), heard + 100);
            assert_eq!(stream.get_ref().reads, reads + 1);
        }
    }
}

/// A lost descriptor worker is a local failure even at the opening boundary.
#[cfg(unix)]
#[test]
fn lost_signer_wait_reaches_the_constructor() {
    let watch = Arc::new(Watch::idle());
    let (conn, pipe) = watched(Fault::Waits, true, false, &watch);
    let shaking =
        TlsStream::handshake_with::<Lone, _>(pipe, conn, &straumr_host::SystemClock, |_| {
            let (sender, result) = crate::stream::promise::promise::<()>(None);
            drop(sender);
            result.wait()
        });
    let error = finish(shaking, || ()).unwrap_err();
    assert_eq!(
        Error::of(&error),
        Some(&Error::Worker(crate::model::TlsWorkerFailure::Lost))
    );
}
