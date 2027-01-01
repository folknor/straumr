use super::{
    super::{outlet::Plain, park::Watcher},
    *,
};
use crate::BLOCK;
use crate::clock::system;
use crate::{admission::Hall, threads::Threads, time::expired};
use std::time::Duration;
use std::{io::Read, sync::mpsc};
use straumr_base::time::Timeout;
use straumr_test_base::Connection;
use straumr_test_host::{AskedClock, Peer};
use straumr_test_support::HandClock;
use straumr_test_wait::{eventually, patience};

const SHORT: Duration = Duration::from_millis(100);

/// Leave a queue even after both socket buffers have filled.
const LOTS: usize = 16 << 20;

struct Rig {
    peer: Peer,
    socket: Endpoint,
    poller: Arc<Poller>,
    watcher: Watcher,
    threads: Threads,
    outbox: Arc<Outbox>,
}
impl Rig {
    fn after(&self, time: Duration) -> Deadline {
        Deadline::after(self.outbox.now(), time)
    }
    fn new(limit: usize, timeout: impl Into<Timeout>) -> Self {
        Self::timed(system(), limit, timeout)
    }
    fn timed(
        clock: straumr_base::Shared<dyn Clock>,
        limit: usize,
        timeout: impl Into<Timeout>,
    ) -> Self {
        let retry = crate::tuning::streaming::DEFAULT_POLL_RETRY;
        Self::retrying(clock, limit, timeout, retry)
    }
    fn retrying(
        clock: straumr_base::Shared<dyn Clock>,
        limit: usize,
        timeout: impl Into<Timeout>,
        retry: Duration,
    ) -> Self {
        // On Unix a full socket stays full until the peer reads. Where
        // only TCP is available, bound both buffers before the first write.
        #[cfg(unix)]
        let ends = Connection::held();
        #[cfg(not(unix))]
        let ends = Connection::tcp();
        let Connection {
            near: socket, far, ..
        } = ends;
        #[cfg(not(unix))]
        {
            #[expect(clippy::disallowed_methods, reason = "both ends are still here")]
            socket2::SockRef::from(&far)
                .set_recv_buffer_size(1 << 16)
                .unwrap();
        }
        #[expect(clippy::disallowed_methods, reason = "both ends are still here")]
        socket2::SockRef::from(&socket)
            .set_send_buffer_size(1 << 16)
            .unwrap();
        let peer = Peer::new(far, patience());
        socket.set_nonblocking(true).unwrap();
        let socket = Endpoint::Tcp(Arc::new(socket));
        let threads = Threads::default();
        let (poller, watcher) = Poller::start(
            straumr_host::BlockingClock::new(clock.clone()).unwrap(),
            threads.clone(),
            retry,
        )
        .unwrap();
        let outbox = Outbox::new(
            (socket.clone(), crate::test_key(7, 0)),
            &poller,
            straumr_host::BlockingClock::new(clock.clone()).unwrap(),
            crate::life::Limits::listener(Hall::detached(), Deadline::Never, clock),
            (limit, timeout.into()),
        );
        outbox.begin().unwrap();
        Self {
            peer,
            socket,
            poller,
            watcher,
            threads,
            outbox,
        }
    }
    fn push(&self, n: usize) {
        let pushed = self.outbox.push(&vec![1; n], Deadline::Never);
        assert_eq!(pushed.unwrap(), Some(n));
    }
    /// The state of the outbox once the connection may go on.
    fn settled(&self) -> Rest {
        let (tx, rx) = mpsc::channel();
        let job: Job = Box::new(move || tx.send(()).unwrap());
        match self.outbox.wait(job) {
            Some(job) => job(),
            None => rx
                .recv_timeout(patience())
                .expect("the connection sleeps on"),
        }
        self.outbox.rest()
    }
    fn take(&mut self, n: usize) {
        self.peer.read_exact(&mut vec![0; n]).unwrap();
    }
    fn wait_for(&self, what: &str, done: impl Fn(&Self) -> bool) {
        eventually(what, || done(self));
    }
    /// The end of the time of the queue, which has some left and has not failed.
    fn queue_end(&self) -> Deadline {
        self.outbox.date();
        let state = self.outbox.lock();
        assert!(state.pumping && !state.queue.is_empty() && state.failed.is_none());
        state.pace.end()
    }
    fn finish(self) {
        drop(self.watcher);
    }
}
/// Whether the time of the queue ran out, however the error got here.
fn late(error: &Halt) -> bool {
    matches!(error, Halt::Budget(Budget::Write))
}

/// Without the session doing anything, which may be waiting for something
/// else entirely.
#[test]
fn a_queue_goes_out_by_itself_and_in_order() {
    let mut rig = Rig::new(usize::MAX, patience());
    rig.push(LOTS);
    assert!(matches!(rig.outbox.rest(), Rest::Queued));
    // For as long as the peer takes nothing it waits on the poller.
    rig.wait_for("nothing is registered", |rig| rig.poller.parked() == 1);
    rig.outbox.begin().unwrap();
    let tail = rig.outbox.push(b"tail", Deadline::Never).unwrap();
    assert_eq!(tail, Some(4));
    rig.outbox.finish().unwrap();
    let late = rig.outbox.push(b"x", Deadline::Never).unwrap_err();
    assert_eq!(late.kind(), ErrorKind::BrokenPipe);
    let mut got = Vec::new();
    rig.peer.read_to_end(&mut got).unwrap();
    assert!(got.len() == LOTS + 4 && got.ends_with(b"\x01tail"));
    assert!(matches!(rig.settled(), Rest::Sent));
    assert_eq!(rig.outbox.lock().queue.capacity(), 0);
    rig.finish();
}

#[test]
fn a_peer_that_takes_nothing_in_time_is_given_up() {
    const HOUR: Duration = Duration::from_secs(3600);
    let clock = HandClock::new();
    let mut rig = Rig::timed(clock.handle(), usize::MAX, HOUR * 4);
    rig.push(LOTS * 4);
    // Each read frees several full blocks.
    for _ in 0..3 {
        let end = rig.queue_end();
        clock.advance(HOUR * 3);
        // The system may have to have room for more than one of these.
        while rig.queue_end() <= end {
            rig.take(1 << 16);
        }
    }
    // The call is still going on when it happens. What is on its way out can still renew the
    // time, but not for ever.
    rig.wait_for("the peer has all the time it wants", |rig| {
        clock.advance(HOUR * 4);
        rig.outbox.check().is_err()
    });
    assert!(late(&rig.outbox.hear().unwrap_err()));
    assert!(matches!(rig.settled(), Rest::Failed(error) if late(&error)));
    // There is no other call after that.
    assert!(late(&rig.outbox.begin().unwrap_err()));
    rig.finish();
}

/// Linux tells nobody who waits for room in a Unix socket that there will be none, and
/// here no time ends the wait. A peer that is only slow gets all of it.
#[cfg(unix)]
#[test]
fn a_unix_peer_that_reads_no_more_is_found_without_any_timeout() {
    use std::os::unix::net::UnixStream;
    let last = if cfg!(target_os = "linux") { 3 } else { 2 };
    for end in 0..last {
        let (near, mut far) = UnixStream::pair().unwrap();
        #[expect(clippy::disallowed_methods, reason = "both ends are still here")]
        socket2::SockRef::from(&near)
            .set_send_buffer_size(1 << 16)
            .unwrap();
        near.set_nonblocking(true).unwrap();
        let socket = Endpoint::Unix(Arc::new(near));
        let mut rig = Rig::new(usize::MAX, Timeout::Off);
        rig.outbox = Outbox::new(
            (socket.clone(), crate::test_key(7, 0)),
            &rig.poller,
            straumr_host::BlockingClock::system(),
            crate::life::Limits::listener(Hall::detached(), Deadline::Never, system()),
            (usize::MAX, Timeout::Off),
        );
        rig.outbox.begin().unwrap();
        rig.push(LOTS);
        // There are looks at the socket meanwhile, and the peer is only slow.
        // real-time: that is what they go by.
        thread::sleep(SAMPLE * 5);
        assert!(matches!(rig.outbox.rest(), Rest::Queued));
        match end {
            0 => {
                let reading = thread::spawn(move || {
                    far.read_exact(&mut vec![0; LOTS]).unwrap();
                    far
                });
                assert!(matches!(rig.settled(), Rest::Sent));
                drop(reading.join().unwrap());
            }
            _ => {
                if end == 1 {
                    socket.shutdown(Shutdown::Write).unwrap();
                } else {
                    far.shutdown(Shutdown::Read).unwrap();
                }
                let Rest::Failed(error) = rig.settled() else {
                    panic!("it is not sent");
                };
                assert_eq!(error.kind(), ErrorKind::BrokenPipe);
                drop(far);
            }
        }
        rig.finish();
    }
}

/// A new time is for the next queue, so nobody has to be woken for it.
#[test]
fn the_time_of_a_queue_stays_as_it_was() {
    let mut rig = Rig::new(usize::MAX, patience());
    rig.push(LOTS);
    let end = rig.outbox.lock().pace.end();
    rig.outbox.set_timeout(Timeout::After(SHORT));
    rig.push(1);
    rig.take(LOTS + 1);
    assert!(rig.outbox.lock().pace.end() >= end);
    assert!(matches!(rig.settled(), Rest::Sent));
    rig.outbox.begin().unwrap();
    rig.push(LOTS);
    assert!(matches!(rig.settled(), Rest::Failed(_)));
    rig.finish();
}

/// The first read of a call looks at the socket, and the next does not.
#[test]
fn a_read_is_refused_while_output_waits_and_is_owed_then() {
    let mut rig = Rig::new(usize::MAX, patience());
    rig.push(LOTS);
    assert!(rig.outbox.hear().unwrap());
    assert_eq!(rig.outbox.deferred(), None);
    rig.outbox.interrupted();
    assert_eq!(rig.outbox.deferred(), Some(Deferred::Interrupted));
    assert!(!rig.outbox.hear().unwrap());
    // It is owed also if the queue is empty before the call returns.
    rig.take(LOTS);
    assert!(matches!(rig.settled(), Rest::Sent));
    assert_eq!(rig.outbox.deferred(), Some(Deferred::Output));
    assert!(rig.outbox.hear().unwrap());
    assert_eq!(rig.outbox.deferred(), None);
    rig.finish();
}

/// The writer has the only thread there is.
#[test]
fn a_writer_makes_room_itself_when_there_is_no_thread() {
    let mut rig = Rig::new(LOTS, patience());
    rig.threads.set_barren(true);
    rig.push(LOTS);
    rig.push(LOTS);
    thread::scope(|scope| {
        let mut peer = rig.peer.try_clone().unwrap();
        let start = Instant::now();
        scope.spawn(move || {
            // real-time: so that the writer waits at the socket by then, most likely.
            thread::sleep(SHORT);
            // It goes no further than it must, so there is no more.
            peer.read_exact(&mut vec![0; LOTS]).unwrap();
        });
        assert!(rig.outbox.room().unwrap() > 0);
        assert!(start.elapsed() >= SHORT);
    });
    assert!(matches!(rig.outbox.rest(), Rest::Queued));
    rig.threads.set_barren(false);
    rig.take(LOTS);
    assert!(matches!(rig.settled(), Rest::Sent));
    rig.finish();

    // Nor does it need one to give up.
    let rig = Rig::new(BLOCK, SHORT);
    rig.threads.set_barren(true);
    rig.push(LOTS);
    assert!(late(&rig.outbox.room().unwrap_err()));
    rig.finish();
}

/// The poller cannot forget a pump that waits for a thread, but that keeps
/// nothing.
#[test]
fn a_pump_without_a_thread_does_not_keep_an_abandoned_socket() {
    let rig = Rig::new(usize::MAX, Timeout::Off);
    rig.threads.set_barren(true);
    rig.push(LOTS);
    rig.poller.stopping();
    rig.wait_for("the pump stays parked", |rig| rig.poller.parked() == 0);
    let Rig {
        outbox,
        socket,
        poller,
        watcher,
        mut peer,
        ..
    } = rig;
    let left = Arc::downgrade(&outbox);
    drop((Owner(outbox), socket));
    assert_eq!(left.strong_count(), 0);
    // What the system had taken, and then the end.
    assert!(peer.read_to_end(&mut Vec::new()).unwrap() < LOTS);
    drop((poller, watcher));
}

/// Although the queue is full, which a write has to wait for otherwise.
#[test]
fn a_write_after_the_close_fails_at_once() {
    let rig = Rig::new(BLOCK, Timeout::Off);
    rig.push(LOTS);
    rig.outbox.finish().unwrap();
    let error = rig.outbox.room().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    rig.finish();
}

/// Outside of a call there is nobody to go on with the rest.
#[test]
fn a_write_outside_of_a_call_waits_for_the_queue() {
    let rig = Rig::new(usize::MAX, patience());
    rig.push(LOTS);
    // Nor on another thread than that of the call.
    thread::scope(|scope| {
        let (outbox, end) = (&rig.outbox, rig.after(patience()));
        let other = scope.spawn(move || outbox.push(b"x", end));
        // real-time: nothing tells that it waits.
        thread::sleep(SHORT);
        assert!(!other.is_finished());
        let mut peer = rig.peer.try_clone().unwrap();
        peer.read_exact(&mut vec![0; LOTS]).unwrap();
        assert_eq!(other.join().unwrap().unwrap(), None);
    });
    assert!(matches!(rig.settled(), Rest::Sent));
    assert_eq!(rig.outbox.push(b"x", rig.after(patience())).unwrap(), None);
    // The queue is no reason any more, but the time is.
    let spent = rig
        .outbox
        .push(b"x", rig.after(Duration::ZERO))
        .unwrap_err();
    assert!(late(&spent));
    assert!(rig.outbox.push(b"x", rig.after(patience())).is_err());
    rig.finish();
}

/// What the driver had left may be old by the time of the write, and its end is not.
#[test]
fn a_write_behind_the_queue_goes_by_the_end_of_the_driver() {
    use crate::blocking::{Stream as _, transport::Transport};
    let rig = Rig::new(usize::MAX, Timeout::Off);
    rig.push(LOTS);
    assert!(matches!(rig.outbox.rest(), Rest::Queued));
    let mut link = Transport::Plain(Plain::new(rig.socket.clone()));
    link.queue(Arc::clone(&rig.outbox));
    let mut stream = &link;
    let error = stream
        .write_within(
            b"x",
            crate::blocking::Bounds::new(
                &system(),
                rig.after(SHORT),
                straumr_base::time::Remaining::For(Duration::from_secs(3600)),
            ),
        )
        .unwrap_err();
    assert!(rig.outbox.is_behind(&error));
    assert!(late(&rig.outbox.check().unwrap_err()));
    rig.finish();
}

/// It is over then, wherever the connection is, which goes on elsewhere
/// than on the thread that found out.
#[test]
fn a_write_outside_of_a_call_that_runs_out_ends_the_connection() {
    for (barren, closed) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut rig = Rig::new(usize::MAX, Timeout::Off);
        rig.threads.set_barren(barren);
        rig.push(LOTS);
        if closed {
            rig.outbox.finish().unwrap();
        }
        assert!(matches!(rig.outbox.rest(), Rest::Queued));
        let (tx, rx) = mpsc::channel();
        let job: Job = Box::new(move || tx.send(thread::current().id()).unwrap());
        assert!(rig.outbox.wait(job).is_none());
        let error = rig.outbox.push(b"x", rig.after(SHORT)).unwrap_err();
        if closed {
            // Which is refused at once, and no failure. The end behind the
            // queue must not be forgotten with it later.
            assert_eq!(error.kind(), ErrorKind::BrokenPipe);
            assert!(rig.outbox.check().is_ok());
            drop(rig.outbox.fail(Halt::Budget(Budget::Write)));
        } else {
            assert!(late(&error));
        }
        if barren {
            assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Empty));
        }
        rig.threads.set_barren(false);
        assert_ne!(rx.recv_timeout(patience()).unwrap(), thread::current().id());
        assert!(matches!(rig.outbox.rest(), Rest::Failed(error) if late(&error)));
        assert!(rig.outbox.begin().is_err());
        // The peer hears of it although the socket is still held.
        assert!(rig.peer.read_to_end(&mut Vec::new()).unwrap() < LOTS);
        rig.finish();
    }
}

/// A failure between a pump and its registration, too.
#[test]
fn a_pump_that_comes_late_finds_the_failure() {
    // Nobody looks at a paused one by himself for a while.
    let rig = Rig::retrying(system(), usize::MAX, Timeout::Off, patience() * 12);
    let mut state = rig.outbox.lock();
    state.pumping = true;
    state.queue.extend([1; 8]);
    drop(state);
    let (tx, rx) = mpsc::channel();
    rig.outbox.rest();
    let job: Job = Box::new(move || tx.send(()).unwrap());
    assert!(rig.outbox.wait(job).is_none());
    drop(rig.outbox.fail(Halt::Budget(Budget::Write)));
    let pump = Pump {
        outbox: Arc::downgrade(&rig.outbox),
        paused: true,
        done: false,
    };
    pump.arm(&rig.outbox);
    rx.recv_timeout(patience())
        .expect("the connection sleeps on");
    assert!(!rig.outbox.lock().pumping);
    rig.finish();
}

#[test]
fn a_trickle_cannot_keep_a_parked_queue_alive() {
    let clock = HandClock::new();
    let rig = Rig::timed(clock.handle(), BLOCK * 3, SHORT);
    {
        let mut state = rig.outbox.lock();
        state.queue.resize(BLOCK * 3, 1);
        state.next_block();
    }
    let end = rig.outbox.date();
    clock.slip(SHORT / 2);
    rig.outbox.lock().sent(BLOCK - 1, clock.time()).unwrap();
    assert_eq!(rig.outbox.date(), end);
    rig.outbox.lock().sent(1, clock.time()).unwrap();
    assert_eq!(rig.outbox.date(), Deadline::At(clock.time() + SHORT));
    clock.slip(SHORT);
    assert!(late(&rig.outbox.lock().sent(1, clock.time()).unwrap_err()));
    rig.finish();
}

/// Messages that are small beside a block, to a peer that needs most of its time for each. It has
/// taken all that there was every time, and owes nothing for that.
#[test]
fn a_queue_that_was_sent_leaves_the_next_one_all_of_its_time() {
    let clock = HandClock::new();
    let rig = Rig::timed(clock.handle(), BLOCK, SHORT);
    for _ in 0..4 {
        // As every message does. This one finds room at once.
        rig.push(1);
        {
            let mut state = rig.outbox.lock();
            state.queue.resize(100, 1);
            state.next_block();
        }
        let end = Deadline::At(clock.time() + SHORT);
        assert_eq!(rig.outbox.date(), end);
        clock.slip(SHORT * 3 / 4);
        // Nor does what it has taken of one count for longer than that lasts.
        rig.outbox.lock().sent(99, clock.time()).unwrap();
        assert_eq!(rig.outbox.date(), end);
        rig.outbox.lock().sent(1, clock.time()).unwrap();
        assert!(rig.outbox.lock().pace.since().is_none());
    }
    rig.finish();
}

/// The same messages to one that has let the system's buffers fill up. Each gets its room in
/// time, and it is still behind by all that was there before.
#[test]
fn a_peer_that_is_behind_gets_no_new_time_for_each_message() {
    let clock = HandClock::new();
    let rig = Rig::timed(clock.handle(), BLOCK, SHORT);
    while rig.socket.try_write(&[1; BLOCK]).unwrap().is_some() {}
    rig.push(100);
    let end = rig.queue_end();
    clock.slip(SHORT * 3 / 4);
    rig.outbox.lock().sent(100, clock.time()).unwrap();
    {
        let mut state = rig.outbox.lock();
        state.pace.settle(|| rig.socket.has_left());
        state.queue.resize(100, 1);
        state.next_block();
    }
    assert_eq!(rig.queue_end(), end);
    rig.finish();
}

#[test]
fn a_wait_for_room_renews_only_after_a_block() {
    let now = straumr_base::time::Reading::system();
    let at = |steps| now + SHORT * steps;
    let mut stall = Stall::default();
    let first = Deadline::At(at(4));
    assert_eq!(
        stall.end(BLOCK + 1, now, Timeout::After(SHORT * 4)),
        (first, true)
    );
    assert_eq!(
        stall.end(BLOCK + 1, at(1), Timeout::After(SHORT)),
        (first, false)
    );
    assert_eq!(stall.end(2, at(2), Timeout::Off), (first, true));
    assert_eq!(
        stall.end(1, at(3), Timeout::Off),
        (Deadline::At(at(7)), true)
    );
}

/// The queue may wait for ever, but not whoever wants to add to it now.
#[test]
fn a_wait_for_room_has_the_time_that_is_set_now() {
    const HOUR: Duration = Duration::from_secs(3600);
    let clock = HandClock::new();
    let rig = Rig::timed(clock.handle(), BLOCK, Timeout::Off);
    rig.push(LOTS);
    rig.outbox.set_timeout(Timeout::After(HOUR * 10));
    thread::scope(|scope| {
        let (mut peer, clock) = (rig.peer.try_clone().unwrap(), &clock);
        scope.spawn(move || {
            // Slower than that in all, but never for nearly as long.
            for _ in 0..16 {
                clock.advance(HOUR);
                peer.read_exact(&mut vec![0; LOTS / 16]).unwrap();
            }
        });
        assert!(rig.outbox.room().unwrap() > 0);
    });
    // Whether or not this is a new queue, it may wait for ever as well.
    rig.outbox.set_timeout(Timeout::Off);
    rig.push(LOTS);
    rig.outbox.set_timeout(Timeout::After(HOUR * 4));
    let socket = rig.socket.clone();
    let (waiting, over) = mpsc::channel::<()>();
    let (error, waited) = thread::scope(|scope| {
        // Dropped also by a panic here, or the other thread would go on for ever.
        let _waiting = waiting;
        let clock = &clock;
        scope.spawn(move || {
            let start = Instant::now();
            while over.try_recv() != Err(mpsc::TryRecvError::Disconnected) {
                clock.advance(HOUR);
                if start.elapsed() > patience() {
                    // Another error, should it not come back by itself.
                    socket.end();
                }
                thread::yield_now();
            }
        });
        // Only now, since the time goes on already.
        let begun = clock.time();
        let error = rig.outbox.room().unwrap_err();
        (error, (clock.time() - begun).unwrap())
    });
    assert!(late(&error), "{error:?}");
    assert!(waited >= HOUR * 4, "{waited:?}");
    assert!(matches!(rig.settled(), Rest::Failed(_)));
    rig.finish();
}

/// The time of the connection cuts every other one short, and is named.
/// Of several failures the first one counts.
#[test]
fn a_failure_is_named_once_and_for_what_ended_the_connection() {
    let rig = Rig::new(usize::MAX, patience());
    // The time of the connection is up by now, which counts unless the error knows better.
    for (found, reason) in [
        (ErrorKind::TimedOut.into(), Cancelled::ConnectionDeadline),
        (Cancelled::Forced.into(), Cancelled::Forced),
    ] {
        let outbox = Outbox::new(
            (rig.socket.clone(), crate::test_key(7, 0)),
            &rig.poller,
            straumr_host::BlockingClock::system(),
            crate::life::Limits::listener(
                Hall::detached(),
                Deadline::At(straumr_base::time::Reading::system()),
                system(),
            ),
            (usize::MAX, Timeout::After(patience())),
        );
        for error in [outbox.fail(found), outbox.check().unwrap_err()] {
            assert!(matches!(error,Halt::Over(r) if r==reason));
        }
    }

    for error in [
        rig.outbox.fail(Halt::Budget(Budget::Write)),
        rig.outbox.fail(ErrorKind::BrokenPipe.into()),
        rig.outbox.check().unwrap_err(),
    ] {
        assert!(late(&error));
    }
    rig.finish();
}

/// It can be the application's, and so what its drop does.
#[test]
fn a_failure_that_does_not_count_is_dropped_without_the_lock() {
    #[derive(Debug)]
    struct Own(mpsc::Sender<()>);
    impl fmt::Display for Own {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("own")
        }
    }
    impl Error for Own {}
    impl Drop for Own {
        fn drop(&mut self) {
            nothing_locked();
            self.0.send(()).unwrap();
        }
    }
    let rig = Rig::new(usize::MAX, patience());
    let over = Outbox::new(
        (rig.socket.clone(), crate::test_key(7, 0)),
        &rig.poller,
        straumr_host::BlockingClock::system(),
        crate::life::Limits::listener(
            Hall::detached(),
            Deadline::At(straumr_base::time::Reading::system()),
            system(),
        ),
        (usize::MAX, Timeout::After(patience())),
    );
    drop(rig.outbox.fail(ErrorKind::BrokenPipe.into()));
    let (dropped, drops) = mpsc::channel();
    // After another failure, and instead of the end of the connection's time.
    for outbox in [&rig.outbox, &over] {
        drop(outbox.fail(Halt::from(io::Error::other(Own(dropped.clone())))));
        drops.try_recv().unwrap();
    }
    rig.finish();
}

/// An application wraps errors as it likes, and has some of its own.
#[test]
fn a_failure_is_known_again_as_a_cause_and_by_nothing_else() {
    #[derive(Debug)]
    struct Context(Option<io::Error>);
    impl fmt::Display for Context {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("no news today")
        }
    }
    impl Error for Context {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            match &self.0 {
                Some(error) => Some(error),
                // A cause of itself.
                None => Some(self),
            }
        }
    }
    let wrapped = |error| {
        let websocket = straumr_ws::Error::from(straumr_host::stream::over(error));
        io::Error::other(Context(Some(io::Error::other(websocket))))
    };
    let rig = Rig::new(usize::MAX, patience());
    assert!(!rig.outbox.is_behind(&expired()), "nothing has failed");
    let error = rig
        .outbox
        .reported(rig.outbox.fail(Halt::Budget(Budget::Write)));
    assert!(rig.outbox.is_behind(&error));
    assert!(rig.outbox.is_behind(&wrapped(error)));
    let again = rig.outbox.reported(rig.outbox.check().unwrap_err());
    assert!(rig.outbox.is_behind(&io::Error::other(Arc::new(again))));
    let again = rig.outbox.reported(rig.outbox.check().unwrap_err());
    let kept = io::Error::new(ErrorKind::ConnectionAborted, again);
    assert!(rig.outbox.is_behind(&kept));
    for own in [
        expired(),
        wrapped(expired()),
        ErrorKind::TimedOut.into(),
        io::Error::other(Context(None)),
        Cancelled::Forced.into(),
    ] {
        assert!(!rig.outbox.is_behind(&own), "{own:?}");
    }

    let cut = Rig::new(usize::MAX, patience());
    drop(cut.outbox.fail(Cancelled::DrainExpired.into()));
    let error = cut.outbox.reported(cut.outbox.check().unwrap_err());
    assert!(cut.outbox.is_behind(&wrapped(error)));
    assert!(!cut.outbox.is_behind(&Cancelled::Forced.into()));
    assert!(!cut.outbox.is_behind(&Cancelled::DrainExpired.into()));
    let other = Rig::new(usize::MAX, patience());
    let foreign = other
        .outbox
        .reported(other.outbox.fail(Cancelled::DrainExpired.into()));
    assert!(!cut.outbox.is_behind(&wrapped(foreign)));
    other.finish();
    for rig in [rig, cut] {
        rig.finish();
    }
}

#[test]
fn a_stop_shortens_the_wait_and_an_abort_ends_it() {
    for force in [false, true] {
        let rig = Rig::new(usize::MAX, Timeout::Off);
        rig.outbox.limits.hall().set_drain(Timeout::After(SHORT));
        let outbox = Outbox::new(
            (rig.socket.clone(), crate::test_key(7, 0)),
            &rig.poller,
            straumr_host::BlockingClock::system(),
            crate::life::Limits::listener(
                Arc::clone(rig.outbox.limits.hall()),
                Deadline::Never,
                system(),
            ),
            (usize::MAX, Timeout::Off),
        );
        outbox.begin().unwrap();
        outbox.push(&vec![1; LOTS], Deadline::Never).unwrap();
        if force {
            outbox.limits.hall().abort();
        } else {
            outbox.limits.hall().shutdown();
        }
        rig.poller.stopping();
        let rig = Rig { outbox, ..rig };
        let Rest::Failed(error) = rig.settled() else {
            panic!("it goes on");
        };
        let Halt::Over(reason) = error else {
            panic!("missing cancellation")
        };
        let expected = if force {
            Cancelled::Forced
        } else {
            Cancelled::DrainExpired
        };
        assert_eq!(reason, expected);
        rig.finish();
    }
}

/// Whoever gives up may come between a pump and its registration, when
/// there is nothing to claim yet.
#[test]
fn an_abandoned_queue_leaves_nothing_behind() {
    let rig = Rig::new(usize::MAX, Timeout::Off);
    for registered in [true, false] {
        let outbox = Outbox::new(
            (rig.socket.clone(), crate::test_key(7, 0)),
            &rig.poller,
            straumr_host::BlockingClock::system(),
            crate::life::Limits::listener(Hall::detached(), Deadline::Never, system()),
            (usize::MAX, Timeout::Off),
        );
        outbox.begin().unwrap();
        if registered {
            outbox.push(&vec![1; LOTS], Deadline::Never).unwrap();
            drop(Owner(Arc::clone(&outbox)));
        } else {
            let mut state = outbox.lock();
            state.pumping = true;
            state.queue.extend([1; 8]);
            drop(state);
            drop(Owner(Arc::clone(&outbox)));
            let pump = Pump {
                outbox: Arc::downgrade(&outbox),
                paused: false,
                done: false,
            };
            pump.arm(&outbox);
        }
        assert_eq!(rig.poller.parked(), 0, "registered={registered}");
        assert!(outbox.hear().is_err());
        assert!(matches!(outbox.rest(), Rest::Failed(_)));
    }
    rig.finish();
}

#[test]
fn a_pump_dropped_after_a_cut_keeps_the_first_io_failure() {
    let rig = Rig::new(usize::MAX, patience());
    rig.outbox.lock().pumping = true;
    let pump = Pump {
        outbox: Arc::downgrade(&rig.outbox),
        paused: false,
        done: false,
    };
    drop(rig.outbox.fail(io::Error::other("first").into()));
    rig.outbox.limits.hall().abort();
    drop(pump);
    assert_eq!(rig.outbox.check().unwrap_err().kind(), ErrorKind::Other);
    rig.finish();
}

/// Its server has cut the connection off and ended the poller by then. The
/// stream may be anywhere, and says so.
#[test]
fn a_pump_that_finds_the_poller_finished_leaves_the_reason() {
    for reason in [Cancelled::Forced, Cancelled::DrainExpired] {
        let rig = Rig::new(usize::MAX, patience());
        let mut state = rig.outbox.lock();
        state.pumping = true;
        state.queue.extend([1; 8]);
        drop(state);
        if reason == Cancelled::DrainExpired {
            rig.outbox
                .limits
                .hall()
                .set_drain(Timeout::After(Duration::ZERO));
            rig.outbox.limits.hall().shutdown();
        }
        rig.outbox.limits.hall().abort();
        drop(rig.watcher);
        // The connection waits, and hears it too.
        rig.outbox.rest();
        let (tx, rx) = mpsc::channel();
        let job: Job = Box::new(move || tx.send(()).unwrap());
        assert!(rig.outbox.wait(job).is_none());
        let pump = Pump {
            outbox: Arc::downgrade(&rig.outbox),
            paused: false,
            done: false,
        };
        pump.arm(&rig.outbox);
        let error = rig.outbox.check().unwrap_err();
        assert!(matches!(error,Halt::Over(r) if r==reason));
        assert_eq!(rx.try_recv(), Ok(()));
    }
}

/// The connection that waits holds the outbox, which holds the connection.
#[test]
fn the_end_of_the_poller_frees_whoever_waits() {
    for barren in [false, true] {
        let rig = Rig::new(usize::MAX, patience());
        rig.threads.set_barren(barren);
        rig.push(LOTS);
        let held = Arc::clone(&rig.outbox);
        assert!(rig.outbox.wait(Box::new(move || drop(held))).is_none());
        if barren {
            // Its pump waits for a thread.
            rig.poller.stopping();
            rig.wait_for("it stays parked", |rig| rig.poller.parked() == 0);
        }
        let outbox = Arc::downgrade(&rig.outbox);
        rig.finish();
        // A pump may have been running, and nobody waits for that.
        eventually(&format!("the end of it, barren={barren}"), || {
            outbox.strong_count() == 0
        });
    }
}

/// The clock is the application's, and may have the stream that it shares
/// with the session.
#[test]
fn the_outbox_never_calls_the_clock_under_its_lock() {
    static OUTBOX: std::sync::Mutex<Option<Weak<Outbox>>> = std::sync::Mutex::new(None);
    let clock = AskedClock::new(|| {
        let outbox = OUTBOX.lock().unwrap().clone();
        if let Some(outbox) = outbox.and_then(|outbox| outbox.upgrade()) {
            outbox.set_timeout(Timeout::After(SHORT * 2));
        }
    });
    let (done, waits) = mpsc::channel();
    thread::spawn(move || {
        let rig = Rig::new(BLOCK, patience());
        let outbox = Outbox::new(
            (rig.socket.clone(), crate::test_key(7, 0)),
            &rig.poller,
            straumr_host::BlockingClock::new(Arc::clone(&clock)).unwrap(),
            crate::life::Limits::listener(
                Hall::detached(),
                Deadline::Never,
                straumr_base::Shared::new(clock),
            ),
            (BLOCK, Timeout::After(SHORT * 2)),
        );
        *OUTBOX.lock().unwrap() = Some(Arc::downgrade(&outbox));
        let rig = Rig { outbox, ..rig };
        rig.outbox.begin().unwrap();
        rig.push(LOTS);
        let mut peer = rig.peer.try_clone().unwrap();
        let reads = thread::spawn(move || peer.read_exact(&mut vec![0; LOTS]).unwrap());
        assert!(rig.outbox.room().unwrap() > 0);
        reads.join().unwrap();
        assert!(matches!(rig.settled(), Rest::Sent));
        // Outside of a call, one that waits for the queue and has not the time.
        rig.outbox.begin().unwrap();
        rig.push(LOTS);
        rig.outbox.rest();
        assert!(rig.outbox.push(b"x", rig.after(SHORT / 2)).is_err());
        assert!(matches!(rig.settled(), Rest::Failed(_)));
        rig.finish();
        done.send(()).unwrap();
    });
    waits
        .recv_timeout(patience() * 2)
        .expect("it waits for itself");
}

/// Whoever saw the peer take something may never get to say when.
#[test]
fn a_queue_without_a_time_gets_one_from_whoever_comes_next() {
    let clock = HandClock::new();
    let rig = Rig::timed(clock.handle(), BLOCK, SHORT);
    rig.threads.set_barren(true);
    rig.push(LOTS);
    // From here on that of the queue is the only time there is.
    rig.outbox.set_timeout(Timeout::Off);
    clock.slip(SHORT / 2);
    {
        let mut state = rig.outbox.lock();
        state.pace.moved(BLOCK);
        state.next_block();
    }
    // Its time begins only now, and once.
    let end = rig.outbox.date();
    assert_eq!(end, Deadline::At(clock.time() + SHORT));
    clock.slip(SHORT / 2);
    assert_eq!(rig.outbox.date(), end);
    // By now that is up, but there was progress since.
    {
        let mut state = rig.outbox.lock();
        state.pace.moved(BLOCK);
        state.next_block();
    }
    clock.slip(SHORT);
    let renewed = Deadline::At(clock.time() + SHORT);
    let (waiting, over) = mpsc::channel::<()>();
    let (error, seen) = thread::scope(|scope| {
        let (outbox, clock) = (&rig.outbox, &clock);
        let other = scope.spawn(move || {
            let start = Instant::now();
            let mut seen = false;
            while over.try_recv() != Err(mpsc::TryRecvError::Disconnected) {
                seen |= outbox.lock().pace.end() == renewed;
                // More than once, as the system may take some more, which renews it again. And
                // without having seen it in the end, or the wait would never be over.
                if seen || start.elapsed() > patience() {
                    clock.advance(SHORT);
                }
                thread::yield_now();
            }
            seen
        });
        // Dropped also by a panic here, or the other thread would go on for ever.
        let held = waiting;
        let error = outbox.room().unwrap_err();
        drop(held);
        (error, other.join().unwrap())
    });
    assert!(late(&error));
    assert!(seen, "it got no new time");
    rig.finish();
}

#[test]
fn web_driver_the_sixty_fourth_cause_still_names_the_stream() {
    let rig = Rig::new(usize::MAX, patience());
    let mut error = rig
        .outbox
        .reported(rig.outbox.fail(ErrorKind::BrokenPipe.into()));
    for _ in 0..64 {
        error = io::Error::other(error);
    }
    assert!(rig.outbox.is_behind(&error));
    assert!(!rig.outbox.is_behind(&io::Error::other(error)));
    rig.finish();
}

/// The reason is there for each of them, and nobody is quoted for it.
#[test]
fn every_failure_of_an_outbox_shows_its_reason() {
    let quotes = std::io::Error::new(ErrorKind::BrokenPipe, "hunter2");
    for (halt, shown) in [
        (
            Halt::from(quotes),
            "Failure { source: Custom { kind: BrokenPipe, .. } }",
        ),
        (
            Halt::Over(crate::Cancelled::Forced),
            "Failure { source: Forced }",
        ),
        (
            Halt::Budget(crate::time::Budget::Write),
            "Failure { budget: Write }",
        ),
        (Halt::CalledBack, "Failure { called_back: true }"),
    ] {
        let told = super::Failure(Arc::new(halt)).told();
        let text = format!("{:?}", straumr_base::Shown::new(&told));
        assert!(text.contains(shown), "{text}");
    }
}
