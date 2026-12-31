use super::*;
use crate::clock::system;
use std::{io::Write, net::TcpStream, thread};
use straumr_base::time::Timeout;
use straumr_test_support::{AskedClock, Connection, HandClock, Peer, eventually, fill, patience};

fn tcp(socket: &Endpoint) -> &TcpStream {
    match socket {
        Endpoint::Tcp(socket, _) => socket,
        #[cfg(unix)]
        Endpoint::Unix(_) => unreachable!("there are only TCP sockets here"),
    }
}
fn until(end: straumr_base::time::Reading) -> Times {
    Times {
        wake: Deadline::Never,
        end: Deadline::At(end),
        look: None,
    }
}
fn pair() -> (Peer, Endpoint) {
    ends(Connection::tcp())
}
fn ends(connection: Connection) -> (Peer, Endpoint) {
    let Connection { near, far, .. } = connection;
    near.set_nonblocking(true).unwrap();
    (
        Peer::new(far, patience()),
        Endpoint::Tcp(Arc::new(near), crate::blocking::endpoint::Security::Plain),
    )
}

mod backends;
mod signals;
mod timers;
/// Registering takes no event from whoever waits, which would never see
/// it again: it comes once.
#[test]
fn a_change_takes_no_event_along() {
    let sys = sys::Sys::new().unwrap();
    let (mut client, ready) = pair();
    let (_quiet, other) = pair();
    sys.add(&ready, WatchToken::new(7).unwrap(), Interest::Input)
        .unwrap();
    client.write_all(b"x").unwrap();
    // Peeking leaves it there.
    let socket = tcp(&ready);
    let end = Instant::now() + patience();
    while socket.peek(&mut [0]).is_err() {
        assert!(Instant::now() < end, "it never arrives");
        thread::yield_now();
    }
    for _ in 0..3 {
        sys.add(&other, WatchToken::new(8).unwrap(), Interest::Input)
            .unwrap();
        sys.delete(&other, WatchToken::new(8).unwrap(), Interest::Input)
            .unwrap();
    }
    let mut keys = Vec::new();
    while keys.is_empty() && Instant::now() < end {
        sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
    }
    assert_eq!(keys, [WatchToken::new(7).unwrap()]);
}

/// Also one whose own time has long passed, and one nobody watches.
#[test]
fn whoever_is_hurried_runs_on_a_thread_of_the_server() {
    let (poller, watcher) =
        Poller::start(system(), Threads::default(), Duration::from_secs(60)).unwrap();
    let (tx, rx) = mpsc::channel();
    // If TCP finds room, it is not the hurry that has it run. The rest holds then too.
    let full = Connection::each().map(|connection| (Interest::Room, connection));
    for (interest, connection) in [Interest::Input, Interest::Later]
        .map(|interest| (interest, Connection::tcp()))
        .into_iter()
        .chain(full)
    {
        let (_peer, socket) = ends(connection);
        if interest == Interest::Room {
            fill(tcp(&socket));
        }
        let tx = tx.clone();
        let task = Box::new(move |_| tx.send(thread::current().id()).unwrap());
        let end = until(
            straumr_base::time::TimeBase::System.reading(Instant::now()) + Duration::from_secs(60),
        );
        poller.park(crate::test_key(1, 0), socket, interest, end, task);
        poller.hurry(crate::test_id(1));
        let ran = rx.recv_timeout(patience()).unwrap();
        assert_ne!(ran, thread::current().id());
        assert!(poller.table().timers.is_empty());
    }
    poller.hurry(crate::test_id(1));
    assert!(poller.table().roused.is_empty());
    drop(watcher);

    // Without the watcher, to see what is left in the table.
    let poller = Poller::idle(Threads::default(), Duration::from_secs(60)).unwrap();
    let (_peer, socket) = pair();
    let past = Instant::now();
    poller.park(
        crate::test_key(1, 0),
        socket,
        Interest::Later,
        until(straumr_base::time::TimeBase::System.reading(past)),
        Box::new(drop),
    );
    poller.hurry(crate::test_id(1));
    assert_eq!(poller.table().roused, [crate::test_id(1)]);
    poller.forget(crate::test_id(1));
    assert!(poller.table().timers.is_empty());
    poller.finish();
}

/// Only a wait for room in a Unix socket is cut into steps. An earlier wake stays, the
/// end is not touched, and nothing is left once the connection is claimed.
#[cfg(unix)]
#[test]
fn a_wait_for_room_in_a_unix_socket_is_looked_at_again() {
    // It stands still, which does not keep anybody from looking.
    let clock = HandClock::new();
    let poller = Poller::idle(Threads::default(), Duration::from_secs(60)).unwrap();
    let (near, _far) = std::os::unix::net::UnixStream::pair().unwrap();
    near.set_nonblocking(true).unwrap();
    let unix = Endpoint::Unix(Arc::new(near));
    let (_peer, tcp) = pair();
    let both = |room| Interest::Duplex { input: true, room };
    let start = clock.time();
    let later = Duration::from_secs(5);
    let end = Deadline::At(start + later);
    for (socket, interest, steps) in [
        (&unix, Interest::Room, true),
        (&unix, both(true), true),
        (&unix, both(false), false),
        (&unix, Interest::Input, false),
        // It is looked at in any case.
        (&unix, Interest::Later, false),
        (&tcp, Interest::Room, false),
    ] {
        for wake in [
            Deadline::Never,
            Deadline::At(start),
            Deadline::At(start + later),
        ] {
            let look = None;
            let times = Times { wake, end, look };
            let before = Instant::now();
            poller.park(
                crate::test_key(1, 0),
                socket.clone(),
                interest,
                times,
                Box::new(drop),
            );
            let parked = poller.take_if(crate::test_id(1), |_| true).unwrap();
            assert_eq!((parked.times.wake, parked.times.end), (wake, end));
            let sample = |at: SystemWake| at.instant() - before < later;
            assert_eq!(parked.times.look.is_some_and(sample), steps, "{interest:?}");
            let table = poller.table();
            assert!(table.timers.is_empty() && table.looks.is_empty());
        }
    }
    poller.finish();
}

#[test]
fn stale_readiness_cannot_end_a_retry_pause_or_an_application_wait() {
    let poller = Poller::idle(Threads::default(), Duration::from_secs(60)).unwrap();
    let (mut peer, socket) = pair();
    peer.write_all(b"x").unwrap();
    for interest in [
        Interest::Later,
        Interest::Called,
        Interest::Duplex {
            input: false,
            room: false,
        },
    ] {
        poller.park(
            crate::test_key(1, 0),
            socket.clone(),
            Interest::Input,
            Times::default(),
            Box::new(drop),
        );
        let mut keys = Vec::new();
        let start = Instant::now();
        while keys.is_empty() {
            assert!(start.elapsed() < patience());
            poller.sys.wait(&mut keys, patience()).unwrap();
        }
        // Another thread claims the task and parks again before the
        // watcher gets to this entry in its batch.
        assert!(poller.notify(crate::test_id(1)));
        let serial = poller.park(
            crate::test_key(1, 0),
            socket.clone(),
            interest,
            Times::default(),
            Box::new(drop),
        );
        poller.ready(keys[0], Now::by(&*system()));
        assert_eq!(poller.parked(), 1, "{interest:?}");
        poller.recall(serial.unwrap());
    }
    poller.finish();
}

#[test]
fn readiness_and_notification_claim_a_parked_task_once() {
    let (poller, watcher) = Poller::start(
        system(),
        Threads::default(),
        crate::tuning::streaming::DEFAULT_POLL_RETRY,
    )
    .unwrap();
    let (mut client, socket) = pair();
    let (sent, received) = mpsc::channel();
    poller.park(
        crate::test_key(1, 0),
        socket.clone(),
        Interest::Input,
        Times::default(),
        Box::new(move |reason| sent.send(reason).unwrap()),
    );
    let ready = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        scope.spawn(|| {
            ready.wait();
            poller.notify(crate::test_id(1));
        });
        ready.wait();
        client.write_all(b"x").unwrap();
    });
    let reason = received.recv_timeout(patience()).unwrap();
    assert!(matches!(reason, Reason::Ready | Reason::Notified));
    assert!(!poller.notify(crate::test_id(1)));
    let (sent, received) = mpsc::channel();
    poller.park(
        crate::test_key(2, 0),
        socket,
        Interest::Input,
        Times::default(),
        Box::new(move |reason| sent.send(reason).unwrap()),
    );
    assert_eq!(received.recv_timeout(patience()).unwrap(), Reason::Ready);
    drop(watcher);
}

#[test]
fn parks_expires_notifies_and_stops() {
    let (poller, watcher) = Poller::start(
        system(),
        Threads::default(),
        crate::tuning::streaming::DEFAULT_POLL_RETRY,
    )
    .unwrap();
    let (tx, rx) = mpsc::channel();
    let task = |tx: mpsc::Sender<(u64, Reason)>, key| -> Task {
        Box::new(move |why| tx.send((key, why)).unwrap())
    };
    let (mut client, socket) = pair();
    let (_c2, quiet) = pair();
    let (_c3, late) = pair();
    let soon = Instant::now() + Duration::from_millis(30);
    poller.park(
        crate::test_key(1, 0),
        socket,
        Interest::Input,
        Times::default(),
        task(tx.clone(), 1),
    );
    poller.park(
        crate::test_key(2, 0),
        quiet.clone(),
        Interest::Input,
        until(straumr_base::time::TimeBase::System.reading(soon)),
        task(tx.clone(), 2),
    );
    poller.park(
        crate::test_key(3, 0),
        late,
        Interest::Input,
        Times::default(),
        task(tx.clone(), 3),
    );
    client.write_all(b"x").unwrap();
    let mut got = [
        rx.recv_timeout(patience()).unwrap(),
        rx.recv_timeout(patience()).unwrap(),
    ];
    got.sort_by_key(|g| g.0);
    assert_eq!(got, [(1, Reason::Ready), (2, Reason::Expired)]);
    assert!(Instant::now() >= soon);
    assert!(poller.notify(crate::test_id(3)));
    assert_eq!(rx.recv_timeout(patience()).unwrap(), (3, Reason::Notified));
    assert!(!poller.notify(crate::test_id(3)));
    poller.park(
        crate::test_key(4, 0),
        quiet,
        Interest::Input,
        Times::default(),
        task(tx.clone(), 4),
    );
    poller.stopping();
    assert_eq!(rx.recv_timeout(patience()).unwrap(), (4, Reason::Stopping));
    // The end is the last anybody hears, whoever comes after it at once.
    let (_c5, left) = pair();
    poller.park(
        crate::test_key(5, 0),
        left,
        Interest::Input,
        Times::default(),
        task(tx.clone(), 5),
    );
    drop(watcher);
    assert_eq!(rx.recv_timeout(patience()).unwrap(), (5, Reason::Finished));
    let (_c6, late) = pair();
    poller.park(
        crate::test_key(6, 0),
        late,
        Interest::Input,
        Times::default(),
        task(tx, 6),
    );
    assert_eq!(rx.try_recv(), Ok((6, Reason::Finished)));
}

/// Whether what is registered under this key is still there, and nobody is to run it. A call
/// that means it settles that before it returns.
fn is_left_alone(poller: &Poller, key: u64) -> bool {
    let table = poller.table();
    let parked = table.parked.get(&crate::test_id(key));
    parked.is_some_and(|parked| !parked.roused)
}

/// Only one that waits for that, once for each registration, and never on
/// the thread that calls.
#[test]
fn whoever_is_roused_runs_on_a_thread_of_the_server() {
    let (poller, watcher) =
        Poller::start(system(), Threads::default(), Duration::from_secs(60)).unwrap();
    let (tx, rx) = mpsc::channel();
    // A peer that has gone would be a reason to run as well.
    let (_peer, socket) = pair();
    let park = |interest| {
        let tx = tx.clone();
        let task = Box::new(move |why| tx.send((why, thread::current().id())).unwrap());
        poller.park(
            crate::test_key(1, 0),
            socket.clone(),
            interest,
            Times::default(),
            task,
        );
    };
    poller.rouse(crate::test_id(1));
    for _ in 0..3 {
        park(Interest::Called);
        assert!(!poller.notify(crate::test_id(1)));
        poller.forget(crate::test_id(1));
        for _ in 0..100 {
            poller.rouse(crate::test_id(1));
        }
        let (why, ran) = rx.recv_timeout(patience()).unwrap();
        assert_eq!(why, Reason::Notified);
        assert_ne!(ran, thread::current().id());
    }
    // One with a socket to wait for as well hears both, whatever that says.
    for (input, room) in [(false, false), (true, false)] {
        for ring in [true, false] {
            park(Interest::Duplex { input, room });
            if ring {
                assert!(poller.notify(crate::test_id(1)));
            } else {
                poller.rouse(crate::test_id(1));
            }
            assert!(rx.recv_timeout(patience()).is_ok());
        }
    }
    park(Interest::Later);
    poller.rouse(crate::test_id(1));
    assert!(is_left_alone(&poller, 1));
    assert!(rx.try_recv().is_err());
    drop(watcher);

    // Without the watcher, to see what is left in the table.
    let poller = Poller::idle(Threads::default(), Duration::from_secs(60)).unwrap();
    let (_peer, socket) = pair();
    poller.park(
        crate::test_key(1, 0),
        socket,
        Interest::Called,
        Times::default(),
        Box::new(drop),
    );
    assert!(poller.table().timers.is_empty());
    for _ in 0..100 {
        poller.rouse(crate::test_id(1));
    }
    assert_eq!(poller.table().roused, [crate::test_id(1)]);
    let now = Instant::now();
    assert_eq!(
        poller.table().due(SystemWake::at(now), None).system,
        Some(SystemWake::at(now))
    );
    poller.finish();
}

/// A waker has a connection run by a thread that is idle, without the watcher, which is not there.
/// It starts none, and leaves whoever is marked already, or left at the end, to the watcher.
#[test]
fn a_waker_gives_a_connection_an_idle_thread() {
    let threads = Threads::new(Timeout::After(Duration::from_secs(3600)));
    let poller = Poller::idle(threads.clone(), Duration::from_secs(60)).unwrap();
    let (tx, rx) = mpsc::channel();
    let (_peer, socket) = pair();
    let park = |interest| {
        let tx = tx.clone();
        let task = Box::new(move |why| tx.send((why, thread::current().id())).unwrap());
        poller.park(
            crate::test_key(1, 0),
            socket.clone(),
            interest,
            Times::default(),
            task,
        );
    };
    let neither = Interest::Duplex {
        input: false,
        room: false,
    };
    // Nobody is idle, and that is no reason to start one here.
    park(Interest::Called);
    poller.rouse(crate::test_id(1));
    assert_eq!((threads.started(), poller.table().roused.len()), (0, 1));
    drop(threads.reserve().unwrap());
    poller.rouse(crate::test_id(1));
    assert_eq!((poller.parked(), threads.idle()), (1, 1));
    poller.run_due(Now::by(&*system()));
    assert!(rx.recv_timeout(patience()).is_ok());

    for interest in [Interest::Called, neither] {
        eventually("an idle thread", || threads.idle() == 1);
        park(interest);
        poller.rouse(crate::test_id(1));
        let (why, ran) = rx.recv_timeout(patience()).unwrap();
        assert_eq!(why, Reason::Notified);
        assert_ne!(ran, thread::current().id());
        assert!(poller.table().roused.is_empty());
    }
    eventually("an idle thread", || threads.idle() == 1);
    for (interest, ends) in [(Interest::Later, false), (Interest::Called, true)] {
        park(interest);
        if ends {
            poller.finish();
        }
        poller.rouse(crate::test_id(1));
        assert_eq!((poller.parked(), threads.idle()), (1, 1));
        if !ends {
            poller.forget(crate::test_id(1));
        }
    }
    let (closed, _closing) = mpsc::channel();
    poller.close(closed);
    let (why, _) = rx.recv_timeout(patience()).unwrap();
    assert_eq!(why, Reason::Finished);
    assert_eq!(threads.started(), 1);
}

/// Whoever wakes a connection can be the last to know the poller, under a lock that the drop of
/// the application's clock takes as well.
#[test]
fn the_clock_does_not_go_with_a_waker() {
    struct Told(Arc<dyn Clock>, mpsc::Sender<thread::ThreadId>);
    // own clock: says where it is dropped, which `HandClock` cannot.
    impl Clock for Told {
        fn base(&self) -> straumr_base::time::TimeBase {
            self.0.base()
        }
        fn now(&self) -> Instant {
            self.0.now()
        }
        fn sleep_until(&self, at: Instant) -> straumr_base::time::Sleep {
            self.0.sleep_until(at)
        }
    }
    impl Drop for Told {
        fn drop(&mut self) {
            let _told = self.1.send(thread::current().id());
        }
    }
    let (tx, rx) = mpsc::channel();
    let clock = Arc::new(Told(system(), tx));
    let (poller, watcher) =
        Poller::start(clock, Threads::default(), Duration::from_secs(60)).unwrap();
    drop(watcher);
    let ran = rx.recv_timeout(patience()).unwrap();
    assert_ne!(ran, thread::current().id());
    poller.rouse(crate::test_id(1));
    eventually("the end of the watcher", || Arc::strong_count(&poller) == 1);
}

/// A ring is for a connection that waits for input. The rest is for the
/// registration that is meant, or for one that waits for room.
#[test]
fn a_registration_is_claimed_only_by_whoever_means_it() {
    let (poller, watcher) =
        Poller::start(system(), Threads::default(), Duration::from_secs(60)).unwrap();
    let (tx, rx) = mpsc::channel();
    let park = |interest| {
        // Later is not looked at for a minute, whatever room there is.
        let (_peer, socket) = pair();
        let tx = tx.clone();
        let task = Box::new(move |why| tx.send(why).unwrap());
        poller.park(
            crate::test_key(1, 0),
            socket,
            interest,
            Times::default(),
            task,
        )
    };
    let old = park(Interest::Later).unwrap();
    let duplicate =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| park(Interest::Later)));
    assert!(duplicate.is_err());
    assert!(!poller.notify(crate::test_id(1)));
    poller.recall(old.stale());
    assert!(is_left_alone(&poller, 1));
    assert_eq!(poller.table().parked[&crate::test_id(1)].serial, old.serial);
    assert!(rx.try_recv().is_err());
    poller.recall(Registration { ..old });
    assert_eq!(rx.recv_timeout(patience()).unwrap(), Reason::Notified);
    let new = park(Interest::Later);
    poller.recall(old);
    assert!(poller.table().parked[&crate::test_id(1)].serial == new.unwrap().serial);
    poller.forget(crate::test_id(1));
    assert!(poller.table().parked.is_empty());
    let (_peer, socket) = pair();
    poller.park(
        crate::test_key(1, 0),
        socket,
        Interest::Input,
        Times::default(),
        Box::new(drop),
    );
    poller.forget(crate::test_id(1));
    assert!(poller.notify(crate::test_id(1)));
    drop(watcher);
    assert!(rx.try_recv().is_err());
}

/// The clock is the application's, and stops the server wherever it is
/// asked. That needs the table.
#[test]
fn the_poller_never_calls_the_clock_under_its_table_lock() {
    use std::{cell::Cell, sync::OnceLock};
    static POLLER: OnceLock<Arc<Poller>> = OnceLock::new();
    thread_local! {
        static INSIDE: Cell<bool> = const { Cell::new(false) };
    }
    let clock = AskedClock::new(|| {
        // To run what is parked, the poller asks again.
        if let Some(poller) = POLLER.get()
            && !INSIDE.replace(true)
        {
            poller.stopping();
            INSIDE.set(false);
        }
    });
    let poller = Poller::idle(Threads::default(), Duration::from_millis(1)).unwrap();
    assert!(POLLER.set(Arc::clone(&poller)).is_ok());
    let (done, waits) = mpsc::channel();
    thread::spawn(move || {
        let (closed, closing) = mpsc::channel();
        let watching = Arc::clone(&poller);
        let watched = Arc::clone(&clock);
        thread::spawn(move || watching.run(watched, closed));
        let watcher = Watcher {
            poller: Arc::clone(&poller),
            closing,
            _open: poller.events().hold(),
        };
        let (tx, rx) = mpsc::channel();
        for interest in [Interest::Input, Interest::Later] {
            let (_peer, socket) = pair();
            let tx = tx.clone();
            let task = Box::new(move |_| tx.send(()).unwrap());
            poller.park(
                crate::test_key(1, 0),
                socket,
                interest,
                until(straumr_base::time::TimeBase::System.reading(Instant::now())),
                task,
            );
            poller.hurry(crate::test_id(1));
            rx.recv_timeout(patience()).unwrap();
        }
        // Whether or not the watcher has come to any of it.
        for failed in [false, true] {
            assert!(poller.plan(failed).is_some());
        }
        poller.run_due(Now::by(&*clock));
        drop(watcher);
        assert!(poller.plan(true).is_none());
        done.send(()).unwrap();
    });
    waits
        .recv_timeout(patience() * 2)
        .expect("it waits for itself");
}

/// A failed clock leaves one batch behind. Even a socket that is ready
/// again must not be added to it before the clock recovers.
#[test]
fn a_repeated_clock_panic_does_not_grow_the_saved_batch() {
    let poller = Poller::idle(Threads::default(), Duration::from_millis(1)).unwrap();
    let clock = AskedClock::new(|| panic!("test clock panic")).handle();
    let (_peer, socket) = pair();
    poller.park(
        crate::test_key(7, 0),
        socket,
        Interest::Room,
        Times::default(),
        Box::new(drop),
    );
    let mut keys = vec![WatchToken::new(7).unwrap()];
    let mut waits = Failing::default();
    for _ in 0..3 {
        contain(|| poller.watch(&clock, &mut keys, &mut waits, &mut Failing::default()));
        assert_eq!(keys, [WatchToken::new(7).unwrap()]);
    }
    poller.forget(crate::test_id(7));
}

/// The system names a socket once, and that is not lost with the panic.
#[test]
fn a_clock_that_panics_costs_a_pause_and_nobody_the_poller() {
    use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
    static PANICS: AtomicU32 = AtomicU32::new(0);
    let clock = AskedClock::new(|| {
        let watches =
            straumr_test_support::current_thread_is(straumr_test_support::ThreadRole::Poll);
        let panics = || PANICS.try_update(SeqCst, SeqCst, |n| n.checked_sub(1));
        assert!(!watches || panics().is_err(), "test clock panic");
    });
    let (events, heard) = mpsc::sync_channel(16);
    let sink = crate::EventSink::new(events);
    let threads = Threads::of_server(Timeout::After(Duration::ZERO), sink.weak());
    let (poller, watcher) =
        Poller::start(clock, threads, crate::tuning::streaming::DEFAULT_POLL_RETRY).unwrap();
    let (tx, rx) = mpsc::channel();
    let (mut client, socket) = pair();
    for panics in 1..=3 {
        let sent = tx.clone();
        let task = Box::new(move |why| sent.send(why).unwrap());
        poller.park(
            crate::test_key(1, 0),
            socket.clone(),
            Interest::Input,
            Times::default(),
            task,
        );
        PANICS.store(panics, SeqCst);
        client.write_all(b"x").unwrap();
        assert_eq!(rx.recv_timeout(patience()), Ok(Reason::Ready));
        std::io::Read::read_exact(&mut tcp(&socket), &mut [0]).unwrap();
        assert_eq!(PANICS.load(SeqCst), 0, "poller missed injected panics");
        assert!(matches!(
            heard.recv_timeout(patience()).unwrap(),
            ListenerEvent::PollPanicked
        ));
        assert!(matches!(
            heard.recv_timeout(patience()).unwrap(),
            ListenerEvent::Recovered {
                from: Streak::Poller,
                ..
            }
        ));
    }
    drop(watcher);
}

/// Without a thread for any of them, and while one takes its time.
#[test]
fn the_end_leaves_nobody_behind_and_waits_for_nobody() {
    for unwinds in [false, true] {
        let threads = Threads::default();
        threads.set_barren(true);
        let retry = Duration::from_secs(60);
        let (poller, watcher) = Poller::start(system(), threads, retry).unwrap();
        let (tx, rx) = mpsc::channel();
        let (go, held) = mpsc::channel::<()>();
        // One that was called, and has a panic coming, and one still parked.
        let (_peer, socket) = pair();
        let sent = tx.clone();
        let task = Box::new(move |why| {
            held.recv_timeout(patience()).unwrap();
            sent.send(why).unwrap();
            panic!("test panic of a connection");
        });
        poller.park(
            crate::test_key(1, 0),
            socket,
            Interest::Input,
            Times::default(),
            task,
        );
        assert!(poller.notify(crate::test_id(1)));
        let (_other, socket) = pair();
        let task = Box::new(move |why| {
            assert!(!thread::panicking());
            tx.send(why).unwrap();
        });
        poller.park(
            crate::test_key(2, 0),
            socket,
            Interest::Input,
            Times::default(),
            task,
        );
        let left = Arc::downgrade(&poller);
        let ends = move || {
            let _watcher = watcher;
            assert!(!unwinds, "test panic of a listener");
        };
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(ends));
        assert_eq!(ended.is_err(), unwinds);
        drop(poller);
        go.send(()).unwrap();
        // The first may have been claimed before the end, or not.
        let told = [rx.recv_timeout(patience()), rx.recv_timeout(patience())];
        assert!(told.iter().all(Result::is_ok), "{told:?}");
        assert!(told.contains(&Ok(Reason::Finished)), "{told:?}");
        eventually("the end of the poller", || left.strong_count() == 0);
    }
}

/// A ring that comes before the pause ends it too, and only one.
#[test]
fn a_pause_misses_no_ring() {
    let rung = Rung::default();
    rung.ring();
    let start = Instant::now();
    rung.wait(patience());
    assert!(start.elapsed() < patience());
    rung.clear();
    let short = Duration::from_millis(20);
    let start = Instant::now();
    rung.wait(short);
    assert!(start.elapsed() >= short);
}

#[test]
fn a_wait_always_ends_when_the_table_says() {
    let (poller, watcher) = Poller::start(
        system(),
        Threads::default(),
        crate::tuning::streaming::DEFAULT_POLL_RETRY,
    )
    .unwrap();
    // Nobody has parked yet. A time further away than what is noted
    // here wakes nobody up, so there is none.
    let start = Instant::now();
    let next = loop {
        if let Some(next) = poller.table().next {
            break next;
        }
        assert!(start.elapsed() < patience());
        thread::yield_now();
    };
    assert_eq!((next.clock, next.system), (Deadline::Never, None));
    drop(watcher);
}

/// The system refuses what cannot be polled. Such a connection is looked
/// at now and then, and whoever wants it finds it meanwhile.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn a_socket_nobody_watches_is_looked_at_in_turn() {
    const RETRY: Duration = Duration::from_millis(40);
    // Epoll takes the same descriptor only once.
    let refused = |poller: &Poller| {
        let (peer, socket) = pair();
        poller
            .sys
            .add(&socket, WatchToken::new(99).unwrap(), Interest::Input)
            .unwrap();
        (peer, socket)
    };
    let (poller, watcher) = Poller::start(system(), Threads::default(), RETRY).unwrap();
    let (tx, rx) = mpsc::channel();
    let (_peer, socket) = refused(&poller);
    let sent = tx.clone();
    let start = Instant::now();
    let task = Box::new(move |why| sent.send((why, start.elapsed())).unwrap());
    poller.park(
        crate::test_key(1, 0),
        socket,
        Interest::Input,
        until(straumr_base::time::TimeBase::System.reading(start) + Duration::from_secs(60)),
        task,
    );
    let (why, after) = rx.recv_timeout(patience()).unwrap();
    assert!(why == Reason::Looked && after >= RETRY, "{why:?} {after:?}");
    drop(watcher);

    let (poller, watcher) =
        Poller::start(system(), Threads::default(), Duration::from_secs(60)).unwrap();
    for (key, reason) in [
        (1, Reason::Notified),
        (2, Reason::Stopping),
        (3, Reason::Expired),
    ] {
        let (_peer, socket) = refused(&poller);
        let tx = tx.clone();
        let end = Instant::now() + Duration::from_millis(if key == 3 { 20 } else { 30_000 });
        let task = Box::new(move |why| tx.send((why, Duration::ZERO)).unwrap());
        poller.park(
            crate::test_key(key, 0),
            socket,
            Interest::Input,
            until(straumr_base::time::TimeBase::System.reading(end)),
            task,
        );
        match key {
            1 => assert!(poller.notify(crate::test_id(1))),
            2 => poller.stopping(),
            _ => {}
        }
        assert_eq!(rx.recv_timeout(patience()).unwrap().0, reason);
        assert!(poller.table().timers.is_empty());
    }
    drop(watcher);
}

/// A connection that was not given to the system says nothing of the streak, and the
/// channel is open until the poller has closed, whoever else still knows it.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[test]
fn refused_sockets_are_told_once_per_streak() {
    let (tx, events) = mpsc::sync_channel(8);
    let sink = crate::EventSink::new(tx);
    let threads = Threads::of_server(Timeout::After(Duration::ZERO), sink.weak());
    let (poller, watcher) =
        Poller::start(system(), threads.clone(), Duration::from_secs(60)).unwrap();
    drop(sink);
    // Epoll takes the same descriptor only once.
    let (_peer, refused) = pair();
    poller
        .sys
        .add(&refused, WatchToken::new(99).unwrap(), Interest::Input)
        .unwrap();
    let (_other, taken) = pair();
    let park = |key, socket: &Endpoint, interest| {
        let task = Box::new(drop);
        let key = ConnectionKey {
            id: crate::test_id(key),
            listener: crate::ListenerId(if key == 7 { 10 } else { 9 }),
        };
        poller.park(key, socket.clone(), interest, Times::default(), task);
    };
    park(1, &refused, Interest::Input);
    park(2, &taken, Interest::Called);
    park(3, &taken, Interest::Later);
    park(7, &refused, Interest::Input);
    park(4, &refused, Interest::Input);
    park(5, &taken, Interest::Input);
    park(6, &refused, Interest::Input);
    for expected in [1, 7, 6] {
        if expected == 6 {
            assert!(matches!(
                events.try_recv().unwrap(),
                ListenerEvent::Recovered {
                    from: Streak::Registration {
                        listener: crate::ListenerId(9),
                        kind: io::ErrorKind::AlreadyExists,
                        failures: 2
                    },
                    ..
                }
            ));
        }
        match events.try_recv().unwrap() {
            ListenerEvent::PollRegistrationFailed {
                key: ConnectionKey { id, listener },
                error,
            } => {
                assert_eq!(
                    (id, listener),
                    (
                        crate::test_id(expected),
                        crate::ListenerId(if expected == 7 { 10 } else { 9 })
                    )
                );
                assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(events.try_recv().unwrap_err(), mpsc::TryRecvError::Empty);
    drop(watcher);
    let end = events.try_recv().unwrap_err();
    assert_eq!(end, mpsc::TryRecvError::Disconnected);
    drop(threads);
}

/// The wait in progress holds the sockets it began with.
#[test]
fn a_connection_taken_from_the_fallback_can_be_closed() {
    let sys = fallback::Sys::new().unwrap();
    let (mut peer, socket) = pair();
    sys.add(&socket, WatchToken::new(7).unwrap(), Interest::Input)
        .unwrap();
    // The bell has rung for that, so this wait does not last.
    sys.wait(&mut Vec::new(), patience()).unwrap();
    thread::scope(|scope| {
        let waiting = scope.spawn(|| sys.wait(&mut Vec::new(), Duration::from_secs(60)));
        while !sys.is_waiting() {
            assert!(!waiting.is_finished(), "nothing ended it");
            thread::yield_now();
        }
        sys.delete(&socket, WatchToken::new(7).unwrap(), Interest::Input)
            .unwrap();
        drop(socket);
        assert_eq!(std::io::Read::read(&mut peer, &mut [0]).unwrap(), 0);
        waiting.join().unwrap().unwrap();
    });
    assert!(!sys.is_waiting());
}

/// What is to be looked at comes by the system's time, and what is up by that of the clock,
/// which nobody but its own sleep tells the watcher of.
#[test]
fn a_poller_on_a_clock_that_stands_still_looks_and_expires() {
    const HOUR: Duration = Duration::from_secs(3600);
    let clock = HandClock::new();
    let (poller, watcher) = Poller::start(
        clock.handle(),
        Threads::default(),
        crate::tuning::streaming::DEFAULT_POLL_RETRY,
    )
    .unwrap();
    let (tx, rx) = mpsc::channel();
    let end = Deadline::At(clock.time() + HOUR);
    for (key, look) in [(1, Some(SystemWake::at(Instant::now()))), (2, None)] {
        let (peer, socket) = pair();
        let times = Times {
            wake: Deadline::Never,
            end,
            look,
        };
        let tx = tx.clone();
        let task = move |why| {
            drop(peer);
            tx.send((key, why)).unwrap();
        };
        poller.park(
            crate::test_key(key, 0),
            socket,
            Interest::Input,
            times,
            Box::new(task),
        );
    }
    assert_eq!(rx.recv_timeout(patience()).unwrap(), (1, Reason::Looked));
    eventually("a sleep of the watcher", || {
        clock.waiting(straumr_test_support::Wait::One(HOUR))
    });
    assert_eq!(poller.parked(), 1);
    clock.advance(HOUR);
    assert_eq!(rx.recv_timeout(patience()).unwrap(), (2, Reason::Expired));
    drop(watcher);
}

straumr_test_support::isolated_test!(
    web_diagnostics_reach_the_observer,
    run_web_diagnostics_reach_the_observer
);

fn run_web_diagnostics_reach_the_observer() {
    use crate::telemetry::Event;
    use straumr_diagnostics::set_observer;
    thread_local! {
        static EVENTS: std::cell::RefCell<Vec<Event>> =
            const { std::cell::RefCell::new(Vec::new()) };
        static RECOVER: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::Cell::new(None) };
    }
    set_observer(|event| {
        let Some(event) = event.get::<Event>() else {
            return;
        };
        if matches!(
            event,
            Event::ServerHandlerSampling { .. } | Event::ServerPollRegistrationFailed { .. }
        ) && let Some(recover) = RECOVER.take()
        {
            recover();
            return;
        }
        match event {
            Event::ServerPollRegistrationFailed { .. }
            | Event::ServerPollWaitFailed { .. }
            | Event::ServerPathLockUnavailable { .. }
            | Event::ServerSocketCleanupFailed { .. }
            | Event::ServerEvicted { .. } => {
                EVENTS.with(|events| events.borrow_mut().push(event));
            }
            #[cfg(feature = "tokio")]
            Event::ServerRequestTimeout { .. } => {
                EVENTS.with(|events| events.borrow_mut().push(event));
            }
            _ => {}
        }
    })
    .expect("only observer in the unit test binary");
    let kind = io::ErrorKind::WouldBlock;
    let poller = Poller::idle(Threads::default(), Duration::ZERO).unwrap();
    let events = poller.events();
    events.emit(ListenerEvent::PollRegistrationFailed {
        key: crate::test_key(42, 5),
        error: kind.into(),
    });
    let mut waits = Failing::default();
    for _ in 0..2 {
        poller.wait_failed(&mut waits, kind.into());
    }
    let server = None;
    let connection = |id, listener| crate::model::ServerConnection {
        server,
        id,
        listener: crate::ListenerId(listener),
    };
    let expected = vec![
        Event::ServerPollRegistrationFailed {
            connection: connection(Some(crate::test_id(42)), 5),
            kind,
        },
        Event::ServerPollWaitFailed {
            server,
            waits_for: WaitsFor::Connections,
            kind,
        },
    ];
    #[cfg(unix)]
    let expected = {
        let error = io::Error::from(kind);
        let scratch = straumr_test_support::Scratch::new("unlocked");
        // It cannot be opened as a file.
        let lock = crate::streaming::local::lock_name(&scratch.path().join("s.sock")).unwrap();
        std::fs::create_dir(&lock).unwrap();
        let kind = io::ErrorKind::IsADirectory;
        let bound = crate::streaming::local::bind(scratch.path().join("s.sock")).unwrap();
        let binding = bound.1.binding;
        drop(bound);
        crate::streaming::local::cleanup_failed(binding, &error);
        let mut events = expected;
        // Once to bind the path and once to remove it.
        use crate::model::PathOperation;
        events.extend(
            [PathOperation::Bind, PathOperation::Cleanup].map(|operation| {
                Event::ServerPathLockUnavailable {
                    binding,
                    operation,
                    kind,
                }
            }),
        );
        events.push(Event::ServerSocketCleanupFailed {
            binding,
            kind: error.kind(),
        });
        events
    };
    #[cfg(feature = "tokio")]
    let expected = {
        let mut app = App::default();
        app.layer(|_, next| async move {
            let replacement = crate::web::Request::build(crate::Method::GET, "/")
                .header("host", "a")
                .body("")
                .unwrap();
            next.run(replacement).await
        });
        app.request_timeout(Timeout::After(Duration::ZERO));
        let request = crate::web::Request::build(crate::Method::GET, "/")
            .header("host", "a")
            .info(crate::streaming::ContextInfo {
                connection: crate::test_key(7, 2).info(crate::Peer::InProcess),
                ..Default::default()
            })
            .body("")
            .unwrap();
        let reply = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(app.call(request));
        assert!(reply.timed_out());
        assert_eq!(reply.response().status(), 503);
        let mut events = expected;
        events.push(Event::ServerRequestTimeout {
            connection: connection(Some(crate::test_id(7)), 2),
            stream: None,
        });
        // Even with the same listener number and no connection id, the
        // owning server is known. A replacement request cannot change it.
        for _ in 0..2 {
            let counts = Arc::new(crate::events::Counts::of_server());
            let server = counts.server();
            let sink = crate::EventSink::counting(counts);
            let owner = crate::streaming::Whose {
                events: sink.weak(),
                ..Default::default()
            };
            let info = crate::streaming::ContextInfo {
                connection: crate::ConnectionInfo {
                    listener: crate::ListenerId(2),
                    ..Default::default()
                },
                ..Default::default()
            };
            let driver = crate::streaming::request::Connection {
                info: &info,
                threads: &Threads::shared(),
                cfg: &crate::streaming::Config::default(),
            };
            let head = crate::web::Request::build(crate::Method::GET, "/")
                .header("host", "a")
                .body("")
                .unwrap()
                .into_head();
            let (state, mut whose) = driver.start(
                crate::BodyFraming::None,
                crate::streaming::request::Mode::Duplex(Arc::default()),
                &owner,
            );
            whose.stream = crate::StreamId::new(3);
            let request = driver
                .prepare(head, &whose, Some(straumr_http_core::Scheme::Http), false)
                .attach(crate::streaming::Body::empty(state));
            assert!(
                futures_lite::future::block_on(app.call(crate::web::Request::delivered(request)))
                    .timed_out()
            );
            events.push(Event::ServerRequestTimeout {
                connection: crate::model::ServerConnection {
                    server,
                    ..connection(None, 2)
                },
                stream: crate::StreamId::new(3),
            });
        }
        crate::streaming::runtime::evict_idle_connection();
        events.push(Event::ServerEvicted {
            connection: connection(Some(crate::test_id(1)), 3),
        });
        events
    };
    EVENTS.with(|events| assert_eq!(*events.borrow(), expected));

    // Let the observer end each streak before the failing call returns.
    // It must find the lock free and the failure already on the channel.
    let (tx, rx) = mpsc::sync_channel(4);
    let sink = crate::EventSink::new(tx);
    let next = sink.clone();
    RECOVER.set(Some(Box::new(move || next.handler_wait(Ok(())))));
    sink.handler_wait(Err(crate::model::HandlerWaitFailure::Descriptor));
    assert!(matches!(
        rx.try_recv(),
        Ok(ListenerEvent::HandlerSampling { .. })
    ));
    assert!(matches!(
        rx.try_recv(),
        Ok(ListenerEvent::Recovered {
            from: Streak::HandlerWait,
            ..
        })
    ));

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let threads = Threads::of_server(Timeout::After(Duration::ZERO), sink.weak());
        let poller = Poller::idle(threads, Duration::ZERO).unwrap();
        let (_peer, refused) = pair();
        poller
            .sys
            .add(&refused, WatchToken::new(99).unwrap(), Interest::Input)
            .unwrap();
        let (_other, good) = pair();
        let next = Arc::clone(&poller);
        RECOVER.set(Some(Box::new(move || {
            next.park(
                crate::test_key(2, 0),
                good,
                Interest::Input,
                Times::default(),
                Box::new(drop),
            );
        })));
        poller.park(
            crate::test_key(1, 0),
            refused,
            Interest::Input,
            Times::default(),
            Box::new(drop),
        );
        assert!(matches!(
            rx.try_recv(),
            Ok(ListenerEvent::PollRegistrationFailed { key, .. }) if key.id==crate::test_id(1)
        ));
        assert!(matches!(
            rx.try_recv(),
            Ok(ListenerEvent::Recovered {
                from: Streak::Registration { failures: 1, .. },
                ..
            })
        ));
    }
}

#[cfg(feature = "tokio")]
use crate::web::App;
