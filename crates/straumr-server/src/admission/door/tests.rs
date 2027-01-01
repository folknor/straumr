use super::*;
use crate::{
    Cancelled, ListensOn,
    admission::{Before, Change, Drain, Reaches, Stage, Term, Why},
};
#[cfg(test)]
use std::time::Duration;
use std::{
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
    sync::mpsc::{Receiver, sync_channel},
};
use straumr_test_host::AskedClock;
use straumr_test_support::HandClock;

const STEP: Duration = Duration::from_secs(1);
const PEER: Peer = Peer::Tcp(std::net::SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    1,
));

thread_local! {
    /// Why connections were woken.
    static WOKEN: std::cell::RefCell<Vec<Why>> = const { std::cell::RefCell::new(Vec::new()) };
    /// Leaves as the clock is asked next.
    static LEAVES: Cell<Option<Admitted<&'static str, Nobody>>> = const { Cell::new(None) };
}

/// A driver that only writes down whom it is to reach.
#[derive(Default)]
struct Nobody;
impl Reaches for Nobody {
    type Holder = ();
    #[cfg(all(feature = "web", feature = "tokio"))]
    type Handle = ();
    #[cfg(all(feature = "web", feature = "tokio"))]
    fn handle(_: &()) {}
    type Call = ();
    fn wake((): &mut (), _: crate::ConnectionId, why: Why, _: bool) -> Option<()> {
        WOKEN.with_borrow_mut(|woken| woken.push(why));
        None
    }
    fn call(&self, _: Vec<()>) {}
    fn ring(&self, _: Change) {}
    fn expired(&self) {}
}

/// A listener that says when it is closed.
struct Closes(Rc<Cell<u32>>);
impl Drop for Closes {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

struct Server {
    hall: Arc<Hall<Nobody>>,
    sink: EventSink,
    events: Receiver<ListenerEvent>,
    closed: Rc<Cell<u32>>,
}
impl AcceptedSocket for &str {
    fn no_linger(&self) -> io::Result<()> {
        match *self {
            "read linger" => Err(broken()),
            "set linger" => Err(refused()),
            _ => Ok(()),
        }
    }
}

#[test]
fn linger_failure_precedes_queueing_and_does_not_retire_the_listener() {
    let clock = HandClock::new();
    let (server, mut door) = server(clock.handle(), 1, (1, 1));
    let busy = door.accepted(Position(0), Ok(("busy", PEER))).unwrap();
    for (operation, error) in [("read linger", broken()), ("set linger", refused())] {
        assert!(door.accepted(Position(0), Ok((operation, PEER))).is_none());
        let ListenerEvent::Failure {
            phase: crate::Phase::Setup,
            info:
                crate::ConnectionInfo {
                    listener: crate::ListenerId(7),
                    ..
                },
            error: seen,
            ..
        } = server.events.try_recv().unwrap()
        else {
            panic!()
        };
        assert_eq!(seen.kind(), error.kind());
        assert_eq!(seen.raw_os_error(), error.raw_os_error());
        assert!(wait(&mut door).retry.is_none());
    }
    drop(busy);
    assert!(door.accepted(Position(0), Ok(("next", PEER))).is_some());
}

type Doors = Door<Closes, &'static str, Nobody>;

/// Two seconds in the queue, and one of grace. The first listener is number 7.
fn server(
    clock: straumr_base::Shared<dyn straumr_base::time::Clock>,
    listeners: u32,
    limits: (usize, usize),
) -> (Server, Doors) {
    let admission = Admission {
        max_connections: limits.0,
        max_pending: limits.1,
        admission_timeout: straumr_base::time::Timeout::After(STEP * 2),
        head_grace: straumr_base::time::Timeout::After(STEP),
        // Longer than any test takes.
        accept_retry: crate::NonZeroDuration::new(STEP * 3600).unwrap(),
        drain_timeout: straumr_base::time::Timeout::After(STEP * 5),
        ..Admission::default()
    };
    let hall = Arc::new(Hall::new(Nobody, clock, &admission, Before::default()));
    let (tx, events) = sync_channel(32);
    let sink = EventSink::new(tx);
    let closed = Rc::<Cell<u32>>::default();
    let sockets = (0..listeners).map(|_| Closes(Rc::clone(&closed)));
    let door = Door::new(
        (Arc::clone(&hall), sink.clone()),
        admission,
        straumr_base::time::Timeout::Off,
        (
            ListenerNumbers::new(crate::ListenerId(7), sockets.len()).unwrap(),
            sockets.collect(),
        ),
        |_, _| (),
    );
    let server = Server {
        hall,
        sink,
        events,
        closed,
    };
    (server, door)
}
impl Server {
    /// How many were turned away since the last time, if that is all that was told.
    fn rejected(&self) -> usize {
        let told: Vec<_> = self.events.try_iter().collect();
        let all = |event: &ListenerEvent| matches!(event, ListenerEvent::Rejected { .. });
        assert!(told.iter().all(all), "{told:?}");
        told.len()
    }
    fn begin(&self) -> Term<Nobody> {
        let term = Term::begin(
            Arc::clone(&self.hall),
            self.sink.clone(),
            Vec::<ListensOn>::new(),
        );
        let told = self.events.try_recv();
        assert!(matches!(told, Ok(ListenerEvent::Listening { .. })));
        term
    }
}
fn who(admitted: Option<&Admitted<&'static str, Nobody>>) -> Option<&'static str> {
    admitted.map(|admitted| admitted.arrival.socket)
}
fn wait(door: &mut Doors) -> Wait {
    match door.next() {
        Step::Wait(wait) => wait,
        Step::Admit(admitted) => panic!("{} came in", admitted.arrival.socket),
        Step::Close => panic!("it closes"),
    }
}
fn admit(door: &mut Doors) -> Admitted<&'static str, Nobody> {
    match door.next() {
        Step::Admit(admitted) => admitted,
        _ => panic!("nobody comes in"),
    }
}
fn open(door: &Doors, wait: &Wait) -> Vec<usize> {
    door.open(wait.now).map(|(index, _)| index.0).collect()
}
fn refused() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}
fn broken() -> io::Error {
    #[cfg(unix)]
    return rustix::io::Errno::INVAL.into();
    #[cfg(windows)]
    return io::Error::from_raw_os_error(10022);
}

#[test]
fn who_comes_is_let_in_waits_or_is_turned_away() {
    let clock = HandClock::new();
    let (server, mut door) = server(clock.handle(), 1, (1, 1));
    let first = door.accepted(Position(0), Ok(("first", PEER))).unwrap();
    assert_eq!(first.arrival.origin.key.listener, crate::ListenerId(7));
    assert!(door.accepted(Position(0), Ok(("second", PEER))).is_none());
    assert_eq!(server.rejected(), 0);
    assert!(door.accepted(Position(0), Ok(("third", PEER))).is_none());
    assert_eq!(server.rejected(), 1);
    // The grace of the first ends before the wait of the second.
    assert_eq!(wait(&mut door).until, Deadline::At(clock.time() + STEP));

    // Its place comes free as somebody new connects. Whoever has waited gets it.
    drop(first);
    let second = door.accepted(Position(0), Ok(("fourth", PEER)));
    assert_eq!(who(second.as_ref()), Some("second"));
    assert_eq!(server.rejected(), 0);
    drop(second);
    assert_eq!(admit(&mut door).arrival.socket, "fourth");
    assert_eq!(server.rejected(), 0);
}

/// Also as somebody new connects, who has a time of his own.
#[test]
fn nobody_gets_a_place_whose_time_is_up() {
    for fresh in [false, true] {
        let clock = HandClock::new();
        let (server, mut door) = server(clock.handle(), 1, (1, 1));
        let first = door.accepted(Position(0), Ok(("first", PEER))).unwrap();
        assert!(
            first
                .seat
                .hall
                .lock()
                .places
                .enter(first.arrival.origin.key.id, Stage::Busy)
                .kept()
        );
        assert!(door.accepted(Position(0), Ok(("second", PEER))).is_none());
        assert_eq!(wait(&mut door).until, Deadline::At(clock.time() + STEP * 2));
        clock.advance(STEP * 2);
        drop(first);
        if fresh {
            let third = door.accepted(Position(0), Ok(("third", PEER)));
            assert_eq!(who(third.as_ref()), Some("third"));
        } else {
            assert_eq!(wait(&mut door).until, Deadline::Never);
        }
        assert_eq!(server.rejected(), 1);
    }
}

/// Nobody waits, or somebody who is still in time.
#[test]
fn a_place_that_comes_free_while_the_clock_is_asked_is_not_overlooked() {
    for queue in [0, 1] {
        let clock = AskedClock::new(|| drop(LEAVES.take()));
        let (server, mut door) = server(clock.handle(), 1, (1, queue));
        let first = door.accepted(Position(0), Ok(("first", PEER)));
        if queue > 0 {
            assert!(door.accepted(Position(0), Ok(("second", PEER))).is_none());
        }
        LEAVES.set(first);
        let next = door.next();
        let next = match next {
            Step::Admit(admitted) => Some(admitted),
            _ => door.accepted(Position(0), Ok(("third", PEER))),
        };
        let expected = if queue > 0 { "second" } else { "third" };
        assert_eq!(who(next.as_ref()), Some(expected));
        assert_eq!(server.rejected(), 0);
    }
    // The third connects while the first is there, which leaves behind the look at the places.
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&asked);
    let clock = AskedClock::new(move || {
        if count.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 1 {
            drop(LEAVES.take());
        }
    });
    let (server, mut door) = server(clock.handle(), 1, (1, 0));
    LEAVES.set(door.accepted(Position(0), Ok(("first", PEER))));
    // Once for the start of the peer, and then for the queue.
    asked.store(0, std::sync::atomic::Ordering::Relaxed);
    let third = door.accepted(Position(0), Ok(("third", PEER)));
    assert_eq!(who(third.as_ref()), Some("third"));
    assert_eq!(server.rejected(), 0);
}

/// Two seconds pass with each look at the clock, which is all that anybody may wait.
#[test]
fn whoever_was_told_of_too_late_does_not_wait() {
    let clock = HandClock::ticking(STEP * 2);
    let (server, mut door) = server(clock.handle(), 1, (1, 1));
    let _first = door.accepted(Position(0), Ok(("first", PEER))).unwrap();
    assert!(door.accepted(Position(0), Ok(("second", PEER))).is_none());
    assert_eq!(server.rejected(), 1);
    assert_eq!(door.next_deadline(), Deadline::Never);
}

/// Without a queue there is still the place that is free right now, and without a place nobody.
#[test]
fn a_limit_of_zero_refuses_what_it_limits() {
    let clock = HandClock::new();
    let (server, mut door) = server(clock.handle(), 1, (1, 0));
    let first = door.accepted(Position(0), Ok(("first", PEER)));
    assert_eq!(who(first.as_ref()), Some("first"));
    assert!(door.accepted(Position(0), Ok(("second", PEER))).is_none());
    assert_eq!(server.rejected(), 1);
    let (server, mut door) = self::server(clock.handle(), 1, (0, 9));
    assert!(door.accepted(Position(0), Ok(("first", PEER))).is_none());
    assert_eq!(server.rejected(), 1);
}

#[test]
fn descriptor_refusal_backs_off_until_accept_and_never_delays_shutdown() {
    thread_local! {
        static NOW: Cell<Instant> = Cell::new(Instant::now());
    }
    #[cfg(unix)]
    let code = rustix::io::Errno::MFILE.raw_os_error();
    #[cfg(windows)]
    let code = 10024; // WSAEMFILE
    let shortage = || io::Error::from_raw_os_error(code);
    assert!(straumr_host::failure::exhausted(&shortage()));
    let (server, mut door) = server(HandClock::new().handle(), 2, (2, 0));
    door.host.sample = Some(|| NOW.get());
    door.accept_retry = Admission::default().accept_retry;
    let listener = crate::ListenerId(7);
    let ((), reports) = straumr_diagnostics::gather(|| {
        for ms in [25, 50, 100, 200, 400, 800, 1000, 1000, 1000] {
            assert!(door.accepted(Position(0), Err(shortage())).is_none());
            let end = NOW.get() + Duration::from_millis(ms);
            NOW.set(end - Duration::from_nanos(1));
            let paused = wait(&mut door);
            assert_eq!(paused.retry, Some(end));
            assert_eq!(open(&door, &paused), [1]);
            NOW.set(end);
            let ready = wait(&mut door);
            assert_eq!(open(&door, &ready), [1, 0]);
        }
    });
    assert_eq!(reports.len(), 1);
    assert!(matches!(reports[0].get::<crate::telemetry::Event>(),
        Some(crate::telemetry::Event::ServerAcceptRetry { listener: id, kind, .. })
        if id == listener && kind.kind == shortage().kind() && kind.raw == Some(code)));
    assert!(
        matches!(server.events.try_recv(), Ok(ListenerEvent::AcceptRetry { error, .. })
        if error.raw_os_error() == Some(code))
    );
    let _seat = door.accepted(Position(0), Ok(("ready", PEER))).unwrap();
    assert!(
        matches!(server.events.try_recv(), Ok(ListenerEvent::Recovered {
        from: Streak::Accept {listener: id}, .. }) if id == listener)
    );
    assert!(door.accepted(Position(0), Err(shortage())).is_none());
    assert_eq!(
        wait(&mut door).retry,
        Some(NOW.get() + Duration::from_millis(25))
    );
    assert!(matches!(
        server.events.try_recv(),
        Ok(ListenerEvent::AcceptRetry { .. })
    ));
    server.hall.shutdown();
    assert!(matches!(door.next(), Step::Close));
}

#[test]
fn the_listeners_take_turns_and_one_that_has_failed_has_none() {
    let clock = HandClock::new();
    let (server, mut door) = server(clock.handle(), 3, (9, 0));
    let mut seats = Vec::new();
    let now = wait(&mut door);
    assert_eq!(open(&door, &now), [0, 1, 2]);
    seats.push(door.accepted(Position(1), Ok(("a", PEER))));
    let now = wait(&mut door);
    assert!(now.retry.is_none());
    assert_eq!(open(&door, &now), [2, 0, 1]);

    // A failed peer takes its turn but leaves the listener ready.
    for _ in 0..2 {
        assert!(door.accepted(Position(2), Err(refused())).is_none());
        let now = wait(&mut door);
        assert!(now.retry.is_none());
        assert_eq!(open(&door, &now), [0, 1, 2]);
    }
    let told: Vec<_> = server.events.try_iter().collect();
    assert!(matches!(
        told[..],
        [ListenerEvent::AcceptRetry {
            listener: crate::ListenerId(9),
            ..
        }]
    ));
    // Even within the same streak a shortage must pause this listener.
    let shortage = io::ErrorKind::OutOfMemory.into();
    assert!(door.accepted(Position(2), Err(shortage)).is_none());
    let now = wait(&mut door);
    assert!(now.retry.is_some_and(|at| at > now.now));
    assert_eq!(open(&door, &now), [0, 1]);
    seats.push(door.accepted(Position(2), Ok(("b", PEER))));
    let told: Vec<_> = server.events.try_iter().collect();
    let from = Streak::Accept {
        listener: crate::ListenerId(9),
    };
    assert!(matches!(told[..], [ListenerEvent::Recovered { from: f, .. }] if f == from));

    // This one is gone, and the others keep their numbers.
    assert!(door.accepted(Position(0), Err(broken())).is_none());
    assert_eq!(server.closed.get(), 1);
    let told: Vec<_> = server.events.try_iter().collect();
    assert!(matches!(
        told[..],
        [ListenerEvent::AcceptFailed { listener: crate::ListenerId(7), ref error }] if error.raw_os_error() == broken().raw_os_error()
    ));
    let now = wait(&mut door);
    assert_eq!(open(&door, &now), [1, 2]);
    assert!(door.close().is_ok());
    assert_eq!(server.closed.get(), 3);
}

#[test]
fn the_drain_survives_a_listener_failure_and_a_closed_channel() {
    let clock = HandClock::new();
    let (server, mut door) = server(clock.handle(), 1, (1, 0));
    let term = server.begin();
    drop(server.events);
    let _busy = door.accepted(Position(0), Ok(("busy", PEER))).unwrap();
    assert!(door.accepted(Position(0), Err(broken())).is_none());
    let admission = term.close(door);
    clock.advance(STEP * 5);
    let Drain::Over(over) = term.drain(clock.time()) else {
        panic!("the drain deadline has passed")
    };
    let error = term.finish(admission, over).unwrap_err();
    assert_eq!(error.kind(), broken().kind());
    let failure = crate::blocking::ServeFailure::of(&error).unwrap();
    assert_eq!(failure.drain.reason(), crate::DrainReason::Expired);
    assert_eq!(failure.drain.survivors(), 1);
    let listener = failure
        .error
        .get_ref()
        .unwrap()
        .downcast_ref::<ListenerError>()
        .unwrap();
    assert_eq!(listener.listener(), crate::ListenerId(7));
    assert_eq!(listener.error().raw_os_error(), broken().raw_os_error());
}

#[test]
fn a_fatal_poll_error_keeps_its_system_code_and_the_drain() {
    let clock = HandClock::new();
    let (server, door) = server(clock.handle(), 1, (1, 0));
    let term = server.begin();
    term.close(door).unwrap();
    let Drain::Over(over) = term.drain(clock.time()) else {
        panic!("there are no connections")
    };
    let error = term.finish(Err(broken()), over).unwrap_err();
    let failure = crate::blocking::ServeFailure::of(&error).unwrap();
    assert_eq!(failure.error.raw_os_error(), broken().raw_os_error());
    assert_eq!(failure.drain, over);
}

/// Also if a stop comes before anybody has asked what to do next.
#[test]
fn the_error_of_the_last_listener_is_that_of_the_server() {
    for stop in [false, true] {
        let (server, mut door) = server(HandClock::new().handle(), 1, (1, 1));
        let _first = door.accepted(Position(0), Ok(("first", PEER)));
        assert!(door.accepted(Position(0), Ok(("second", PEER))).is_none());
        assert!(door.accepted(Position(0), Err(broken())).is_none());
        if stop {
            server.hall.shutdown();
        } else {
            assert!(matches!(door.next(), Step::Close));
        }
        let error = door.close().unwrap_err();
        assert_eq!(error.to_string(), "listener 7 could not accept");
        let told: Vec<_> = server.events.try_iter().collect();
        assert!(matches!(
            told[..],
            [
                ListenerEvent::AcceptFailed {
                    listener: crate::ListenerId(7),
                    ..
                },
                ListenerEvent::Rejected { .. }
            ]
        ));
    }
}

#[test]
fn the_clock_can_start_or_end_the_drain_during_a_budget_check() {
    let clock = HandClock::new();
    let (server, mut door) = server(clock.handle(), 1, (1, 0));
    let _first = door.accepted(Position(0), Ok(("first", PEER))).unwrap();
    let hall = &server.hall;
    let now = clock.time();
    let draining = hall.check(|| {
        hall.shutdown();
        now
    });
    assert_eq!(draining, Ok((now, Deadline::At(now + STEP * 5))));
    let aborted = hall.check(|| {
        hall.abort();
        now
    });
    assert_eq!(aborted, Err(Cancelled::Forced));
    assert_eq!(
        hall.check(|| panic!("already over")),
        Err(Cancelled::Forced)
    );
}

#[test]
fn nobody_gets_a_place_after_a_stop() {
    let (server, mut door) = server(HandClock::new().handle(), 1, (1, 1));
    server.hall.shutdown();
    assert!(door.accepted(Position(0), Ok(("first", PEER))).is_none());
    assert!(matches!(door.next(), Step::Close));
    assert!(door.close().is_ok());
    assert_eq!(server.rejected(), 1);
}

/// The clock panics while somebody waits and somebody new has just come.
#[test]
fn whoever_has_come_is_counted_however_the_server_ends() {
    thread_local! {
        static BROKEN: Cell<bool> = const { Cell::new(false) };
    }
    let clock = AskedClock::new(|| assert!(!BROKEN.get(), "test clock panic"));
    let (server, mut door) = server(clock.handle(), 1, (1, 1));
    let term = server.begin();
    let _first = door.accepted(Position(0), Ok(("first", PEER)));
    assert!(door.accepted(Position(0), Ok(("second", PEER))).is_none());
    BROKEN.set(true);
    let run = AssertUnwindSafe(|| {
        let _term = term;
        let mut door = door;
        drop(door.accepted(Position(0), Ok(("third", PEER))));
    });
    assert!(catch_unwind(run).is_err());
    assert_eq!(server.closed.get(), 1);
    let told: Vec<_> = server.events.try_iter().collect();
    assert!(matches!(
        told[..],
        [
            ListenerEvent::Rejected { total: 1, .. },
            ListenerEvent::Rejected {
                total: 2,
                reason: AdmissionRejection::DriverDropped,
                ..
            },
            ListenerEvent::Stopping {
                kind: crate::StopKind::Forced
            }
        ]
    ));
    assert_eq!(server.hall.lock().deadline(), Err(Cancelled::Forced));
}

/// The count and the cut are one step: a server that says it has left somebody behind has cut
/// him off.
#[test]
fn a_drain_ends_with_the_last_connection_or_cuts_it_off() {
    for late in [false, true] {
        // Of other tests, if they run on one thread.
        drop(WOKEN.take());
        let clock = HandClock::new();
        let (server, mut door) = server(clock.handle(), 1, (1, 0));
        let term = server.begin();
        let first = door.accepted(Position(0), Ok(("first", PEER)));
        term.close(door).unwrap();
        assert_eq!(server.closed.get(), 1);
        assert!(server.hall.token().stopping());
        let end = Deadline::At(clock.time() + STEP * 5);
        let Drain::Wait { until, count: 1 } = term.drain(clock.time()) else {
            panic!("there is one, and time")
        };
        assert_eq!(until, end);
        let first = if late {
            clock.advance(STEP * 5);
            first
        } else {
            drop(first);
            None
        };
        let Drain::Over(over) = term.drain(clock.time()) else {
            panic!("it is over")
        };
        assert_eq!(over.survivors(), usize::from(late));
        assert_eq!(
            over.reason(),
            if late {
                crate::DrainReason::Expired
            } else {
                crate::DrainReason::Clean
            }
        );
        // Nobody changes that any more.
        server.hall.abort();
        assert_eq!(
            server.hall.lock().deadline(),
            if late {
                Err(Cancelled::DrainExpired)
            } else {
                Ok(Deadline::Never)
            }
        );
        assert_eq!(
            term.finish(Ok(()), over).unwrap().survivors(),
            usize::from(late)
        );
        drop(first);
        let told = server.events.try_iter().map(|event| match event {
            ListenerEvent::Stopping { kind } => usize::from(kind == crate::StopKind::Forced),
            ListenerEvent::Drained { report } => 10 + report.survivors(),
            other => panic!("{other:?}"),
        });
        let woken = WOKEN.take();
        assert_eq!(woken, [Why::Stop, Why::Cut][..=usize::from(late)]);
        let expected: &[usize] = if late { &[0, 1, 11] } else { &[0, 10] };
        assert_eq!(told.collect::<Vec<_>>(), expected);
    }
}

#[test]
fn only_known_connection_failures_skip_the_pause() {
    for kind in [
        io::ErrorKind::ConnectionAborted,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::ConnectionRefused,
    ] {
        assert_eq!(accept_failure(&kind.into()), AcceptFailure::Peer);
    }
    assert_eq!(
        accept_failure(&io::Error::other("unknown")),
        AcceptFailure::Host
    );
    assert_eq!(accept_failure(&broken()), AcceptFailure::Listener);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_distinguishes_pending_errors_from_resource_pressure() {
    use rustix::io::Errno;
    for errno in [
        Errno::PERM,
        Errno::INTR,
        Errno::NFILE,
        Errno::MFILE,
        Errno::NETDOWN,
        Errno::NOPROTOOPT,
        Errno::HOSTDOWN,
        Errno::NONET,
        Errno::HOSTUNREACH,
        Errno::OPNOTSUPP,
        Errno::NETUNREACH,
        Errno::NOBUFS,
        Errno::NOMEM,
    ] {
        assert_eq!(
            accept_failure(&errno.into()),
            AcceptFailure::Host,
            "{errno}"
        );
    }
    for errno in [Errno::CONNABORTED, Errno::CONNRESET, Errno::PROTO] {
        assert_eq!(
            accept_failure(&errno.into()),
            AcceptFailure::Peer,
            "{errno}"
        );
    }
    for errno in [Errno::BADF, Errno::INVAL, Errno::NOTSOCK] {
        assert_eq!(accept_failure(&errno.into()), AcceptFailure::Listener);
    }
}

mod hall;
