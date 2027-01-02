use std::io::{Read, Write};
use std::net::Shutdown;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc,
};
use std::thread;
use std::time::Duration;
use straumr_base::time::Timeout;
use straumr_server::{
    Cancelled, FailureCause, HttpRule, ListenerEvent, NonZeroDuration, Phase, ReceiveError,
    Response, blocking::*,
};
use straumr_test_host::{AskedClock, Peer};
use straumr_test_support::HandClock;
use straumr_test_wait::{eventually, patience};

use crate::support;

const POST: &[u8] = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx";
type Answer =
    Decision<fn(Result<Vec<u8>, ReceiveError>, &Context<'_>) -> Result<Response, Cancelled>>;

fn server() -> Server {
    Server::bind("127.0.0.1:0", Config::default()).unwrap()
}

fn client(s: &Server) -> Peer {
    Peer::loopback(s.local_addr().unwrap())
}

struct Permit(Arc<AtomicBool>);
impl Drop for Permit {
    fn drop(&mut self) {
        assert!(self.0.swap(false, Ordering::SeqCst));
    }
}

type Job = (Permit, ReplySender<()>);

struct Waiting(Arc<Mutex<Option<Job>>>, mpsc::Sender<bool>);
impl Drop for Waiting {
    fn drop(&mut self) {
        // Claim and withdrawal compete for the very same payload.
        self.0.lock().unwrap().take();
        self.1.send(thread::panicking()).unwrap();
    }
}

#[derive(Clone, Copy, PartialEq)]
enum End {
    Fin,
    BufferedFin,
    Reset,
    Abort,
    Deadline,
    Reply,
}

#[test]
fn waiting_drop_withdraws_unclaimed_jobs() {
    for end in [End::Fin, End::BufferedFin, End::Abort, End::Deadline] {
        exercise(end, false);
    }
}

#[test]
fn waiting_drop_preserves_claimed_jobs() {
    for end in [
        End::Fin,
        End::BufferedFin,
        End::Abort,
        End::Deadline,
        End::Reply,
    ] {
        exercise(end, true);
    }
}

#[test]
fn reset_during_wait_releases_admission() {
    exercise(End::Reset, false);
}

fn exercise(end: End, claim: bool) {
    const TOTAL: Duration = Duration::from_secs(1);
    let clock = HandClock::new();
    let s = Server::bind(
        "127.0.0.1:0",
        Config {
            transport: straumr_server::TransportConfig {
                clocks: straumr_server::Clocks {
                    monotonic: (end == End::Deadline).then(|| clock.handle()),
                    ..Default::default()
                },
                connection_timeout: if end == End::Deadline {
                    Timeout::After(TOTAL)
                } else {
                    Timeout::Off
                },
                ..Default::default()
            },
            ..Config::default()
        },
    )
    .unwrap();
    let stop = s.shutdown_handle();
    let mut c = if end == End::Reset {
        Peer::connect_to_reset(s.local_addr().unwrap(), patience())
    } else {
        client(&s)
    };
    let (event, events) = mpsc::sync_channel(4);
    let s = s.with_events(event);
    let queue = Arc::new(Mutex::new(None::<Job>));
    let held = Arc::new(AtomicBool::new(false));
    let (enqueue, queued) = mpsc::channel();
    let (drop_tx, dropped) = mpsc::channel();
    let jobs = std::sync::Arc::<_>::clone(&queue);
    let permit = std::sync::Arc::<_>::clone(&held);
    let join = thread::spawn(move || {
        s.serve_with_context(
            if end == End::BufferedFin {
                Monitoring::Disconnect(Disconnect::default())
            } else {
                watching(true)
            },
            move |_, head| {
                assert!(head.id().is_some());
                let jobs = std::sync::Arc::<_>::clone(&jobs);
                let held = std::sync::Arc::<_>::clone(&permit);
                let enqueue = enqueue.clone();
                let drop_tx = drop_tx.clone();
                Decision::ReadBody(
                    move |body: Result<Vec<u8>, ReceiveError>, ctx: &Context<'_>| {
                        assert_eq!(body.unwrap(), b"x");
                        ctx.check()?;
                        let (send, rx) = reply_channel();
                        held.store(true, Ordering::SeqCst);
                        *jobs.lock().unwrap() = Some((Permit(held), send));
                        let _waiting = Waiting(jobs, drop_tx);
                        enqueue.send(()).unwrap();
                        assert_eq!(
                            ctx.wait(&rx, ctx.now() + support::BEYOND)?,
                            Wait::Ready(())
                        );
                        Ok(Response::new(straumr_server::FinalStatus::OK))
                    },
                )
            },
        )
        .unwrap()
    });
    c.write_all(POST).unwrap();
    queued.recv_timeout(patience()).unwrap();
    // Withdrawal may only start once the job is in the intended hands.
    let claimed = claim.then(|| queue.lock().unwrap().take().unwrap());
    let (claimed, mut reply) = claimed.unzip();
    match end {
        End::Abort => stop.abort(),
        End::Deadline => clock.advance(TOTAL),
        End::Reset => drop(c),
        End::Reply => {
            reply.take().unwrap().send(()).unwrap();
            let mut out = Vec::new();
            c.read_to_end(&mut out).unwrap();
            assert!(out.starts_with(b"HTTP/1.1 200 "));
        }
        End::Fin | End::BufferedFin => {
            if end == End::BufferedFin {
                c.write_all(&vec![1; 150_000]).unwrap();
            }
            c.shutdown(Shutdown::Write).unwrap();
        }
    }
    assert!(!dropped.recv_timeout(patience()).unwrap());
    assert!(queue.lock().unwrap().is_none());
    assert_eq!(held.load(Ordering::SeqCst), claim);
    drop(claimed);
    assert!(!held.load(Ordering::SeqCst));
    stop.shutdown();
    straumr_test_wait::joined("server", patience(), join);
    assert_eq!(stop.wait(Timeout::After(patience())), 0);
    use std::io::ErrorKind;
    let expected = match end {
        End::Fin | End::BufferedFin => Some((Phase::Completion, ErrorKind::ConnectionAborted)),
        End::Reset => Some((Phase::Completion, ErrorKind::ConnectionReset)),
        End::Deadline => Some((Phase::Connection, ErrorKind::TimedOut)),
        End::Abort => Some((Phase::Completion, ErrorKind::ConnectionAborted)),
        End::Reply => None,
    };
    let mut events = support::without_the_end(events);
    if let Some(expected) = expected {
        match events.remove(0) {
            ListenerEvent::Failure {
                phase,
                error,
                cause,
                ..
            } => {
                let reason = match end {
                    End::Abort => Cancelled::Forced,
                    End::Deadline => Cancelled::ConnectionDeadline,
                    End::Fin | End::BufferedFin => Cancelled::InputEnded,
                    _ => Cancelled::PeerDisconnected(expected.1),
                };
                assert_eq!(cause, FailureCause::Cancelled(reason));
                assert_eq!((phase, error.kind()), expected);
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn truncated_upload_is_a_body_error_even_when_monitoring() {
    let s = server();
    let stop = s.shutdown_handle();
    let mut c = client(&s);
    let join = thread::spawn(move || {
        s.serve_with_context(
            Monitoring::Disconnect(Disconnect::default()),
            |_, _| -> Answer {
                Decision::ReadBody(|body, ctx| {
                    assert!(matches!(
                        body,
                        Err(ReceiveError::Peer(HttpRule::UnexpectedEof))
                    ));
                    ctx.check()?;
                    Ok(Response::new(straumr_server::FinalStatus::BAD_REQUEST))
                })
            },
        )
        .unwrap()
    });
    c.write_all(&POST[..POST.len() - 1]).unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 400 "));
    stop.shutdown();
    assert_eq!(
        straumr_test_wait::joined("server", patience(), join).survivors(),
        0
    );
}

#[test]
fn swallowed_cancellation_cannot_send_a_response() {
    let s = server();
    let stop = s.shutdown_handle();
    let mut c = client(&s);
    let (tx, ready) = mpsc::channel();
    let join = thread::spawn(move || {
        s.serve_with_context(
            Monitoring::Disconnect(Disconnect::default()),
            move |_, _| {
                let tx = tx.clone();
                Decision::ReadBody(move |_, ctx: &Context<'_>| {
                    let (_send, rx) = reply_channel::<()>();
                    tx.send(()).unwrap();
                    assert!(
                        ctx.wait(&rx, straumr_base::time::Reading::system() + support::BEYOND)
                            .is_err()
                    );
                    Ok(Response::new(straumr_server::FinalStatus::OK))
                })
            },
        )
        .unwrap()
    });
    c.write_all(POST).unwrap();
    ready.recv_timeout(patience()).unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    assert!(out.is_empty());
    stop.shutdown();
    assert_eq!(
        straumr_test_wait::joined("server", patience(), join).survivors(),
        0
    );
}

#[test]
fn wait_distinguishes_reply_expiry_and_worker_side_discard() {
    let s = server();
    let stop = s.shutdown_handle();
    let mut c = client(&s);
    let join = thread::spawn(move || {
        s.serve_with_context(
            Monitoring::Disconnect(Disconnect::default()),
            |_, _| -> Answer {
                Decision::ReadBody(|_, ctx| {
                    let (tx, rx) = reply_channel();
                    let deadline = straumr_base::time::Reading::system();
                    assert_eq!(ctx.wait(&rx, deadline)?, Wait::Expired);
                    tx.send(1).unwrap();
                    assert_eq!(ctx.wait(&rx, deadline)?, Wait::Ready(1));
                    assert_eq!(ctx.wait(&rx, deadline)?, Wait::Closed);
                    Ok(Response::new(straumr_server::FinalStatus::NO_CONTENT))
                })
            },
        )
        .unwrap()
    });
    c.write_all(POST).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 204 "));
    stop.shutdown();
    assert_eq!(
        straumr_test_wait::joined("server", patience(), join).survivors(),
        0
    );
}

/// A server whose handlers wait for an answer that `replies` has the other end of, until
/// `deadline` from then on. They say what came of it.
struct Waits {
    server: support::Running,
    replies: mpsc::Receiver<ReplySender<()>>,
    waited: mpsc::Receiver<Result<Wait<()>, Cancelled>>,
}
impl Waits {
    fn start(config: Config, monitoring: Monitoring, deadline: Duration) -> Self {
        Self::serve(
            Server::bind("127.0.0.1:0", config).unwrap(),
            monitoring,
            deadline,
        )
    }
    fn serve(server: Server, monitoring: Monitoring, deadline: Duration) -> Self {
        let (addr, stop) = (server.local_addr().unwrap(), server.shutdown_handle());
        let (reply, replies) = mpsc::channel();
        let (tell, waited) = mpsc::channel();
        let serve = move || {
            let served = server.serve_with_context(monitoring, move |_, _| {
                let (reply, tell) = (reply.clone(), tell.clone());
                Decision::ReadBody(move |_: Result<_, _>, ctx: &Context<'_>| {
                    let (sender, replied) = reply_channel();
                    let end = ctx.now() + deadline;
                    reply.send(sender).unwrap();
                    let waited = ctx.wait(&replied, end);
                    let answer = waited.as_ref().map(drop).map_err(|reason| *reason);
                    tell.send(waited).unwrap();
                    answer.map(|()| Response::new(straumr_server::FinalStatus::OK))
                })
            });
            served.unwrap().survivors()
        };
        Self {
            server: support::Running::on_thread(addr, stop, serve),
            replies,
            waited,
        }
    }
    /// A client whose request waits, and who can answer it.
    fn enter(&self) -> (Peer, ReplySender<()>) {
        let peer = self.server.send(POST);
        (peer, self.replies.recv_timeout(patience()).unwrap())
    }
    #[track_caller]
    fn ends_with(&self, expected: Result<Wait<()>, Cancelled>) {
        assert_eq!(self.waited.recv_timeout(patience()), Ok(expected));
    }
    /// The server counts a handler that it has cut off, if that is still on its way out.
    #[track_caller]
    fn over(self) {
        self.server.stop();
        assert_eq!(self.server.stop.wait(Timeout::After(patience())), 0);
        let _left = self.server.ended();
    }
}
fn watching(watched: bool) -> Monitoring {
    if watched {
        Monitoring::Disconnect(Disconnect {
            poll_interval: NonZeroDuration::new(support::BEYOND).unwrap(),
        })
    } else {
        Monitoring::Off
    }
}

/// Every look asks the clock. On Windows a wait for the socket is made in steps.
#[test]
fn whoever_waits_or_rests_sleeps_until_there_is_something() {
    let asked = Arc::<AtomicUsize>::default();
    let count = Arc::clone(&asked);
    let clock = AskedClock::new(move || {
        count.fetch_add(1, Ordering::Relaxed);
    });
    let sleeps = |what: &str| {
        eventually(what, || {
            let before = asked.load(Ordering::Relaxed);
            // real-time: it is about what does not happen, and even ten looks a second show.
            thread::sleep(Duration::from_millis(500));
            asked.load(Ordering::Relaxed) == before
        });
    };
    for watched in [false, true] {
        let mut config = Config::default();
        config.transport.clocks.monotonic = Some(clock.handle());
        config.exchange.head_timeouts.head = Timeout::After(support::BEYOND);
        let waits = Waits::start(
            config,
            if watched {
                Monitoring::Disconnect(Disconnect::default())
            } else {
                Monitoring::Off
            },
            support::BEYOND,
        );
        let (mut peer, reply) = waits.enter();
        sleeps("a handler that sleeps");
        reply.send(()).unwrap();
        waits.ends_with(Ok(Wait::Ready(())));
        let mut out = Vec::new();
        peer.read_to_end(&mut out).unwrap();
        assert!(out.starts_with(b"HTTP/1.1 200 "));
        if !cfg!(windows) {
            let mut half = waits.server.send(&POST[..9]);
            support::until_open(&waits.server.stop.stats(), 1, 0);
            sleeps("a connection that rests");
            waits.server.stop();
            assert!(support::until_over(&mut half).is_empty());
        }
        waits.server.finish();
    }
}

/// The accept loop waits for the end of the drain time, and so does the handler once the stop has
/// reached it.
fn until_both_wait(clock: &HandClock, left: Duration) {
    eventually("both", || {
        let end = clock.time() + left;
        clock.pending().iter().filter(|at| **at == end).count() == 2
    });
}

/// Nothing but the wake of each ends the wait: the clock is moved by hand, and the client is still
/// there.
#[test]
fn a_wait_ends_by_the_clock_of_the_server() {
    const SOON: Duration = Duration::from_secs(60);
    let far = support::BEYOND;
    for watched in [false, true] {
        for (deadline, connection, drain, expected) in [
            (SOON, far, far, Ok(Wait::Expired)),
            (far, SOON, far, Err(Cancelled::ConnectionDeadline)),
            (far, far * 2, SOON, Err(Cancelled::DrainExpired)),
        ] {
            let clock = HandClock::new();
            let mut config = Config::default();
            config.transport.clocks.monotonic = Some(clock.handle());
            config.transport.connection_timeout = Timeout::After(connection);
            config.admission.drain_timeout = Timeout::After(drain);
            let waits = Waits::start(config, watching(watched), deadline);
            let (_peer, _reply) = waits.enter();
            if drain == SOON {
                eventually("a wait", || {
                    clock.waiting(straumr_test_support::Wait::One(far))
                });
                waits.server.stop();
                until_both_wait(&clock, SOON);
            } else {
                eventually("a wait", || {
                    clock.waiting(straumr_test_support::Wait::One(SOON))
                });
            }
            clock.advance(SOON);
            waits.ends_with(expected);
            waits.over();
        }
    }
}

#[test]
fn an_abort_ends_a_wait_that_a_stop_has_left_its_time() {
    for watched in [false, true] {
        let mut config = Config::default();
        let clock = HandClock::new();
        config.transport.clocks.monotonic = Some(clock.handle());
        config.admission.drain_timeout = Timeout::After(support::BEYOND);
        let waits = Waits::start(config, watching(watched), support::BEYOND * 2);
        let (_peer, _reply) = waits.enter();
        eventually("a wait", || {
            clock.waiting(straumr_test_support::Wait::One(support::BEYOND * 2))
        });
        waits.server.stop();
        until_both_wait(&clock, support::BEYOND);
        assert!(waits.waited.try_recv().is_err());
        waits.server.stop.abort();
        waits.ends_with(Err(Cancelled::Forced));
        waits.over();
    }
}

#[test]
fn an_answer_or_the_end_of_the_job_wakes_the_handler() {
    for watched in [false, true] {
        for answers in [false, true] {
            let clock = HandClock::new();
            let mut config = Config::default();
            config.transport.clocks.monotonic = Some(clock.handle());
            let waits = Waits::start(config, watching(watched), support::BEYOND);
            let (_peer, reply) = waits.enter();
            // It has looked, and nothing else will wake it.
            eventually("a wait", || {
                clock.waiting(straumr_test_support::Wait::One(support::BEYOND))
            });
            if answers {
                reply.send(()).unwrap();
                waits.ends_with(Ok(Wait::Ready(())));
            } else {
                drop(reply);
                waits.ends_with(Ok(Wait::Closed));
            }
            waits.server.finish();
        }
    }
}

/// The server is aborted as the wait looks for that, and the answer comes behind it.
#[test]
fn an_answer_that_comes_after_an_abort_is_too_late() {
    // Only the thread that waits is to find the clock like this. Others ask it too.
    type Late = (thread::ThreadId, ShutdownHandle, ReplySender<()>);
    let late = Arc::new(Mutex::new(None::<Late>));
    let comes = Arc::clone(&late);
    let clock = AskedClock::new(move || {
        let here = thread::current().id();
        let come = comes.lock().unwrap().take_if(|(waits, ..)| *waits == here);
        if let Some((_, stop, reply)) = come {
            stop.abort();
            reply.send(()).unwrap();
        }
    });
    let mut config = Config::default();
    config.transport.clocks.monotonic = Some(clock.handle());
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let (addr, stop) = (server.local_addr().unwrap(), server.shutdown_handle());
    let (tell, told) = mpsc::channel();
    let aborts = stop.clone();
    let serve = move || {
        let served = server.serve_with_context(Monitoring::Off, move |_, _| {
            let (late, stop, tell) = (Arc::clone(&late), aborts.clone(), tell.clone());
            Decision::ReadBody(move |_: Result<_, _>, ctx: &Context<'_>| {
                let (reply, replied) = reply_channel();
                let end = ctx.now() + support::BEYOND;
                *late.lock().unwrap() = Some((thread::current().id(), stop, reply));
                let waited = ctx.wait(&replied, end);
                tell.send(waited.as_ref().err().copied()).unwrap();
                waited.map(|_| Response::new(straumr_server::FinalStatus::OK))
            })
        });
        served.unwrap().survivors()
    };
    let server = support::Running::on_thread(addr, stop, serve);
    let _peer = server.send(POST);
    assert_eq!(told.recv_timeout(patience()), Ok(Some(Cancelled::Forced)));
    assert_eq!(server.stop.wait(Timeout::After(patience())), 0);
    let _left = server.ended();
}

/// It is left alone for an hour then, and the answer comes all the same.
#[test]
fn a_client_that_sends_on_keeps_no_answer_back() {
    let waits = Waits::start(Config::default(), watching(true), support::BEYOND);
    let (mut peer, reply) = waits.enter();
    let mut sender = peer.try_clone().unwrap();
    let (started, sending_now) = mpsc::channel();
    let sending = thread::spawn(move || {
        sender.write_all(&[1; 1024]).unwrap();
        started.send(()).unwrap();
        while sender.write_all(&[1; 1024]).is_ok() {}
    });
    sending_now.recv_timeout(patience()).unwrap();
    assert!(waits.waited.try_recv().is_err());
    reply.send(()).unwrap();
    waits.ends_with(Ok(Wait::Ready(())));
    let mut head = [0; 12];
    peer.read_exact(&mut head).unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");
    // The server can already have reset the connection while discarding
    // the extra input. Let it close the socket and release the writer.
    waits.server.finish();
    straumr_test_wait::joined("sending", patience(), sending);
}

/// More handlers than there are spare bells, round after round, so that each gets one that
/// others have had.
#[test]
fn many_wait_one_after_the_other() {
    let mut config = Config::default();
    config.admission.max_connections = 64;
    let waits = Waits::start(config, watching(true), support::BEYOND);
    for round in 0..4 {
        let all: Vec<_> = (0..48).map(|_| waits.enter()).collect();
        for (at, (peer, reply)) in all.into_iter().enumerate() {
            if (at + round) % 3 == 0 {
                drop(peer);
                waits.ends_with(Err(Cancelled::InputEnded));
            } else {
                reply.send(()).unwrap();
                waits.ends_with(Ok(Wait::Ready(())));
            }
        }
        support::until_open(&waits.server.stop.stats(), 0, 0);
    }
    waits.server.finish();
}

/// The goodbye of TLS comes behind more than one look takes, and TLS can have read it from the
/// socket by then, which says nothing any more. The client keeps the connection open.
#[cfg(feature = "tls")]
#[test]
fn a_goodbye_behind_other_records_ends_the_wait() {
    use straumr_tls::{TlsStream, tls::ClientPolicy, tls::Connection};
    let id = straumr_server::tls::Identity::self_signed_loopback(&["localhost"]).unwrap();
    let config = Config::default();
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let server = server.with_tls(straumr_server::tls::Acceptor::new(id.clone()).unwrap());
    let waits = Waits::serve(
        server,
        Monitoring::Disconnect(Disconnect::default()),
        support::BEYOND,
    );
    let trust = support::trusting(ClientPolicy::public(), &id);
    let trust = trust.build().unwrap();
    for more in [0, 1, 60_000, 66_000, 150_000] {
        let peer = waits.server.connect();
        let mut peer = TlsStream::new(peer, Connection::client(&trust).unwrap()).unwrap();
        peer.write_all(POST).unwrap();
        let _reply = waits.replies.recv_timeout(patience()).unwrap();
        peer.write_all(&vec![1; more]).unwrap();
        peer.close().unwrap();
        waits.ends_with(Err(Cancelled::InputEnded));
    }
    waits.server.finish();
}
