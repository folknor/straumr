use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant};
use straumr_server::{PeerError, Response, blocking::*};

const POST: &[u8] = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nx";
const TIME: Duration = Duration::from_secs(3);
type Answer = Decision<fn(Result<Vec<u8>, BodyError>, &Context<'_>) -> Result<Response, Cancelled>>;

fn server() -> Server {
    Server::bind(
        "127.0.0.1:0",
        Config {
            cancel_on_disconnect: true,
            ..Config::default()
        },
    )
    .unwrap()
}

fn client(s: &Server) -> TcpStream {
    let c = TcpStream::connect(s.local_addr().unwrap()).unwrap();
    c.set_read_timeout(Some(TIME)).unwrap();
    c.set_write_timeout(Some(TIME)).unwrap();
    c
}

struct Permit(Arc<AtomicBool>);
impl Drop for Permit {
    fn drop(&mut self) {
        assert!(self.0.swap(false, Ordering::SeqCst));
    }
}

type Job = (Permit, mpsc::Sender<()>);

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

#[cfg(target_os = "linux")]
#[test]
fn reset_during_wait_releases_admission() {
    exercise(End::Reset, false);
}

fn exercise(end: End, claim: bool) {
    let s = Server::bind(
        "127.0.0.1:0",
        Config {
            transport: straumr_server::TransportConfig {
                connection_timeout: (end == End::Deadline).then_some(Duration::from_secs(1)),
                ..Default::default()
            },
            cancel_on_disconnect: true,
            ..Config::default()
        },
    )
    .unwrap();
    let stop = s.shutdown_handle();
    let mut c = client(&s);
    let (event, events) = mpsc::sync_channel(4);
    let s = s.with_events(event);
    let queue = Arc::new(Mutex::new(None::<Job>));
    let held = Arc::new(AtomicBool::new(false));
    let (enqueue, queued) = mpsc::channel();
    let (drop_tx, dropped) = mpsc::channel();
    let jobs = std::sync::Arc::<_>::clone(&queue);
    let permit = std::sync::Arc::<_>::clone(&held);
    let join = thread::spawn(move || {
        s.serve_with_context(move |_, head| {
            assert_eq!(head.id(), 1);
            let jobs = std::sync::Arc::<_>::clone(&jobs);
            let held = std::sync::Arc::<_>::clone(&permit);
            let enqueue = enqueue.clone();
            let drop_tx = drop_tx.clone();
            Decision::ReadBody(move |body: Result<Vec<u8>, BodyError>, ctx: &Context<'_>| {
                assert_eq!(body.unwrap(), b"x");
                ctx.check()?;
                let (send, rx) = mpsc::channel();
                held.store(true, Ordering::SeqCst);
                *jobs.lock().unwrap() = Some((Permit(held), send));
                let _waiting = Waiting(jobs, drop_tx);
                enqueue.send(()).unwrap();
                assert_eq!(ctx.wait(&rx, Instant::now() + TIME * 2)?, Wait::Ready(()));
                Ok(Response::new(straumr_server::FinalStatus::OK))
            })
        })
        .unwrap()
    });
    // On Linux closing with an unread interim reply resets the socket.
    if end == End::Reset {
        c.write_all(
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nExpect: 100-continue\r\n\r\nx",
        )
        .unwrap();
    } else {
        c.write_all(POST).unwrap();
    }
    queued.recv_timeout(TIME).unwrap();
    let claimed = claim.then(|| queue.lock().unwrap().take().unwrap());
    match end {
        End::Abort => stop.abort(),
        End::Deadline => {}
        End::Reset => drop(c),
        End::Reply => {
            claimed.as_ref().unwrap().1.send(()).unwrap();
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
    assert!(!dropped.recv_timeout(TIME).unwrap());
    assert!(queue.lock().unwrap().is_none());
    assert_eq!(held.load(Ordering::SeqCst), claim);
    drop(claimed);
    assert!(!held.load(Ordering::SeqCst));
    stop.shutdown();
    join.join().unwrap();
    assert_eq!(stop.wait(TIME), 0);
    use std::io::ErrorKind;
    let expected = match end {
        End::Fin | End::BufferedFin => Some((Phase::Completion, ErrorKind::ConnectionAborted)),
        End::Reset => Some((Phase::Completion, ErrorKind::ConnectionReset)),
        End::Deadline => Some((Phase::Connection, ErrorKind::TimedOut)),
        End::Abort => Some((Phase::Completion, ErrorKind::ConnectionAborted)),
        End::Reply => None,
    };
    if let Some(expected) = expected {
        let event = events.recv_timeout(TIME).unwrap();
        match event {
            ListenerEvent::Failure {
                phase,
                error,
                cause,
                ..
            } => {
                let reason = match end {
                    End::Abort => Cancelled::Forced,
                    End::Deadline => Cancelled::ConnectionDeadline,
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
        s.serve_with_context(|_, _| -> Answer {
            Decision::ReadBody(|body, ctx| {
                assert!(matches!(
                    body,
                    Err(BodyError::Malformed(PeerError::UnexpectedEof))
                ));
                ctx.check()?;
                Ok(Response::new(straumr_server::FinalStatus::BAD_REQUEST))
            })
        })
        .unwrap()
    });
    c.write_all(&POST[..POST.len() - 1]).unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 400 "));
    stop.shutdown();
    assert_eq!(join.join().unwrap(), 0);
}

#[test]
fn swallowed_cancellation_cannot_send_a_response() {
    let s = server();
    let stop = s.shutdown_handle();
    let mut c = client(&s);
    let (tx, ready) = mpsc::channel();
    let join = thread::spawn(move || {
        s.serve_with_context(move |_, _| {
            let tx = tx.clone();
            Decision::ReadBody(move |_, ctx: &Context<'_>| {
                let (_send, rx) = mpsc::channel::<()>();
                tx.send(()).unwrap();
                assert!(ctx.wait(&rx, Instant::now() + TIME).is_err());
                Ok(Response::new(straumr_server::FinalStatus::OK))
            })
        })
        .unwrap()
    });
    c.write_all(POST).unwrap();
    ready.recv_timeout(TIME).unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    assert!(out.is_empty());
    stop.shutdown();
    assert_eq!(join.join().unwrap(), 0);
}

#[test]
fn wait_distinguishes_reply_expiry_and_worker_side_discard() {
    let s = server();
    let stop = s.shutdown_handle();
    let mut c = client(&s);
    let join = thread::spawn(move || {
        s.serve_with_context(|_, _| -> Answer {
            Decision::ReadBody(|_, ctx| {
                let (tx, rx) = mpsc::channel();
                let deadline = Instant::now();
                assert_eq!(ctx.wait(&rx, deadline)?, Wait::Expired);
                tx.send(1).unwrap();
                drop(tx);
                assert_eq!(ctx.wait(&rx, deadline)?, Wait::Ready(1));
                assert_eq!(ctx.wait(&rx, deadline)?, Wait::Closed);
                Ok(Response::new(straumr_server::FinalStatus::NO_CONTENT))
            })
        })
        .unwrap()
    });
    c.write_all(POST).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    assert!(out.starts_with(b"HTTP/1.1 204 "));
    stop.shutdown();
    assert_eq!(join.join().unwrap(), 0);
}
