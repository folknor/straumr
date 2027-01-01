//! A server on a loopback socket that belongs to one test.

use crate::{Peer, peer::next_client};
use std::{
    fmt, io,
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use straumr_test_wait::patience;
use straumr_test_wait::{PAUSE, end_of};

/// A serial or bounded concurrent server drains pending connections on
/// drop, for no longer than twice the shared patience. One that has to see a
/// number of clients is [`Expecting`]. As with end_of, a handler
/// that cannot be interrupted may outlive the failed test.
#[must_use]
pub struct Server {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

const MAX_HANDLERS: usize = 64;

impl Server {
    /// One connection after another, in the order in which they came.
    pub fn serial(listener: TcpListener, mut serve: impl FnMut(Peer) + Send + 'static) -> Self {
        Self::start(listener, None, move |socket| {
            serve(socket);
            Ok(())
        })
    }

    /// Each handler on its own thread, with bounded outstanding work.
    pub fn concurrent(listener: TcpListener, serve: impl Fn(Peer) + Send + Sync + 'static) -> Self {
        let serve = Arc::new(serve);
        let mut running = Handlers(Vec::new());
        Self::start(listener, None, move |socket| {
            if running.0.len() == MAX_HANDLERS {
                straumr_test_wait::eventually("a free test server worker", || {
                    running.0.iter().any(JoinHandle::is_finished)
                });
            }
            while let Some(index) = running.0.iter().position(JoinHandle::is_finished) {
                running
                    .0
                    .swap_remove(index)
                    .join()
                    .unwrap_or_else(|e| std::panic::resume_unwind(e));
            }
            let serve = Arc::clone(&serve);
            running.0.push(thread::spawn(move || serve(socket)));
            Ok(())
        })
    }

    fn start(
        listener: TcpListener,
        count: Option<usize>,
        mut serve: impl FnMut(Peer) -> io::Result<()> + Send + 'static,
    ) -> Self {
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            let mut left = count;
            let mut waiting = Instant::now();
            let mut draining = None;
            while left != Some(0) {
                let stopping = stopped.load(SeqCst);
                if stopping {
                    if count.is_some() {
                        return Ok(());
                    }
                    if draining.get_or_insert_with(Instant::now).elapsed() >= patience() {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "test listener did not drain",
                        ));
                    }
                }
                match next_client(
                    &listener,
                    straumr_base::time::Deadline::after(
                        straumr_base::time::Reading::system(),
                        PAUSE,
                    ),
                )? {
                    Some(socket) => {
                        serve(Peer::new(socket, patience()))?;
                        left = left.map(|n| n - 1);
                        waiting = Instant::now();
                    }
                    None if stopping => break,
                    None if count.is_some() && waiting.elapsed() >= patience() => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "missing test client",
                        ));
                    }
                    None => {}
                }
            }
            Ok(())
        });
        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    fn wait(&mut self, limit: Duration) -> io::Result<()> {
        match end_of(self.thread.take().unwrap(), limit) {
            Ok(Ok(result)) => result,
            Ok(Err(panic)) if !thread::panicking() => std::panic::resume_unwind(panic),
            Ok(Err(_)) => Ok(()),
            Err(_) => {
                self.stop.store(true, SeqCst);
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "test server did not finish",
                ))
            }
        }
    }
}

/// A script must have at least one client and the test must see its result.
#[must_use]
pub struct Expecting(Server);

impl Expecting {
    pub fn new(
        listener: TcpListener,
        count: std::num::NonZeroUsize,
        serve: impl FnMut(Peer) -> io::Result<()> + Send + 'static,
    ) -> Self {
        Self(Server::start(listener, Some(count.get()), serve))
    }

    pub fn address(&self) -> SocketAddr {
        self.0.address()
    }

    pub fn finish(mut self) -> io::Result<()> {
        self.0.wait(patience() * 2)
    }
}

impl Drop for Expecting {
    fn drop(&mut self) {
        if self.0.thread.is_some() && !thread::panicking() {
            panic!("expected clients were never verified");
        }
    }
}

struct Handlers(Vec<JoinHandle<()>>);
impl Drop for Handlers {
    fn drop(&mut self) {
        let mut failure = None;
        for handler in self.0.drain(..) {
            if let Err(error) = handler.join() {
                failure.get_or_insert(error);
            }
        }
        if let Some(error) = failure
            && !thread::panicking()
        {
            std::panic::resume_unwind(error);
        }
    }
}

impl fmt::Display for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.address.fmt(f)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.stop.store(true, SeqCst);
            let result = self.wait(patience() * 2);
            if !thread::panicking() {
                result.expect("test server failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        sync::Mutex,
    };

    fn listener() -> TcpListener {
        TcpListener::bind("127.0.0.1:0").unwrap()
    }

    #[test]
    #[should_panic(expected = "expected clients were never verified")]
    fn dropping_a_script_cannot_pass() {
        drop(Expecting::new(
            listener(),
            1.try_into().unwrap(),
            |_| Ok(()),
        ));
    }

    #[test]
    fn the_last_handler_must_succeed() {
        let server = Expecting::new(listener(), 1.try_into().unwrap(), |_| {
            Err(io::Error::other("missing request"))
        });
        drop(Peer::loopback(server.address()));
        assert_eq!(server.finish().unwrap_err().to_string(), "missing request");
    }

    /// Those that are in the queue when the test ends too.
    #[test]
    fn everybody_who_has_connected_is_served() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        for serial in [true, false] {
            let log = Arc::clone(&seen);
            let serve = move |mut peer: Peer| {
                let mut byte = [0];
                peer.read_exact(&mut byte).unwrap();
                log.lock().unwrap().push(byte[0]);
            };
            let server = if serial {
                Server::serial(listener(), serve)
            } else {
                Server::concurrent(listener(), serve)
            };
            for n in 0..9 {
                let mut peer = Peer::connect(server.address(), patience());
                peer.write_all(&[n]).unwrap();
            }
            drop(server);
            let mut seen = std::mem::take(&mut *seen.lock().unwrap());
            if !serial {
                seen.sort_unstable();
            }
            assert_eq!(seen, Vec::from_iter(0..9));
        }
    }

    #[test]
    fn a_blocked_handler_cannot_hold_the_join() {
        let (release, blocked) = std::sync::mpsc::channel();
        let (ready, started) = std::sync::mpsc::channel();
        let mut server = Server::serial(listener(), move |_| {
            ready.send(()).unwrap();
            blocked.recv().unwrap();
        });
        let peer = Peer::connect(server.address(), patience());
        started.recv_timeout(patience()).unwrap();
        server.stop.store(true, SeqCst);
        assert_eq!(
            server.wait(Duration::ZERO).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        release.send(()).unwrap();
        drop(peer);
    }

    #[test]
    #[should_panic(expected = "a concurrent handler")]
    fn a_concurrent_handler_fails_the_test() {
        let server = Server::concurrent(listener(), |_| panic!("a concurrent handler"));
        drop(Peer::connect(server.address(), patience()));
        drop(server);
    }

    #[test]
    #[should_panic(expected = "a handler")]
    fn a_handler_that_panics_fails_the_test() {
        let server = Server::serial(listener(), |_| panic!("a handler"));
        drop(Peer::connect(server.address(), patience()));
    }
}
