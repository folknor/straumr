//! A server on a loopback socket that belongs to one test.

use crate::{Peer, patience};
use std::{
    fmt, io,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

/// Ends with the test: dropping it serves whoever has connected by then and waits for every
/// handler. A handler that panics fails the test, unless that fails already. Each socket has
/// [`patience`] for one read and for one write.
pub struct Server {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    /// One connection after another, in the order in which they came.
    pub fn serial(listener: TcpListener, mut serve: impl FnMut(Peer) + Send + 'static) -> Self {
        Self::start(listener, move |listener, stop| {
            while let Some(socket) = next(listener, stop) {
                serve(Peer::new(socket, patience()));
            }
        })
    }

    /// Every connection on a thread of its own.
    pub fn concurrent(listener: TcpListener, serve: impl Fn(Peer) + Send + Sync + 'static) -> Self {
        Self::start(listener, move |listener, stop| {
            let serve = &serve;
            thread::scope(|scope| {
                while let Some(socket) = next(listener, stop) {
                    scope.spawn(move || serve(Peer::new(socket, patience())));
                }
            });
        })
    }

    fn start(
        listener: TcpListener,
        run: impl FnOnce(&TcpListener, &AtomicBool) + Send + 'static,
    ) -> Self {
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::spawn(move || run(&listener, &stopped));
        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

/// Nobody once it has been told to stop and the queue is empty after that.
fn next(listener: &TcpListener, stop: &AtomicBool) -> Option<TcpStream> {
    loop {
        let stopping = stop.load(SeqCst);
        match listener.accept() {
            Ok((socket, _)) => return Some(socket),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if stopping {
                    return None;
                }
                // real-time: the pause between two looks at the queue.
                thread::sleep(Duration::from_millis(1));
            }
            // The second is somebody who left before he was accepted.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                ) => {}
            Err(error) => panic!("accept failed: {error}"),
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
        self.stop.store(true, SeqCst);
        if let Some(Err(panic)) = self.thread.take().map(JoinHandle::join)
            && !thread::panicking()
        {
            std::panic::resume_unwind(panic);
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
    #[should_panic(expected = "a handler")]
    fn a_handler_that_panics_fails_the_test() {
        let server = Server::serial(listener(), |_| panic!("a handler"));
        drop(Peer::connect(server.address(), patience()));
    }
}
