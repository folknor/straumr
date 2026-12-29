//! Bounded loopback peers shared by the success and failure tests.

use std::{
    io::{self, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    thread,
    time::Instant,
};
use straumr_test_support::{Peer, patience};

pub use straumr_test_support::accept_until;

fn allow_disconnect(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::NotConnected
            ) =>
        {
            Ok(())
        }
        result => result,
    }
}

pub type Served = thread::JoinHandle<io::Result<()>>;

/// The clients make their attempts in order. Each gets its own bound.
pub fn serve(
    count: usize,
    mut handle: impl FnMut(TcpStream) -> io::Result<()> + Send + 'static,
) -> (SocketAddr, Served) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let task = thread::spawn(move || {
        for _ in 0..count {
            let socket = accept_until(&listener, Instant::now() + patience())?;
            handle(socket)?;
        }
        Ok(())
    });
    (address, task)
}

pub fn tunnel(origin: SocketAddr, count: usize) -> (SocketAddr, Served) {
    serve(count, move |socket| {
        let mut peer = Peer::new(socket, patience());
        let head = straumr_test_support::receive_head(&mut peer).complete()?;
        let expected = format!("CONNECT localhost:{} HTTP/1.1\r\n", origin.port());
        if !head.starts_with(expected.as_bytes()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected CONNECT request line",
            ));
        }
        let mut upstream = Peer::new(TcpStream::connect_timeout(&origin, patience())?, patience());
        peer.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        let mut output = peer.try_clone()?;
        let mut input = upstream.try_clone()?;
        thread::scope(|scope| {
            let reply = scope.spawn(move || {
                let copied = io::copy(&mut input, &mut output).map(|_| ());
                let shutdown = output.shutdown(Shutdown::Write);
                allow_disconnect(copied).and(allow_disconnect(shutdown))
            });
            let copied = io::copy(&mut peer, &mut upstream).map(|_| ());
            let shutdown = upstream.shutdown(Shutdown::Write);
            let replied = reply.join().expect("CONNECT reply worker panicked");
            allow_disconnect(copied)
                .and(allow_disconnect(shutdown))
                .and(replied)
        })
    })
}
