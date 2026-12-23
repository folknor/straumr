//! Bounded loopback peers shared by the success and failure tests.

use std::{
    io::{self, BufRead, BufReader, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

pub const LIMIT: Duration = Duration::from_secs(5);

pub fn socket_timeouts(socket: &TcpStream) -> io::Result<()> {
    socket.set_read_timeout(Some(LIMIT))?;
    socket.set_write_timeout(Some(LIMIT))
}

pub fn accept_until(listener: &TcpListener, deadline: Instant) -> io::Result<TcpStream> {
    listener.set_nonblocking(true)?;
    loop {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(false)?;
                return Ok(socket);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "test peer did not connect",
                    ));
                }
                thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            Err(error) => return Err(error),
        }
    }
}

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

pub type Peer = thread::JoinHandle<io::Result<()>>;

/// The clients make their attempts in order. Each gets its own bound.
pub fn serve(
    count: usize,
    mut handle: impl FnMut(TcpStream) -> io::Result<()> + Send + 'static,
) -> (SocketAddr, Peer) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let task = thread::spawn(move || {
        for _ in 0..count {
            let socket = accept_until(&listener, Instant::now() + LIMIT)?;
            socket_timeouts(&socket)?;
            handle(socket)?;
        }
        Ok(())
    });
    (address, task)
}

pub fn tunnel(origin: SocketAddr, count: usize) -> (SocketAddr, Peer) {
    serve(count, move |socket| {
        let mut peer = BufReader::new(socket);
        let mut line = String::new();
        peer.read_line(&mut line)?;
        if line != format!("CONNECT localhost:{} HTTP/1.1\r\n", origin.port()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected CONNECT request line: {line:?}"),
            ));
        }
        loop {
            line.clear();
            if peer.read_line(&mut line)? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "CONNECT headers did not end with a blank line",
                ));
            }
            if line == "\r\n" {
                break;
            }
        }
        let mut upstream = TcpStream::connect_timeout(&origin, LIMIT)?;
        socket_timeouts(&upstream)?;
        peer.get_mut()
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        let mut output = peer.get_ref().try_clone()?;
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
