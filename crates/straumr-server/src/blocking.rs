//! Blocking HTTP/1.1 over deadline-aware streams and a TCP listener.

use crate::{BodyFraming, HttpDate, RequestHead, Response, ServerConn, ServerEvent};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// A stream whose next blocking operation can be bounded by a timeout.
/// Implementations must apply the timeout to the entire operation, including flush.
pub trait Stream: Read + Write {
    fn read_timeout(&mut self, timeout: Duration) -> io::Result<()>;
    fn write_timeout(&mut self, timeout: Duration) -> io::Result<()>;
    /// Half-close the write side under the current write timeout. Reads must
    /// remain usable for lingering close.
    fn finish_writing(&mut self) -> io::Result<()>;
}

impl Stream for TcpStream {
    fn read_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))
    }

    fn write_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout))
    }

    fn finish_writing(&mut self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

/// Limits for each transport phase. The head budget includes keep-alive idle time.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Parser budgets, including the maximum permitted request body.
    pub limits: crate::Limits,
    /// Optional total transport budget across requests and phases.
    pub connection_timeout: Option<Duration>,
    /// Time to receive the next complete head.
    pub head_timeout: Duration,
    /// Time to collect an admitted body, after any interim response is sent.
    pub body_timeout: Duration,
    /// Time to write and flush each interim or final response.
    pub write_timeout: Duration,
    /// Time to discard unread input after half-closing the response side.
    pub linger_timeout: Duration,
    /// Maximum additional transport bytes to discard during lingering close.
    pub linger_bytes: usize,
    /// Reuse connections for sequential requests, including pipelined input.
    pub keep_alive: bool,
    /// Simultaneous admitted TCP connections. Zero rejects new connections.
    pub max_connections: usize,
    /// Backoff after a transient accept error.
    pub accept_retry: Duration,
    /// Time to finish active exchanges after the listener stops accepting.
    pub drain_timeout: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            limits: crate::Limits::new(),
            connection_timeout: None,
            head_timeout: Duration::from_secs(10),
            body_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(10),
            linger_timeout: Duration::from_secs(1),
            linger_bytes: 1024 * 1024,
            keep_alive: false,
            max_connections: 64,
            accept_retry: Duration::from_millis(25),
            drain_timeout: Duration::from_secs(30),
        }
    }
}

/// Answer at the head or hand body collection to the driver.
pub enum Decision<F = fn(Result<Vec<u8>, BodyError>) -> Response> {
    /// Send a final response immediately, closing if the body is unread.
    Respond(Response),
    /// Collect the body and invoke the callback with its bytes or read error.
    ReadBody(F),
}

/// Failure collecting an admitted body. Its callback may return an application response.
#[derive(Debug)]
pub enum BodyError {
    Timeout,
    Malformed(crate::HttpError),
    Io(io::Error),
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("request body deadline expired"),
            Self::Malformed(error) => std::fmt::Display::fmt(error, f),
            Self::Io(error) => std::fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for BodyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Timeout => None,
            Self::Malformed(error) => Some(error),
            Self::Io(error) => Some(error),
        }
    }
}

fn left(start: Instant, budget: Duration) -> io::Result<Duration> {
    let remaining = budget.saturating_sub(start.elapsed());
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(remaining)
}

fn read(
    stream: &mut impl Stream,
    buf: &mut [u8],
    start: Instant,
    budget: Duration,
) -> io::Result<usize> {
    loop {
        stream.read_timeout(left(start, budget)?)?;
        match stream.read(buf) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Ok(n) => {
                left(start, budget)?;
                return Ok(n);
            }
            result => return result,
        }
    }
}

fn write(
    stream: &mut impl Stream,
    mut data: &[u8],
    start: Instant,
    budget: Duration,
) -> io::Result<()> {
    while !data.is_empty() {
        stream.write_timeout(left(start, budget)?)?;
        match stream.write(data) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => data = &data[n..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn flush(stream: &mut impl Stream, start: Instant, budget: Duration) -> io::Result<()> {
    loop {
        stream.write_timeout(left(start, budget)?)?;
        match stream.flush() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => {
                result?;
                return left(start, budget).map(|_| ());
            }
        }
    }
}

fn receive(
    stream: &mut impl Stream,
    conn: &mut ServerConn,
    start: Instant,
    budget: Duration,
) -> io::Result<()> {
    let n = read(stream, conn.read_buf(), start, budget)?;
    if n == 0 {
        conn.feed_eof();
    } else {
        conn.commit(n);
    }
    Ok(())
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn collect(
    stream: &mut impl Stream,
    conn: &mut ServerConn,
    timeout: Duration,
) -> Result<Vec<u8>, BodyError> {
    let start = Instant::now();
    let mut body = Vec::new();
    loop {
        left(start, timeout).map_err(|_| BodyError::Timeout)?;
        match conn.poll().map_err(BodyError::Malformed)? {
            ServerEvent::Body(bytes) => body.extend_from_slice(bytes),
            ServerEvent::RequestEnd => return Ok(body),
            ServerEvent::NeedInput => receive(stream, conn, start, timeout).map_err(|error| {
                if is_timeout(&error) {
                    BodyError::Timeout
                } else {
                    BodyError::Io(error)
                }
            })?,
            _ => return Err(BodyError::Malformed(crate::HttpError::UnexpectedEof)),
        }
    }
}

fn send(
    stream: &mut impl Stream,
    conn: &mut ServerConn,
    response: Response,
    config: Config,
) -> io::Result<()> {
    let start = Instant::now();
    let mut out = Vec::new();
    let mut response = response;
    if response.body_bytes().is_none() || response.status() < 200 {
        response = Response::text(500, "Invalid final response").close();
    }
    let secs = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let date = HttpDate::from_unix_seconds(secs);
    let plan = match conn.respond_head_dated(&response, Some(date.as_bytes()), &mut out) {
        Ok(plan) => plan,
        Err(_) => {
            out.clear();
            response = Response::text(500, "Invalid response").close();
            conn.respond_head_dated(&response, Some(date.as_bytes()), &mut out)
                .map_err(io::Error::other)?
        }
    };
    write(stream, &out, start, config.write_timeout)?;
    if plan == crate::BodyPlan::Raw {
        write(
            stream,
            response.body_bytes().unwrap_or_default(),
            start,
            config.write_timeout,
        )?;
    }
    flush(stream, start, config.write_timeout)
}

fn linger(stream: &mut impl Stream, config: Config) {
    let start = Instant::now();
    if config.linger_timeout.is_zero()
        || stream.write_timeout(config.linger_timeout).is_err()
        || stream.finish_writing().is_err()
    {
        return;
    }
    let mut bytes_left = config.linger_bytes;
    let mut buf = [0; 4096];
    while bytes_left > 0 {
        let cap = bytes_left.min(buf.len());
        match read(stream, &mut buf[..cap], start, config.linger_timeout) {
            Ok(0) | Err(_) => break,
            Ok(n) => bytes_left -= n,
        }
    }
}

/// Drive a connection. A transport read during head parsing may include body
/// bytes. The driver makes no further request reads before the decision.
pub fn serve_connection<S, H, F>(mut stream: S, config: Config, handler: H) -> io::Result<()>
where
    S: Stream,
    H: Fn(&RequestHead<'_>) -> Decision<F>,
    F: FnOnce(Result<Vec<u8>, BodyError>) -> Response,
{
    drive(&mut stream, config, &handler, &AtomicBool::new(false))
}

fn drive<S, H, F>(stream: &mut S, config: Config, handler: &H, stop: &AtomicBool) -> io::Result<()>
where
    S: Stream,
    H: Fn(&RequestHead<'_>) -> Decision<F>,
    F: FnOnce(Result<Vec<u8>, BodyError>) -> Response,
{
    let started = Instant::now();
    let remaining = |budget: Duration| {
        config.connection_timeout.map_or(budget, |total| {
            budget.min(total.saturating_sub(started.elapsed()))
        })
    };
    let output_config = || Config {
        write_timeout: remaining(config.write_timeout),
        ..config
    };
    let linger_config = || Config {
        linger_timeout: remaining(config.linger_timeout),
        ..config
    };
    let mut conn = ServerConn::with_limits(config.limits);
    conn.set_keep_alive(config.keep_alive);
    while !stop.load(Ordering::Acquire) {
        let head_budget = remaining(config.head_timeout);
        let start = Instant::now();
        let (decision, expect, unread) = loop {
            match conn.poll() {
                Ok(ServerEvent::Request(head)) => {
                    let decision = if head.has_unknown_expectation() {
                        Decision::Respond(Response::new(417))
                    } else {
                        handler(&head)
                    };
                    break (
                        decision,
                        head.expects_continue(),
                        head.framing() != BodyFraming::None,
                    );
                }
                Ok(ServerEvent::NeedInput) => {
                    if let Err(error) = receive(stream, &mut conn, start, head_budget) {
                        if is_timeout(&error) && conn.progress() == crate::Progress::Head {
                            conn.feed_eof();
                            let _ = conn.poll();
                            conn.set_keep_alive(false);
                            send(stream, &mut conn, Response::new(408), output_config())?;
                            linger(stream, linger_config());
                            return Ok(());
                        }
                        return Err(error);
                    }
                }
                // A bodiless request can already have its final answer.
                Ok(ServerEvent::RequestEnd) => continue,
                Ok(ServerEvent::Closed) => return Ok(()),
                Err(error) => {
                    send(
                        stream,
                        &mut conn,
                        Response::from_error(&error),
                        output_config(),
                    )?;
                    linger(stream, linger_config());
                    return Ok(());
                }
                _ => return Err(io::Error::other("unexpected HTTP head state")),
            }
        };
        let (response, early) = match decision {
            Decision::Respond(response) => (response, unread),
            Decision::ReadBody(complete) => {
                if expect {
                    let mut out = Vec::new();
                    conn.send_continue(&mut out).map_err(io::Error::other)?;
                    let budget = remaining(config.write_timeout);
                    let start = Instant::now();
                    write(stream, &out, start, budget)?;
                    flush(stream, start, budget)?;
                }
                let body = collect(stream, &mut conn, remaining(config.body_timeout));
                let failed = body.is_err();
                (complete(body), failed)
            }
        };
        if early || stop.load(Ordering::Acquire) {
            conn.set_keep_alive(false);
        }
        send(stream, &mut conn, response, output_config())?;
        if !conn.keep_alive() || conn.is_upgraded() {
            linger(stream, linger_config());
            return Ok(());
        }
    }
    Ok(())
}

/// Cooperative shutdown handle for a TCP listener.
#[derive(Clone, Default)]
pub struct ShutdownHandle(Arc<AtomicBool>);

impl ShutdownHandle {
    pub fn shutdown(&self) {
        self.0.store(true, Ordering::Release);
    }
}

/// TCP listener with bounded admission and one std thread per admitted connection.
pub struct Server {
    listener: TcpListener,
    config: Config,
    stop: ShutdownHandle,
}

impl Server {
    pub fn bind(addr: impl ToSocketAddrs, config: Config) -> io::Result<Self> {
        Self::from_listener(TcpListener::bind(addr)?, config)
    }

    pub fn from_listener(listener: TcpListener, config: Config) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            config,
            stop: ShutdownHandle::default(),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.stop.clone()
    }

    /// Stop accepting on shutdown and give active exchanges the drain budget.
    /// At expiry active sockets are shut down. Application callbacks that
    /// continue running own their state until they return.
    pub fn serve<H, F>(self, handler: H) -> io::Result<()>
    where
        H: Fn(&RequestHead<'_>) -> Decision<F> + Send + Sync + 'static,
        F: FnOnce(Result<Vec<u8>, BodyError>) -> Response,
    {
        self.serve_with_events(handler, |_| {})
    }

    /// Like serve, with listener events for monitoring and accept retry policy.
    pub fn serve_with_events<H, F>(
        self,
        handler: H,
        mut event: impl FnMut(ListenerEvent<'_>),
    ) -> io::Result<()>
    where
        H: Fn(&RequestHead<'_>) -> Decision<F> + Send + Sync + 'static,
        F: FnOnce(Result<Vec<u8>, BodyError>) -> Response,
    {
        let handler = Arc::new(handler);
        let (done, finished) = mpsc::channel();
        let mut active = HashMap::<u64, TcpStream>::new();
        let mut next = 0u64;
        let result = loop {
            while let Ok((id, error)) = finished.try_recv() {
                active.remove(&id);
                if let Some(error) = error {
                    event(ListenerEvent::ConnectionError(&error));
                }
            }
            if self.stop.0.load(Ordering::Acquire) {
                break Ok(());
            }
            match self.listener.accept() {
                Ok((_stream, peer)) if active.len() >= self.config.max_connections => {
                    event(ListenerEvent::Rejected(peer));
                }
                Ok((mut stream, _)) => {
                    let id = next;
                    next = next.wrapping_add(1);
                    let setup = stream
                        .set_nonblocking(false)
                        .and_then(|()| stream.set_nodelay(true))
                        .and_then(|()| stream.try_clone());
                    let socket = match setup {
                        Ok(socket) => socket,
                        Err(error) => {
                            event(ListenerEvent::ConnectionError(&error));
                            continue;
                        }
                    };
                    let stop = self.stop.clone();
                    let config = self.config;
                    let handler = Arc::clone(&handler);
                    let completion = Completion {
                        id,
                        done: done.clone(),
                        error: None,
                    };
                    match thread::Builder::new()
                        .name("straumr-http".into())
                        .spawn(move || {
                            let mut completion = completion;
                            completion.error = drive(&mut stream, config, &*handler, &stop.0).err();
                            drop(stream);
                        }) {
                        Ok(_) => {
                            active.insert(id, socket);
                        }
                        Err(error) => event(ListenerEvent::ConnectionError(&error)),
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) if retryable_accept(&error) => {
                    event(ListenerEvent::AcceptRetry(&error));
                    let started = Instant::now();
                    while !self.stop.0.load(Ordering::Acquire) {
                        let Ok(wait) = left(started, self.config.accept_retry) else {
                            break;
                        };
                        thread::sleep(wait.min(Duration::from_millis(5)));
                    }
                }
                Err(error) => break Err(error),
            }
        };
        self.stop.shutdown();
        drop(self.listener);
        let start = Instant::now();
        while !active.is_empty() {
            let Ok(wait) = left(start, self.config.drain_timeout) else {
                break;
            };
            let Ok((id, error)) = finished.recv_timeout(wait) else {
                break;
            };
            active.remove(&id);
            if let Some(error) = error {
                event(ListenerEvent::ConnectionError(&error));
            }
        }
        for socket in active.values() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        result
    }
}

struct Completion {
    id: u64,
    done: mpsc::Sender<(u64, Option<io::Error>)>,
    error: Option<io::Error>,
}

impl Drop for Completion {
    fn drop(&mut self) {
        let _ = self.done.send((self.id, self.error.take()));
    }
}

pub enum ListenerEvent<'a> {
    Rejected(SocketAddr),
    AcceptRetry(&'a io::Error),
    ConnectionError(&'a io::Error),
}

fn retryable_accept(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::OutOfMemory
    ) || (cfg!(target_os = "linux")
        && matches!(
            error.raw_os_error(),
            Some(23 | 24 | 64 | 71 | 92 | 95 | 100 | 101 | 105 | 112 | 113)
        ))
}
