//! Synchronous loopback HTTP fixtures with ordered matching and exact counts.
//!
//! ```
//! use std::{io::{Read, Write}, net::TcpStream, time::Duration};
//! use straumr_server::{Response, stub::{Reply, Rule, Stub}};
//!
//! let server = Stub::start(vec![Rule::scripted(1,
//!     |call| call.head.view().query() == Some("page=1")
//!         && call.head.view().header("x-test") == Some(&b"yes"[..])
//!         && call.body == b"download",
//!     |_| Reply::new(Response::new(200))
//!         .stream(Some(6), [b"abc".to_vec(), b"def".to_vec()])
//!         .head_delay(Duration::from_millis(5))
//!         .chunk_delay(Duration::from_millis(5))
//!         .cut_off(4),
//! )])?;
//! let mut client = TcpStream::connect(server.addr)?;
//! client.write_all(b"POST /file?page=1 HTTP/1.1\r\nHost: stub\r\nContent-Length: 8\r\nx-test: yes\r\n\r\ndownload")?;
//! let mut wire = Vec::new();
//! client.read_to_end(&mut wire)?;
//! assert!(wire.ends_with(b"\r\n\r\nabcd"));
//! assert_eq!(server.calls()[0].body, b"download");
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! Pass `None` to [Reply::stream] for chunked HTTP/1.1, return
//! [Reply::disconnect] to close the socket before the final response, and add
//! [Reply::reset] to end the connection with a TCP reset instead of a FIN.
use crate::{
    BodyPlan, HttpError, OwnedRequestHead, Response, ServerConn, ServerEvent,
    blocking::{Config, Deadline},
};
use std::{
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};
/// A complete request, including its decoded body.
#[derive(Clone)]
pub struct Call {
    pub head: OwnedRequestHead,
    pub body: Vec<u8>,
}
pub struct Rule {
    pub matches: Box<dyn Fn(&Call) -> bool + Send + Sync>,
    pub reply: Box<dyn Fn(&Call) -> Reply + Send + Sync>,
    pub times: usize,
}
impl Rule {
    pub fn new(
        times: usize,
        matches: impl Fn(&Call) -> bool + Send + Sync + 'static,
        reply: impl Fn(&Call) -> Response + Send + Sync + 'static,
    ) -> Self {
        Self::scripted(times, matches, move |call| Reply::new(reply(call)))
    }

    /// Match a request and choose a reply with optional transport faults.
    pub fn scripted(
        times: usize,
        matches: impl Fn(&Call) -> bool + Send + Sync + 'static,
        reply: impl Fn(&Call) -> Reply + Send + Sync + 'static,
    ) -> Self {
        Self {
            times,
            matches: Box::new(matches),
            reply: Box::new(reply),
        }
    }
}
/// A final reply and the timing or transport behavior to apply to it.
#[must_use]
pub struct Reply {
    response: Option<Response>,
    chunks: Vec<Vec<u8>>,
    head_delay: Duration,
    chunk_delay: Duration,
    cut_off: Option<usize>,
    reset: bool,
}

impl Reply {
    pub fn new(response: Response) -> Self {
        Self {
            response: Some(response),
            chunks: Vec::new(),
            head_delay: Duration::ZERO,
            chunk_delay: Duration::ZERO,
            cut_off: None,
            reset: false,
        }
    }

    /// Close without sending a final response.
    pub fn disconnect() -> Self {
        let mut reply = Self::new(Response::new(200));
        reply.response = None;
        reply
    }

    /// Wait before writing the response head or disconnecting.
    pub fn head_delay(mut self, delay: Duration) -> Self {
        self.head_delay = delay;
        self
    }

    /// Wait before writing each nonempty body chunk, including the first.
    /// A buffered response counts as one chunk.
    pub fn chunk_delay(mut self, delay: Duration) -> Self {
        self.chunk_delay = delay;
        self
    }

    /// Replace the body with these chunks. Set the declared length to their
    /// total size for a complete fixed-length reply, or use `None` for
    /// chunked HTTP/1.1 (close-delimited on HTTP/1.0).
    pub fn stream(
        mut self,
        length: Option<u64>,
        chunks: impl IntoIterator<Item = Vec<u8>>,
    ) -> Self {
        self.response = self.response.map(|response| match length {
            Some(length) => response.content_length(length),
            None => response.chunked(),
        });
        self.chunks = chunks.into_iter().collect();
        self
    }

    /// Close after this many payload bytes, preserving the original framing
    /// headers and omitting the terminating chunk if the limit is reached.
    /// A fixed-length reply is detectably short when the limit is smaller
    /// than the declared length.
    pub fn cut_off(mut self, bytes: usize) -> Self {
        self.cut_off = Some(bytes);
        self
    }

    /// End with a reset (`SO_LINGER` zero, then close) where the reply ends:
    /// at once with [disconnect](Self::disconnect), after the
    /// [cut-off](Self::cut_off), or after the complete reply. The client sees
    /// `ECONNRESET`, also in a read that waits for more; what it has not read
    /// yet may be lost.
    pub fn reset(mut self) -> Self {
        self.reset = true;
        self
    }

    fn send(self, stream: &mut TcpStream, conn: &mut ServerConn, config: Config) -> io::Result<()> {
        let reset = self.reset;
        let result = self.reply(stream, conn, reset, config);
        if reset {
            // The close that follows sends the reset.
            rustix::net::sockopt::set_socket_linger(&*stream, Some(Duration::ZERO))?;
        }
        result
    }

    fn reply(
        self,
        stream: &mut TcpStream,
        conn: &mut ServerConn,
        reset: bool,
        config: Config,
    ) -> io::Result<()> {
        thread::sleep(self.head_delay);
        let Some(response) = self.response else {
            if reset {
                return Ok(());
            }
            return stream.shutdown(Shutdown::Write);
        };
        let date = crate::clock::date((config.wall_time)());
        let mut out = Vec::new();
        let (plan, response) =
            crate::exchange::head_out(conn, Ok(response), &date, &mut out, |error| {
                straumr_diagnostics::report!(straumr_diagnostics::Event::ServerStubFailed {
                    kind: error.kind(),
                });
            })?;
        stream.write_all(&out)?;
        // The plan alone says whether a body follows (none for HEAD).
        let chunks = match plan {
            BodyPlan::Raw => vec![response.body_bytes().unwrap_or_default()],
            BodyPlan::Stream(_) => self.chunks.iter().map(Vec::as_slice).collect(),
            BodyPlan::None => return Ok(()),
        };
        let mut remaining = self.cut_off;
        for chunk in chunks {
            let data = &chunk[..chunk.len().min(remaining.unwrap_or(usize::MAX))];
            if !data.is_empty() {
                thread::sleep(self.chunk_delay);
                if let BodyPlan::Stream(token) = plan {
                    out.clear();
                    conn.send_body(token, data, &mut out)
                        .map_err(io::Error::other)?;
                    stream.write_all(&out)?;
                } else {
                    stream.write_all(data)?;
                }
            }
            if let Some(left) = &mut remaining {
                *left -= data.len();
                if *left == 0 {
                    return Ok(());
                }
            }
        }
        if let BodyPlan::Stream(token) = plan
            && remaining != Some(0)
        {
            out.clear();
            conn.end_body(token, &mut out).map_err(io::Error::other)?;
            stream.write_all(&out)?;
        }
        Ok(())
    }
}

struct Counts {
    remaining: Vec<usize>,
    // Increment before invoking any fixture code and remove only on success.
    // This also covers callbacks that unwind on the connection thread.
    incomplete: usize,
    incomplete_cause: Option<io::ErrorKind>,
    unmatched: usize,
    first_unmatched_method: Option<crate::Method>,
}

/// The number of complete calls retained by the stub by default.
pub const DEFAULT_RETAINED_CALLS: usize = 64;

struct RetainedCalls<'a>(std::sync::MutexGuard<'a, Vec<Call>>);

impl std::ops::Deref for RetainedCalls<'_> {
    type Target = [Call];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

struct CallLog {
    limit: usize,
    calls: Mutex<Vec<Call>>,
}

pub struct Stub {
    pub addr: SocketAddr,
    stop: mpsc::Sender<()>,
    worker: Option<thread::JoinHandle<io::Result<()>>>,
    calls: Arc<CallLog>,
    counts: Arc<Mutex<Counts>>,
}
impl Stub {
    pub fn start(rules: Vec<Rule>) -> io::Result<Self> {
        Self::start_with_config(rules, Config::default())
    }

    /// Starts a stub with caller-supplied clocks and request limits.
    pub fn start_with_config(rules: Vec<Rule>, config: Config) -> io::Result<Self> {
        Self::start_with_retention(rules, config, DEFAULT_RETAINED_CALLS)
    }

    /// Retain up to `limit` complete calls in the order they finish for inspection.
    /// Rule matching and verification continue after the retention limit.
    pub fn start_with_retention(
        rules: Vec<Rule>,
        config: Config,
        limit: usize,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let (stop, stopped) = mpsc::channel();
        let calls = Arc::new(CallLog {
            limit,
            calls: Mutex::new(Vec::new()),
        });
        let log = std::sync::Arc::<_>::clone(&calls);
        let counts = Arc::new(Mutex::new(Counts {
            remaining: rules.iter().map(|r| r.times).collect(),
            incomplete: 0,
            incomplete_cause: None,
            unmatched: 0,
            first_unmatched_method: None,
        }));
        let tracker = std::sync::Arc::<_>::clone(&counts);
        let worker = crate::spawn_named("straumr-stub", move || {
            thread::scope(|scope| {
                let mut workers = Vec::<thread::ScopedJoinHandle<'_, ()>>::new();
                while matches!(stopped.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                    let mut i = 0;
                    while i < workers.len() {
                        if workers[i].is_finished() {
                            drop(workers.swap_remove(i).join());
                        } else {
                            i += 1;
                        }
                    }
                    if workers.len() < config.admission.max_connections {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                let (rules, log, tracker) = (&rules, &log, &tracker);
                                workers.push(
                                    thread::Builder::new()
                                        .name("straumr-fixture".into())
                                        .spawn_scoped(scope, move || {
                                            if let Err(error) =
                                                serve_call(stream, config, rules, log, tracker)
                                            {
                                                straumr_diagnostics::report!(
                                                    straumr_diagnostics::Event::ServerStubFailed {
                                                        kind: error.kind()
                                                    }
                                                );
                                            }
                                        })?,
                                );
                                continue;
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    if !matches!(
                        stopped.recv_timeout(
                            Duration::from_millis(config.admission.accept_poll_interval.get(),)
                                .min(crate::clock::MAX_OS_TIMEOUT)
                        ),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    ) {
                        break;
                    }
                }
                for worker in workers {
                    drop(worker.join());
                }
                Ok(())
            })
        })?;
        Ok(Self {
            addr,
            stop,
            worker: Some(worker),
            calls,
            counts,
        })
    }
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
    /// Inspect the first complete requests, up to the configured retention limit.
    pub fn calls(&self) -> impl std::ops::Deref<Target = [Call]> + '_ {
        RetainedCalls(self.calls.calls.lock().unwrap())
    }
    pub fn verified(&self) -> bool {
        let counts = self.counts.lock().unwrap();
        counts.incomplete == 0 && counts.unmatched == 0 && counts.remaining.iter().all(|n| *n == 0)
    }
}
impl Drop for Stub {
    fn drop(&mut self) {
        let _shutdown = self.stop.send(());
        let worker = self.worker.take().unwrap().join();
        if !thread::panicking() {
            match worker {
                Ok(Ok(())) => {}
                Ok(Err(error)) => panic!("HTTP stub listener failed: {error}"),
                Err(_) => panic!("HTTP stub listener panicked"),
            }
            let counts = self.counts.lock().unwrap();
            assert!(
                counts.incomplete == 0
                    && counts.unmatched == 0
                    && counts.remaining.iter().all(|n| *n == 0),
                "HTTP stub has {} incomplete calls (first cause {:?}), {} unmatched calls (first method {:?}), and remaining calls (one-based rule, count) {:?}",
                counts.incomplete,
                counts.incomplete_cause,
                counts.unmatched,
                counts.first_unmatched_method,
                counts
                    .remaining
                    .iter()
                    .copied()
                    .enumerate()
                    .filter(|&(_, left)| left != 0)
                    .map(|(index, left)| (index + 1, left))
                    .collect::<Vec<_>>(),
            );
        }
    }
}

fn serve_call(
    mut stream: TcpStream,
    config: Config,
    rules: &[Rule],
    log: &CallLog,
    counts: &Mutex<Counts>,
) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    config
        .tcp
        .apply(&socket2::SockRef::from(&stream), config.write_timeout)?;
    stream.set_write_timeout(Some(config.write_timeout))?;
    let mut conn = ServerConn::with_limits(config.limits);
    conn.set_keep_alive(false);
    let mut pending = Incomplete {
        counts,
        active: false,
        cause: io::ErrorKind::UnexpectedEof,
    };
    let result = collect_call(&mut stream, &mut conn, config, rules, log, &mut pending);
    if let Err(error) = &result {
        pending.cause = error.kind();
    }
    result
}

struct Incomplete<'a> {
    counts: &'a Mutex<Counts>,
    active: bool,
    cause: io::ErrorKind,
}

impl Drop for Incomplete<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut counts = self
                .counts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            counts
                .incomplete_cause
                .get_or_insert(if thread::panicking() {
                    io::ErrorKind::Other
                } else {
                    self.cause
                });
        }
    }
}

fn collect_call(
    stream: &mut TcpStream,
    conn: &mut ServerConn,
    config: Config,
    rules: &[Rule],
    log: &CallLog,
    pending: &mut Incomplete<'_>,
) -> io::Result<()> {
    let counts = pending.counts;
    let mut head = None;
    let mut budget = config.collection_limit.collection();
    let mut body = Vec::new();
    let mut deadline = Deadline::new((config.clock)(), config.head_timeouts.head);
    loop {
        match conn.poll() {
            Ok(ServerEvent::Request(request)) => {
                if request.has_unknown_expectation() {
                    conn.respond(&Response::new(417), &mut body)
                        .map_err(io::Error::other)?;
                    return stream.write_all(&body);
                }
                counts
                    .lock()
                    .map_err(|_| io::Error::other("stub counts lock poisoned"))?
                    .incomplete += 1;
                pending.active = true;
                let expects_continue = request.expects_continue();
                head = Some(request.to_owned());
                if budget.admit(request.framing(), None).is_err() {
                    break;
                }
                deadline = Deadline::new((config.clock)(), config.body_timeout);
                if expects_continue {
                    let mut out = Vec::new();
                    conn.send_continue(&mut out).map_err(io::Error::other)?;
                    stream.write_all(&out)?;
                }
            }
            Ok(ServerEvent::Body(chunk)) => {
                if budget.take(chunk.len()).is_err() {
                    break;
                }
                body.extend_from_slice(chunk);
            }
            Ok(ServerEvent::RequestEnd) => {
                let call = Call {
                    head: head.ok_or_else(|| io::Error::other("request ended before its head"))?,
                    body,
                };
                {
                    let mut calls = log
                        .calls
                        .lock()
                        .map_err(|_| io::Error::other("stub log lock poisoned"))?;
                    if calls.len() < log.limit {
                        calls.push(call.clone());
                    }
                }
                let chosen = rules.iter().enumerate().find(|(i, rule)| {
                    if counts.lock().unwrap().remaining[*i] == 0 || !(rule.matches)(&call) {
                        return false;
                    }
                    let mut counts = counts.lock().unwrap();
                    let left = &mut counts.remaining[*i];
                    if *left == 0 {
                        return false;
                    }
                    *left -= 1;
                    true
                });
                let reply = chosen.map_or_else(
                    || Reply::new(Response::new(404)),
                    |(_, rule)| (rule.reply)(&call),
                );
                {
                    let mut counts = counts
                        .lock()
                        .map_err(|_| io::Error::other("HTTP stub expectation lock poisoned"))?;
                    counts.incomplete -= 1;
                    pending.active = false;
                    if chosen.is_none() {
                        counts.unmatched += 1;
                        counts
                            .first_unmatched_method
                            .get_or_insert(call.head.view().method());
                    }
                }
                if chosen.is_none() {
                    straumr_diagnostics::report!(straumr_diagnostics::Event::ServerStubUnmatched);
                }
                return reply.send(stream, conn, config);
            }
            Ok(ServerEvent::NeedInput) => {
                let result = crate::clock::socket_attempt(
                    || deadline.left((config.clock)()),
                    |timeout| {
                        stream.set_read_timeout(Some(timeout))?;
                        Ok(stream.read(conn.read_buf()))
                    },
                );
                match result {
                    Ok(0) => conn.feed_eof(),
                    Ok(n) => conn.commit(n),
                    Err(e) if head.is_none() && e.kind() == io::ErrorKind::TimedOut => {
                        return head_failure(
                            stream,
                            conn,
                            config,
                            crate::exchange::HeadFailure::Timeout,
                        );
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(_) => return Ok(()),
            Err(error) if head.is_none() => {
                return head_failure(
                    stream,
                    conn,
                    config,
                    crate::exchange::HeadFailure::Parse(error),
                );
            }
            Err(error) => {
                pending.cause = io::ErrorKind::InvalidData;
                return Reply::new(Response::from_error(&error)).send(stream, conn, config);
            }
        }
    }
    pending.cause = io::ErrorKind::InvalidData;
    Reply::new(Response::from_error(&HttpError::BodyTooLarge)).send(stream, conn, config)
}

fn head_failure(
    stream: &mut TcpStream,
    conn: &mut ServerConn,
    config: Config,
    failure: crate::exchange::HeadFailure,
) -> io::Result<()> {
    if let Some(response) = config.head_errors.response(conn, failure) {
        Reply::new(response).send(stream, conn, config)?;
    }
    Ok(())
}
