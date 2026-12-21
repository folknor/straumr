use super::*;
use crate::{
    BodyPlan, BodyToken, HeadErrors, Limits, Progress, ServerConn, ServerEvent,
    blocking::{Stream, adapter::Socket},
    exchange::{HeadFailure, head_out},
    time::Deadline,
};
use futures_lite::future::{block_on, or};
use futures_lite::{AsyncReadExt, io::Cursor};
use std::{
    any::Any,
    future::Future,
    io,
    pin::Pin,
    sync::atomic::{AtomicU16, Ordering},
};
use std::{
    num::NonZeroUsize,
    time::{Duration, Instant},
};
use straumr_http_core::BodyLength;

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub clocks: crate::Clocks,
    pub limits: Limits,
    pub head_errors: HeadErrors,
    pub head_timeouts: crate::HeadTimeouts,
    /// Time to retain connection buffers while waiting for a new request.
    pub idle_buffer_timeout: Duration,
    /// Capacity above which each idle connection buffer is released.
    pub idle_buffer_bytes: usize,
    /// Total transport budget across requests on blocking drivers.
    pub connection_timeout: Option<Duration>,
    /// Maximum time a blocking web read waits before rechecking cancellation.
    pub read_slice: crate::NonZeroDuration,
    /// Time waiting for each 16 KiB of decoded upload progress.
    pub upload_timeout: Duration,
    pub upload_total: Option<Duration>,
    /// Parser events between cooperative yields on the async upload path.
    pub upload_yield_every: NonZeroUsize,
    /// Absolute budget per bounded output block, including flush.
    pub write_timeout: Duration,
    pub linger_timeout: Duration,
    pub linger_bytes: usize,
    pub keep_alive: bool,
    /// Per-read silence budget for Tokio response sources and asynchronous
    /// sources on the blocking server. Send heartbeats more often than this.
    pub silence: Duration,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            clocks: crate::Clocks::default(),
            limits: Limits::new().with_max_body(u64::MAX),
            head_errors: HeadErrors::Detailed,
            head_timeouts: crate::HeadTimeouts {
                head: Duration::from_secs(30),
                idle: Some(Duration::from_secs(60)),
            },
            idle_buffer_timeout: Duration::from_secs(1),
            idle_buffer_bytes: 0,
            connection_timeout: None,
            read_slice: crate::NonZeroDuration::new(Duration::from_millis(100)).unwrap(),
            upload_timeout: crate::DEFAULT_UPLOAD_TIMEOUT,
            upload_total: None,
            upload_yield_every: NonZeroUsize::new(128).unwrap(),
            write_timeout: crate::DEFAULT_WRITE_TIMEOUT,
            linger_timeout: crate::DEFAULT_LINGER_TIMEOUT,
            linger_bytes: crate::DEFAULT_LINGER_BYTES,
            keep_alive: true,
            silence: Duration::from_secs(60),
        }
    }
}
pub struct Upgraded<S> {
    pub stream: S,
    pub leftover: Vec<u8>,
    pub state: Box<dyn Any + Send>,
    pub info: ContextInfo,
}
pub(crate) trait Wire {
    async fn read(&mut self, b: &mut [u8], deadline: Deadline) -> io::Result<usize>;
    /// Read the first bytes of a head, between requests or before the first.
    /// The wait may be long, so a driver can let go of its thread meanwhile.
    /// `shrink` frees the connection's idle memory. A driver that can wait on
    /// a timer calls it once the wait passes the configured idle buffer timeout, so a keep-alive
    /// peer quick with its next request finds its buffers still there;
    /// otherwise it calls it first.
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        deadline: Deadline,
        shrink: &mut (dyn FnMut() + Send),
    ) -> io::Result<usize> {
        shrink();
        self.read(b, deadline).await
    }
    async fn write(&mut self, b: &[u8], deadline: Deadline) -> io::Result<()>;
    async fn close(&mut self, unread: bool) -> io::Result<()>;
    async fn source(
        &mut self,
        r: &mut Source,
        b: &mut [u8],
        workers: &Arc<sync::Workers>,
        threads: &Threads,
        info: &ContextInfo,
    ) -> io::Result<usize> {
        r.reader(workers, threads, info).read(b).await
    }
    #[cfg(feature = "tokio")]
    fn runtime(&self) -> Option<tokio::runtime::Handle> {
        None
    }
    /// Run the handler, feeding it the body.
    async fn exchange(
        &mut self,
        c: &mut ServerConn,
        app: &App,
        cfg: Config,
        mut req: Request,
    ) -> io::Result<Reply>
    where
        Self: Sized,
    {
        let (upload, body) = Upload::new(
            cfg,
            req.head.view().expects_continue(),
            std::sync::Arc::<_>::clone(&req.body.failure),
        );
        req.body = body;
        Box::pin(upload.run(self, c, cfg, Box::pin(app.call(req)))).await
    }
    /// Whether the driver may block, so that producers can write through it.
    fn inline(&self) -> bool {
        false
    }
    /// Whether this driver can deliver this kind of handoff. Check before
    /// committing a switching response.
    /// The HTTP engine separately checks the request and response headers.
    fn takes(&self, upgrade: &Upgrade) -> bool {
        matches!(upgrade, Upgrade::State(_))
    }
    fn stopping(&self) -> bool {
        false
    }
    /// False if the request just read must not be served.
    fn head(&mut self, _head: bool) -> bool {
        true
    }
    fn idle(&mut self, _idle: bool) {}
}
/// Drive one blocking stream of your own, such as a TLS adapter. For listeners
/// use [`super::blocking::Server`]. Synchronous handlers run on a thread of
/// their own here. An early answer during
/// a blocking read can wait until the read budget expires. Keep an external
/// socket handle if the entire exchange must be interruptible.
pub fn serve_connection<S: Stream>(
    stream: S,
    app: &App,
    cfg: Config,
    mut info: ContextInfo,
) -> io::Result<Option<Upgraded<S>>> {
    let mut wire = Socket::new(stream, &cfg);
    let threads = Threads::shared();
    Ok(
        block_on(drive(&mut wire, app, cfg, &mut info, &threads))?.map(|(leftover, upgrade)| {
            Upgraded {
                stream: wire.stream,
                leftover,
                state: upgrade.into_state(),
                info,
            }
        }),
    )
}
struct Memory<'a>(&'a [u8], Vec<u8>);
impl Wire for Memory<'_> {
    fn takes(&self, _: &Upgrade) -> bool {
        // App::exchange returns bytes only.
        false
    }
    async fn read(&mut self, b: &mut [u8], _: Deadline) -> io::Result<usize> {
        io::Read::read(&mut self.0, b)
    }
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        deadline: Deadline,
        _shrink: &mut (dyn FnMut() + Send),
    ) -> io::Result<usize> {
        // In-memory input is immediately available or already at EOF.
        self.read(b, deadline).await
    }
    async fn write(&mut self, b: &[u8], _: Deadline) -> io::Result<()> {
        self.1.extend_from_slice(b);
        Ok(())
    }
    async fn close(&mut self, _: bool) -> io::Result<()> {
        Ok(())
    }
}
impl App {
    /// Exercise the entire HTTP path in memory. Use only with finite replies.
    pub async fn exchange(&self, input: &[u8], config: Config) -> io::Result<Vec<u8>> {
        let mut wire = Memory(input, vec![]);
        let threads = Threads::shared();
        drive(
            &mut wire,
            self,
            config,
            &mut ContextInfo::default(),
            &threads,
        )
        .await?;
        Ok(wire.1)
    }
}
pub(super) const BLOCK: usize = 16384;
impl Config {
    pub(super) fn budget(&self, duration: Duration) -> Deadline {
        Deadline::new((self.clocks.monotonic)(), duration)
    }
}
async fn receive(w: &mut impl Wire, c: &mut ServerConn, d: Deadline) -> io::Result<()> {
    let dest = c.read_buf();
    if dest.is_empty() {
        return Err(io::Error::other("parser input full"));
    }
    let n = w.read(dest, d).await?;
    if n == 0 {
        c.feed_eof();
    } else {
        c.commit(n);
    }
    Ok(())
}

struct Upload {
    /// Each demand for a packet brings back the one the reader emptied.
    demand: async_channel::Receiver<Vec<u8>>,
    /// The next packet's buffer, filled from the parser.
    spare: Vec<u8>,
    send: async_channel::Sender<Packet>,
    failure: Arc<AtomicU16>,
    meter: Meter,
}
/// The time budget of one upload, and whether the peer awaits a Continue.
pub(super) struct Meter {
    progress: usize,
    window: Duration,
    full: Duration,
    total: Deadline,
    expect: bool,
}
impl Meter {
    pub fn new(cfg: &Config, expect: bool) -> Self {
        Self {
            progress: 0,
            window: cfg.upload_timeout,
            full: cfg.upload_timeout,
            total: cfg.budget(cfg.upload_total.unwrap_or(Duration::MAX)),
            expect,
        }
    }
    pub fn received(&mut self, n: usize) {
        self.expect = false;
        self.progress += n;
        if self.progress >= BLOCK {
            self.progress %= BLOCK;
            self.window = self.full;
        }
    }
    /// True once, if a Continue is due before the next read.
    pub fn interim(&mut self) -> bool {
        std::mem::take(&mut self.expect)
    }
    pub fn deadline(&self, start: Instant) -> Deadline {
        Deadline::new(
            start,
            self.window.min(self.total.left(start).unwrap_or_default()),
        )
    }
    pub fn waited(&mut self, elapsed: Duration) {
        self.window = self.window.saturating_sub(elapsed);
    }
}
impl Upload {
    fn new(cfg: Config, expect: bool, failure: Arc<AtomicU16>) -> (Self, Body) {
        let (tx, demand) = async_channel::bounded(1);
        let (send, rx) = async_channel::bounded(1);
        let body = Body::new(
            Box::new(Incoming {
                back: Some(tx),
                pull: true,
                data: Box::pin(rx),
                pending: false,
                ended: false,
                current: Cursor::new(Vec::new()),
            }),
            Arc::clone(&failure),
        );
        (
            Self {
                demand,
                spare: Vec::new(),
                send,
                failure,
                meter: Meter::new(&cfg, expect),
            },
            body,
        )
    }
    // Preserve application errors and middleware even after a parser failure.
    // Only a buffered error may replace the latched status.
    fn fail(&self, status: u16, error: io::Error) {
        self.failure.store(status, Ordering::Release);
        drop(self.send.try_send(Err(error)));
        self.send.close();
    }
    async fn run(
        mut self,
        w: &mut impl Wire,
        c: &mut ServerConn,
        cfg: Config,
        mut task: TaskOrBorrow<'_>,
    ) -> io::Result<Reply> {
        let mut events = 0;
        let mut terminal = None;
        loop {
            let demand = or(async { Err(task.as_mut().await) }, async {
                Ok(self.demand.recv().await.ok())
            })
            .await;
            match demand {
                Err(reply) => return Ok(reply),
                Ok(Some(spent)) if spent.capacity() > 0 => self.spare = spent,
                Ok(_) => {}
            }
            if self.demand.is_closed() {
                return Ok(task.await);
            }
            self.spare.clear();
            loop {
                if let Some(result) = terminal.take() {
                    match result {
                        Ok(()) => drop(self.send.try_send(Ok(Vec::new()))),
                        Err((status, error)) => self.fail(status, error),
                    }
                    return Ok(task.await);
                }
                events += 1;
                if events == cfg.upload_yield_every.get() {
                    futures_lite::future::yield_now().await;
                    events = 0;
                }
                match c.poll() {
                    Err(e) => {
                        terminal = Some(Err((
                            e.status().unwrap_or(400),
                            io::Error::new(io::ErrorKind::InvalidData, e),
                        )));
                        if !self.spare.is_empty() {
                            break;
                        }
                    }
                    Ok(ServerEvent::Body(bytes)) => {
                        self.meter.received(bytes.len());
                        // Join decoded fragments already in the parser buffer.
                        // This amortizes the task wakeup over a block of data.
                        self.spare.extend_from_slice(bytes);
                        if self.spare.len() >= BLOCK {
                            break;
                        }
                    }
                    Ok(ServerEvent::RequestEnd) => {
                        terminal = Some(Ok(()));
                        if !self.spare.is_empty() {
                            break;
                        }
                    }
                    Ok(ServerEvent::NeedInput) => {
                        // Deliver available bytes before waiting for more input.
                        if !self.spare.is_empty() {
                            break;
                        }
                        if self.meter.interim() {
                            let mut out = vec![];
                            c.send_continue(&mut out).map_err(io::Error::other)?;
                            w.write(&out, cfg.budget(cfg.write_timeout)).await?;
                        }
                        let start = (cfg.clocks.monotonic)();
                        let d = self.meter.deadline(start);
                        let result = or(async { Ok(Some(task.as_mut().await)) }, async {
                            // A cancelled read retains its outstanding demand, but
                            // dropping the reader withdraws it permanently.
                            or(
                                async {
                                    self.send.closed().await;
                                    Ok(None)
                                },
                                async { receive(w, c, d).await.map(|_| None) },
                            )
                            .await
                        })
                        .await;
                        self.meter
                            .waited((cfg.clocks.monotonic)().saturating_duration_since(start));
                        if self.send.is_closed() {
                            if let Ok(Some(reply)) = result {
                                return Ok(reply);
                            }
                            return Ok(task.await);
                        }
                        match result {
                            Ok(Some(reply)) => return Ok(reply),
                            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                                self.fail(408, e);
                                return Ok(task.await);
                            }
                            Err(e) => return Err(e),
                            _ => {}
                        }
                    }
                    _ => return Err(io::Error::other("unexpected upload state")),
                }
            }
            let packet = std::mem::take(&mut self.spare);
            if self.send.try_send(Ok(packet)).is_err() {
                return Ok(task.await);
            }
        }
    }
}
type TaskOrBorrow<'a> = Pin<Box<dyn Future<Output = Reply> + Send + 'a>>;
/// Writes a producer's bytes as body blocks. The last block of a known length
/// waits until the producer has succeeded, like for a reader.
struct Sink<'a, W> {
    w: &'a mut W,
    c: &'a mut ServerConn,
    token: BodyToken,
    cfg: Config,
    buf: Vec<u8>,
    out: Vec<u8>,
    failed: Option<io::ErrorKind>,
}
impl<W: Wire> Sink<'_, W> {
    fn send(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        self.out.clear();
        self.c
            .send_body(self.token, &self.buf, &mut self.out)
            .map_err(io::Error::other)?;
        block_on(
            self.w
                .write(&self.out, self.cfg.budget(self.cfg.write_timeout)),
        )
        .inspect_err(|e| self.failed = Some(e.kind()))?;
        self.buf.clear();
        Ok(())
    }

    // Only send_body spends bytes. Preview both pending blocks on a copy
    // before allowing even a partial write to flush the previous block.
    fn check(&mut self, more: usize) -> io::Result<Option<BodyLength>> {
        if let Some(kind) = self.failed {
            return Err(kind.into());
        }
        let mut length = self.c.response_body_length();
        if let Some(left) = &mut length {
            left.consume(self.buf.len())
                .and_then(|()| left.consume(more))
                .map_err(io::Error::other)
                .inspect_err(|e| self.failed = Some(e.kind()))?;
        }
        Ok(length)
    }
    fn finish(mut self) -> io::Result<()> {
        if let Some(left) = self.check(0)? {
            left.finish().map_err(io::Error::other)?;
        }
        self.send()
    }
}
impl<W: Wire> io::Write for Sink<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.check(data.len())?;
        if data.is_empty() {
            return Ok(0);
        }
        if self.buf.len() == BLOCK {
            self.send()?;
        }
        let n = data.len().min(BLOCK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        if self.check(0)?.is_some_and(|left| left.remaining() == 0) {
            return Ok(());
        }
        self.send()
    }
}
/// For a producer that announced an empty body.
struct Nothing {
    error: Option<crate::HttpError>,
}
impl io::Write for Nothing {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        BodyLength::new(0)
            .consume(data.len())
            .inspect_err(|e| self.error = Some(*e))
            .map_err(io::Error::other)?;
        Ok(0)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
/// Where a reply's synchronous body runs when the wire cannot run it in place:
/// under the app's permits, on the serving driver's threads.
struct Run<'a> {
    workers: &'a Arc<sync::Workers>,
    threads: &'a Threads,
    info: &'a ContextInfo,
}

async fn expect_eof(w: &mut impl Wire, source: &mut Source, run: &Run<'_>) -> io::Result<()> {
    if w.inline()
        && let Source::Push(producer) = source
    {
        let producer = std::mem::replace(producer, Box::new(|_| Ok(())));
        let mut sink = Nothing { error: None };
        producer(&mut sink)?;
        return sink.error.map_or(Ok(()), |e| Err(io::Error::other(e)));
    }
    let extra = w
        .source(source, &mut [0], run.workers, run.threads, run.info)
        .await?;
    BodyLength::new(0).consume(extra).map_err(io::Error::other)
}

/// The buffers a connection writes its responses through, kept from one
/// response to the next instead of allocated for each.
#[derive(Default)]
struct Out {
    /// Wire bytes: a head, a framed body block, the body's end.
    wire: Vec<u8>,
    /// A block read from a streamed reply's source.
    block: Vec<u8>,
}

fn response_failed(info: &ContextInfo, kind: io::ErrorKind) {
    straumr_diagnostics::report!(straumr_diagnostics::Event::ServerFailed {
        id: info.id,
        listener: info.listener,
        phase: straumr_diagnostics::ServerPhase::Response,
        kind,
    });
}

async fn answer(
    w: &mut impl Wire,
    c: &mut ServerConn,
    cfg: Config,
    mut reply: Reply,
    bufs: &mut Out,
    run: &Run<'_>,
) -> io::Result<Option<Upgrade>> {
    let info = run.info;
    // CONNECT success depends on the request method. The wire must also
    // be able to deliver the requested handoff before we send its head.
    let status = reply.response.status();
    let tunnel = c
        .request()
        .is_some_and(|h| straumr_http_core::is_tunnel(h.method(), status));
    let ready = match &mut reply.body {
        ReplyBody::Upgrade(upgrade) if tunnel && w.takes(upgrade) => Ok(()),
        ReplyBody::Upgrade(_) => Err(io::ErrorKind::InvalidInput.into()),
        _ if tunnel => Err(io::ErrorKind::InvalidInput.into()),
        // For length zero the head itself completes the download.
        ReplyBody::Stream(source)
            if c.response_carries_content(status)
                && reply.response.outgoing_body() == crate::OutgoingBody::Length(0) =>
        {
            expect_eof(w, source, run).await
        }
        _ => Ok(()),
    };
    let date = cfg.clocks.date();
    let out = &mut bufs.wire;
    let (plan, response) = head_out(c, ready.map(|()| reply.response), &date, out, |error| {
        response_failed(info, error.kind());
    })?;
    w.write(out, cfg.budget(cfg.write_timeout)).await?;
    match plan {
        BodyPlan::None => {
            if let ReplyBody::Upgrade(upgrade) = reply.body
                && c.is_upgraded()
            {
                return Ok(Some(upgrade));
            }
        }
        BodyPlan::Raw => {
            for part in response.body_bytes().unwrap().chunks(BLOCK) {
                w.write(part, cfg.budget(cfg.write_timeout)).await?;
            }
        }
        BodyPlan::Stream(token) => {
            let ReplyBody::Stream(mut source) = reply.body else {
                unreachable!("only streamed replies declare a stream")
            };
            if !c.length_reached()
                && w.inline()
                && let Source::Push(producer) = source
            {
                let mut sink = Sink {
                    w: &mut *w,
                    c: &mut *c,
                    token,
                    cfg,
                    buf: Vec::new(),
                    out: Vec::new(),
                    failed: None,
                };
                producer(&mut sink)?;
                sink.finish()?;
            } else if !c.length_reached() {
                let buf = &mut bufs.block;
                buf.resize(BLOCK, 0);
                let source = &mut source;
                loop {
                    let n = w
                        .source(source, buf, run.workers, run.threads, info)
                        .await?;
                    if n == 0 {
                        break;
                    }
                    out.clear();
                    c.send_body(token, &buf[..n], out)
                        .map_err(io::Error::other)?;
                    // Once Content-Length bytes are on the wire there is no
                    // way to signal a late source error. Hold the final block.
                    let last = c.length_reached();
                    if last {
                        expect_eof(w, source, run).await?;
                    }
                    w.write(out, cfg.budget(cfg.write_timeout)).await?;
                    if last {
                        break;
                    }
                }
            }
            out.clear();
            c.end_body(token, out).map_err(io::Error::other)?;
            if !out.is_empty() {
                w.write(out, cfg.budget(cfg.write_timeout)).await?;
            }
        }
    }
    Ok(None)
}

pub(crate) async fn drive(
    w: &mut impl Wire,
    app: &App,
    cfg: Config,
    info: &mut ContextInfo,
    threads: &Threads,
) -> io::Result<Option<(Vec<u8>, Upgrade)>> {
    info.clocks = cfg.clocks;
    let run = Run {
        workers: &app.workers,
        threads,
        info,
    };
    let mut c = ServerConn::with_limits(cfg.limits);
    c.set_keep_alive(cfg.keep_alive);
    let mut bufs = Out::default();
    loop {
        w.head(true);
        let mut d = cfg.budget(cfg.head_timeouts.head);
        let head = loop {
            if w.stopping() {
                // TLS peers are owed a close_notify.
                w.close(false).await?;
                return Ok(None);
            }
            match c.poll() {
                Ok(ServerEvent::Request(h)) => break Ok(h.to_owned()),
                Ok(ServerEvent::RequestEnd) => continue,
                Ok(ServerEvent::Closed) => {
                    w.close(false).await?;
                    return Ok(None);
                }
                Ok(ServerEvent::NeedInput) => {
                    let result = if c.progress() == Progress::Idle {
                        w.idle(c.requests_served() > 0);
                        let mut first = [0; 512];
                        let idle = cfg.head_timeouts.idle.filter(|_| c.requests_served() > 0);
                        let mut shrink = || {
                            c.shrink_idle_above(cfg.idle_buffer_bytes);
                            for buffer in [&mut bufs.wire, &mut bufs.block] {
                                if buffer.capacity() > cfg.idle_buffer_bytes {
                                    drop(std::mem::take(buffer));
                                }
                            }
                        };
                        let n = w
                            .idle_read(
                                &mut first,
                                idle.map_or(d, |idle| cfg.budget(idle)),
                                &mut shrink,
                            )
                            .await;
                        if idle.is_some() {
                            d = cfg.budget(cfg.head_timeouts.head);
                        }
                        w.idle(false);
                        n.and_then(|n| {
                            if n == 0 {
                                c.feed_eof();
                            } else if c.feed(&first[..n]) != n {
                                return Err(io::Error::other("HTTP head buffer is full"));
                            }
                            Ok(())
                        })
                    } else {
                        receive(w, &mut c, d).await
                    };
                    if let Err(e) = result {
                        if e.kind() != io::ErrorKind::TimedOut {
                            return Err(e);
                        }
                        break Err(HeadFailure::Timeout);
                    }
                }
                Err(e) => break Err(HeadFailure::Parse(e)),
                _ => return Err(io::Error::other("unexpected request state")),
            }
        };
        let head = match head {
            Ok(head) => head,
            Err(failure) => {
                let unread = matches!(failure, HeadFailure::Parse(_));
                if let Some(response) = cfg.head_errors.response(&mut c, failure) {
                    answer(
                        w,
                        &mut c,
                        cfg,
                        app.decorate(response.into()),
                        &mut bufs,
                        &run,
                    )
                    .await?;
                }
                w.close(unread).await?;
                return Ok(None);
            }
        };
        if !w.head(false) {
            w.close(false).await?;
            return Ok(None);
        }
        let mut req = Request::new(head, vec![]);
        req.info = info.clone();
        req.threads = Some(threads.clone());
        #[cfg(feature = "tokio")]
        {
            req.runtime = w.runtime();
        }
        let failure = std::sync::Arc::<_>::clone(&req.body.failure);
        let reply = w.exchange(&mut c, app, cfg, req).await?;
        if let Some(error) = reply.error() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerFailed {
                id: info.id,
                listener: info.listener,
                phase: straumr_diagnostics::ServerPhase::Handler,
                kind: error.kind(),
            });
        }
        let unread = c.progress() == Progress::Body || failure.load(Ordering::Acquire) != 0;
        if w.stopping() {
            c.set_keep_alive(false);
        }
        let state = Box::pin(answer(w, &mut c, cfg, reply, &mut bufs, &run)).await?;
        // answer retains a handoff only when the wire supports it and the
        // HTTP engine accepted the switching response.
        debug_assert_eq!(c.is_upgraded(), state.is_some());
        if let Some(state) = state {
            return Ok(Some((c.remaining_input().to_vec(), state)));
        }
        if !c.persistence().is_keep_alive() || w.stopping() {
            w.close(unread).await?;
            return Ok(None);
        }
    }
}
