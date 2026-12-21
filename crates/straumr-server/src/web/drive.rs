use super::*;
use crate::{
    BodyPlan, Limits, Progress, ServerConn, ServerEvent, Version,
    blocking::{Deadline, HeadErrors, Stream, adapter::Socket},
};
use futures_lite::future::{block_on, or};
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Monotonic time for request and response deadlines.
    pub clock: fn() -> Instant,
    /// Wall time for the HTTP Date header.
    pub wall_time: fn() -> SystemTime,
    pub limits: Limits,
    pub idle_timeout: Duration,
    pub head_timeout: Duration,
    /// Time waiting for each 16 KiB of decoded upload progress.
    pub upload_timeout: Duration,
    pub upload_total: Option<Duration>,
    /// Absolute budget per bounded output block, including flush.
    pub write_timeout: Duration,
    pub linger_timeout: Duration,
    pub linger_bytes: usize,
    pub keep_alive: bool,
    /// Tokio source silence budget. Send heartbeats more often than this.
    pub silence: Duration,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            clock: Instant::now,
            wall_time: crate::clock::now,
            limits: Limits::new().with_max_body(u64::MAX),
            idle_timeout: Duration::from_secs(60),
            head_timeout: Duration::from_secs(30),
            upload_timeout: crate::clock::DEFAULT_UPLOAD_TIMEOUT,
            upload_total: None,
            write_timeout: crate::clock::DEFAULT_WRITE_TIMEOUT,
            linger_timeout: crate::clock::DEFAULT_LINGER_TIMEOUT,
            linger_bytes: crate::clock::DEFAULT_LINGER_BYTES,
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
    /// a timer calls it once the wait passes [`IDLE_SHRINK`], so a keep-alive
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
    async fn source(&mut self, r: &mut Source, b: &mut [u8]) -> io::Result<usize> {
        r.reader().read(b).await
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
    info.clock = Some(cfg.clock);
    let mut wire = Socket(stream, cfg);
    Ok(
        block_on(drive(&mut wire, app, cfg, info.clone(), true))?.map(|(leftover, upgrade)| {
            Upgraded {
                stream: wire.0,
                leftover,
                state: upgrade.into_state(),
                info,
            }
        }),
    )
}
struct Memory<'a>(&'a [u8], Vec<u8>);
impl Wire for Memory<'_> {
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
        drive(&mut wire, self, config, ContextInfo::default(), false).await?;
        Ok(wire.1)
    }
}
pub(super) const BLOCK: usize = 16384;
/// How long a connection waits between requests before it frees its
/// buffers. Freeing them after every request would allocate them again for
/// the next one, often on another thread; keeping them for ever would cost
/// every idle keep-alive connection its buffers.
pub(super) const IDLE_SHRINK: Duration = Duration::from_secs(1);
impl Config {
    pub(super) fn budget(&self, duration: Duration) -> Deadline {
        Deadline::new((self.clock)(), duration)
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
        let body = Body {
            source: Some(Box::new(Incoming {
                back: Some(tx),
                pull: true,
                data: Box::pin(rx),
                pending: false,
                ended: false,
                current: Cursor::new(Vec::new()),
            })),
            left: u64::MAX,
            known: None,
            failure: Arc::clone(&failure),
        };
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
                if events == 128 {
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
                        let start = (cfg.clock)();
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
                            .waited((cfg.clock)().saturating_duration_since(start));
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
    cfg: Config,
    buf: Vec<u8>,
    out: Vec<u8>,
    left: Option<u64>,
    failed: Option<io::ErrorKind>,
}
fn mismatch() -> io::Error {
    io::Error::other(crate::HttpError::BodyLengthMismatch)
}
impl<W: Wire> Sink<'_, W> {
    fn send(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        self.out.clear();
        self.c
            .send_body(&self.buf, &mut self.out)
            .map_err(io::Error::other)?;
        block_on(
            self.w
                .write(&self.out, self.cfg.budget(self.cfg.write_timeout)),
        )
        .inspect_err(|e| self.failed = Some(e.kind()))?;
        if let Some(left) = &mut self.left {
            *left -= self.buf.len() as u64;
        }
        self.buf.clear();
        Ok(())
    }
    fn check(&mut self, more: usize) -> io::Result<()> {
        if let Some(kind) = self.failed {
            return Err(kind.into());
        }
        let total = (self.buf.len() + more) as u64;
        if self.left.is_some_and(|left| total > left) {
            self.failed = Some(io::ErrorKind::Other);
            return Err(mismatch());
        }
        Ok(())
    }
    fn finish(mut self) -> io::Result<()> {
        self.check(0)?;
        if self.left.is_some_and(|n| n != self.buf.len() as u64) {
            return Err(mismatch());
        }
        self.send()
    }
}
impl<W: Wire> io::Write for Sink<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.check(data.len())?;
        if self.buf.len() == BLOCK {
            self.send()?;
        }
        let n = data.len().min(BLOCK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.check(0)?;
        if self.left == Some(self.buf.len() as u64) {
            return Ok(());
        }
        self.send()
    }
}
/// For a producer that announced an empty body.
struct Nothing;
impl io::Write for Nothing {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            Ok(0)
        } else {
            Err(mismatch())
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
async fn expect_eof(w: &mut impl Wire, source: &mut Source) -> io::Result<()> {
    if w.inline()
        && let Source::Push(producer) = source
    {
        let producer = std::mem::replace(producer, Box::new(|_| Ok(())));
        return producer(&mut Nothing);
    }
    if w.source(source, &mut [0]).await? != 0 {
        return Err(io::Error::other(crate::HttpError::BodyLengthMismatch));
    }
    Ok(())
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

#[allow(clippy::too_many_arguments)]
async fn answer(
    w: &mut impl Wire,
    c: &mut ServerConn,
    cfg: Config,
    mut reply: Reply,
    head: bool,
    old: bool,
    upgrade: bool,
    bufs: &mut Out,
) -> io::Result<Option<Upgrade>> {
    if old && reply.response.outgoing_body() == crate::OutgoingBody::Chunked {
        reply = Response::new(505).close().into();
    }
    let tunnel = c
        .request()
        .is_some_and(|h| straumr_http_core::is_tunnel(h.method(), reply.response.status()));
    if tunnel != reply.upgrade.is_some()
        || (tunnel && !(upgrade && reply.upgrade.as_ref().is_some_and(|u| w.takes(u))))
        || (reply.response.body_bytes().is_none() != reply.source.is_some())
    {
        reply = crate::invalid_response().into();
    }
    // For length zero the head itself completes the download.
    if !head
        && reply.response.outgoing_body() == crate::OutgoingBody::Length(0)
        && expect_eof(w, reply.source.as_mut().unwrap()).await.is_err()
    {
        reply = crate::invalid_response().into();
    }
    let date = crate::clock::date((cfg.wall_time)());
    let out = &mut bufs.wire;
    out.clear();
    let plan = match c.respond_head_dated(&reply.response, Some(&date), out) {
        Ok(plan) => plan,
        Err(_) => {
            out.clear();
            reply = crate::invalid_response().into();
            c.respond_head_dated(&reply.response, Some(&date), out)
                .map_err(io::Error::other)?
        }
    };
    w.write(out, cfg.budget(cfg.write_timeout)).await?;
    match plan {
        BodyPlan::None => {}
        BodyPlan::Raw => {
            for part in reply.response.body_bytes().unwrap().chunks(BLOCK) {
                w.write(part, cfg.budget(cfg.write_timeout)).await?;
            }
        }
        BodyPlan::Stream => {
            if !head
                && !c.length_reached()
                && w.inline()
                && matches!(reply.source, Some(Source::Push(_)))
            {
                let Some(Source::Push(producer)) = reply.source.take() else {
                    unreachable!()
                };
                let left = match reply.response.outgoing_body() {
                    crate::OutgoingBody::Length(n) => Some(n),
                    _ => None,
                };
                let mut sink = Sink {
                    w: &mut *w,
                    c: &mut *c,
                    cfg,
                    buf: Vec::new(),
                    out: Vec::new(),
                    left,
                    failed: None,
                };
                producer(&mut sink)?;
                sink.finish()?;
            } else if !head && !c.length_reached() {
                let buf = &mut bufs.block;
                buf.resize(BLOCK, 0);
                let source = reply.source.as_mut().unwrap();
                loop {
                    let n = w.source(source, buf).await?;
                    if n == 0 {
                        break;
                    }
                    out.clear();
                    c.send_body(&buf[..n], out).map_err(io::Error::other)?;
                    // Once Content-Length bytes are on the wire there is no
                    // way to signal a late source error. Hold the final block.
                    let last = c.length_reached();
                    if last {
                        expect_eof(w, source).await?;
                    }
                    w.write(out, cfg.budget(cfg.write_timeout)).await?;
                    if last {
                        break;
                    }
                }
            }
            out.clear();
            c.end_body(out).map_err(io::Error::other)?;
            if !out.is_empty() {
                w.write(out, cfg.budget(cfg.write_timeout)).await?;
            }
        }
    }
    Ok(reply.upgrade)
}

pub(crate) async fn drive(
    w: &mut impl Wire,
    app: &App,
    cfg: Config,
    mut info: ContextInfo,
    upgrade: bool,
) -> io::Result<Option<(Vec<u8>, Upgrade)>> {
    info.clock = Some(cfg.clock);
    let mut c = ServerConn::with_limits(cfg.limits);
    c.set_keep_alive(cfg.keep_alive);
    let mut bufs = Out::default();
    loop {
        w.head(true);
        let mut d = cfg.budget(cfg.head_timeout);
        let head = loop {
            if w.stopping() {
                // TLS peers are owed a close_notify.
                w.close(false).await?;
                return Ok(None);
            }
            match c.poll() {
                Ok(ServerEvent::Request(h)) => break h.to_owned(),
                Ok(ServerEvent::RequestEnd) => continue,
                Ok(ServerEvent::Closed) => {
                    w.close(false).await?;
                    return Ok(None);
                }
                Ok(ServerEvent::NeedInput) => {
                    let result = if c.progress() == Progress::Idle {
                        w.idle(c.requests_served() > 0);
                        let mut first = [0; 512];
                        let waiting = c.requests_served() > 0;
                        let mut shrink = || {
                            c.shrink_idle();
                            bufs = Out::default();
                        };
                        let n = w
                            .idle_read(
                                &mut first,
                                if waiting {
                                    cfg.budget(cfg.idle_timeout)
                                } else {
                                    d
                                },
                                &mut shrink,
                            )
                            .await;
                        if waiting {
                            d = cfg.budget(cfg.head_timeout);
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
                        if c.progress() == Progress::Head {
                            c.feed_eof();
                            drop(c.poll());
                            answer(
                                w,
                                &mut c,
                                cfg,
                                app.decorate(Response::new(408).close().into()),
                                false,
                                false,
                                false,
                                &mut bufs,
                            )
                            .await?;
                        }
                        w.close(false).await?;
                        return Ok(None);
                    }
                }
                Err(e) => {
                    let response = HeadErrors::Detailed.response(Some(e)).unwrap().close();
                    answer(
                        w,
                        &mut c,
                        cfg,
                        app.decorate(response.into()),
                        false,
                        false,
                        false,
                        &mut bufs,
                    )
                    .await?;
                    w.close(true).await?;
                    return Ok(None);
                }
                _ => return Err(io::Error::other("unexpected request state")),
            }
        };
        if !w.head(false) {
            w.close(false).await?;
            return Ok(None);
        }
        let h = head.view();
        let old = h.version() == Version::Http10;
        let is_head = h.method() == crate::Method::Head;
        let mut req = Request::new(head, vec![]);
        req.info = info.clone();
        let failure = std::sync::Arc::<_>::clone(&req.body.failure);
        let reply = w.exchange(&mut c, app, cfg, req).await?;
        let unread = c.progress() == Progress::Body || failure.load(Ordering::Acquire) != 0;
        if w.stopping() {
            c.set_keep_alive(false);
        }
        let state = Box::pin(answer(
            w, &mut c, cfg, reply, is_head, old, upgrade, &mut bufs,
        ))
        .await?;
        if c.is_upgraded() {
            return Ok(Some((
                c.remaining_input().to_vec(),
                state.expect("validated upgrade state"),
            )));
        }
        if !c.keep_alive() || w.stopping() {
            w.close(unread).await?;
            return Ok(None);
        }
    }
}
