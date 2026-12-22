use super::*;
use crate::{
    BodyPlan, BodyToken, Progress, ServerConn,
    blocking::{
        BodyError, Phase, Stream,
        transport::{Conn, Socket},
    },
    exchange::{
        Exchange, Head, HeadFailure, UploadPump, UploadState, UploadStep, Waiting, head_out,
        prepare,
    },
    time::Deadline,
};
use futures_lite::future::{block_on, or, poll_fn};
use futures_lite::{AsyncRead as _, AsyncReadExt, io::Cursor};
use std::{
    any::Any,
    future::Future,
    io,
    pin::Pin,
    task::{self, Poll, Waker},
    thread,
};
use std::{
    num::NonZeroUsize,
    time::{Duration, Instant},
};
use straumr_http_core::BodyLength;

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub transport: crate::TransportConfig,
    pub exchange: crate::ExchangeConfig,
    /// Time to retain buffers while idle, measured from the end of the last
    /// exchange. Empty lines and a lone CR leave this deadline unchanged.
    /// The blocking [`serve_connection`] releases buffers before waiting.
    pub idle_buffer_timeout: Duration,
    /// Release each response buffer above this capacity. When the input
    /// buffer exceeds it, release its storage and field index too, keeping
    /// only a pending CR. Defaults to zero.
    pub idle_buffer_bytes: usize,
    /// Time waiting for each 16 KiB of decoded upload progress.
    pub upload_timeout: Duration,
    pub upload_total: Option<Duration>,
    /// Parser events between cooperative yields on the async upload path.
    pub upload_yield_every: NonZeroUsize,
    /// Per-read silence budget for Tokio response sources and asynchronous
    /// sources on the blocking drivers. Send heartbeats more often than this.
    pub silence: Duration,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            transport: crate::TransportConfig::default(),
            exchange: crate::ExchangeConfig::streaming(),
            idle_buffer_timeout: Duration::from_secs(1),
            idle_buffer_bytes: 0,
            upload_timeout: crate::DEFAULT_UPLOAD_TIMEOUT,
            upload_total: None,
            upload_yield_every: NonZeroUsize::new(128).unwrap(),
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
    /// Timed drivers call `shrink` if still waiting at `shrink_at`, or
    /// before parking if it has passed. Before the first request there is
    /// no previous exchange and hence no timer for its buffers.
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        deadline: Deadline,
        _shrink_at: Deadline,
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
    /// Run the handler of a request that has a body, feeding it that body.
    async fn exchange(
        &mut self,
        c: &mut ServerConn,
        app: &App,
        cfg: Config,
        mut req: Request,
        state: Arc<UploadState>,
    ) -> io::Result<Reply>
    where
        Self: Sized,
    {
        let (upload, body) = Upload::new(cfg, req.head.view().expects_continue(), state);
        req.body = body;
        Box::pin(upload.run(self, c, &cfg, Box::pin(app.call(req)))).await
    }
    /// Whether the driver may block, so that producers can write through it.
    fn inline(&self) -> bool {
        false
    }
    /// The same for the application's synchronous code. Ask for every request:
    /// a connection that has waited may be on another thread.
    fn leave(&self) -> sync::Leave {
        if self.inline() {
            sync::Leave::here()
        } else {
            sync::Leave::default()
        }
    }
    /// Fails once a stop or a deadline has ended the connection. It does not
    /// look at the peer: that takes a write.
    fn alive(&self) -> io::Result<()> {
        Ok(())
    }
    /// Whether this driver can deliver this kind of handoff. Check before
    /// committing a switching response.
    /// The HTTP engine separately checks the request and response headers.
    fn takes(&self, upgrade: &Upgrade) -> bool {
        matches!(upgrade, Upgrade::State(_))
    }
    fn upload_failure(&self, info: &ContextInfo, error: &BodyError) {
        self.failure(info, Phase::Body, error.error());
    }
    /// Report a failure the exchange answers itself, once. An error that ends
    /// the connection is returned instead: a listener reports it with the
    /// last [`phase`](Self::phase), a standalone driver hands it to its caller.
    fn failure(&self, info: &ContextInfo, phase: Phase, error: io::Error) {
        straumr_diagnostics::report!(straumr_diagnostics::Event::ServerFailed {
            id: info.id,
            listener: info.listener,
            phase,
            kind: error.kind(),
        });
    }
    /// What the exchange does from here on.
    fn phase(&mut self, _phase: Phase) {}
    fn stopping(&self) -> bool {
        false
    }
    /// False if the request just read must not be served.
    fn head(&mut self, _head: bool) -> bool {
        true
    }
    /// Between requests, `since` then, another peer may have the place.
    fn idle(&mut self, _since: Option<Instant>) {}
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
    let mut wire = Socket::new(stream, &cfg, &info);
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
impl<S: Stream> Socket<S> {
    pub(crate) fn new(stream: S, cfg: &Config, info: &ContextInfo) -> Self {
        Self {
            stream,
            io: Conn::new(
                cfg.transport,
                Duration::MAX,
                (cfg.transport.clocks.monotonic)(),
                None,
                (info.id, info.listener),
            ),
            silence: cfg.silence,
        }
    }
}
impl<S> Socket<S> {
    /// Read from an asynchronous source on this thread, for as long as it may
    /// be silent and the connection has time.
    pub(super) fn pull(&self, source: &mut Source, buf: &mut [u8]) -> io::Result<usize> {
        let deadline = Deadline::after(self.io.now(), self.silence);
        let signal = blocking::Signal::here();
        let waker = Waker::from(Arc::clone(&signal));
        let mut cx = task::Context::from_waker(&waker);
        let reader = source.reader();
        loop {
            self.io.left(deadline)?;
            if let Poll::Ready(result) = Pin::new(&mut **reader).poll_read(&mut cx, buf) {
                return result;
            }
            if !signal.take() {
                let left = self.io.left(deadline)?;
                thread::park_timeout(left.min(self.io.read_slice()));
            }
        }
    }
}
impl<S: Stream> Wire for Socket<S> {
    async fn read(&mut self, b: &mut [u8], d: Deadline) -> io::Result<usize> {
        self.io.read(&mut self.stream, d, b)
    }
    async fn write(&mut self, b: &[u8], d: Deadline) -> io::Result<()> {
        self.io.output(&mut self.stream, d, &[b])
    }
    async fn close(&mut self, unread: bool) -> io::Result<()> {
        self.io.close(&mut self.stream, unread)
    }
    async fn source(&mut self, r: &mut Source, b: &mut [u8]) -> io::Result<usize> {
        self.pull(r, b)
    }
    fn alive(&self) -> io::Result<()> {
        self.io.remaining()?;
        Ok(())
    }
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
        _shrink_at: Deadline,
        _shrink: &mut (dyn FnMut() + Send),
    ) -> io::Result<usize> {
        // In-memory input is immediately available or already at EOF, so
        // there is never an idle wait to free the buffers for.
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
    /// Await it in a Tokio runtime if the handlers need one: workers find it
    /// as they do under [`call`](Self::call).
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
pub(super) use crate::exchange::BLOCK;
impl Config {
    pub(super) fn budget(&self, duration: Duration) -> Deadline {
        Deadline::after((self.transport.clocks.monotonic)(), duration)
    }
}
async fn receive(w: &mut impl Wire, c: &mut ServerConn, d: Deadline, cap: usize) -> io::Result<()> {
    let dest = c.read_buf();
    let n = dest.len().min(cap);
    let dest = &mut dest[..n];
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

/// What a wait for the peer ended with.
enum Waited {
    Reply(Reply),
    /// Nobody wants the rest of the body.
    Closed,
    Received(io::Result<()>),
}
struct Upload {
    /// Each demand for a packet brings back the one the reader emptied.
    demand: async_channel::Receiver<Vec<u8>>,
    /// The next packet's buffer, filled from the parser.
    spare: Vec<u8>,
    send: async_channel::Sender<Packet>,
    state: Arc<UploadState>,
    pump: UploadPump,
}
impl Config {
    pub(super) fn pump(self, state: &UploadState, expect: bool) -> UploadPump {
        UploadPump::new(
            state.total(),
            self.upload_timeout,
            self.transport.write_timeout,
            expect,
        )
    }
}
impl Upload {
    fn new(cfg: Config, expect: bool, state: Arc<UploadState>) -> (Self, Body) {
        let (tx, demand) = async_channel::bounded(1);
        let (send, rx) = async_channel::bounded(1);
        let body = Body::new(
            Box::new(Incoming {
                back: tx,
                data: Box::pin(rx),
                pending: false,
                ended: false,
                current: Cursor::new(Vec::new()),
            }),
            Arc::clone(&state),
        );
        (
            Self {
                demand,
                spare: Vec::new(),
                send,
                pump: cfg.pump(&state, expect),
                state,
            },
            body,
        )
    }
    fn fail(&self, failure: BodyError) {
        let error = self.state.fail(failure);
        drop(self.send.try_send(Err(error)));
        self.send.close();
    }
    async fn run(
        mut self,
        w: &mut impl Wire,
        c: &mut ServerConn,
        cfg: &Config,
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
            self.spare.clear();
            loop {
                events += 1;
                if events == cfg.upload_yield_every.get() {
                    futures_lite::future::yield_now().await;
                    events = 0;
                }
                // A demand may outlive the reader's interest. Whatever was
                // found out ahead of the reader is not held against the
                // request then.
                if self.state.closed() {
                    return Ok(task.await);
                }
                if let Some(result) = terminal.take() {
                    match result {
                        Ok(()) => drop(self.send.try_send(Ok(Vec::new()))),
                        Err(error) => self.fail(error),
                    }
                    return Ok(task.await);
                }
                let start = (cfg.transport.clocks.monotonic)();
                match self.pump.poll(c, start) {
                    Err(error) => {
                        terminal = Some(Err(error));
                        if !self.spare.is_empty() {
                            break;
                        }
                    }
                    Ok(UploadStep::Data(bytes)) => {
                        // Join decoded fragments already in the parser buffer.
                        // This amortizes the task wakeup over a block of data.
                        self.spare.extend_from_slice(bytes);
                        if self.spare.len() >= BLOCK {
                            break;
                        }
                    }
                    Ok(UploadStep::End) => {
                        terminal = Some(Ok(()));
                        if !self.spare.is_empty() {
                            break;
                        }
                    }
                    Ok(UploadStep::Continue(d)) => {
                        let Some(interim) = self.state.interim(&mut self.pump, c) else {
                            return Ok(task.await);
                        };
                        if let Err(e) = w.write(&interim?, d).await {
                            w.phase(Phase::Continue);
                            return Err(e);
                        }
                    }
                    Ok(UploadStep::Read(d)) => {
                        if !self.spare.is_empty() {
                            break;
                        }
                        let waited = or(async { Waited::Reply(task.as_mut().await) }, async {
                            // A cancelled read retains its outstanding demand, but
                            // closing the state withdraws it permanently.
                            or(
                                poll_fn(|cx| {
                                    let closed = self.state.poll_closed(Waiting::Driver, cx);
                                    closed.map(|()| Waited::Closed)
                                }),
                                async { Waited::Received(receive(w, c, d, usize::MAX).await) },
                            )
                            .await
                        })
                        .await;
                        self.state.stop_waiting(Waiting::Driver);
                        self.pump.waited(
                            (cfg.transport.clocks.monotonic)().saturating_duration_since(start),
                        );
                        // A connection that is over ends the exchange, also
                        // if nobody wants the body any more: the handler may
                        // take for ever.
                        match waited {
                            Waited::Reply(reply) => return Ok(reply),
                            Waited::Closed => return Ok(task.await),
                            Waited::Received(Ok(())) => {}
                            Waited::Received(Err(e)) => {
                                if !crate::exchange::phase_timeout(&e) {
                                    w.phase(Phase::Body);
                                    return Err(e);
                                }
                                self.fail(BodyError::read(e));
                                return Ok(task.await);
                            }
                        }
                    }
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
        // A producer may catch a panic from in here, with the block half gone.
        self.failed = Some(io::ErrorKind::Other);
        self.out.clear();
        self.c
            .send_body(self.token, &self.buf, &mut self.out)
            .map_err(io::Error::other)?;
        block_on(
            self.w
                .write(&self.out, self.cfg.budget(self.cfg.transport.write_timeout)),
        )
        .inspect_err(|e| self.failed = Some(e.kind()))?;
        self.failed = None;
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
impl<W: Wire> filter::BodySink for Sink<'_, W> {
    fn alive(&self) -> io::Result<()> {
        self.w.alive()
    }
}
/// Read a source that has been joined or launched, or a synchronous one on a
/// driver that may block. One that was `held` in memory is never silent, but
/// its filters may take longer than the connection has.
async fn pull(
    w: &mut impl Wire,
    source: &mut Source,
    held: bool,
    buf: &mut [u8],
) -> io::Result<usize> {
    if held {
        let reader = source.reader();
        poll_fn(move |cx| {
            w.alive()?;
            Pin::new(&mut *reader).poll_read(cx, buf)
        })
        .await
    } else {
        w.source(source, buf).await
    }
}
async fn expect_eof(w: &mut impl Wire, source: &mut Source, held: bool) -> io::Result<()> {
    if w.inline()
        && let Source::Push(producer) = source
    {
        let producer = std::mem::replace(producer, Box::new(|_| Ok(())));
        return reply::run_empty(producer, &|| w.alive());
    }
    let extra = pull(w, source, held, &mut [0]).await?;
    BodyLength::new(0).consume(extra).map_err(io::Error::other)
}

/// Why a reply's head did not go out.
enum Unsent {
    /// There is no worker for its body: all are taken, or the system has no
    /// thread to give.
    Busy,
    /// It cannot be sent as it is. The client gets a 500 instead.
    Refused(io::Error),
    /// There is nobody left to answer.
    Gone(io::Error),
}

/// Check before the head that a source declared empty is, and with it all of
/// a body that is announced as empty.
async fn check_empty(
    w: &mut impl Wire,
    body: &mut reply::Streamed,
    admitted: Option<sync::Admitted>,
    whole: bool,
) -> io::Result<()> {
    if let Some(admitted) = admitted {
        body.launch_empty(admitted);
    }
    if !matches!(body.source, Source::Held(_)) {
        expect_eof(w, &mut body.source, false).await?;
        body.source = Source::Held(Default::default());
    }
    if whole {
        // The filters may have something to add.
        body.join();
        expect_eof(w, &mut body.source, true).await?;
    }
    Ok(())
}

/// Write a reply's head into `out`, and return its plan with the worker its
/// body will run on, if it needs one. In this order: validate, reserve the
/// worker, check that a body declared empty is, commit. A reply that cannot
/// be sent anyway takes no worker and runs none of the application's code,
/// and nothing that was found out here can still refuse the head. The worker
/// is a place under the app's limit and a thread that waits for the body.
async fn commit(
    w: &mut impl Wire,
    c: &mut ServerConn,
    site: &Site<'_>,
    reply: &mut Reply,
    out: &mut Vec<u8>,
) -> Result<(BodyPlan, Option<sync::Admitted>), Unsent> {
    let prepared = prepare(c, &reply.response).map_err(Unsent::Refused)?;
    let mut admitted = None;
    // A response without content never runs its producer and needs no worker.
    if let ReplyBody::Stream(body) = &mut reply.body
        && prepared.streams()
    {
        if body.offloads(w.inline()) {
            let mut offload = reply.offload.take().expect("set by Next::run");
            // The reply may come from another app, which was called with a
            // request of its own.
            offload.whose = site.info.into();
            admitted = Some(offload.admit().map_err(|_| Unsent::Busy)?);
        }
        if body.declared(&reply.response) == Some(0) {
            // For length zero the head itself completes the download.
            let whole = reply.response.outgoing_body() == crate::OutgoingBody::Length(0);
            let checked = check_empty(w, body, admitted.take(), whole).await;
            checked.map_err(|error| {
                if crate::exchange::cancelled(&error) {
                    Unsent::Gone(error)
                } else {
                    Unsent::Refused(error)
                }
            })?;
        }
    }
    out.clear();
    Ok((
        prepared.commit(Some(&site.cfg.transport.clocks.date()), out),
        admitted,
    ))
}

/// Settles the upload however its exchange ends, also when the connection's
/// task is dropped while the handler still waits.
struct Settle(Arc<UploadState>);
impl Drop for Settle {
    fn drop(&mut self) {
        self.0.close();
    }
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

/// What every reply of a connection is sent with.
struct Site<'a> {
    app: &'a App,
    cfg: &'a Config,
    info: &'a ContextInfo,
}

/// Send a reply. `unread` says that part of the request was not read, which
/// rules out a handoff.
async fn answer(
    w: &mut impl Wire,
    c: &mut ServerConn,
    site: &Site<'_>,
    exchange: &Exchange,
    mut reply: Reply,
    unread: bool,
    bufs: &mut Out,
) -> io::Result<Option<Upgrade>> {
    let Site { app, cfg, info } = *site;
    w.phase(Phase::Response);
    // CONNECT success depends on the request method. The wire must also
    // be able to deliver the requested handoff before we send its head, and
    // what is left of an upload would be taken for the new protocol.
    let tunnel = exchange.hands_off(reply.response.status());
    let taken = match &reply.body {
        ReplyBody::Upgrade(upgrade) => tunnel && !unread && w.takes(upgrade),
        _ => !tunnel,
    };
    let clocks = cfg.transport.clocks;
    let out = &mut bufs.wire;
    let sent = if taken {
        commit(w, c, site, &mut reply, out).await
    } else {
        Err(Unsent::Refused(crate::HandoffRefused.into()))
    };
    let (plan, mut admitted) = match sent {
        Ok(sent) => sent,
        Err(unsent) => {
            let instead = match unsent {
                Unsent::Gone(error) => return Err(error),
                Unsent::Refused(error) => Err(error),
                Unsent::Busy => {
                    let busy = crate::Response::new(crate::FinalStatus::SERVICE_UNAVAILABLE);
                    Ok(app.decorate(busy.into()).response)
                }
            };
            let (plan, response) = head_out(c, instead, &clocks.date(), out, |error| {
                w.failure(info, Phase::Response, error);
            })?;
            reply = Reply::from(response);
            (plan, None)
        }
    };
    w.write(out, cfg.budget(cfg.transport.write_timeout))
        .await?;
    match plan {
        BodyPlan::None => {
            if let ReplyBody::Upgrade(upgrade) = reply.body
                && c.is_upgraded()
            {
                return Ok(Some(upgrade));
            }
        }
        BodyPlan::Raw => {
            for part in reply.response.body_bytes().unwrap().chunks(BLOCK) {
                w.write(part, cfg.budget(cfg.transport.write_timeout))
                    .await?;
            }
        }
        BodyPlan::Stream(token) => {
            let ReplyBody::Stream(mut body) = reply.body else {
                unreachable!("only streamed replies declare a stream")
            };
            if let Some(admitted) = admitted.take() {
                body.launch(admitted, &reply.response);
            }
            if !c.length_reached()
                && w.inline()
                && let Some((work, chain)) = body.work()
            {
                let mut sink = Sink {
                    w: &mut *w,
                    c: &mut *c,
                    token,
                    cfg: *cfg,
                    buf: Vec::new(),
                    out: Vec::new(),
                    failed: None,
                };
                work.run(chain, &mut sink)?;
                sink.finish()?;
            } else if !c.length_reached() {
                let buf = &mut bufs.block;
                buf.resize(BLOCK, 0);
                let held = matches!(body.source, Source::Held(_));
                body.join();
                let source = &mut body.source;
                loop {
                    let n = pull(w, source, held, buf).await?;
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
                        expect_eof(w, source, held).await?;
                    }
                    w.write(out, cfg.budget(cfg.transport.write_timeout))
                        .await?;
                    if last {
                        break;
                    }
                }
            }
            out.clear();
            c.end_body(token, out).map_err(io::Error::other)?;
            if !out.is_empty() {
                w.write(out, cfg.budget(cfg.transport.write_timeout))
                    .await?;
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
    info.clocks = cfg.transport.clocks;
    let now = cfg.transport.clocks.monotonic;
    let (mut exchange, mut c) = Exchange::new(cfg.exchange, now);
    let mut bufs = Out::default();
    let site = Site {
        app,
        cfg: &cfg,
        info,
    };
    w.phase(Phase::Head);
    w.head(true);
    loop {
        let head = loop {
            if w.stopping() {
                // TLS peers are owed a close_notify.
                w.close(false).await?;
                return Ok(None);
            }
            match exchange.poll(&mut c)? {
                Head::Call(h) => break Ok(h.to_owned()),
                Head::Again => continue,
                Head::Close => {
                    w.close(false).await?;
                    return Ok(None);
                }
                Head::Read(d) => {
                    let cap = exchange.capacity(&c);
                    let result = if c.progress() == Progress::Idle {
                        // We can park even before the first request. Eviction
                        // and buffer retention both need the end of a prior
                        // exchange and work without a separate idle timeout.
                        let since = exchange.idle_since(&c);
                        let shrink_at = since.map_or(Deadline::NEVER, |start| {
                            Deadline::after(start, cfg.idle_buffer_timeout)
                        });
                        w.idle(since);
                        let mut first = [0; 512];
                        let mut shrink = || {
                            c.shrink_idle_above(cfg.idle_buffer_bytes);
                            for buffer in [&mut bufs.wire, &mut bufs.block] {
                                if buffer.capacity() > cfg.idle_buffer_bytes {
                                    drop(std::mem::take(buffer));
                                }
                            }
                        };
                        let n = w
                            .idle_read(&mut first[..cap.min(512)], d, shrink_at, &mut shrink)
                            .await;
                        w.idle(None);
                        n.and_then(|n| {
                            if n == 0 {
                                c.feed_eof();
                            } else if c.feed(&first[..n]) != n {
                                return Err(io::Error::other("HTTP head buffer is full"));
                            }
                            Ok(())
                        })
                    } else {
                        receive(w, &mut c, d, cap).await
                    };
                    if let Err(e) = result {
                        if !crate::exchange::phase_timeout(&e) {
                            return Err(e);
                        }
                        break Err(HeadFailure::Timeout);
                    }
                }
                Head::Failed(error) => break Err(error),
            }
        };
        if !w.head(false) {
            w.close(false).await?;
            return Ok(None);
        }
        let head = match head {
            Ok(head) => head,
            Err(failure) => {
                w.failure(info, Phase::Head, failure.error());
                let mut unread = false;
                if let Some(response) = cfg.exchange.head_errors.response(&mut c, failure) {
                    unread = true;
                    let reply = app.decorate(response.into());
                    answer(w, &mut c, &site, &exchange, reply, unread, &mut bufs).await?;
                }
                w.close(unread).await?;
                return Ok(None);
            }
        };
        let mut req = Request::new(head, vec![]);
        req.route_unknown_expectations = cfg.exchange.route_unknown_expectations;
        req.info = info.clone();
        req.threads = Some(threads.clone());
        w.phase(Phase::Handler);
        let framing = req.head.view().framing();
        let state = Arc::new(UploadState::wire(
            framing,
            cfg.budget(cfg.upload_total.unwrap_or(Duration::MAX)),
            now,
        ));
        let mut reply = if framing == crate::BodyFraming::None {
            app.serve(req, w.leave()).await
        } else {
            let _settle = Settle(Arc::clone(&state));
            w.exchange(&mut c, app, cfg, req, Arc::clone(&state))
                .await?
        };
        // A handler that passes a failed upload on is reported for both: it
        // may as well have failed on something else after that.
        if let Some(error) = reply.error.take() {
            w.failure(info, Phase::Handler, error);
        }
        if let Some(e) = state.failure() {
            w.upload_failure(info, e);
        }
        let unread = !state.finished();
        Exchange::before_reply(&mut c, unread, w.stopping());
        let sent = answer(w, &mut c, &site, &exchange, reply, unread, &mut bufs);
        let state = Box::pin(sent).await?;
        // answer retains a handoff only when the wire supports it and the
        // HTTP engine accepted the switching response.
        debug_assert_eq!(c.is_upgraded(), state.is_some());
        if let Some(state) = state {
            return Ok(Some((c.remaining_input().to_vec(), state)));
        }
        if let Some(discard) = exchange.finish(&c, unread, || {
            w.phase(Phase::Head);
            !w.stopping() && w.head(true)
        }) {
            w.close(discard).await?;
            return Ok(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BodyLimit, FinalStatus, Method, Response};

    /// The head promises a body, so whoever writes that has to be there first.
    #[test]
    fn a_body_whose_thread_cannot_be_started_is_a_503() {
        let mut app = App::default();
        app.max_workers(1);
        let threads = Threads::new(Duration::ZERO);
        threads.set_barren(true);
        let later = threads.clone();
        app.route(Method::GET, "/:nth", BodyLimit(0), move |req| {
            // By the second request there is a thread again, and the only
            // place under the limit has to be free for it.
            later.set_barren(req.param("nth").unwrap().as_str() == "1");
            async {
                Reply::writer(Response::new(FinalStatus::OK), Some(2), |out| {
                    out.write_all(b"ok")
                })
            }
        });
        let get = b"GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\n\r\n";
        let mut wire = Memory(get, Vec::new());
        let mut info = ContextInfo::default();
        block_on(drive(
            &mut wire,
            &app,
            Config::default(),
            &mut info,
            &threads,
        ))
        .unwrap();
        let out = String::from_utf8(wire.1).unwrap();
        assert!(out.starts_with("HTTP/1.1 503 "), "{out}");
        assert_eq!(out.matches("HTTP/1.1 200 OK").count(), 1, "{out}");
        assert!(out.ends_with("\r\n\r\nok"), "{out}");
    }
}
