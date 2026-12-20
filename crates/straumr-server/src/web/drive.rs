use super::*;
use crate::{
    BodyPlan, Limits, Progress, ServerConn, ServerEvent, Version,
    blocking::{Deadline, HeadErrors, Stream, adapter::Socket},
};
use futures_lite::future::{block_on, or};
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone, Copy, Debug)]
pub struct Config {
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
            limits: Limits::new().with_max_body(u64::MAX),
            idle_timeout: Duration::from_secs(60),
            head_timeout: Duration::from_secs(30),
            upload_timeout: Duration::from_secs(30),
            upload_total: None,
            write_timeout: Duration::from_secs(10),
            linger_timeout: Duration::from_secs(1),
            linger_bytes: 1024 * 1024,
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
    async fn write(&mut self, b: &[u8], deadline: Deadline) -> io::Result<()>;
    async fn close(&mut self, unread: bool) -> io::Result<()>;
    async fn source(&mut self, r: &mut Reader, b: &mut [u8]) -> io::Result<usize> {
        r.read(b).await
    }
    fn stopping(&self) -> bool {
        false
    }
    fn head(&mut self, _head: bool) {}
    fn idle(&mut self, _idle: bool) {}
}
/// Drive a blocking stream (including TLS adapters). An early answer during
/// a blocking read can wait until the read budget expires. Keep an external
/// socket handle if the entire exchange must be interruptible.
pub fn serve_connection<S: Stream>(
    stream: S,
    app: &App,
    cfg: Config,
    info: ContextInfo,
) -> io::Result<Option<Upgraded<S>>> {
    let mut wire = Socket(stream, cfg);
    Ok(
        block_on(drive(&mut wire, app, cfg, info.clone(), true))?.map(|(leftover, state)| {
            Upgraded {
                stream: wire.0,
                leftover,
                state,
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
const BLOCK: usize = 16384;
fn budget(d: Duration) -> Deadline {
    Deadline::new(Instant::now(), d)
}
async fn receive(w: &mut impl Wire, c: &mut ServerConn, d: Deadline) -> io::Result<()> {
    let dest = c.read_buf();
    if dest.is_empty() {
        return Err(io::Error::other("parser input full"));
    }
    let n = w.read(dest, d).await?;
    if n == 0 {
        c.feed_eof()
    } else {
        c.commit(n)
    }
    Ok(())
}

struct Upload {
    demand: async_channel::Receiver<()>,
    send: async_channel::Sender<Packet>,
    failure: Arc<AtomicU16>,
    progress: usize,
    window: Duration,
    total: Deadline,
    expect: bool,
}
impl Upload {
    fn new(cfg: Config, expect: bool) -> (Self, Body) {
        let (tx, demand) = async_channel::bounded(1);
        let (send, rx) = async_channel::bounded(1);
        let body = Body::new(Box::new(Incoming {
            demand: tx,
            data: Box::pin(rx),
            pending: false,
            ended: false,
            current: Cursor::new(vec![]),
        }));
        (
            Self {
                demand,
                send,
                failure: body.failure.clone(),
                progress: 0,
                window: cfg.upload_timeout,
                total: budget(cfg.upload_total.unwrap_or(Duration::MAX)),
                expect,
            },
            body,
        )
    }
    // Preserve application errors and middleware even after a parser failure.
    // Only a buffered error may replace the latched status.
    fn fail(&self, status: u16, error: io::Error) {
        self.failure.store(status, Ordering::Release);
        let _ = self.send.try_send(Err(error));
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
        loop {
            events += 1;
            if events == 128 {
                futures_lite::future::yield_now().await;
                events = 0;
            }
            let demand = or(async { Some(task.as_mut().await) }, async {
                let _ = self.demand.recv().await;
                None
            })
            .await;
            if let Some(reply) = demand {
                return Ok(reply);
            }
            if self.demand.is_closed() {
                return Ok(task.await);
            }
            loop {
                match c.poll() {
                    Err(e) => {
                        self.fail(
                            e.status().unwrap_or(400),
                            io::Error::new(io::ErrorKind::InvalidData, e),
                        );
                        return Ok(task.await);
                    }
                    Ok(ServerEvent::Body(bytes)) => {
                        self.expect = false;
                        self.progress += bytes.len();
                        if self.progress >= BLOCK {
                            self.progress %= BLOCK;
                            self.window = cfg.upload_timeout
                        }
                        if self.send.try_send(Ok(bytes.to_vec())).is_err() {
                            return Ok(task.await);
                        }
                        break;
                    }
                    Ok(ServerEvent::RequestEnd) => {
                        let _ = self.send.try_send(Ok(Vec::new()));
                        return Ok(task.await);
                    }
                    Ok(ServerEvent::NeedInput) => {
                        if self.expect {
                            let mut out = vec![];
                            c.send_continue(&mut out).map_err(io::Error::other)?;
                            w.write(&out, budget(cfg.write_timeout)).await?;
                            self.expect = false;
                        }
                        let start = Instant::now();
                        let d = Deadline::new(
                            start,
                            self.window.min(self.total.left(start).unwrap_or_default()),
                        );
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
                        self.window = self.window.saturating_sub(start.elapsed());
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
        }
    }
}
type TaskOrBorrow<'a> = Pin<Box<dyn Future<Output = Reply> + Send + 'a>>;
async fn expect_eof(w: &mut impl Wire, source: &mut Reader) -> io::Result<()> {
    if w.source(source, &mut [0]).await? != 0 {
        return Err(io::Error::other(crate::HttpError::BodyLengthMismatch));
    }
    Ok(())
}

async fn answer(
    w: &mut impl Wire,
    c: &mut ServerConn,
    cfg: Config,
    mut reply: Reply,
    head: bool,
    old: bool,
    upgrade: bool,
) -> io::Result<Option<Box<dyn Any + Send>>> {
    if old && matches!(reply.response.body, crate::message::OutBody::Chunked) {
        reply = Response::new(505).close().into()
    }
    let tunnel = c
        .request()
        .is_some_and(|h| crate::server::is_tunnel(h.method(), reply.response.status()));
    if tunnel != reply.upgrade.is_some()
        || (tunnel && !upgrade)
        || (reply.response.body_bytes().is_none() != reply.source.is_some())
    {
        reply = Response::new(500).close().into()
    }
    // For length zero the head itself completes the download.
    if !head
        && matches!(reply.response.body, crate::message::OutBody::Length(0))
        && expect_eof(w, reply.source.as_mut().unwrap()).await.is_err()
    {
        reply = Response::new(500).close().into();
    }
    let date = crate::HttpDate::from_unix_seconds(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    );
    let mut out = Vec::new();
    let plan = match c.respond_head_dated(&reply.response, Some(date.as_bytes()), &mut out) {
        Ok(plan) => plan,
        Err(_) => {
            out.clear();
            reply = Response::new(500).close().into();
            c.respond_head_only(&reply.response, &mut out)
                .map_err(io::Error::other)?
        }
    };
    w.write(&out, budget(cfg.write_timeout)).await?;
    match plan {
        BodyPlan::None => {}
        BodyPlan::Raw => {
            for part in reply.response.body_bytes().unwrap().chunks(BLOCK) {
                w.write(part, budget(cfg.write_timeout)).await?
            }
        }
        BodyPlan::Stream => {
            if !head && !c.length_reached() {
                let mut buf = vec![0; BLOCK];
                let source = reply.source.as_mut().unwrap();
                loop {
                    let n = w.source(source, &mut buf).await?;
                    if n == 0 {
                        break;
                    }
                    out.clear();
                    c.send_body(&buf[..n], &mut out).map_err(io::Error::other)?;
                    // Once Content-Length bytes are on the wire there is no
                    // way to signal a late source error. Hold the final block.
                    let last = c.length_reached();
                    if last {
                        expect_eof(w, source).await?;
                    }
                    w.write(&out, budget(cfg.write_timeout)).await?;
                    if last {
                        break;
                    }
                }
            }
            out.clear();
            c.end_body(&mut out).map_err(io::Error::other)?;
            if !out.is_empty() {
                w.write(&out, budget(cfg.write_timeout)).await?
            }
        }
    }
    Ok(reply.upgrade)
}

pub(crate) async fn drive(
    w: &mut impl Wire,
    app: &App,
    cfg: Config,
    info: ContextInfo,
    upgrade: bool,
) -> io::Result<Option<(Vec<u8>, Box<dyn Any + Send>)>> {
    let mut c = ServerConn::with_limits(cfg.limits);
    c.set_keep_alive(cfg.keep_alive);
    loop {
        w.head(true);
        let mut d = budget(cfg.head_timeout);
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
                        c.shrink_idle();
                        w.idle(c.requests_served() > 0);
                        let mut first = [0; 512];
                        let waiting = c.requests_served() > 0;
                        let n = w
                            .read(
                                &mut first,
                                if waiting { budget(cfg.idle_timeout) } else { d },
                            )
                            .await;
                        if waiting {
                            d = budget(cfg.head_timeout)
                        }
                        w.idle(false);
                        n.map(|n| {
                            if n == 0 {
                                c.feed_eof()
                            } else {
                                assert_eq!(c.feed(&first[..n]), n)
                            }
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
                            let _ = c.poll();
                            answer(
                                w,
                                &mut c,
                                cfg,
                                app.decorate(Response::new(408).close().into()),
                                false,
                                false,
                                false,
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
                    )
                    .await?;
                    w.close(true).await?;
                    return Ok(None);
                }
                _ => return Err(io::Error::other("unexpected request state")),
            }
        };
        w.head(false);
        let h = head.view();
        let old = h.version() == Version::Http10;
        let is_head = h.method_str() == "HEAD";
        let (upload, body) = Upload::new(cfg, h.expects_continue());
        let req = Request {
            head,
            info: info.clone(),
            body,
            params: vec![],
        };
        let failure = req.body.failure.clone();
        let reply = Box::pin(upload.run(w, &mut c, cfg, Box::pin(app.call(req)))).await?;
        let unread = c.progress() == Progress::Body || failure.load(Ordering::Acquire) != 0;
        if w.stopping() {
            c.set_keep_alive(false)
        }
        let state = Box::pin(answer(w, &mut c, cfg, reply, is_head, old, upgrade)).await?;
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
