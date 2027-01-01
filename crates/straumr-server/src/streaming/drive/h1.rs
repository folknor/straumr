use super::*;
/// Give the engine what the driver has read ahead, as far as there is room and
/// `cap` allows. Whether that was anything.
fn hand_over(w: &mut impl Wire, c: &mut ServerConn, cap: usize) -> bool {
    let Some(ahead) = w.ahead() else {
        return false;
    };
    let rest = ahead.rest();
    let n = c.feed(&rest[..rest.len().min(cap)]);
    ahead.consume(n);
    n > 0
}
/// Whether input was dropped, so that nothing may follow this exchange.
fn lost(w: &mut impl Wire) -> bool {
    w.ahead().is_some_and(|ahead| ahead.lost)
}
/// Poll `work` apart from the cooperative budget of its task. Whatever is
/// polled before it can use that up every time, and `work` would never get to
/// look at a socket or a timer.
async fn apart<T>(work: impl Future<Output = T>) -> T {
    #[cfg(feature = "tokio")]
    let work = tokio::task::unconstrained(work);
    work.await
}

async fn receive(w: &mut impl Wire, c: &mut ServerConn, d: Wait, cap: usize) -> Result<(), Failed> {
    let dest = c.read_buf();
    let n = dest.len().min(cap);
    let dest = &mut dest[..n];
    if dest.is_empty() {
        return Err(Failed::internal(io::Error::other(
            crate::DriverFault::ParserFull,
        )));
    }
    let read = Input::checked(n, w.read(dest, d).await);
    UploadPump::feed(c, read)
}

/// What a wait for the peer ended with.
enum Waited {
    /// The handler is done, or has panicked.
    Reply(thread::Result<Reply>),
    /// Nobody wants the rest of the body.
    Closed,
    Received(Result<(), Failed>),
}
pub(super) fn exchange<W: Wire>(
    mut wire: W,
    c: &mut ServerConn,
    app: &dyn Service,
    cfg: &Config,
    req: request::Pending,
    state: Arc<UploadState>,
) -> impl Future<Output = Result<(W, Reply), Failed>> {
    Box::pin(async move {
        let (upload, body) = UploadRelay::new(cfg, state)?;
        let req = req.attach(body);
        let task = app.dispatch(req, sync::Leave::default());
        let reply = upload.run(&mut wire, c, cfg, task).await?;
        Ok((wire, reply))
    })
}
struct UploadRelay {
    demand: async_channel::Receiver<Demand>,
    /// The next packet's buffer, filled from the parser.
    spare: Vec<u8>,
    send: async_channel::Sender<Packet>,
    state: Arc<UploadState>,
    pump: UploadPump,
}
impl Config {
    pub(in crate::streaming) fn pump(&self, state: &UploadState) -> Result<UploadPump, Failed> {
        Ok(UploadPump::new(
            state.timer()?,
            self.upload_timeout,
            self.transport.write_timeout,
        )
        .expecting(state.left()))
    }
}
impl UploadRelay {
    fn new(cfg: &Config, state: Arc<UploadState>) -> Result<(Self, Body), Failed> {
        let (tx, demand) = async_channel::bounded(1);
        let (send, rx) = async_channel::bounded(1);
        let body = Body::new(Box::new(Incoming::new(tx, rx)), Arc::clone(&state));
        Ok((
            Self {
                demand,
                spare: Vec::new(),
                send,
                pump: cfg.pump(&state)?,
                state,
            },
            body,
        ))
    }
    fn fail(&self, failure: crate::ReceiveError) {
        let error = self.state.fail(failure.into());
        drop(self.send.try_send(Err(error)));
        self.send.close();
    }
    fn astray(&self, failed: Failed) -> Failed {
        // This ends the exchange, whatever becomes of the reader.
        let failed = failed.shared(|lost| self.state.reports.reply.end(lost));
        self.state.lose_track();
        failed
    }
    /// Wait for `work` of the application's while the parser stands still.
    async fn attend<T>(
        &self,
        w: &mut impl Wire,
        c: &ServerConn,
        work: impl Future<Output = T>,
    ) -> Result<T, Failed> {
        let owes = self.pump.owes(c);
        // Whatever else follows, nobody will ask for the rest then.
        let owes = |cx: &task::Context<'_>| match self.state.poll_unwanted(cx) {
            Poll::Ready(()) => Some(0),
            Poll::Pending => owes,
        };
        let done = w.handle(owes, work).await;
        self.state.stop_waiting(Waiting::Driver);
        // Whoever still has the body is told as well.
        done.map_err(|failed| self.state.lose_wire(Phase::Handler, failed))
    }
    /// Send the interim response. False if nobody wants the body any more.
    async fn interim(
        &mut self,
        w: &mut impl Wire,
        c: &mut ServerConn,
        d: Deadline,
    ) -> Result<bool, Failed> {
        let Some(interim) = self.state.interim(&mut self.pump, c) else {
            return Ok(false);
        };
        let interim = interim.map_err(|failed| self.astray(failed.at(Phase::Continue)))?;
        let sent = w
            .write(&interim, &mut crate::blocking::WriteLimit::Until(d))
            .await;
        sent.map_err(|e| self.state.lose_wire(Phase::Continue, e.into()))?;
        Ok(true)
    }
    /// Give the parser what has arrived. False if that is nothing. No wait begins with that,
    /// and none has gone on.
    ///
    /// A connection that fails here ends the exchange at once, though there is data that the
    /// handler has not seen. All of the body can never come, and nothing may read
    /// this connection again, neither a look at the peer nor the goodbye.
    async fn gather(&mut self, w: &mut impl Wire, c: &mut ServerConn) -> Result<bool, Failed> {
        let buf = c.read_buf();
        if buf.is_empty() {
            return Ok(false);
        }
        let read = match w.read_arrived(buf).await {
            None => return Ok(false),
            Some(read) => Input::checked(buf.len(), read),
        };
        match self
            .pump
            .received(ReadOrigin::Gather, UploadPump::feed(c, read))
        {
            Ok(()) => Ok(true),
            Err(e) => {
                self.read_failure(e)?;
                Ok(false)
            }
        }
    }
    fn read_failure(&self, failure: ReadFailure) -> Result<(), Failed> {
        match failure {
            ReadFailure::Fault(failed) => Err(self.astray(failed.at(Phase::Body))),
            ReadFailure::Wire(failed) => Err(self.state.lose_wire(Phase::Body, failed)),
            ReadFailure::Body(error) => {
                self.fail(error);
                Ok(())
            }
        }
    }
    /// A driver that is dropped while it gets what the handler has asked for was
    /// at the body, or at the interim response while it sent that. After each of
    /// those waits the phase is the handler's again. An error that ends the
    /// exchange carries its own, and is told before the `task` goes, which may hold
    /// a reader of a reply.
    async fn run(
        mut self,
        w: &mut impl Wire,
        c: &mut ServerConn,
        cfg: &Config,
        mut task: TaskOrBorrow<'_>,
    ) -> Result<Reply, Failed> {
        #[cfg(test)]
        let yield_at = cfg.upload_events.get();
        #[cfg(not(test))]
        let yield_at = tuning::UPLOAD_EVENTS;
        let mut events = 0;
        let mut terminal = None;
        loop {
            let demand = or(async { Err(task.as_mut().await) }, async {
                Ok(self.demand.recv().await.ok())
            });
            let demand = self.attend(w, c, demand).await?;
            let mut gathering = false;
            match demand {
                Err(reply) => return Ok(reply),
                Ok(Some(Demand { spent, mode })) => {
                    if spent.capacity() > 0 {
                        self.spare = spent;
                    }
                    if mode == body::ReadMode::Blocking {
                        gathering = true;
                    }
                }
                Ok(None) => {}
            }
            let most = if gathering {
                tuning::HANDED_OVER
            } else {
                tuning::UPLOAD_PACKET
            };
            self.spare.clear();
            loop {
                events += 1;
                if events == yield_at {
                    if !self.state.closed() {
                        w.life().phase(Phase::Body);
                    }
                    futures_lite::future::yield_now().await;
                    w.life().phase(Phase::Handler);
                    events = 0;
                }
                // A demand may outlive the reader's interest. Whatever was
                // found out ahead of the reader is not held against the
                // request then.
                if self.state.closed() {
                    return self.attend(w, c, task.as_mut()).await;
                }
                if let Some(error) = terminal.take() {
                    self.fail(error);
                    return self.attend(w, c, task.as_mut()).await;
                }
                let start = cfg.transport.clocks.now();
                match self.pump.poll(c, start) {
                    Err(error) => {
                        terminal = Some(error);
                        if !self.spare.is_empty() {
                            break;
                        }
                    }
                    Ok(UploadStep::Data(bytes)) => {
                        // Join decoded fragments already in the parser buffer.
                        // This amortizes the task wakeup over a block of data.
                        self.spare.extend_from_slice(bytes);
                        if self.spare.len() >= most {
                            break;
                        }
                    }
                    Ok(UploadStep::End) => {
                        let last = Piece {
                            data: std::mem::take(&mut self.spare),
                            last: true,
                        };
                        // Nobody may be left to read it.
                        drop(self.send.try_send(Ok(last)));
                        return self.attend(w, c, task.as_mut()).await;
                    }
                    Ok(UploadStep::Need(UploadNeed::Continue(d))) => {
                        w.life().phase(Phase::Continue);
                        let sent = self.interim(w, c, d).await;
                        w.life().phase(Phase::Handler);
                        if !sent? {
                            return self.attend(w, c, task.as_mut()).await;
                        }
                    }
                    Ok(UploadStep::Need(UploadNeed::Read(d, limit))) => {
                        if !self.spare.is_empty() {
                            // What is there already goes along, but nobody waits for it, and
                            // no other task either: that would be with data in hand.
                            let more = gathering && events + 1 < yield_at;
                            if more && self.gather(w, c).await? {
                                continue;
                            }
                            break;
                        }
                        // The handler is polled in there as well, and a panic
                        // of its own is not the body's.
                        // panic: goes on below, once the connection is out of the body.
                        let handler = AssertUnwindSafe(task.as_mut()).catch_unwind();
                        w.life().phase(Phase::Body);
                        let waited = or(async { Waited::Reply(handler.await) }, async {
                            // A cancelled read retains its outstanding demand, but
                            // closing the state withdraws it permanently.
                            or(
                                poll_fn(|cx| {
                                    let closed = self.state.poll_closed(Waiting::Driver, cx);
                                    closed.map(|()| Waited::Closed)
                                }),
                                async {
                                    let received = apart(receive(
                                        w,
                                        c,
                                        Wait(d, Budget::Body(limit)),
                                        usize::MAX,
                                    ))
                                    .await;
                                    Waited::Received(received)
                                },
                            )
                            .await
                        })
                        .await;
                        w.life().phase(Phase::Handler);
                        self.state.stop_waiting(Waiting::Driver);
                        // A connection that is over ends the exchange, also
                        // if nobody wants the body any more: the handler may
                        // take for ever.
                        match waited {
                            Waited::Reply(done) => {
                                // panic: the one of the handler.
                                return Ok(done.unwrap_or_else(|panic| resume_unwind(panic)));
                            }
                            Waited::Closed => return self.attend(w, c, task.as_mut()).await,
                            Waited::Received(result) => {
                                if let Err(failure) =
                                    self.pump.received(ReadOrigin::Waited(start), result)
                                {
                                    self.read_failure(failure)?;
                                    return self.attend(w, c, task.as_mut()).await;
                                }
                            }
                        }
                    }
                }
            }
            let packet = Piece {
                data: std::mem::take(&mut self.spare),
                last: false,
            };
            if self.send.try_send(Ok(packet)).is_err() {
                return self.attend(w, c, task.as_mut()).await;
            }
        }
    }
}
type TaskOrBorrow<'a> = Pin<Box<dyn Future<Output = Reply> + Send + 'a>>;
/// Writes a producer's bytes as body blocks. The last block of a known length
/// waits until the producer has succeeded, like for a reader: see
/// [`blocks`](crate::streaming::blocks).
struct Sink<'a, W> {
    w: &'a mut W,
    c: &'a mut ServerConn,
    token: BodyToken,
    limit: &'a mut crate::blocking::WriteLimit,
    /// Behind what the producer has written, sent or not.
    owed: Owed,
    buf: Vec<u8>,
    out: Vec<u8>,
    /// The first failure counts, whatever the producer makes of it.
    outcome: Outcome,
}
impl<W: Wire> Sink<'_, W> {
    fn send(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        // A producer may catch it.
        self.outcome.begin()?;
        self.out.clear();
        let framed = self.c.send_body(self.token, &self.buf, &mut self.out);
        let sent = match framed {
            Err(error) => Err(engine(error)),
            Ok(()) => block_on(self.w.write(&self.out, self.limit)).map_err(Failed::from),
        };
        self.outcome.returned(sent)?;
        self.buf.clear();
        Ok(())
    }
    fn counted(&mut self, counted: io::Result<()>) -> io::Result<()> {
        counted.map_err(|wrong| self.outcome.latch(Failed::application(wrong)))
    }
    fn finish(&mut self) -> io::Result<()> {
        self.counted(self.owed.finish())?;
        self.send()
    }
    /// The end of a body whose producer has returned `done`.
    fn end(mut self, done: io::Result<()>) -> Result<(), Failed> {
        let done = match done {
            Ok(()) if matches!(self.outcome, Outcome::Open) => self.finish(),
            done => done,
        };
        self.outcome.end(done)
    }
}
impl<W: Wire> io::Write for Sink<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.outcome.open()?;
        // All of it, before anything that waits is sent: once a producer has said
        // too much, nothing more of it goes out.
        self.counted(self.owed.check(data.len()))?;
        if data.is_empty() {
            return Ok(0);
        }
        if self.buf.len() == BLOCK {
            self.send()?;
        }
        let n = data.len().min(BLOCK - self.buf.len());
        let counted = self.owed.take(n);
        self.counted(counted)?;
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.outcome.open()?;
        if self.owed.is_done() {
            return Ok(());
        }
        self.send()
    }
}
impl<W: Wire> filter::BodySink for Sink<'_, W> {
    fn alive(&mut self) -> io::Result<()> {
        self.outcome.open()?;
        self.w
            .alive()
            .map_err(|gone| self.outcome.latch(gone.into()))
    }
}

/// What of a reply is still there once sending it has ended or was dropped, for whoever has
/// it sent to say why before it goes.
struct Outgoing<W: Wire> {
    stage: Stage<W::Inline>,
    /// Taken from the reply, to follow a head that the engine still has to accept.
    handoff: Option<W::Handoff>,
}
impl<W: Wire> Default for Outgoing<W> {
    fn default() -> Self {
        Self {
            stage: Stage::default(),
            handoff: None,
        }
    }
}

/// Write a reply's head into `out`, and return its plan, with its body on the stage. In this
/// order: validate, take over what follows a handoff, reserve the
/// worker, check that a body declared empty is, commit. `unread` says that part of the
/// request was not read, which rules out a handoff. A reply that cannot
/// be sent anyway takes no worker and runs none of the application's code,
/// and nothing that was found out here can still refuse the head.
async fn commit<W: Wire>(
    w: &mut W,
    c: &mut ServerConn,
    site: &Site<'_>,
    reply: &mut Reply,
    unread: bool,
    outgoing: &mut Outgoing<W>,
    out: &mut Vec<u8>,
) -> Result<(BodyPlan, Option<reply::Pending>), Unsent> {
    let (source, body) = reply.http1();
    let takeover = Takeover {
        offered: body.offers_takeover(),
        unread,
    };
    let mut prepared = prepare(c, source, takeover).map_err(Unsent::Refused)?;
    // The wire must be able to deliver the handoff before its head is sent.
    outgoing.handoff = body
        .transfer(|upgrade| w.takes(upgrade))
        .map_err(|reason| Unsent::Refused(Failed::application(reason.into())))?;
    if prepared.streams()
        && let Some(body) = body.stream()
    {
        furnish(w, site.whose, body, &mut outgoing.stage).await?;
    }
    out.clear();
    let date = site.cfg.transport.clocks.date();
    // The source may have taken its time, and the head must not promise what
    // can no longer be kept.
    if w.life().woken() || lost(w) {
        prepared.close();
    }
    // Send optional metadata whenever framing permits it, even without TE.
    let allowed = prepared.can_write_trailers();
    let plan = prepared.commit(date.as_ref(), out);
    Ok((plan, reply.take_trailers(allowed)))
}
/// Settles the upload however the wait for the handler ends, also when the
/// connection's task is dropped or the handler panics. Whoever has the body on
/// another thread hears why then, and so does a worker that writes the reply. A
/// failed upload is reported here if the handler did not come back.
///
/// Once more for the time of the answer, when the upload is settled. Drop it
/// before whatever may hold a reader of the reply.
struct Settle<'a> {
    state: &'a UploadState,
    whose: &'a Whose,
    wait: Settling,
}
/// How far the wait is that a [`Settle`] guards.
enum Settling {
    /// It goes on. Dropped like this it was cut off, and these say why.
    Waiting(Limits),
    /// It has ended without a reply.
    Unanswered,
    /// There is a reply, which is told of together with the upload.
    Replied,
}
impl<'a> Settle<'a> {
    fn new(state: &'a UploadState, whose: &'a Whose, cut: Limits) -> Self {
        Self {
            state,
            whose,
            wait: Settling::Waiting(cut),
        }
    }
    /// The wait for the handler has come to its own end.
    fn ended<T, E>(mut self, reply: &Result<T, E>) {
        self.wait = match reply {
            Ok(_) => Settling::Replied,
            Err(_) => Settling::Unanswered,
        };
    }
    /// So has the time of the answer. There was a reply, whatever has become of it.
    fn answered(mut self) {
        self.wait = Settling::Replied;
    }
}
impl Drop for Settle<'_> {
    fn drop(&mut self) {
        if let Settling::Waiting(limits) = &self.wait
            && let Some(lost) = limits.lost()
        {
            self.state.lose(&lost);
        }
        self.state.close();
        // The blocking driver can run out of threads while waiting for
        // the upload. Claim that refusal before upload_over reports body
        // failures, even if a layer answered for it or no handler returned.
        if let Some(reason) = self.state.failure().and_then(Refusal::upload)
            && self.state.reports.untold().is_some()
        {
            self.whose.refused(&reason);
        }
        match self.wait {
            Settling::Waiting(_) | Settling::Unanswered => self.whose.upload_over(),
            Settling::Replied => {}
        }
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
    /// The write timeout that TCP goes by, if not that of the server.
    tcp: Option<Timeout>,
}

thread_local! {
    /// The two buffers of [`Out`] that were let go of last on this thread, empty. A busy
    /// connection waits for a moment between any two requests, and would make them anew each time.
    static SPARE_WIRE: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
    static SPARE_BLOCK: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}
type Spare = thread::LocalKey<Cell<Vec<u8>>>;
/// Have the spare one instead, if that is larger. There is none on a thread that ends.
fn stock(own: &mut Vec<u8>, spare: &'static Spare) {
    let other = spare.try_with(Cell::take).unwrap_or_default();
    if other.capacity() > own.capacity() {
        put(std::mem::replace(own, other), spare);
    } else {
        put(other, spare);
    }
}
/// Let go of a buffer if it is larger than that.
fn give_up(own: &mut Vec<u8>, spare: &'static Spare, retained: usize) {
    if own.capacity() > retained {
        put(std::mem::take(own), spare);
    }
}
/// Whatever reads into it later finds zeros and nothing of this connection. The larger one stays.
fn put(mut buffer: Vec<u8>, spare: &'static Spare) {
    buffer.clear();
    if (1..=tuning::SPARE_BUFFER).contains(&buffer.capacity()) {
        let _ending = spare.try_with(|shared| {
            let other = shared.take();
            shared.set(if other.capacity() > buffer.capacity() {
                other
            } else {
                buffer
            });
        });
    }
}
impl Out {
    fn shrink_above(&mut self, retained: usize) {
        give_up(&mut self.wire, &SPARE_WIRE, retained);
        give_up(&mut self.block, &SPARE_BLOCK, retained);
    }
}
impl Drop for Out {
    fn drop(&mut self) {
        self.shrink_above(0);
    }
}

/// What every reply of a connection is sent with.
#[derive(Clone, Copy)]
struct Site<'a> {
    app: &'a dyn Service,
    cfg: &'a Config,
    whose: &'a Whose,
}

/// Give the head the odd bytes of a body that is there, if they fit into its
/// block, and return the rest. That makes for one block less, or none in the
/// end for a small body, and copies no more than it takes.
fn with_head<'a>(out: &mut Vec<u8>, body: &'a [u8]) -> &'a [u8] {
    let odd = body.len() % BLOCK;
    if out.len() + odd > BLOCK {
        return body;
    }
    let (first, rest) = body.split_at(odd);
    out.extend_from_slice(first);
    rest
}

/// Send a reply. `unread` says that part of the request was not read, which
/// rules out a handoff. What is there to be read of the body, or to be handed over, stays in
/// `outgoing`, so that the caller can say why this has failed before that goes.
///
/// HTTP/2 has an `answer` of its own. What a reply needs before its head, what
/// stands in for it, its [`Blocks`] and the wait for its trailers are the same
/// for both. The rest is each protocol's own: how a head is checked and
/// committed, where a buffered body and trailers go, which bodies may have
/// trailers, and what waits for the client.
async fn answer<W: Wire>(
    w: &mut W,
    c: &mut ServerConn,
    site: &Site<'_>,
    reply: &mut Reply,
    unread: bool,
    outgoing: &mut Outgoing<W>,
    bufs: &mut Out,
) -> Result<(), Failed> {
    let Site { app, cfg, whose } = *site;
    w.alive()?;
    w.life().phase(Phase::Response);
    let clocks = &cfg.transport.clocks;
    stock(&mut bufs.wire, &SPARE_WIRE);
    let out = &mut bufs.wire;
    let sent = commit(w, c, site, reply, unread, outgoing, out).await;
    let (plan, trailers) = match sent {
        Ok(plan) => plan,
        Err(unsent) => {
            let mut replacement = unsent.stand_in(app, whose)?;
            if w.life().woken() || lost(w) {
                replacement.close();
            }
            let (source, _) = replacement.http1();
            out.clear();
            let plan = prepare(c, source, Takeover::NONE)
                .map_err(|failed| Failed::internal(failed.into_error()))?
                .commit(clocks.date().as_ref(), out);
            *outgoing = Outgoing::default();
            *reply = replacement;
            (plan, None)
        }
    };
    let timeout = reply.write_limit(cfg);
    let ordinary = cfg.transport.write_timeout;
    // The system may hold the end of a reply long after its last write, so what that reply
    // allows applies until the next one.
    if timeout != bufs.tcp.unwrap_or(ordinary) {
        w.write_policy(timeout).map_err(Failed::wire)?;
        bufs.tcp = Some(timeout);
    }
    let limit = &mut crate::blocking::WriteLimit::Reply(crate::pace::Pace::new(timeout));
    let rest = match plan {
        BodyPlan::Raw(n) => with_head(out, crate::exchange::raw_body(reply.body_bytes(), n)?),
        _ => &[],
    };
    send(w, limit, out).await?;
    match plan {
        BodyPlan::None => {}
        BodyPlan::Raw(_) => {
            for part in rest.chunks(BLOCK) {
                send(w, limit, part).await?;
            }
        }
        BodyPlan::Stream(token) => {
            let started = outgoing.stage.start();
            let (started, announced) =
                started.ok_or_else(|| disagree(crate::DriverFault::NotPrepared))?;
            match started {
                Started::Push(_, work, chain) => {
                    let mut sink = Sink {
                        w: &mut *w,
                        c: &mut *c,
                        token,
                        limit,
                        owed: Owed::new(announced),
                        buf: Vec::new(),
                        out: Vec::new(),
                        outcome: Outcome::Open,
                    };
                    let done = work.run(chain, &mut sink);
                    sink.end(done)?;
                }
                Started::Read(source) => {
                    let buf = &mut bufs.block;
                    stock(buf, &SPARE_BLOCK);
                    buf.resize(BLOCK, 0);
                    // Those of a chunked body have none to wait for with the last block.
                    let mut blocks = Blocks::new(source, announced, LastBlock::AfterSource);
                    loop {
                        let (n, last) = match blocks.next(w, buf).await? {
                            Block::More(n) => (n.get(), false),
                            Block::End(n) => (n, true),
                        };
                        if n > 0 {
                            out.clear();
                            c.send_body(token, &buf[..n], out).map_err(engine)?;
                            send(w, limit, out).await?;
                        }
                        if last {
                            break;
                        }
                    }
                }
            }
            let trailers = match trailers {
                Some(trailers) => ended(w, trailers).await?,
                None => reply::CheckedTrailers::default(),
            };
            let trailers: Vec<_> = trailers.fields().collect();
            out.clear();
            c.end_body_with_trailers(token, &trailers, out)
                .map_err(engine)?;
            if !out.is_empty() {
                send(w, limit, out).await?;
            }
        }
    }
    // Whoever takes the connection over begins with the timeout of the server.
    if outgoing.handoff.is_some() && timeout != ordinary {
        w.write_policy(ordinary).map_err(Failed::wire)?;
        bufs.tcp = None;
    }
    Ok(())
}

async fn send(
    w: &mut impl Wire,
    end: &mut crate::blocking::WriteLimit,
    bytes: &[u8],
) -> Result<(), Failed> {
    w.write(bytes, end).await.map_err(Failed::from)
}

/// The engine refuses a body that has been held to its length, and trailers that
/// have been checked.
fn engine(error: crate::UsageError) -> Failed {
    Failed::internal(io::Error::other(error))
}

/// Say goodbye. That takes a buffer, which a connection is not to have room for all along.
async fn close(w: &mut impl Wire, goodbye: Goodbye) -> Result<(), Failed> {
    Box::pin(w.close(goodbye)).await
}

/// What came of a connection. If it is to be handed over it comes back, with what was read behind
/// the last request.
type Served<W> = Result<Option<(W, Vec<u8>, <W as Wire>::Handoff)>, Failed>;

/// Serve a connection.
///
/// What a connection takes up while it is idle is mostly this future, so nothing is in it that
/// only some connections need, or for a while: HTTP/2 comes in the place of HTTP/1.1, and each
/// request has a box of its own. A future that is made of arguments has room for them twice if it
/// is that of an `async fn`, and so some functions here return one instead.
pub(in crate::streaming) fn drive<W: Wire>(
    w: W,
    begin: Begin<W::Http2>,
    app: &dyn Service,
    cfg: &Config,
    info: &mut ContextInfo,
    threads: &Threads,
) -> impl Future<Output = Served<W>> {
    let whose = w.life().whose().clone();
    info.connection = whose.info;
    info.stop = w.life().token();
    info.clocks = cfg.transport.clocks.clone();
    let info = &*info;
    #[cfg(feature = "h2")]
    let since = cfg.transport.clocks.now();
    async move {
        let site = Site {
            app,
            cfg,
            whose: &whose,
        };
        let next = match begin {
            Begin::Http2(http2) => Next::Http2(w, http2, Vec::new()),
            // The engine only looks for a preface where the connection begins.
            Begin::Http1 { prior } => Box::pin(http1(w, site, info, threads, prior)).await?,
        };
        match next {
            Next::Over => Ok(None),
            Next::Handoff(w, leftover, handoff) => Ok(Some((w, leftover, handoff))),
            #[cfg(not(feature = "h2"))]
            Next::Http2(w, never, _input) => w.multiplex(never).await.map(|()| None),
            #[cfg(feature = "h2")]
            Next::Http2(w, http2, input) => {
                let start = h2::Start {
                    terms: w.patience(),
                    app,
                    cfg: cfg.clone(),
                    info,
                    threads,
                    input,
                    since,
                };
                Box::pin(w.multiplex(http2, start)).await.map(|()| None)
            }
        }
    }
}

/// How HTTP/1.1 has ended on a connection.
enum Next<W: Wire> {
    Over,
    /// See [`drive`].
    Handoff(W, Vec<u8>, W::Handoff),
    /// The client has begun with HTTP/2, with these bytes.
    Http2(W, W::Http2, Vec<u8>),
}

struct Http1<'a, W> {
    wire: W,
    bufs: Out,
    site: Site<'a>,
    info: &'a ContextInfo,
    threads: &'a Threads,
}
fn leftover(w: &mut impl Wire, c: &ServerConn) -> Vec<u8> {
    let mut input = c.remaining_input().to_vec();
    if let Some(ahead) = w.ahead() {
        input.extend_from_slice(ahead.rest());
        ahead.clear();
    }
    input
}
impl<W: Wire> crate::exchange::Serving for Http1<'_, W> {
    type End = Next<W>;
    type Protocol = W::Http2;
    fn life(&self) -> &Life {
        self.wire.life()
    }
    fn preface(mut self, http2: W::Http2, c: &ServerConn) -> Next<W> {
        let input = leftover(&mut self.wire, c);
        Next::Http2(self.wire, http2, input)
    }
    async fn close(mut self, goodbye: Goodbye) -> Result<Next<W>, Failed> {
        close(&mut self.wire, goodbye).await?;
        Ok(Next::Over)
    }
    async fn refuse(
        &mut self,
        c: &mut ServerConn,
        response: crate::Response,
    ) -> Result<(), Failed> {
        let mut reply = self.site.app.decorate(response.into());
        let mut outgoing = Outgoing::default();
        Box::pin(answer(
            &mut self.wire,
            c,
            &self.site,
            &mut reply,
            true,
            &mut outgoing,
            &mut self.bufs,
        ))
        .await
    }
    async fn respond(
        mut self,
        c: &mut ServerConn,
        head: Self::Request,
    ) -> Result<std::ops::ControlFlow<Self::End, (Self, bool)>, Failed> {
        use std::ops::ControlFlow;
        let Done {
            mut wire,
            unread,
            handoff,
        } = Box::pin(request(
            self.wire,
            c,
            self.site,
            head,
            (self.info, self.threads),
            &mut self.bufs,
        ))
        .await?;
        match (c.is_upgraded(), handoff) {
            (false, None) => {
                self.wire = wire;
                Ok(ControlFlow::Continue((self, unread)))
            }
            (true, Some(handoff)) => {
                let input = leftover(&mut wire, c);
                Ok(ControlFlow::Break(Next::Handoff(wire, input, handoff)))
            }
            _ => Err(disagree(crate::DriverFault::HandoffMismatch).at(Phase::Response)),
        }
    }
    fn pending(&mut self, c: &ServerConn) -> crate::exchange::NextInput {
        let begun = self
            .wire
            .ahead()
            .is_some_and(|ahead| c.progress_with(ahead.rest()) == Progress::Head);
        if lost(&mut self.wire) {
            crate::exchange::NextInput::Lost
        } else {
            begun.into()
        }
    }
    type Request = crate::OwnedRequestHead;
    fn dispatch(&mut self, head: crate::RequestHead<'_>) -> Result<Self::Request, Failed> {
        Ok(head.to_owned())
    }
    fn buffered(&mut self, c: &mut ServerConn, cap: usize) -> bool {
        hand_over(&mut self.wire, c, cap)
    }
    async fn read(&mut self, c: &mut ServerConn, d: Wait, cap: usize) -> Result<(), Failed> {
        let w = &mut self.wire;
        if c.progress() == Progress::Idle {
            let mut first = [0; tuning::FIRST_READ];
            let first_len = cap.min(first.len());
            let mut shrink = || {
                c.shrink_idle_above(self.site.cfg.idle_buffer_bytes);
                self.bufs.shrink_above(self.site.cfg.idle_buffer_bytes);
            };
            let n = w.idle_read(&mut first[..first_len], d, &mut shrink).await;
            Input::checked(first_len, n)
                .map_err(Failed::from)
                .and_then(|read| {
                    match read {
                        Input::Eof => c.feed_eof(),
                        Input::Bytes(n) => {
                            if c.feed(&first[..n.get()]) != n.get() {
                                let full = io::Error::other(crate::DriverFault::HeadFull);
                                return Err(Failed::internal(full));
                            }
                        }
                    }
                    Ok(())
                })
        } else {
            receive(w, c, d, cap).await
        }
    }
}
/// Serve HTTP/1.1, until the client turns out to speak the HTTP/2 that it need not agree on.
fn http1<'a, W: Wire>(
    wire: W,
    site: Site<'a>,
    info: &'a ContextInfo,
    threads: &'a Threads,
    prior: Option<W::Http2>,
) -> impl Future<Output = Result<Next<W>, Failed>> {
    Exchange::drive(
        site.cfg.exchange,
        Http1 {
            wire,
            site,
            info,
            threads,
            bufs: Out::default(),
        },
        prior,
    )
}

/// What is left of a [`request`].
struct Done<W: Wire> {
    wire: W,
    /// Part of the request was not read.
    unread: bool,
    handoff: Option<W::Handoff>,
}

/// Serve one request, from its head to the last of its reply.
fn request<W: Wire>(
    mut w: W,
    c: &mut ServerConn,
    site: Site<'_>,
    head: crate::OwnedRequestHead,
    (info, threads): (&ContextInfo, &Threads),
    bufs: &mut Out,
) -> impl Future<Output = Result<Done<W>, Failed>> {
    let Site { app, cfg, .. } = site;
    let framing = head.view().body_size();
    let connection = request::Connection { info, threads, cfg };
    let (state, whose) = connection.start(framing, request::Mode::Sequential, site.whose);
    let req = connection.prepare(head, &whose, None, W::BLOCKING);
    async move {
        let site = Site {
            whose: &whose,
            ..site
        };
        let cut = w.life().limits().clone();
        // Each guard is dropped before the work of the application, whose end would
        // tell a reader that there is no more, and not why.
        let mut reply = if framing == straumr_http_core::BodySize::Empty {
            let req = req.attach(Body::empty(Arc::clone(&state)));
            let mut work = std::pin::pin!(app.dispatch(req, w.leave()));
            let settle = Settle::new(&state, &whose, cut);
            let reply = w.handle(|_| Some(0), work.as_mut()).await;
            let reply = reply.map_err(|failed| state.lose_wire(Phase::Handler, failed));
            settle.ended(&reply);
            reply?
        } else {
            let mut exchange = std::pin::pin!(w.exchange(c, app, cfg, req, Arc::clone(&state)));
            let settle = Settle::new(&state, &whose, cut);
            let done = exchange.as_mut().await;
            settle.ended(&done);
            let (back, reply) = done?;
            w = back;
            reply
        };
        reply.report(&whose, |_| false);
        // What was dropped behind the request was not read either.
        let dropped = lost(&mut w);
        if dropped {
            c.set_keep_alive(false);
        }
        let unread = !state.finished();
        let unread = Exchange::before_reply(
            c,
            if unread {
                crate::exchange::UploadDisposition::Skipped
            } else {
                crate::exchange::UploadDisposition::Complete
            },
            w.life(),
        ) || dropped;
        let mut outgoing = Outgoing::default();
        let settle = Settle::new(&state, &whose, w.life().limits().clone());
        let sent = answer(&mut w, c, &site, &mut reply, unread, &mut outgoing, bufs);
        let sent = sent.await;
        settle.answered();
        sent.map_err(|failed| whose.break_off(failed))?;
        let handoff = outgoing.handoff.take();
        drop(outgoing);
        drop(reply);
        Ok(Done {
            wire: w,
            unread,
            handoff,
        })
    }
}

#[cfg(test)]
mod tests;
