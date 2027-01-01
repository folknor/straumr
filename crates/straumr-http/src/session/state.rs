//! Connection state and transitions, independent of the transport driver.
use super::*;

/// The output queue of a shared connection has no room for another head. The
/// requests that wait for some have no time of their own but the total, and the
/// peer decides how long the queue stands. It can keep up the pings all the
/// while, or send anything else that puts them off.
#[derive(Clone, Copy)]
struct Backlog {
    /// The transport has to take something by then.
    byte: Deadline,
    /// There has to be room by then, however steadily it takes a little.
    room: Deadline,
}

pub(super) struct Session<E: Engine> {
    pub(super) wire: Box<E>,
    pub(super) active: BTreeMap<E::Key, Exchange<E::Upload>>,
    pub(super) cfg: Arc<SessionConfig>,
    pub(super) cap: Arc<Capacity>,
    pub(super) turn: Option<E::Key>,
    /// Requests whose exchange is over while their first or last bytes still wait in
    /// the output queue.
    pub(super) departed: Vec<WriteSpan>,
    /// The transport has been given the output queue and has not said what it took.
    /// That stays so after a write that failed: a layered transport can accept
    /// plaintext and then fail flushing the record within the same call.
    pub(super) offered: bool,
    /// Since requests cannot go out. It ends in [`Self::written`].
    backlog: Option<Backlog>,
    pub(super) recovery: Recovery,
    pub(super) cycle: Cycle,
    /// HTTP has got a byte, or a write failed in a way that does not say that the peer has gone.
    /// An end that comes after this is not one without a word: see
    /// [`Error::connection_ended_without_input`].
    pub(super) silence_ruled_out: bool,
    pub(super) security: Security,
    pub(super) bin: Arc<Bin>,
}

pub(super) enum Recovery {
    Open,
    Searching {
        error: Error,
        until: Deadline,
        held: bool,
    },
    Broken,
}
impl Recovery {
    pub(super) fn loss(&self) -> Option<&Error> {
        match self {
            Self::Searching { error, .. } => Some(error),
            _ => None,
        }
    }
    /// A peer alert can explain a bare transport failure, but cannot
    /// supersede a TLS failure already seen on output.
    pub(super) fn reason(&self, found: Error) -> Error {
        match self.loss() {
            Some(first)
                if !found.is_peer_alert()
                    || matches!(first.reason(), crate::Reason::StreamTls(_)) =>
            {
                first.clone()
            }
            _ => found,
        }
    }
    pub(super) fn finish(&self, result: Result<()>) -> Result<()> {
        match result {
            Ok(()) => self.loss().cloned().map_or(Ok(()), Err),
            Err(e) => Err(self.reason(e)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadTurn {
    Held,
    Bytes,
    Clear,
    Interrupted,
    PutOff,
}
impl ReadTurn {
    pub(super) fn uncertain(self) -> bool {
        matches!(self, Self::Interrupted | Self::PutOff)
    }
}

impl<E: Engine> Session<E> {
    pub(super) fn new(
        wire: E,
        cfg: Arc<SessionConfig>,
        cap: Arc<Capacity>,
        security: Security,
    ) -> Self {
        Self {
            wire: Box::new(wire),
            active: BTreeMap::new(),
            cfg,
            cap,
            turn: None,
            departed: Vec::new(),
            offered: false,
            backlog: None,
            recovery: Recovery::Open,
            cycle: Cycle::default(),
            silence_ruled_out: false,
            security,
            bin: Arc::default(),
        }
    }
    /// What a request is told that can no longer begin here because of `error`.
    ///
    /// The peer checks our side of a TLS 1.3 handshake after we are done with it,
    /// and may refuse the certificate then. On a connection that nothing has begun
    /// on, a failure of TLS is one of the handshake still.
    pub(super) fn refusal(&self, error: &Error) -> Error {
        if !self.cap.served() && error.tls().is_some() && error.kind() != ErrorKind::Truncated {
            return error.clone();
        }
        Error::closed(error.clone())
    }
    pub(super) fn update_capacity(&self) {
        self.refresh(None);
    }
    pub(super) fn refresh(&self, retire: Option<Retirement>) {
        let wire = &self.wire;
        self.cap.update(wire.limit(), wire.goaway(), retire);
    }
    /// The request that something was made ready for does not begin here. What others may wait
    /// for is let go of. This is not about one that has begun.
    pub(super) fn forget(&mut self) {
        if let Some((_, wire)) = self.wire.serial() {
            wire.forget();
        }
    }
    /// What was made ready for a request that is not the next any more is let go of. Its caller
    /// can have given it up at any time, and another can have taken its place.
    pub(super) fn tidy(&mut self) {
        if let Some(number) = self.wire.serial().and_then(|(_, wire)| wire.prepared())
            && self.cap.queued().is_none_or(|next| next.number != number)
        {
            self.forget();
        }
    }
    /// Which request can begin, and until when the next can wait if it cannot. The proxy that it
    /// waits for can run code of others, so nothing is locked, and a request can come right
    /// behind this, also in place of the one that this has seen. The proxy was not asked for that
    /// one, which has to wait for the next step. It has woken the pump for it.
    pub(super) fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
        clock: &straumr_base::Shared<dyn Clock>,
    ) -> (Ready, Deadline) {
        let Some((_, wire)) = self.wire.serial() else {
            return (Ready::Anybody, Deadline::Never);
        };
        let Some(next) = self.cap.queued() else {
            return (Ready::Nobody, Deadline::Never);
        };
        if wire.poll_ready(cx, &next, clock).is_pending() {
            return (Ready::Nobody, next.end);
        }
        let ready = wire.prepared().map_or(Ready::Anybody, Ready::Only);
        (ready, Deadline::Never)
    }
    /// Take one request from the queue, if it is `ready`. Returns whether anything was done.
    pub(super) fn begin_next(&mut self, now: Reading, ready: Ready) -> bool {
        // A request that waits here can still be sent elsewhere.
        let full = self.wire.output_full();
        // A request with the wire to itself has times that cover this.
        if full && self.backlog.is_none() && self.wire.serial().is_none() {
            self.backlog = Some(Backlog {
                byte: Deadline::after(now, self.cfg.idle_timeout),
                room: Deadline::after(now, self.cfg.head_timeout),
            });
        }
        let room = !full && !self.wire.overdue(now);
        let ready = if room { ready } else { Ready::Nobody };
        match self.cap.next(now, ready) {
            Next::Idle => return false,
            // `tick` does it, before the queue is looked at again.
            Next::Reap => {}
            Next::Refused(job, error) => {
                // Before its caller hears of it, whose waker can run any code. It can be for
                // another, whose place this one had just taken.
                self.forget();
                drop(job.reject(error));
            }
            Next::Admitted(job) => self.admit(job, now),
        }
        true
    }
    fn admit(&mut self, job: Job, now: Reading) {
        let begun = self.wire.begin_prepared(job.number, &job.req.head);
        // Also after a success, which can be the last one.
        if !self.wire.can_begin() {
            self.cap.drain(Retirement::StreamsExhausted);
        }
        let (key, upload) = match begun {
            Ok(k) => k,
            Err(e) => {
                self.forget();
                self.update_capacity();
                // The queue has already admitted this job, but the engine refused it.
                job.pipe().progress.finish(Dispatch::NotSent);
                drop(job.reject(e));
                return;
            }
        };
        let ordinal = self.cap.begun();
        if let Some((_, wire)) = self.wire.serial() {
            wire.committed(job.pipe().progress.reused());
        }
        job.pipe().progress.begun(E::stream(key), ordinal);
        let head = self.wire.transmission(key, upload.is_some());
        self.active
            .insert(key, Exchange::new(job, upload, now, &self.cfg, head));
    }
    /// The response is over, with its head if that is all there was.
    fn complete(&mut self, key: E::Key, head: Option<Head>, excess: bool) -> Result<()> {
        match self.wire.serial().map_or(Ok(None), |(_, wire)| {
            wire.response_end(head.is_some(), excess)
        }) {
            Ok(reason) => {
                if let Some(reason) = reason {
                    self.cap.drain(reason);
                }
                self.end(key, head, Ok(()));
                Ok(())
            }
            Err(e) => {
                // After a failed write that is the failure to tell.
                let e = self.recovery.reason(e);
                self.cap.fail(Stop::Failure, self.refusal(&e));
                self.end(key, head, Err(e.clone()));
                Err(e)
            }
        }
    }
    /// Retires the connection if it cannot be used again, before the caller
    /// learns of the end.
    fn end(&mut self, key: E::Key, head: Option<Head>, result: Result<()>) {
        if let Some(x) = self.active.remove(&key) {
            let result =
                if result.is_ok() && x.success() && !x.job.pipe().progress.upload_complete() {
                    Err(Error::cut_short(self.recovery.loss().filter(|_| x.cut())))
                } else {
                    result
                };
            if result.is_err() || x.stopped() || x.upload.is_some() {
                self.wire.reset(key);
                if let Some(reason) = E::RESET {
                    self.cap.drain(reason);
                }
            }
            // What is in the queue still goes out, also the HEADERS of a stream that
            // was reset here: that only appends to it.
            if self.wire.output().is_empty() || self.recovery.loss().is_some() {
                self.unsent(&x.span);
            } else if x.span.unsettled() {
                self.departed.push(x.span);
            }
            // This wakes callers, which can run any code, so the span is in its place.
            self.update_capacity();
            x.job.delivery.finish(head, result);
        }
    }
    /// No more of this request goes out.
    fn unsent(&self, span: &WriteSpan) {
        span.unsent(self.offered);
    }
    /// The output queue is not written any more, or only what has begun to go out.
    pub(super) fn settle(&mut self) {
        for span in std::mem::take(&mut self.departed) {
            self.unsent(&span);
        }
        for x in self.active.values() {
            self.unsent(&x.span);
        }
    }
    pub(super) fn received(&mut self, mut bytes: &[u8], now: Reading) -> Result<()> {
        self.io_progress(now);
        loop {
            let n = self.wire.feed(bytes, self.active.is_empty(), now)?;
            self.drain(now, n < bytes.len())?;
            if n > 0
                && let Some(key) = self.wire.receiving()
                && let Some(x) = self.active.get_mut(&key)
            {
                x.heard(now, self.cfg.idle_timeout, self.recovery.loss().is_some());
                x.job.pipe().progress.partial_input();
            }
            if n == bytes.len() {
                return Ok(());
            }
            if n == 0 {
                return Err(Error::invariant());
            }
            bytes = &bytes[n..];
        }
    }

    pub(super) fn drain(&mut self, now: Reading, excess: bool) -> Result<()> {
        loop {
            let active = &self.active;
            let mut seen = |key: E::Key| {
                if let Some(x) = active.get(&key) {
                    x.job.pipe().progress.observed_head();
                }
            };
            let (key, event) = match self.wire.poll(active.is_empty(), now, &mut seen)? {
                Step::NeedInput => break,
                #[cfg(feature = "h2")]
                Step::Retire(reason) => {
                    self.refresh(Some(reason));
                    continue;
                }
                #[cfg(feature = "h2")]
                Step::Control => {
                    self.update_capacity();
                    continue;
                }
                Step::Exchange(key, event) => (key, event),
            };
            let Some(x) = self.active.get_mut(&key) else {
                continue;
            };
            x.heard(now, self.cfg.idle_timeout, self.recovery.loss().is_some());
            let head = match event {
                ExchangeEvent::Interim(status) => {
                    if status == straumr_http_core::status::CONTINUE {
                        x.continued();
                    }
                    continue;
                }
                ExchangeEvent::Head {
                    status,
                    headers,
                    drain,
                    end,
                } => {
                    let waits =
                        self.wire.serial().is_some() && x.span.head(false) != Dispatch::Sent;
                    let mut head = x.head(E::PROTOCOL, status, headers, waits)?;
                    x.heard(now, self.cfg.idle_timeout, self.recovery.loss().is_some());
                    if !x.stopped() && !x.cut() && self.recovery.loss().is_none() {
                        head.drain = drain;
                    }
                    head.handshake = self.security.origin_handshake();
                    if x.stopped()
                        && let Some((_, wire)) = self.wire.serial()
                    {
                        wire.stop_upload();
                    }
                    if !end {
                        x.job.delivery.head(head);
                        continue;
                    }
                    // A caller may drop such a response on its head alone and
                    // send again, so this head is also an end.
                    Some(head)
                }
                ExchangeEvent::Data { bytes, end } => {
                    x.job.delivery.data(bytes);
                    if !end {
                        continue;
                    }
                    None
                }
                ExchangeEvent::End => None,
                #[cfg(feature = "h2")]
                ExchangeEvent::Rejected(error) | ExchangeEvent::Reset(error) => {
                    self.end(key, None, Err(error));
                    continue;
                }
                #[cfg(feature = "h2")]
                ExchangeEvent::Unprocessed(error) => {
                    x.job.pipe().progress.refused();
                    self.end(key, None, Err(error));
                    continue;
                }
            };
            self.complete(key, head, excess)?;
        }
        self.update_capacity();
        Ok(())
    }
    /// What comes before any I/O, with the limits that hold whatever the peer
    /// does. None once the session is done; otherwise the next deadline. When
    /// that and the one of [`Self::judge`] are never, nothing wakes the pump
    /// but its wakers: every input read in either that changes from outside
    /// (cancel, release, capacity, jobs) wakes it, and every time-driven one
    /// is a deadline.
    pub(super) fn tick(&mut self, now: Reading) -> Result<Option<Deadline>> {
        let mut next = Deadline::Never;
        let mut failed = Vec::new();
        if self.cap.take_reap() {
            let given_up = |(&key, x): (&E::Key, &Exchange<E::Upload>)| {
                x.job.pipe().cancel.load(SeqCst).then_some(key)
            };
            let given_up: Vec<E::Key> = self.active.iter().filter_map(given_up).collect();
            for key in given_up {
                // Nobody is left to hear it.
                self.end(key, None, Err(Error::new(crate::Reason::Transport)));
            }
        }
        for (&key, x) in &mut self.active {
            let pipe = x.job.pipe();
            let n = pipe.take_credit();
            if n > 0 {
                self.wire.release(key, n);
                x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
            }
            if x.job.end.passed(now).expect("one request clock") {
                failed.push(key);
                continue;
            }
            next = next.earlier(x.job.end).expect("one session clock");
            if let Some(wait) = x.continue_deadline(now) {
                next = next.earlier(wait).expect("one session clock");
            }
        }
        for key in failed {
            self.end(
                key,
                None,
                Err(Error::new(crate::Reason::TotalTimeout { waiting: None })),
            );
        }
        if self.active.is_empty() {
            if self.cap.drained() {
                return Ok(None);
            }
            if let Some(pool) = self.cfg.idle_pool {
                match self.cap.expire(now, pool) {
                    // Its job is on the way, or its drop wakes the pump.
                    Expiry::Leased => {}
                    Expiry::At(end) => next = next.earlier(end).expect("one session clock"),
                    Expiry::Expired => return Ok(None),
                }
            }
        }
        // Last, since what is done above can free a place.
        Ok(Some(
            next.earlier(self.cap.lapse(now))
                .expect("one session clock"),
        ))
    }

    /// The limits on a peer that makes no progress: the head timeout, the idle
    /// timeout, those of a [`Backlog`] and the pings. A pump that was held up
    /// may find them over while what the peer did lies in the socket. So this
    /// comes after the work that was ready, and judges as of `asked`, from
    /// before the socket was asked. What begins here begins `now`.
    ///
    /// After a failed write the time for the answer is up here too. What has failed then is the
    /// write, whichever limit comes first. That time is the peer's: it does not run while
    /// the pump cannot read because the caller does not.
    pub(super) fn judge(&mut self, PollInterval { asked, now }: PollInterval) -> Result<Verdict> {
        let queued = self.wire.output().len();
        // No ping can go out on a dead connection, and none be answered.
        let mut next = match self.recovery.loss() {
            Some(_) => Deadline::Never,
            None => self.wire.tick(asked, now)?,
        };
        let mut failed = Vec::new();
        for (&key, x) in &self.active {
            let timed = x.patience();
            let end = if matches!(self.recovery, Recovery::Searching { held: true, .. }) {
                timed.end
            } else {
                timed.end.earlier(x.last_wait).expect("one session clock")
            };
            if end.passed(asked).expect("one request clock") {
                // A dead writer owns any expiry while waiting for its last response.
                let error = self.recovery.reason(Error::new(timed.kind));
                failed.push((key, error));
            } else {
                next = next.earlier(end).expect("one session clock");
            }
        }
        if self.active.is_empty()
            && let Recovery::Searching { until, error, .. } = &self.recovery
        {
            if until.passed(asked).expect("one request clock") {
                return Err(error.clone());
            }
            next = next.earlier(*until).expect("one session clock");
        }
        let mut acted = !failed.is_empty();
        // Whoever waits for room is refused and can be sent elsewhere, and
        // nobody is put behind them. What is under way has its own times: a
        // response can still come in while the peer reads nothing.
        if self.recovery.loss().is_none()
            && let Some(backlog) = &mut self.backlog
        {
            let Timed { end, kind } = Timed {
                end: backlog.byte,
                kind: Reason::IdleTimeout,
            }
            .earlier(Timed {
                end: backlog.room,
                kind: Reason::HeadTimeout,
            });
            if end.passed(asked).expect("one request clock") {
                // Once is enough: the connection takes no more requests.
                *backlog = Backlog {
                    byte: Deadline::Never,
                    room: Deadline::Never,
                };
                let refusal = self.refusal(&Error::new(kind));
                self.cap
                    .fail(Stop::Retired(Retirement::OutputStalled), refusal);
                acted = true;
            } else {
                next = next.earlier(end).expect("one session clock");
            }
        }
        for (key, error) in failed {
            self.end(key, None, Err(error));
        }
        Ok(Verdict {
            next,
            acted: acted || self.wire.output().len() != queued,
        })
    }

    pub(super) fn poll_source(
        &mut self,
        round: cycle::Round,
        source: cycle::Source,
        cx: &mut Context<'_>,
        clock: &straumr_base::Shared<dyn Clock>,
        time: &dyn Fn() -> Reading,
    ) -> Result<Action> {
        Ok(match source {
            cycle::Source::Prepare => {
                let ready = self.poll_next(cx, clock);
                self.prepared(round, ready, time())
            }
            cycle::Source::Upload => {
                let changed = self.uploads(cx, time);
                self.uploaded(round, changed)
            }
            cycle::Source::BeforeWrite => {
                self.before_write()?;
                self.approved(round, time())
            }
        })
    }

    pub(super) fn uploads(&mut self, cx: &mut Context<'_>, time: &dyn Fn() -> Reading) -> bool {
        let mut changed = false;
        let mut failed = Vec::new();
        // Start after the last writer. A continuously ready first stream
        // must not monopolize the connection window or output budget.
        use std::ops::Bound::{Excluded, Unbounded};
        let start = self.turn;
        let mut visit = |(&key, x): (&E::Key, &mut Exchange<E::Upload>)| {
            if x.job.pipe().cancel.load(SeqCst) {
                changed = true;
                return;
            }
            match x.poll_upload(cx, &mut *self.wire, time) {
                Poll::Ready(Ok(n)) => {
                    changed = true;
                    if n > 0 {
                        self.turn = Some(key);
                        x.idle_end = Deadline::after(time(), self.cfg.idle_timeout);
                    }
                }
                Poll::Ready(Err(e)) => failed.push((key, e)),
                Poll::Pending => {}
            }
        };
        if let Some(turn) = start {
            self.active
                .range_mut((Excluded(turn), Unbounded))
                .for_each(&mut visit);
            self.active.range_mut(..=turn).for_each(visit);
        } else {
            self.active.iter_mut().for_each(visit);
        }
        for (key, error) in failed {
            self.end(key, None, Err(error));
            changed = true;
        }
        changed
    }

    pub(super) fn wrote(&mut self, result: Poll<io::Result<usize>>, now: Reading) -> Poll<Offer> {
        // From the offer until the result even a panic must leave dispatch
        // uncertain. Only an explicit rejection rules out consumption.
        self.offered = match &result {
            Poll::Ready(Ok(n)) => *n != 0,
            Poll::Ready(Err(e)) => !was_interrupted(e),
            Poll::Pending => false,
        };
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(0)) => {
                self.die(io::ErrorKind::WriteZero.into(), now);
                Poll::Ready(Offer::Failed)
            }
            Poll::Ready(Ok(n)) => {
                self.written(n, now);
                self.offered = false;
                Poll::Ready(Offer::Taken)
            }
            Poll::Ready(Err(e)) if was_interrupted(&e) => {
                discard(e);
                Poll::Ready(Offer::Interrupted)
            }
            Poll::Ready(Err(e)) => {
                self.tell_head(true);
                self.die(e, now);
                Poll::Ready(Offer::Failed)
            }
        }
    }

    pub(super) fn flushed(&mut self, result: Poll<io::Result<()>>, now: Reading) -> Poll<Offer> {
        match std::task::ready!(result) {
            Ok(()) => Poll::Ready(Offer::Taken),
            Err(e) if was_interrupted(&e) => {
                discard(e);
                Poll::Ready(Offer::Interrupted)
            }
            Err(e) => {
                self.die(e, now);
                Poll::Ready(Offer::Failed)
            }
        }
    }

    /// The transport took `n` bytes of the output queue.
    pub(super) fn written(&mut self, n: usize, now: Reading) {
        let idle_end = Deadline::after(now, self.cfg.idle_timeout);
        for x in self.active.values_mut() {
            x.written(n, idle_end);
        }
        self.tell_head(false);
        self.wire.consume(n, now);
        #[cfg(feature = "h2")]
        for x in self.active.values_mut() {
            x.span.consumed(n);
        }
        self.departed.retain_mut(|span| {
            span.advance(n);
            span.unsettled()
        });
        if !self.wire.output_full() {
            self.backlog = None;
        } else if let Some(backlog) = &mut self.backlog {
            backlog.byte = idle_end;
        }
        self.io_progress(now);
    }

    fn tell_head(&mut self, uncertain: bool) {
        if let Some((key, wire)) = self.wire.serial()
            && let Some(x) = self.active.get(&key)
        {
            wire.head = x.span.head(uncertain);
        }
    }
    /// The hook of a forward proxy, before the head goes out.
    pub(super) fn before_write(&mut self) -> Result<()> {
        let Some((key, wire)) = self.wire.serial() else {
            return Ok(());
        };
        // What is left of a request that is over does not go out: see `withdrawn`.
        let Some(x) = self.active.get_mut(&key) else {
            return Ok(());
        };
        wire.before_write(&x.job.req.head, &mut x.span)
            .map_err(|e| {
                if x.span.started() {
                    Error::interrupted_write(e)
                } else {
                    e
                }
            })
    }

    /// The request that has the wire to itself is answered, out of time or given
    /// up, and no more of it may go out. Several requests share the output queue of
    /// HTTP/2, where what is in it cannot be taken back.
    pub(super) fn withdrawn(&mut self, now: Reading) -> bool {
        self.wire.serial().is_some_and(|(key, _)| {
            self.active.get(&key).is_none_or(|x| {
                x.job.end.passed(now).expect("one request clock")
                    || x.job.pipe().cancel.load(SeqCst)
            })
        })
    }

    /// The transport has given its last, before anybody hears of it. `reset`: with a failure of
    /// the peer's, and not with an end.
    ///
    /// Only a read says so. A failed write leaves it open whether something can still be read, and
    /// so does a search for an answer that ends because nothing came in time. TLS gives a failed write
    /// as the error of a read that has reached the end, so over TLS a failure is no end either. That leaves the goodbye of the peer.
    pub(super) fn input_ended(&self, reset: bool) {
        if !self.silence_ruled_out && (!reset || self.security.is_plain()) {
            self.cap.ended_without_input();
        }
    }

    /// Nothing more goes out. An answer is still waited for: a fixed time for its head, and as
    /// long again whenever the rest of it goes on. That holds for every failed write alike.
    /// Which of them leave the other direction open, nobody can tell from the error.
    pub(super) fn die(&mut self, error: io::Error, now: Reading) {
        self.silence_ruled_out |= !is_reset(&error);
        for x in self.active.values_mut() {
            x.writer_failed(now);
        }

        // Before anybody is told.
        self.settle();
        let error = Error::broken(self.security.tls_peer(), false, error);
        self.bin.keep(error.clone());
        self.cap.fail(
            if self.cap.served() {
                Stop::Failure
            } else {
                Stop::AwaitAlert
            },
            self.refusal(&error),
        );
        self.recovery = Recovery::Searching {
            error,
            until: Deadline::after(now, LAST_ANSWER_TIME),
            held: false,
        };
    }

    /// The peer sends no more: an idle close, the end of a body that goes on
    /// until then, or something is missing.
    pub(super) fn ended(&mut self, now: Reading) -> Result<()> {
        let fed = if self.active.is_empty() {
            Ok(())
        } else {
            self.io_progress(now);
            self.wire.feed_eof().and_then(|()| self.drain(now, false))
        };
        if fed.is_ok() {
            self.cap.drain(Retirement::PeerClosed);
        }
        self.recovery.finish(fed.and_then(|()| {
            if self.active.is_empty() {
                Ok(())
            } else {
                Err(Error::new(crate::Reason::Truncated))
            }
        }))
    }

    /// The next read can contain both the head and the body. Only the
    /// reader can reduce the buffered count while the pump is reading.
    pub(super) fn read_room(&mut self) -> usize {
        let Some((key, _)) = self.wire.serial() else {
            return READ_BLOCK;
        };
        let Some(x) = self.active.get(&key) else {
            return READ_BLOCK;
        };
        let limit = self.cfg.h1_read_ahead.get();
        let buffered = x.job.pipe().buffered();
        let room = limit.saturating_sub(buffered);
        // Small application reads must not turn into equally small socket
        // reads. Wait for half the pipe or a full block, whichever is less.
        // Only a nonempty pipe can be held back, so its reader can progress.
        if room < refill(limit) {
            return 0;
        }
        room.min(READ_BLOCK)
    }

    /// [`Self::read_room`] for this step. Whoever could not be read for has all of its time
    /// again when that goes on.
    pub(super) fn room(&mut self, now: Reading) -> usize {
        let room = self.read_room();
        if let Recovery::Searching { held, .. } = &mut self.recovery
            && std::mem::replace(held, room == 0)
            && room > 0
        {
            for x in self.active.values_mut() {
                x.last_wait = Deadline::after(now, LAST_ANSWER_TIME);
            }
        }
        room
    }

    fn io_progress(&mut self, now: Reading) {
        if let Some((key, _)) = self.wire.serial()
            && let Some(x) = self.active.get_mut(&key)
        {
            x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
        }
    }
}
/// Whether a socket says with this that the peer has gone. After a time without an answer, for one,
/// it says something else. An error with a payload is no socket's, but one of what lies over it.
pub(super) fn is_reset(error: &io::Error) -> bool {
    error.get_ref().is_none() && straumr_host::failure::departed(error)
}
pub(super) fn was_interrupted(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Interrupted
}

/// What became of output that the transport was offered.
pub(super) enum Offer {
    Taken,
    /// It took nothing, and can be asked again at once.
    Interrupted,
    /// It takes no more bytes from now on.
    Failed,
}
/// Also if the task goes away in the middle. The exchanges under way go after this,
/// and with them their callers are told.
impl<E: Engine> Drop for Session<E> {
    fn drop(&mut self) {
        self.settle();
    }
}

pub(super) fn refill(pipe: usize) -> usize {
    (pipe / 2).min(READ_BLOCK)
}
