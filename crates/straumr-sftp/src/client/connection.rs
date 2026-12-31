//! Drive an attempt and settle every outstanding ticket before any wait for stderr.
use super::*;

pub(super) struct Connection<T: Transport> {
    pub(super) session: Session,
    transport: T,
    life: Attempt,
    /// The caller's hard limit also applies to local work after an end.
    deadline: Deadline,
    patience: Duration,
}
impl<T: Transport> Client<T> {
    pub(crate) async fn start(
        transport: T,
        options: SessionOptions,
        life: Attempt,
    ) -> Result<Self> {
        let mut client = Self {
            connection: Connection {
                session: Session::numbered(life.id()),
                transport,
                life,
                deadline: Deadline::Never,
                patience: options.last_words_timeout.get(),
            },
            limits: crate::LimitNegotiation::Absent,
            transfer: crate::LimitNegotiation::Absent.effective(&options),
            evidence: None,
            changes: Changes::default(),
            options,
        };
        let result = client.handshake().await;
        let conn = &mut client.connection;
        if let Err(fault) = result {
            if conn.live() {
                let error = conn.deliver(fault);
                conn.end_with(&mut client.changes, Reason::Local(error));
                return Err(conn.deliver(conn.life.fault()));
            }
            return Err(conn.deliver(fault));
        }
        conn.notice(&mut client.changes, T::take_end);
        if !conn.live() {
            let fault = conn.ended().await;
            return Err(conn.deliver(fault));
        }
        conn.life
            .start(client.options.idle_timeout, conn.progress());
        Ok(client)
    }

    async fn handshake(&mut self) -> Res<()> {
        while !self.connection.session.is_ready() {
            self.step().await?;
        }
        use crate::LimitNegotiation;
        let extension = Extension::LIMITS;
        self.limits = if self.extensions().supports(extension) {
            // LIMITS is advisory. Any valid refusal permits fallback. Malformed
            // replies and transport failures still end the opening.
            match self.call(calls::limits()).await?.1 {
                Ok(limits) => LimitNegotiation::Reported(limits),
                Err(status) => LimitNegotiation::Declined(status),
            }
        } else if self.extensions().get(extension.name.as_bytes()).is_some() {
            LimitNegotiation::OtherVersion
        } else {
            LimitNegotiation::Absent
        };
        self.connection.session.apply_limits(self.limits());
        self.transfer = self.limits.effective(&self.options);
        Ok(())
    }
}

/// A wait of the driver. However it ends, dropped futures included, no timer
/// outlives it, and with `since` the time spent counts as idle.
///
/// If the session has ended and its process is still being waited for, dropping
/// the future ends that: what is known by then is kept, and the process stopped.
struct Wait<'a, T: Transport> {
    client: &'a mut Connection<T>,
    since: Option<straumr_base::time::Reading>,
    /// Whether the wait came to its own end.
    over: bool,
}

impl<T: Transport> Drop for Wait<'_, T> {
    fn drop(&mut self) {
        self.client.transport.disarm();
        if let Some(since) = self.since {
            let transport = &self.client.transport;
            let now = transport.now();
            let spent = now
                .saturating_duration_since(since)
                .expect("one transport clock");
            self.client.account(spent);
        }
        if !self.over {
            self.client.cut_words_short();
        }
    }
}

impl<T: Transport> Connection<T> {
    pub(super) fn messages(&self) -> ForeignText {
        self.transport.messages()
    }
    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn transport(&self) -> &T {
        &self.transport
    }
    #[cfg(test)]
    pub(super) fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }
    pub(super) fn set_deadline(&mut self, timeout: impl Into<straumr_base::time::Timeout>) {
        self.deadline = Deadline::after(self.transport.now(), timeout);
    }
    pub(super) fn late(&self) -> bool {
        self.deadline != Deadline::Never
            && self
                .deadline
                .passed(self.transport.now())
                .expect("one transport clock")
    }
    /// Requests can be admitted only while the session is live. The
    /// last replies can still be consumed after this stops succeeding.
    pub(super) async fn active(&mut self) -> Res<&mut Session> {
        if !self.live() {
            return Err(self.ended().await);
        }
        Ok(&mut self.session)
    }

    pub(super) fn live(&self) -> bool {
        self.life.live()
    }
    pub(super) fn looks_usable(&self) -> bool {
        self.live() && !self.transport.is_broken()
    }

    fn progress(&self) -> Progress {
        Progress {
            replies: self.session.completed(),
            written: self.transport.bytes_written(),
        }
    }
    fn account(&mut self, spent: Duration) {
        self.life.account(spent, self.progress());
    }

    /// Observe replies in the poll that read them, including on failure.
    pub(super) async fn step_watched(
        &mut self,
        changes: &mut Changes,
        mut watch: impl FnMut(&mut Session),
    ) -> Res<()> {
        if !self.live() {
            return Err(self.ended().await);
        }
        self.account(Duration::ZERO);
        let started = self.transport.now();
        let Bound {
            until: deadline,
            winner,
        } = self.life.bound(started, self.deadline);
        let result = {
            let mut wait = Wait {
                client: self,
                since: Some(started),
                over: false,
            };
            let result = poll_fn(|cx| {
                let client = &mut *wait.client;
                client
                    .transport
                    .poll_step(cx, &mut client.session, deadline)
            })
            .await;
            wait.over = true;
            result
        };
        watch(&mut self.session);
        let error = match result {
            Ok(()) => return Ok(()),
            Err(StepError::Deadline) => Reason::Timeout(winner),
            Err(StepError::End(end)) => Reason::Transport(end),
        };
        Err(self.fail(changes, error).await)
    }

    /// Poll something local until it is ready or the hard deadline has passed.
    /// As with a reply, what is ready counts even if the time ran out while it
    /// was asked.
    ///
    /// Data that has arrived is delivered even if the session has ended or ends
    /// meanwhile. Nothing more is read for a session that has.
    pub(super) async fn guarded<R>(
        &mut self,
        changes: &mut Changes,
        mut mode: LocalWait<'_, '_>,
        mut poll: impl FnMut(&mut Context<'_>) -> Poll<crate::local::LocalResult<R>>,
    ) -> Res<LocalResult<crate::local::LocalResult<R>>> {
        enum Over {
            Late,
            Ended,
            /// More data could not be sent.
            Mute,
        }
        let hard = self.deadline;
        let limited = hard != Deadline::Never;
        let result = {
            let mut wait = Wait {
                client: self,
                since: None,
                over: false,
            };
            let result = poll_fn(|cx| {
                loop {
                    let client = &mut *wait.client;
                    if limited
                        && hard
                            .passed(client.transport.now())
                            .expect("one transport clock")
                    {
                        return Poll::Ready(Err(Over::Late));
                    }
                    if !matches!(mode, LocalWait::BeforeSettlement) && client.live() {
                        let result = client.transport.pump(cx, &mut client.session);
                        mode.absorb(&mut client.session);
                        if let Err(error) = result {
                            client.end_with(changes, Reason::Transport(error));
                            if matches!(mode, LocalWait::Source(_)) {
                                return Poll::Ready(Err(Over::Ended));
                            }
                        }
                        if matches!(&mode, LocalWait::Source(writes) if writes.stopped()) {
                            return Poll::Ready(Ok(LocalResult::WriteRefused));
                        }
                        if matches!(mode, LocalWait::Source(_)) && client.transport.is_broken() {
                            return Poll::Ready(Err(Over::Mute));
                        }
                    }
                    if let Poll::Ready(local) = poll(cx) {
                        // Blocking drivers poll once. Retry here so each interrupt
                        // passes through the deadline and watch checks again.
                        if matches!(&local, Err(e) if e.kind() == std::io::ErrorKind::Interrupted) {
                            continue;
                        }
                        return Poll::Ready(Ok(LocalResult::Ready(local)));
                    }
                    // Last, so that what is ready at once needs no timer. The process
                    // of a session that has ended is not left to itself, however long
                    // this takes. The wait for it ends no later.
                    if client.poll_words(cx).is_ready()
                        && limited
                        && client.transport.poll_deadline(cx, hard).is_ready()
                    {
                        return Poll::Ready(Err(Over::Late));
                    }
                    return Poll::Pending;
                }
            })
            .await;
            wait.over = true;
            result
        };
        match result {
            Ok(local) => Ok(local),
            Err(Over::Late) if self.live() => {
                Err(self.fail(changes, Reason::Timeout(Expired::Deadline)).await)
            }
            // The session ended over something else, which is still to be told.
            Err(Over::Late) => Err(Expired::Deadline
                .error(Failure::of(self.session.id()))
                .into()),
            Err(Over::Ended) => Err(self.ended().await),
            // Take the replies that still come. The end follows them, or the
            // idle timeout.
            Err(Over::Mute) => loop {
                self.step_watched(changes, |session| {
                    mode.absorb(session);
                })
                .await?;
            },
        }
    }

    pub(super) fn notice(
        &mut self,
        changes: &mut Changes,
        look: impl FnOnce(&mut T, &mut Session) -> Option<TransportEnd>,
    ) {
        if self.live()
            && let Some(end) = look(&mut self.transport, &mut self.session)
        {
            self.end_with(changes, Reason::Transport(end));
        }
    }

    pub(super) async fn fail(&mut self, changes: &mut Changes, reason: Reason) -> Fault {
        self.end_with(changes, reason);
        self.ended().await
    }

    fn freeze(&mut self, changes: &mut Changes) {
        changes.apply(&mut self.session);
        self.transport.stop_output(&mut self.session);
        changes.end(&self.session);
    }

    fn end_with(&mut self, changes: &mut Changes, reason: Reason) {
        if !self.live() {
            return;
        }
        self.freeze(changes);
        let error = match reason {
            Reason::Transport(TransportEnd::Ended) => {
                let until = Deadline::after(self.transport.now(), self.patience)
                    .earlier(self.deadline)
                    .expect("one transport clock");
                self.life.wait(until);
                return;
            }
            // What is known by now is taken, and nothing more is waited for than that the
            // observer has heard of it.
            Reason::Timeout(limit) => {
                let now = Deadline::after(self.transport.now(), Duration::ZERO);
                self.life.expire(limit, now);
                return;
            }
            Reason::Transport(TransportEnd::Session(error)) => {
                self.transport.abort();
                error.into_error()
            }
            Reason::Local(error) => {
                self.transport.abort();
                error
            }
        };
        self.life.fail(error);
    }

    fn poll_words(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if let Some(until) = self.life.waiting() {
            self.life.words(
                std::task::ready!(self.transport.poll_failure(cx, until)),
                self.session.is_ready(),
            );
        }
        Poll::Ready(())
    }
    pub(super) fn cut_words_short(&mut self) {
        if self.life.waiting().is_some() {
            self.life
                .words(self.transport.known_failure(), self.session.is_ready());
        }
    }
    pub(super) async fn ended(&mut self) -> Fault {
        if self.life.waiting().is_some() {
            let mut wait = Wait {
                client: self,
                since: None,
                over: false,
            };
            poll_fn(|cx| wait.client.poll_words(cx)).await;
            wait.over = true;
        }
        // Words that were cut short have not been waited for.
        poll_fn(|cx| self.transport.poll_told(cx)).await;
        self.life.fault()
    }

    pub(super) fn deliver(&mut self, fault: Fault) -> Error {
        self.life.deliver(fault)
    }

    pub(super) fn abort(&mut self, changes: &mut Changes) {
        self.notice(changes, T::take_end);
        self.cut_words_short();
        if self.live() {
            self.freeze(changes);
        }
        self.transport.abort();
    }

    pub(super) async fn shutdown(
        &mut self,
        changes: &mut Changes,
        timeout: Duration,
    ) -> Res<Option<Failure>> {
        let mut report = None;

        let start = self.transport.now();
        let until = Deadline::after(start, timeout)
            .earlier(self.deadline)
            .expect("one transport clock");
        let (transport, session) = (&mut self.transport, &mut self.session);
        let closed = poll_fn(|cx| transport.poll_close(cx, session, until)).await;
        let late = matches!(closed, Ok(crate::transport::Close::Expired));
        if let Err(error) = closed {
            return Err(self.fail(changes, Reason::Transport(error)).await);
        } else {
            // Exit and EOF are independent. A descendant can hold stderr open
            // past both deadlines. Never extend the shutdown budget for it.
            let words = Deadline::after(transport.now(), self.patience)
                .earlier(until)
                .expect("one transport clock");
            let snapshot = poll_fn(|cx| transport.poll_failure(cx, words)).await;
            if snapshot.exit().is_some_and(|status| !status.success()) {
                report!(Event::SftpUnsuccessfulExit {
                    session: session.id(),
                    code: snapshot.exit_code().map(crate::model::ExitCode::get),
                    signal: snapshot.signal().map(crate::model::SignalNumber::get)
                });
            }
            if snapshot.process.is_some() {
                report = Some(snapshot);
            }
        }
        self.freeze(changes);
        self.transport.abort();
        let session = self.session.id();
        self.life.close();
        // The observer is somebody else's code, and the process is stopped by now.
        if late {
            straumr_diagnostics::report!(crate::telemetry::Event::SftpShutdownTimedOut {
                session,
                timeout: until
                    .left(start)
                    .expect("one transport clock")
                    .capped(timeout),
            });
        }
        Ok(report)
    }
}
