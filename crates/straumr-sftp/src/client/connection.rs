use super::*;
pub(crate) struct Connection<T: Transport> {
    pub(super) session: Session,
    pub(crate) transport: T,
    /// What ended the session. The first failure stays, whatever comes after.
    pub(super) end: Option<End>,
    /// Whether a call has returned `end` to the caller.
    pub(super) told: bool,
    /// Whether the observer has heard of the end.
    pub(super) reported: bool,
    /// On the driver's clock, as every time here.
    pub(super) deadline: Deadline,
    /// What is left of the idle timeout since the last progress. Only
    /// [`Client::account`] changes it once the session has started. During
    /// startup only the connect deadline applies.
    pub(super) phase: Phase,
    /// Replies completed and bytes written when progress was last looked for.
    pub(super) counted: Progress,
}
impl<T: Transport> Client<T> {
    pub(crate) async fn start(
        transport: T,
        options: SessionOptions,
        deadline: Deadline,
    ) -> Result<Self> {
        let mut client = Self {
            connection: Connection {
                session: Session::numbered(transport.session()),
                transport,
                end: None,
                told: false,
                reported: false,
                deadline,
                phase: Phase::Opening,
                counted: Progress::default(),
            },
            limits: crate::LimitNegotiation::Absent,
            evidence: None,
            dropped_files: Arc::default(),
            file_permits: Arc::default(),
            transient: Vec::new(),
            changes: Changes::default(),
            atomic: None,
            interrupted: None,
            options,
        };
        let mut result = client.handshake().await;
        client.notice_end();
        // The last answer can have come together with the end.
        if !client.is_usable() && result.is_ok() {
            result = Err(client.ended().await);
        }
        match result {
            Ok(()) => {
                client.connection.deadline = Deadline::NEVER;
                client.connection.phase = Phase::Running {
                    idle_left: client.options.idle_timeout.get(),
                };
                report!(Event::SftpStarted {
                    session: client.connection.session.id()
                });
                Ok(client)
            }
            Err(fault) => {
                let error = client.opening_error(fault.error);
                client.report_end(end_reason(&error));
                Err(error)
            }
        }
    }

    /// What it means for the opening that it ended with `error`.
    pub(super) fn opening_error(&self, error: Error) -> Error {
        match error {
            Error::TimedOut { failure, .. } => Error::TimedOut {
                limit: Expired::Connect(self.options.connect_timeout),
                failure,
            },
            // After the server has spoken SFTP, its messages can no longer be
            // those of ssh about the login.
            Error::Closed(failure) if self.connection.session.is_ready() => Error::Connect(failure),
            Error::Closed(failure) => {
                let verdict = failure.login.as_ref().and_then(|report| report.verdict);
                match verdict {
                    Some(Verdict::HostKey) => Error::HostKey(failure),
                    Some(Verdict::Denied) => Error::Authentication(failure),
                    None => Error::Connect(failure),
                }
            }
            error => error,
        }
    }

    /// Tell of the end. The first one counts.
    pub(super) fn report_end(&mut self, reason: SftpEnd) {
        if std::mem::replace(&mut self.connection.reported, true) {
            return;
        }
        report!(Event::SftpEnded {
            session: self.connection.session.id(),
            reason,
        });
    }

    pub(super) async fn handshake(&mut self) -> Res<()> {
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
        Ok(())
    }

    // Moving bytes.

    /// Return the phase deadline and whether the hard deadline expires first.
    /// If both end at once it is the phase that ends.
    pub(super) fn bounded_deadline(&self, start: Instant, timeout: Duration) -> Bound {
        let phase = Deadline::after(start, timeout);
        if self.connection.deadline < phase {
            Bound {
                until: self.connection.deadline,
                winner: Expired::Deadline,
            }
        } else {
            Bound {
                until: phase,
                winner: Expired::Idle(self.options.idle_timeout),
            }
        }
    }

    /// Take `spent` from the idle time that is left, or give all of it back if
    /// there was progress since this was last asked, in whatever wait that was.
    pub(super) fn account(&mut self, spent: Duration) {
        let now = Progress {
            replies: self.connection.session.completed(),
            written: self.connection.transport.bytes_written(),
        };
        let progress = std::mem::replace(&mut self.connection.counted, now) != now;
        if let Phase::Running { idle_left: left } = &mut self.connection.phase {
            *left = if progress {
                self.options.idle_timeout.get()
            } else {
                left.saturating_sub(spent)
            };
        }
    }

    /// One round of I/O. Any failure ends the session.
    pub(super) async fn step(&mut self) -> Res<()> {
        self.step_watched(|_| {}).await
    }

    /// As [`Client::step`]. `watch` sees the session in the poll that moved the
    /// bytes, failed or not: after that this future may never be polled again.
    pub(super) async fn step_watched(&mut self, mut watch: impl FnMut(&mut Session)) -> Res<()> {
        if !self.is_usable() {
            return Err(self.ended().await);
        }
        // What arrived while a local reader or writer was waited for.
        self.account(Duration::ZERO);
        let started = self.connection.transport.now();
        let Bound {
            until: deadline,
            winner,
        } = match self.connection.phase {
            Phase::Running { idle_left: left } => self.bounded_deadline(started, left),
            Phase::Opening => Bound {
                until: self.connection.deadline,
                winner: Expired::Deadline,
            },
        };
        let result = {
            let mut wait = Wait {
                client: self,
                since: Some(started),
                over: false,
            };
            let result = poll_fn(|cx| {
                let client = &mut *wait.client;
                client
                    .connection
                    .transport
                    .poll_step(cx, &mut client.connection.session, deadline)
            })
            .await;
            wait.over = true;
            result
        };
        watch(&mut self.connection.session);
        let error = match result {
            Ok(()) => return Ok(()),
            Err(StepError::Deadline) => Reason::Timeout(winner),
            Err(StepError::End(end)) => Reason::Transport(end),
        };
        Err(self.fail(error).await)
    }

    /// End the session if its connection is known to be over. The call that finds
    /// this has its answer, and the next one is told.
    pub(super) fn notice_end(&mut self) {
        self.end_if(T::take_end);
    }

    /// The same before a call, for an end since the last one.
    pub(super) fn notice_end_ahead(&mut self) {
        self.end_if(T::look_ahead);
    }

    fn end_if(&mut self, look: impl FnOnce(&mut T, &mut Session) -> Option<TransportEnd>) {
        if self.is_usable()
            && let Some(end) = look(&mut self.connection.transport, &mut self.connection.session)
        {
            self.end_with(Reason::Transport(end));
        }
    }

    /// End the session over `error`, and find out more if the process can tell.
    pub(super) async fn fail(&mut self, error: Reason) -> Fault {
        self.end_with(error);
        self.ended().await
    }

    /// End the session over `error`. All that must not be lost is kept in here,
    /// before anybody waits for more.
    pub(super) fn end_with(&mut self, error: Reason) {
        self.die();
        if self.connection.end.is_some() {
            return;
        }
        self.connection.end = Some(match error {
            Reason::Transport(TransportEnd::Ended) => {
                let patience = self.options.last_words_timeout.get();
                let Bound { until, .. } =
                    self.bounded_deadline(self.connection.transport.now(), patience);
                End::Waiting(until)
            }
            Reason::Timeout(limit) => End::Finished(Error::TimedOut {
                limit,
                failure: self.connection.transport.known_failure(),
            }),
            Reason::Transport(TransportEnd::Session(error)) => {
                self.connection.transport.abort();
                End::Finished(error.into_error())
            }
            Reason::Local(error) => {
                self.connection.transport.abort();
                End::Finished(error)
            }
        });
        // Opening has its own deadline and can still learn the SSH verdict from
        // the last words. Start tells of it, or the drop of a start that was given up.
        if matches!(self.connection.phase, Phase::Running { .. })
            && let Some(end) = &self.connection.end
        {
            let reason = match end {
                End::Finished(error) => end_reason(error),
                End::Waiting(_) => SftpEnd::Transport,
            };
            self.report_end(reason);
        }
    }

    pub(super) fn poll_words(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(End::Waiting(until)) = self.connection.end else {
            return Poll::Ready(());
        };
        let Poll::Ready(failure) = self.connection.transport.poll_failure(cx, until) else {
            return Poll::Pending;
        };
        self.connection.end = Some(End::Finished(Error::Closed(failure)));
        Poll::Ready(())
    }

    /// Nobody waits any longer for the process to end.
    pub(super) fn cut_words_short(&mut self) {
        if matches!(self.connection.end, Some(End::Waiting(_))) {
            self.connection.end = Some(End::Finished(Error::Closed(
                self.connection.transport.known_failure(),
            )));
        }
    }

    /// Why there is no session any more, with what the process says as it ends.
    pub(super) async fn ended(&mut self) -> Fault {
        if matches!(self.connection.end, Some(End::Waiting(_))) {
            let mut wait = Wait {
                client: self,
                since: None,
                over: false,
            };
            poll_fn(|cx| wait.client.poll_words(cx)).await;
            wait.over = true;
        }
        match &self.connection.end {
            Some(End::Finished(error)) if !self.connection.told => {
                Fault::pending_end(error.clone())
            }
            _ => Error::Disconnected.into(),
        }
    }

    /// Nothing more is sent or received. Replies that are here count. What was
    /// not handed over in full cannot have been acted on, and of the rest nobody
    /// will know.
    pub(super) fn die(&mut self) {
        self.apply();
        self.connection
            .transport
            .stop_output(&mut self.connection.session);
        self.connection.session.end();
        // A batch of closes can span the last byte handed over. Judge every
        // ticket separately and restart the iterator because conclude can
        // remove an entry. A single waiting slot would lose earlier closes.
        while let Some((step, fate)) = self.changes.resolve(|ticket, _| {
            Some(if self.connection.session.was_sent(ticket) {
                Fate::Unknown
            } else {
                Fate::NotSent
            })
        }) {
            if let Some(step) = step {
                self.move_on(step, &fate);
            }
        }
        self.changes.end_queued();
        self.leave_temporary();
    }
}
