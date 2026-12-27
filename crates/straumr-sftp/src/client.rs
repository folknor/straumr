//! The operations, written once for every driver.
//!
//! An operation can end at any await point: by an error, or because its future
//! was dropped. Nothing that needs cleaning up is therefore held in a local
//! variable. Open handles are in `transient`, an atomic upload is in `atomic`,
//! and the session knows every request. The next operation starts with
//! [`Client::settle`], which closes, removes and waits until the server has
//! answered everything, so no old request can overlap a new one.
//!
//! The same goes for what is known. What became of a change stays in `changes`
//! until the call that asked for it returns, and what ended the session stays
//! in `end` until some call has told it. The drivers wrap every public call in
//! [`Client::begin`] and [`Client::deliver`], which is where a call hands over
//! what it knows. One that is dropped never gets there.

mod atomic;
mod transfer;
use atomic::Atomic;
use std::future::poll_fn;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use straumr_base::Lock;
use straumr_diagnostics::{Event, SftpEnd, report};

use straumr_time::Deadline;

use crate::change::{
    Changes, CreationCell, DroppedChanges, DroppedFiles, Fate, Mutation, State, Step as AtomicStep,
};
use crate::error::{
    Capability, Change, Error, Failure, Fault, Limit, LocalOp, Op, Res, Result, Timeout, Violation,
};
use crate::limits::{MAX_OUTSTANDING, OVERHEAD, UNSTATED_LIMIT};
use crate::login::Verdict;
use crate::model::{Attrs, FileType, Handle, Limits, Mode, OpenOptions, StatVfs};
use crate::process::ProcessFailure;
use crate::proto::{Extension, Extensions, MAX_PACKET, Status, StatusCode};
use crate::session::{Answer, Call, Session, Ticket, calls};
use crate::transport::{Sink, Source, StepError, Transport, TransportEnd};
use crate::types::{
    DirEntry, DownloadCheckpoint, DownloadOptions, InterruptedUpload, Leftover, Length,
    Publication, RemoteFile, SessionOptions, UploadCheckpoint, UploadOptions,
};
use crate::{ForeignText, PathPair, RemoteName, RemotePath, SymlinkTarget};

fn end_reason(error: &Error) -> SftpEnd {
    match error {
        Error::Connect(_) => SftpEnd::Connect,
        Error::HostKey(_) => SftpEnd::HostKey,
        Error::Authentication(_) => SftpEnd::Authentication,
        Error::TimedOut { limit, .. } => SftpEnd::TimedOut(*limit),
        Error::Closed(_) => SftpEnd::Transport,
        Error::Protocol { .. } => SftpEnd::Protocol,
        _ => SftpEnd::Local,
    }
}

#[test]
fn exhausting_the_cleanup_reserve_is_a_local_end() {
    assert_eq!(
        end_reason(&Error::LimitExceeded(Limit::Cleanup)),
        SftpEnd::Local
    );
}

enum End {
    Waiting(Deadline),
    Finished(Error),
}

enum Reason {
    Transport(TransportEnd),
    Timeout(Timeout),
    Local(Error),
}

pub(crate) struct Client<T: Transport> {
    session: Session,
    pub(crate) transport: T,
    options: SessionOptions,
    limits: Limits,
    dropped_files: Arc<DroppedFiles>,
    /// Handles opened by an operation for its own use.
    transient: Vec<Handle>,
    /// The changes asked for, those of dropped calls and files included.
    changes: Changes,
    atomic: Option<Atomic>,
    interrupted: Option<InterruptedUpload>,
    /// What ended the session. The first failure stays, whatever comes after.
    end: Option<End>,
    /// Whether a call has returned `end` to the caller.
    told: bool,
    /// Whether the observer has heard of the end.
    reported: bool,
    /// What `ssh` says of the login, until the session has opened.
    ssh: Option<Arc<Lock<ProcessFailure>>>,
    /// On the driver's clock, as every time here.
    deadline: Deadline,
    /// What is left of the idle timeout since the last progress. Only
    /// [`Client::account`] changes it once the session has started. During
    /// startup only the connect deadline applies.
    idle_left: Option<Duration>,
    /// Replies completed and bytes written when progress was last looked for.
    counted: (u64, u64),
}

/// A wait of the driver. However it ends, dropped futures included, no timer
/// outlives it, and with `since` the time spent counts as idle.
///
/// If the session has ended and its process is still being waited for, dropping
/// the future ends that: what is known by then is kept, and the process stopped.
struct Wait<'a, T: Transport> {
    client: &'a mut Client<T>,
    since: Option<Instant>,
    /// Whether the wait came to its own end.
    over: bool,
}

impl<T: Transport> Drop for Wait<'_, T> {
    fn drop(&mut self) {
        self.client.transport.disarm();
        if let Some(since) = self.since {
            let spent = self.client.transport.now().saturating_duration_since(since);
            self.client.account(spent);
        }
        if !self.over {
            self.client.cut_words_short();
        }
    }
}

/// However it goes: an opened session, or an opening that failed or was given up.
impl<T: Transport> Drop for Client<T> {
    fn drop(&mut self) {
        self.abort();
    }
}

impl<T: Transport> Client<T> {
    pub(crate) async fn start(
        transport: T,
        options: SessionOptions,
        deadline: Deadline,
        ssh: Option<Arc<Lock<ProcessFailure>>>,
    ) -> Result<Self> {
        let mut client = Self {
            session: Session::numbered(transport.session()),
            transport,
            limits: Limits::default(),
            dropped_files: Arc::default(),
            transient: Vec::new(),
            changes: Changes::default(),
            atomic: None,
            interrupted: None,
            end: None,
            told: false,
            reported: false,
            ssh,
            deadline,
            idle_left: None,
            counted: (0, 0),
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
                client.deadline = Deadline::NEVER;
                client.idle_left = Some(client.options.idle_timeout.get());
                client.ssh = None;
                report!(Event::SftpStarted {
                    session: client.session.id()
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
    fn opening_error(&self, error: Error) -> Error {
        match error {
            Error::TimedOut { failure, .. } => Error::TimedOut {
                limit: Timeout::Connect,
                duration: Some(self.options.connect_timeout.get()),
                failure,
            },
            // After the server has spoken SFTP, its messages can no longer be
            // those of ssh about the login.
            Error::Closed(failure) if self.session.is_ready() => Error::Connect(failure),
            Error::Closed(failure) => {
                let verdict = self.ssh.as_ref().and_then(|ssh| ssh.lock().verdict());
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
    fn report_end(&mut self, reason: SftpEnd) {
        if std::mem::replace(&mut self.reported, true) {
            return;
        }
        report!(Event::SftpEnded {
            session: self.session.id(),
            reason,
        });
    }

    async fn handshake(&mut self) -> Res<()> {
        while !self.session.is_ready() {
            self.step().await?;
        }
        if self.session.require_extension(Extension::LIMITS).is_ok() {
            // A server may list the extension and still refuse the request.
            if let (_, Ok(limits)) = self.call(calls::limits()).await? {
                self.limits = limits;
            }
        }
        Ok(())
    }

    pub(crate) fn id(&self) -> u64 {
        self.session.id()
    }

    pub(crate) fn extensions(&self) -> &Extensions {
        self.session.extensions()
    }

    pub(crate) fn limits(&self) -> Limits {
        self.limits
    }

    pub(crate) fn set_deadline(&mut self, timeout: Duration) {
        self.deadline = Deadline::after(self.transport.now(), timeout);
    }

    fn is_usable(&self) -> bool {
        self.session.is_usable()
    }

    pub(crate) fn interrupted_upload(&self) -> Option<InterruptedUpload> {
        match &self.atomic {
            Some(atomic) => Some(atomic.record()),
            None => self.interrupted.clone(),
        }
    }

    // The edge to the caller.

    /// A public call begins.
    pub(crate) fn begin(&mut self) {
        // First, so that they are closed before what this call asks for.
        self.adopt_dropped_files();
        self.changes.begin();
        // It can have ended since the last call.
        self.notice_end();
    }

    /// Whether another call can be of use, asked between two.
    pub(crate) fn looks_usable(&self) -> bool {
        self.is_usable() && !self.transport.is_broken()
    }

    /// A public call returns, in this very poll. The caller has its result, so
    /// nothing more has to be kept for it.
    pub(crate) fn deliver<R>(&mut self, result: Res<R>) -> Result<R> {
        self.notice_end();
        self.changes.delivered();
        self.cut_words_short();
        result.map_err(|fault| {
            self.told |= fault.ended;
            fault.error
        })
    }

    pub(crate) fn take_dropped_changes(&mut self) -> DroppedChanges {
        self.apply();
        self.adopt_dropped_files();
        let mut dropped = self.changes.take();
        if let Some(atomic) = &self.atomic {
            dropped.uploads.push(atomic.record());
        }
        dropped
    }

    // Moving bytes.

    /// Return the phase deadline and whether the hard deadline expires first.
    /// If both end at once it is the phase that ends.
    fn bounded_deadline(&self, start: Instant, timeout: Duration) -> (Deadline, bool) {
        let phase = Deadline::after(start, timeout);
        if self.deadline < phase {
            (self.deadline, true)
        } else {
            (phase, false)
        }
    }

    /// Take `spent` from the idle time that is left, or give all of it back if
    /// there was progress since this was last asked, in whatever wait that was.
    fn account(&mut self, spent: Duration) {
        let now = (self.session.completed(), self.transport.bytes_written());
        let progress = std::mem::replace(&mut self.counted, now) != now;
        if let Some(left) = &mut self.idle_left {
            *left = if progress {
                self.options.idle_timeout.get()
            } else {
                left.saturating_sub(spent)
            };
        }
    }

    /// One round of I/O. Any failure ends the session.
    async fn step(&mut self) -> Res<()> {
        self.step_watched(|_| {}).await
    }

    /// As [`Client::step`]. `watch` sees the session in the poll that moved the
    /// bytes, failed or not: after that this future may never be polled again.
    async fn step_watched(&mut self, mut watch: impl FnMut(&mut Session)) -> Res<()> {
        if !self.is_usable() {
            return Err(self.ended().await);
        }
        // What arrived while a local reader or writer was waited for.
        self.account(Duration::ZERO);
        let started = self.transport.now();
        let (deadline, hard_expires_first) = match self.idle_left {
            Some(left) => self.bounded_deadline(started, left),
            None => (self.deadline, true),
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
            Err(StepError::Deadline) if hard_expires_first => Reason::Timeout(Timeout::Deadline),
            Err(StepError::Deadline) => Reason::Timeout(Timeout::Idle),
            Err(StepError::End(end)) => Reason::Transport(end),
        };
        Err(self.fail(error).await)
    }

    /// End the session if its connection is known to be over. The call that finds
    /// this has its answer, and the next one is told.
    fn notice_end(&mut self) {
        if self.is_usable()
            && let Some(end) = self.transport.take_end(&mut self.session)
        {
            self.end_with(Reason::Transport(end));
        }
    }

    /// End the session over `error`, and find out more if the process can tell.
    async fn fail(&mut self, error: Reason) -> Fault {
        self.end_with(error);
        self.ended().await
    }

    /// End the session over `error`. All that must not be lost is kept in here,
    /// before anybody waits for more.
    fn end_with(&mut self, error: Reason) {
        self.die();
        if self.end.is_some() {
            return;
        }
        self.end = Some(match error {
            Reason::Transport(TransportEnd::Ended) => {
                let patience = self.options.last_words_timeout.get();
                let (until, _) = self.bounded_deadline(self.transport.now(), patience);
                End::Waiting(until)
            }
            Reason::Timeout(limit) => End::Finished(Error::TimedOut {
                limit,
                duration: (limit == Timeout::Idle).then(|| self.options.idle_timeout.get()),
                failure: self.transport.known_failure(),
            }),
            Reason::Transport(TransportEnd::Session(error)) => {
                self.transport.abort();
                End::Finished(error.into_error())
            }
            Reason::Local(error) => {
                self.transport.abort();
                End::Finished(error)
            }
        });
        // Opening has its own deadline and can still learn the SSH verdict from
        // the last words. Start tells of it, or the drop of a start that was given up.
        if self.idle_left.is_some()
            && let Some(end) = &self.end
        {
            let reason = match end {
                End::Finished(error) => end_reason(error),
                End::Waiting(_) => SftpEnd::Transport,
            };
            self.report_end(reason);
        }
    }

    fn poll_words(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(End::Waiting(until)) = self.end else {
            return Poll::Ready(());
        };
        let Poll::Ready(failure) = self.transport.poll_failure(cx, until) else {
            return Poll::Pending;
        };
        self.end = Some(End::Finished(Error::Closed(failure)));
        Poll::Ready(())
    }

    /// Nobody waits any longer for the process to end.
    fn cut_words_short(&mut self) {
        if matches!(self.end, Some(End::Waiting(_))) {
            self.end = Some(End::Finished(Error::Closed(self.transport.known_failure())));
        }
    }

    /// Why there is no session any more, with what the process says as it ends.
    async fn ended(&mut self) -> Fault {
        if matches!(self.end, Some(End::Waiting(_))) {
            let mut wait = Wait {
                client: self,
                since: None,
                over: false,
            };
            poll_fn(|cx| wait.client.poll_words(cx)).await;
            wait.over = true;
        }
        match &self.end {
            Some(End::Finished(error)) if !self.told => Fault {
                error: error.clone(),
                ended: true,
            },
            _ => Error::Disconnected.into(),
        }
    }

    /// Nothing more is sent or received. Replies that are here count. What was
    /// not handed over in full cannot have been acted on, and of the rest nobody
    /// will know.
    fn die(&mut self) {
        self.apply();
        self.transport.stop_output(&mut self.session);
        self.session.end();
        // A batch of closes can span the last byte handed over. Judge every
        // ticket separately and restart the iterator because conclude can
        // remove an entry. A single waiting slot would lose earlier closes.
        loop {
            let Some((id, ticket)) = self.changes.waiting().next() else {
                break;
            };
            let sent = self.session.was_sent(ticket);
            self.conclude(id, if sent { Fate::Unknown } else { Fate::NotSent });
        }
        self.changes.end_queued();
        self.leave_temporary();
    }

    async fn wait<R>(&mut self, id: Ticket<R>) -> Res<(Op, std::result::Result<R, Status>)> {
        loop {
            if let Some(reply) = self.session.take_reply(id)? {
                return Ok((id.operation, reply));
            }
            if let Err(fault) = self.step().await {
                // What came before the end counts, and the end is kept.
                return match self.session.take_reply(id)? {
                    Some(reply) => Ok((id.operation, reply)),
                    None => Err(fault),
                };
            }
        }
    }

    /// Queue a request. Everything but the closes of cleaning up goes through
    /// here. Without a failure this does not wait.
    async fn admit<R>(&mut self, request: Call<'_, R>) -> Res<Ticket<R>> {
        if !self.is_usable() {
            return Err(self.ended().await);
        }
        Ok(self.session.request(request)?)
    }

    async fn call<R>(&mut self, request: Call<'_, R>) -> Res<(Op, std::result::Result<R, Status>)> {
        let id = self.admit(request).await?;
        self.wait(id).await
    }

    // Changes.

    /// Take in the replies to changes that wait, as far as they are here, in
    /// whatever order they came. Nothing else takes those replies.
    fn apply(&mut self) {
        while self.session.has_replies() {
            let session = &mut self.session;
            let answered = self
                .changes
                .waiting()
                .find_map(|(id, ticket)| Some((id, session.take_answer(ticket)?)));
            let Some((id, reply)) = answered else {
                return;
            };
            let fate = match reply {
                Err(status) => status.into(),
                Ok(answer) => {
                    if let Answer::Handle(handle) = answer {
                        // Whoever wants it takes it from there. Without anybody it
                        // is closed.
                        self.transient.push(handle);
                    }
                    Fate::Done
                }
            };
            self.conclude(id, fate);
        }
    }

    /// A change that waited has ended.
    fn conclude(&mut self, id: u64, fate: Fate) {
        let step = self.changes.get(id).and_then(|entry| entry.step);
        if let Some(step) = step {
            self.move_on(step, &fate);
        }
        self.changes.conclude(id, fate);
    }

    /// Enter the closes of files that were dropped since this was last done.
    fn adopt_dropped_files(&mut self) {
        let dropped = std::mem::take(&mut *self.dropped_files.lock());
        let usable = self.is_usable();
        for file in dropped {
            self.changes.file_dropped(file, usable);
        }
    }

    /// Ask for a change. Its entry is there once the request is queued, with
    /// nothing in between that waits.
    async fn ask<R>(
        &mut self,
        change: Mutation,
        cell: Option<CreationCell>,
        request: Call<'_, R>,
    ) -> Res<u64> {
        let ticket = self.admit(request.erase()).await?;
        // An atomic upload accounts for all it does by itself.
        let listed = self.atomic.is_none();
        let state = State::Waiting(ticket);
        Ok(self.changes.push(change, listed, None, cell, state))
    }

    /// Wait for the answer to a change of this call.
    async fn answer(&mut self, id: u64) -> Res<std::result::Result<(), Fate>> {
        let mut fault = None;
        loop {
            self.apply();
            let Some(entry) = self.changes.get(id) else {
                return Err(Error::Internal(crate::InternalFault::MissingEntry).into());
            };
            match &entry.state {
                State::Final(Fate::Done) => return Ok(Ok(())),
                State::Final(fate @ Fate::Refused(..)) => return Ok(Err(fate.clone())),
                State::Final(Fate::Unknown) if entry.is_listed() => {
                    let change = entry.change.clone();
                    let fault = match fault {
                        Some(fault) => fault,
                        None => self.ended().await,
                    };
                    return Err(fault.within(|source| Error::Unconfirmed { change, source }));
                }
                State::Final(_) => {
                    return Err(match fault {
                        Some(fault) => fault,
                        None => self.ended().await,
                    });
                }
                State::Queued(_) | State::Waiting(_) => {}
            }
            fault = self.step().await.err();
        }
    }

    /// Ask for a change and wait for the answer.
    async fn change<R>(&mut self, change: Mutation, request: Call<'_, R>) -> Res<()> {
        let id = self.ask(change, None, request).await?;
        self.accepted(id).await
    }

    async fn accepted(&mut self, id: u64) -> Res<()> {
        match self.answer(id).await? {
            Ok(()) => Ok(()),
            Err(fate) => Err(self.refusal(id, fate)),
        }
    }

    fn refusal(&self, id: u64, fate: Fate) -> Fault {
        match (self.changes.get(id), fate) {
            (Some(entry), Fate::Refused(code, message)) => Error::Status {
                code,
                message,
                operation: entry.change.operation(),
                path: entry.change.path().clone(),
            }
            .into(),
            _ => Error::Internal(crate::InternalFault::MissingRequest).into(),
        }
    }

    // Waiting for something local.

    /// Wait for a local reader or writer, and keep the connection moving
    /// meanwhile: the other end of it may be waiting for what was sent to
    /// arrive, and the server for its replies to be read. `watch` sees the
    /// session after that, in the same poll, and ends the wait by `true`, which
    /// gives `None`.
    async fn local<R>(
        &mut self,
        operation: LocalOp,
        watch: impl FnMut(&mut Session) -> bool,
        poll: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<R>>,
    ) -> Res<Option<R>> {
        let result = self.guarded(Some(operation), watch, poll).await?;
        result.transpose().map_err(|source| {
            Error::Local {
                operation,
                source: source.into(),
            }
            .into()
        })
    }

    /// Wait for something local that comes before [`Client::settle`]. Nothing
    /// is sent or received meanwhile: what a dropped operation left behind is
    /// for `settle` to judge.
    async fn before_settling<R>(
        &mut self,
        poll: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<R>>,
    ) -> Res<R> {
        if !self.is_usable() {
            return Err(self.ended().await);
        }
        let operation = LocalOp::OpenSource;
        match self.guarded(None, |_| false, poll).await? {
            Some(Ok(value)) => Ok(value),
            Some(Err(source)) => Err(Error::Local {
                operation,
                source: source.into(),
            }
            .into()),
            None => Err(Error::Internal(crate::InternalFault::UnexpectedStop).into()),
        }
    }

    /// Poll something local until it is ready or the hard deadline has passed.
    /// As with a reply, what is ready counts even if the time ran out while it
    /// was asked.
    ///
    /// Data that has arrived is delivered even if the session has ended or ends
    /// meanwhile. Nothing more is read for a session that has.
    async fn guarded<R>(
        &mut self,
        pumped: Option<LocalOp>,
        mut watch: impl FnMut(&mut Session) -> bool,
        mut poll: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<R>>,
    ) -> Res<Option<std::io::Result<R>>> {
        enum Over {
            Late,
            Ended,
            /// More data could not be sent.
            Mute,
        }
        let hard = self.deadline;
        let limited = hard != Deadline::NEVER;
        let result = {
            let mut wait = Wait {
                client: self,
                since: None,
                over: false,
            };
            let result = poll_fn(|cx| {
                let client = &mut *wait.client;
                if limited && hard.passed(client.transport.now()) {
                    return Poll::Ready(Err(Over::Late));
                }
                if pumped.is_some() && client.is_usable() {
                    let result = client.transport.pump(cx, &mut client.session);
                    let stop = watch(&mut client.session);
                    if let Err(error) = result {
                        client.end_with(Reason::Transport(error));
                        if pumped == Some(LocalOp::ReadSource) {
                            return Poll::Ready(Err(Over::Ended));
                        }
                    }
                    if stop {
                        return Poll::Ready(Ok(None));
                    }
                    if pumped == Some(LocalOp::ReadSource) && client.transport.is_broken() {
                        return Poll::Ready(Err(Over::Mute));
                    }
                }
                if let Poll::Ready(local) = poll(cx) {
                    return Poll::Ready(Ok(Some(local)));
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
                Poll::Pending
            })
            .await;
            wait.over = true;
            result
        };
        match result {
            Ok(local) => Ok(local),
            Err(Over::Late) if self.is_usable() => {
                Err(self.fail(Reason::Timeout(Timeout::Deadline)).await)
            }
            // The session ended over something else, which is still to be told.
            Err(Over::Late) => Err(timed_out(Timeout::Deadline, self.session.id()).into()),
            Err(Over::Ended) => Err(self.ended().await),
            // Take the replies that still come. The end follows them, or the
            // idle timeout.
            Err(Over::Mute) => loop {
                self.step_watched(|session| {
                    watch(session);
                })
                .await?;
            },
        }
    }

    /// Finish with whatever dropped operations left behind, before a new one
    /// begins or is found to be a mistake. A failure here is no fault of the new one, which has asked for
    /// nothing yet.
    async fn settle(&mut self) -> Res<()> {
        self.settle_before(u64::MAX).await?;
        self.check_deadline().await
    }

    /// An operation that begins too late leaves no trace.
    async fn check_deadline(&mut self) -> Res<()> {
        if self.deadline != Deadline::NEVER && self.deadline.passed(self.transport.now()) {
            return Err(self.fail(Reason::Timeout(Timeout::Deadline)).await);
        }
        Ok(())
    }

    /// As [`Client::settle`], without the closes that calls from `end` on asked
    /// for.
    ///
    /// This can itself be dropped and started again: the state is updated in
    /// the same poll that takes a reply.
    async fn settle_before(&mut self, end: u64) -> Res<()> {
        if !self.is_usable() {
            return Err(self.ended().await);
        }
        // Before `release`, which gives up on every request without an answer.
        self.settle_changes().await?;
        if let Err(error) = self.release() {
            return Err(self.fail(Reason::Local(error)).await);
        }
        self.remove_temporary().await?;
        while self.session.outstanding() > 0 {
            self.step().await?;
        }
        // Together, or each file would cost a round trip. A round starts with no
        // request open, so as many fit as a session takes.
        loop {
            self.adopt_dropped_files();
            let session = &mut self.session;
            let sent = self.changes.send_queued(end, MAX_OUTSTANDING, |handle| {
                session.request(calls::close(handle).erase())
            })?;
            if sent == 0 {
                break;
            }
            self.settle_changes().await?;
        }
        // All is answered, but nothing can be asked any more.
        self.notice_end();
        if !self.is_usable() {
            return Err(self.ended().await);
        }
        Ok(())
    }

    /// Wait until every change that was asked for has its answer.
    async fn settle_changes(&mut self) -> Res<()> {
        loop {
            self.apply();
            if self.changes.waiting().next().is_none() {
                return Ok(());
            }
            self.step().await?;
        }
    }

    /// Abandon all requests and close all transient handles.
    ///
    /// No result rests on how these closes turn out, and the server handles
    /// them after every earlier request on the handle. If it refuses one it may
    /// keep the handle until the connection ends; nothing more can be done.
    fn release(&mut self) -> Result<()> {
        self.session.abandon_all()?;
        while let Some(handle) = self.transient.pop() {
            self.session.close_abandoned(&handle)?;
        }
        Ok(())
    }

    /// Clean up after an operation that opened something. How that goes does
    /// not change how the operation went: if it ends the session, the next call
    /// is told.
    async fn finish<R>(&mut self, result: Res<R>) -> Res<R> {
        if self.is_usable() {
            drop(self.settle_before(u64::MAX).await);
        } else {
            // Collects the last words, if nobody has yet.
            drop(self.ended().await);
        }
        result
    }

    // Requests on paths.

    async fn simple(&mut self, change: Mutation, request: Call<'_, ()>) -> Res<()> {
        self.settle().await?;
        self.change(change, request).await
    }

    async fn attrs(&mut self, path: &RemotePath, request: Call<'_, Attrs>) -> Res<Attrs> {
        self.settle().await?;
        match self.call(request).await? {
            (_, Ok(attrs)) => Ok(attrs),
            (op, Err(status)) => Err(refused(op, &status, path)),
        }
    }

    async fn name(&mut self, path: &RemotePath, request: Call<'_, Vec<u8>>) -> Res<RemotePath> {
        self.settle().await?;
        match self.call(request).await? {
            (op, Ok(name)) => {
                let session = Some(self.session.id());
                RemotePath::new(name).map_err(|_| {
                    let violation = Violation::BadPath(op);
                    Error::Protocol { violation, session }.into()
                })
            }
            (op, Err(status)) => Err(refused(op, &status, path)),
        }
    }

    pub(crate) async fn stat(&mut self, path: &RemotePath) -> Res<Attrs> {
        self.attrs(path, calls::stat(path)).await
    }

    pub(crate) async fn lstat(&mut self, path: &RemotePath) -> Res<Attrs> {
        self.attrs(path, calls::lstat(path)).await
    }

    pub(crate) async fn exists(&mut self, path: &RemotePath) -> Res<bool> {
        match self.stat(path).await {
            Ok(_) => Ok(true),
            Err(fault) if fault.error.is_not_found() => Ok(false),
            Err(fault) => Err(fault),
        }
    }

    pub(crate) async fn real_path(&mut self, path: &RemotePath) -> Res<RemotePath> {
        self.name(path, calls::real_path(path)).await
    }

    pub(crate) async fn read_link(&mut self, path: &RemotePath) -> Res<SymlinkTarget> {
        self.name(path, calls::read_link(path))
            .await
            .map(SymlinkTarget::from_path)
    }

    pub(crate) async fn set_attrs(&mut self, path: &RemotePath, attrs: &Attrs) -> Res<()> {
        let change = Mutation::SetAttrs {
            path: path.clone(),
            attrs: Box::new(attrs.clone()),
        };
        self.simple(change, calls::set_stat(path, attrs)).await
    }

    pub(crate) async fn remove_file(&mut self, path: &RemotePath) -> Res<()> {
        let change = Mutation::RemoveFile { path: path.clone() };
        self.simple(change, calls::remove(path)).await
    }

    pub(crate) async fn remove_dir(&mut self, path: &RemotePath) -> Res<()> {
        let change = Mutation::RemoveDir { path: path.clone() };
        self.simple(change, calls::rmdir(path)).await
    }

    pub(crate) async fn create_dir(&mut self, path: &RemotePath, mode: Option<Mode>) -> Res<()> {
        let attrs = mode.map(Attrs::with_permissions).unwrap_or_default();
        let change = Mutation::CreateDir {
            path: path.clone(),
            mode,
        };
        self.simple(change, calls::mkdir(path, &attrs)).await
    }

    pub(crate) async fn create_dir_all(&mut self, path: &RemotePath) -> Res<()> {
        // Look for the deepest directory that exists before making any: a
        // server may hide the upper levels or refuse to make them.
        let mut missing = Vec::new();
        for dir in path.ancestors() {
            // The root itself is never a missing intermediate directory.
            if dir.is_root() && &dir != path {
                break;
            }
            match self.is_directory(&dir).await? {
                Some(true) => break,
                None => missing.push(dir),
                Some(false) => {
                    return Err(Error::NotADirectory { path: dir }.into());
                }
            }
        }
        for dir in missing.into_iter().rev() {
            if let Err(fault) = self.create_dir(&dir, None).await {
                // Somebody else may have made it in the meantime.
                let made = fault.error.status().is_some()
                    && matches!(self.is_directory(&dir).await, Ok(Some(true)));
                if !made {
                    return Err(fault);
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn rename(&mut self, paths: PathPair<'_>) -> Res<()> {
        let change = Mutation::Rename {
            from: paths.from.clone(),
            to: paths.to.clone(),
        };
        self.simple(change, calls::rename(paths)).await
    }

    pub(crate) async fn posix_rename(&mut self, paths: PathPair<'_>) -> Res<()> {
        let change = Mutation::PosixRename {
            from: paths.from.clone(),
            to: paths.to.clone(),
        };
        self.simple(change, calls::posix_rename(paths)).await
    }

    pub(crate) async fn hard_link(&mut self, paths: PathPair<'_>) -> Res<()> {
        let change = Mutation::HardLink {
            from: paths.from.clone(),
            to: paths.to.clone(),
        };
        self.simple(change, calls::hard_link(paths)).await
    }

    pub(crate) async fn symlink(&mut self, target: &SymlinkTarget, link: &RemotePath) -> Res<()> {
        let change = Mutation::Symlink {
            target: target.clone(),
            link: link.clone(),
        };
        self.simple(change, calls::symlink(target, link)).await
    }

    pub(crate) async fn stat_vfs(&mut self, path: &RemotePath) -> Res<StatVfs> {
        self.settle().await?;
        match self.call(calls::stat_vfs(path)).await? {
            (_, Ok(stats)) => Ok(stats),
            (op, Err(status)) => Err(refused(op, &status, path)),
        }
    }

    // Directories.

    pub(crate) async fn read_dir(&mut self, path: &RemotePath) -> Res<Vec<DirEntry>> {
        self.settle().await?;
        let result = self.read_dir_inner(path).await;
        self.finish(result).await
    }

    async fn is_directory(&mut self, path: &RemotePath) -> Res<Option<bool>> {
        let result = match self.stat(path).await {
            // The draft asks for permission bits only, so none for the type say
            // nothing about it.
            Ok(attrs) => match attrs.file_type {
                None | Some(FileType::Other(0)) => self.probe_directory(path).await,
                Some(_) => return Ok(Some(attrs.is_dir())),
            },
            Err(fault) => Err(fault),
        };
        match result {
            Ok(()) => Ok(Some(true)),
            Err(fault) if fault.error.is_not_found() => Ok(None),
            Err(fault) => Err(fault),
        }
    }

    async fn probe_directory(&mut self, path: &RemotePath) -> Res<()> {
        self.settle().await?;
        self.open_directory(path).await?;
        self.finish(Ok(())).await
    }

    async fn open_directory(&mut self, path: &RemotePath) -> Res<Handle> {
        let handle = match self.call(calls::open_dir(path)).await? {
            (_, Ok(handle)) => handle,
            (op, Err(status)) => return Err(refused(op, &status, path)),
        };
        self.transient.push(handle.clone());
        Ok(handle)
    }

    async fn read_dir_inner(&mut self, path: &RemotePath) -> Res<Vec<DirEntry>> {
        let handle = self.open_directory(path).await?;
        let mut entries = Vec::new();
        // Counted with `.` and `..`, or a server could send those for ever.
        let mut seen = 0_usize;
        let limit = self.options.max_listing_bytes;
        let mut remaining = limit;
        loop {
            let names = match self.call(calls::read_dir(&handle)).await? {
                // OpenSSH's own client takes an empty answer as the end too.
                (_, Ok(names)) if names.is_empty() => return Ok(entries),
                (_, Ok(names)) => names,
                (_, Err(s)) if s.code == StatusCode::Eof => return Ok(entries),
                (op, Err(status)) => return Err(refused(op, &status, path)),
            };
            seen = seen.saturating_add(names.len());
            if seen > self.options.max_entries.saturating_add(2) {
                return Err(self.too_many_entries());
            }
            for name in names {
                if name.filename == b"." || name.filename == b".." {
                    continue;
                }
                let mut cost = size_of::<DirEntry>() + name.filename.len();
                for record in name.attrs.extended.iter() {
                    cost += size_of_val(record) + record.name.len() + record.data.len();
                }
                remaining = remaining
                    .checked_sub(cost)
                    .ok_or(Error::LimitExceeded(Limit::ListingBytes { limit }))?;
                if entries.len() >= self.options.max_entries {
                    return Err(self.too_many_entries());
                }
                entries.push(DirEntry {
                    name: RemoteName::from_server(name.filename)?,
                    attrs: name.attrs,
                });
            }
        }
    }

    fn too_many_entries(&self) -> Fault {
        let limit = self.options.max_entries;
        Error::LimitExceeded(Limit::MaxEntries { limit }).into()
    }

    // Open files.

    pub(crate) async fn open(
        &mut self,
        path: &RemotePath,
        options: OpenOptions,
        attrs: &Attrs,
    ) -> Res<RemoteFile> {
        self.settle().await?;
        let request = calls::open(path, options, attrs);
        let handle = if options.changes() {
            self.open_changing(path, options, attrs, None).await?;
            // From here on it is the caller's, in the poll that returns it.
            self.transient.pop().ok_or(NO_HANDLE)?
        } else {
            match self.call(request).await? {
                (_, Ok(handle)) => handle,
                (op, Err(status)) => return Err(refused(op, &status, path)),
            }
        };
        Ok(RemoteFile {
            handle,
            dropped_files: Some(Arc::downgrade(&self.dropped_files)),
            path: path.clone(),
            options,
        })
    }

    /// Open a file and create or empty it. The handle is then the last in
    /// `transient`. An upload that wants a new file shares the outcome with its
    /// checkpoint from the moment the request is queued.
    async fn open_changing(
        &mut self,
        path: &RemotePath,
        options: OpenOptions,
        attrs: &Attrs,
        creates_for: Option<&mut UploadCheckpoint>,
    ) -> Res<()> {
        let change = Mutation::Open {
            path: path.clone(),
            options,
            attrs: Box::new(attrs.clone()),
        };
        let cell = creates_for.is_some().then(CreationCell::default);
        let request = calls::open(path, options, attrs);
        let id = self.ask(change, cell.clone(), request).await?;
        if let (Some(checkpoint), Some(cell)) = (creates_for, cell) {
            checkpoint.asked(cell);
        }
        self.accepted(id).await
    }

    fn check_file(&self, file: &RemoteFile) -> Result<()> {
        if file
            .dropped_files
            .as_ref()
            .is_some_and(|owner| owner.as_ptr() == Arc::as_ptr(&self.dropped_files))
        {
            Ok(())
        } else {
            Err(Error::ForeignHandle)
        }
    }

    pub(crate) async fn file_attrs(&mut self, file: &RemoteFile) -> Res<Attrs> {
        self.settle().await?;
        self.check_file(file)?;
        let handle = &file.handle;
        match self.call(calls::fstat(handle)).await? {
            (_, Ok(attrs)) => Ok(attrs),
            (op, Err(status)) => Err(refused(op, &status, &file.path)),
        }
    }

    async fn simple_file(
        &mut self,
        file: &RemoteFile,
        change: Mutation,
        request: Call<'_, ()>,
    ) -> Res<()> {
        self.settle().await?;
        self.check_file(file)?;
        self.change(change, request).await
    }

    pub(crate) async fn set_file_attrs(&mut self, file: &RemoteFile, attrs: &Attrs) -> Res<()> {
        let change = Mutation::SetFileAttrs {
            path: file.path.clone(),
            attrs: Box::new(attrs.clone()),
        };
        let request = calls::fset_stat(&file.handle, attrs);
        self.simple_file(file, change, request).await
    }

    pub(crate) async fn sync_file(&mut self, file: &RemoteFile) -> Res<()> {
        let change = Mutation::SyncFile {
            path: file.path.clone(),
        };
        self.simple_file(file, change, calls::fsync(&file.handle))
            .await
    }

    /// Take over the close of a file, before there is a future that could be
    /// dropped. The next operation makes up for one that is. This begins the
    /// public call.
    pub(crate) fn begin_close(&mut self, mut file: RemoteFile) -> Result<u64> {
        self.begin();
        self.check_file(&file)?;
        file.dropped_files = None;
        let change = Mutation::CloseFile {
            path: file.path.clone(),
        };
        // Nothing depends on the close of a file that was only read.
        let listed = file.options.writes();
        let state = if self.is_usable() {
            State::Queued(file.handle.clone())
        } else {
            State::Final(Fate::NotSent)
        };
        Ok(self.changes.push(change, listed, None, None, state))
    }

    pub(crate) async fn finish_close(&mut self, id: Result<u64>) -> Res<()> {
        self.settle_before(id.as_ref().copied().unwrap_or(u64::MAX))
            .await?;
        self.check_deadline().await?;
        let id = id?;
        // Others can be queued behind it by now, of files dropped meanwhile.
        let session = &mut self.session;
        self.changes
            .send_one(id, |handle| session.request(calls::close(handle).erase()))?;
        self.accepted(id).await
    }

    pub(crate) async fn read_at(
        &mut self,
        file: &RemoteFile,
        offset: u64,
        buf: &mut [u8],
    ) -> Res<usize> {
        self.settle().await?;
        self.check_file(file)?;
        let mut filled = 0;
        while filled < buf.len() {
            let request = calls::read(
                &file.handle,
                advance(offset, filled as u64)?,
                u32::try_from(buf.len() - filled)
                    .unwrap_or(u32::MAX)
                    .min(self.read_chunk()),
            );
            match self.call(request).await? {
                (_, Ok(data)) => {
                    buf[filled..filled + data.len()].copy_from_slice(&data);
                    filled += data.len();
                    self.session.recycle(data);
                }
                (_, Err(s)) if s.code == StatusCode::Eof => break,
                (op, Err(status)) => return Err(refused(op, &status, &file.path)),
            }
        }
        Ok(filled)
    }

    pub(crate) async fn write_at(
        &mut self,
        file: &RemoteFile,
        offset: u64,
        data: &[u8],
    ) -> Res<()> {
        self.settle().await?;
        self.check_file(file)?;
        // Append leaves placement entirely to the server. Use a representable
        // range for chunk arithmetic even if the caller passed u64::MAX.
        let offset = if file.options.appends() { 0 } else { offset };
        advance(offset, data.len() as u64)?;
        // One entry for the whole call. Between the answer to one chunk and the
        // request for the next nothing waits.
        let mut entry = None;
        let mut confirmed = 0;
        for chunk in data.chunks(self.write_chunk()) {
            let result = self
                .write_part(file, offset, data.len(), confirmed, chunk, &mut entry)
                .await;
            match result {
                Ok(()) => confirmed += chunk.len() as u64,
                Err(fault)
                    if confirmed == 0 || matches!(fault.error, Error::Unconfirmed { .. }) =>
                {
                    return Err(fault);
                }
                Err(fault) => {
                    return Err(fault.within(|source| Error::PartialWrite { confirmed, source }));
                }
            }
        }
        Ok(())
    }

    async fn write_part(
        &mut self,
        file: &RemoteFile,
        offset: u64,
        length: usize,
        confirmed: u64,
        chunk: &[u8],
        entry: &mut Option<u64>,
    ) -> Res<()> {
        let request = calls::write(&file.handle, offset + confirmed, chunk);
        let submitted = confirmed + chunk.len() as u64;
        let id = if let Some(id) = *entry {
            let ticket = self.admit(request.erase()).await?;
            self.changes.write_on(id, submitted, ticket);
            id
        } else {
            let change = Mutation::Write {
                path: file.path.clone(),
                append: file.options.appends(),
                offset,
                length: length as u64,
                submitted,
                confirmed: 0,
            };
            *entry.insert(self.ask(change, None, request).await?)
        };
        self.accepted(id).await
    }

    // Transfers.

    pub(crate) fn window(&self) -> usize {
        self.options.window.get()
    }

    pub(crate) fn read_chunk(&self) -> u32 {
        let most = MAX_PACKET as u64 - OVERHEAD;
        let limit = self
            .limits
            .read
            .unwrap_or(u64::from(UNSTATED_LIMIT))
            .min(most);
        // At most MAX_PACKET, so it fits.
        u32::try_from(u64::from(self.options.chunk_size.get()).min(limit)).unwrap_or(u32::MAX)
    }

    pub(crate) fn write_chunk(&self) -> usize {
        let packet = self.limits.packet.unwrap_or(MAX_PACKET as u64);
        let packet = packet.min(MAX_PACKET as u64).saturating_sub(OVERHEAD);
        let limit = self
            .limits
            .write
            .unwrap_or(u64::from(UNSTATED_LIMIT))
            .min(packet);
        usize::try_from(u64::from(self.options.chunk_size.get()).min(limit.max(1)))
            .unwrap_or(usize::MAX)
    }

    /// Attributes of an open file, or none if the server cannot tell.
    async fn fstat_if_possible(&mut self, handle: &Handle, path: &RemotePath) -> Res<Attrs> {
        match self.call(calls::fstat(handle)).await? {
            (_, Ok(attrs)) => Ok(attrs),
            // Servers without this request answer with either code.
            (_, Err(s)) if s.code == StatusCode::Failure || s.code.means_unsupported() => {
                Ok(Attrs::default())
            }
            (op, Err(status)) => Err(refused(op, &status, path)),
        }
    }

    /// Write `data`, moving `offset` along in the same poll as the sink
    /// accepts.
    async fn deliver_to<S: Sink>(
        &mut self,
        sink: &mut S,
        mut data: &[u8],
        offset: &mut u64,
    ) -> Res<()> {
        let operation = LocalOp::WriteSink;
        while !data.is_empty() {
            let count = self
                .local(operation, |_| false, |cx| sink.poll_write(cx, data))
                .await?
                .unwrap_or(0);
            if count == 0 || count > data.len() {
                return Err(Error::Local {
                    operation,
                    source: std::io::ErrorKind::WriteZero.into(),
                }
                .into());
            }
            *offset += count as u64;
            data = &data[count..];
        }
        Ok(())
    }

    pub(crate) async fn download<S: Sink>(
        &mut self,
        path: &RemotePath,
        sink: &mut S,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Res<u64> {
        self.settle().await?;
        checkpoint.bind(path)?;
        let result = self.download_inner(path, sink, options, checkpoint).await;
        if invalidates(&result) {
            *checkpoint = DownloadCheckpoint::default();
        }
        self.finish(result).await
    }

    pub(crate) async fn upload<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Res<u64> {
        self.settle().await?;
        checkpoint.bind(path, options.exclusive)?;
        if options.fsync {
            self.session.require_extension(Extension::FSYNC)?;
        }
        let result = self.upload_inner(path, source, options, checkpoint).await;
        if invalidates(&result) {
            // That an exclusive upload made the file goes too. Keeping it would let
            // the next attempt open the path and empty what is there, just after
            // signs that somebody else writes to it or has replaced it. A caller
            // who has made sure of the file says so with `UploadCheckpoint::resume`.
            *checkpoint = UploadCheckpoint::default();
        }
        self.finish(result).await
    }

    /// Open a local file and upload it.
    pub(crate) async fn upload_file<F, S: Source>(
        &mut self,
        open: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<F>>,
        source: impl FnOnce(F) -> S,
        path: &RemotePath,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Res<u64> {
        let file = self.before_settling(open).await?;
        self.upload(path, &mut source(file), options, checkpoint)
            .await
    }

    // Ending.

    /// Nobody can ask after this, so what nobody has asked about is told here.
    pub(crate) async fn close(&mut self) -> Res<()> {
        let mut result = self.settle_before(u64::MAX).await;
        if self.is_usable() {
            let start = self.transport.now();
            let (until, _) = self.bounded_deadline(start, self.options.shutdown_timeout.get());
            let (transport, session) = (&mut self.transport, &mut self.session);
            let closed = poll_fn(|cx| transport.poll_close(cx, session, until)).await;
            let late = matches!(closed, Ok(false));
            if let Err(error) = closed {
                result = Err(self.fail(Reason::Transport(error)).await);
            }
            self.die();
            self.transport.abort();
            let session = self.session.id();
            self.report_end(SftpEnd::Closed);
            // The observer is somebody else's code, and the process is stopped by now.
            if late {
                straumr_diagnostics::report!(straumr_diagnostics::Event::SftpShutdownTimedOut {
                    session,
                    timeout: until.left(start),
                });
            }
        }
        let dropped = self.take_dropped_changes();
        if !dropped.matters() {
            return result;
        }
        let (source, ended) = match result {
            Ok(()) => (None, false),
            Err(fault) => (Some(Box::new(fault.error)), fault.ended),
        };
        Err(Fault {
            error: Error::Unsettled { dropped, source },
            ended,
        })
    }

    /// Nobody uses this any more. It can have ended before, with nobody told yet.
    fn abort(&mut self) {
        self.notice_end();
        self.cut_words_short();
        self.die();
        self.transport.abort();
        let reason = match &self.end {
            Some(End::Finished(error)) if self.idle_left.is_none() => {
                end_reason(&self.opening_error(error.clone()))
            }
            Some(End::Finished(error)) => end_reason(error),
            Some(End::Waiting(_)) => SftpEnd::Transport,
            None => SftpEnd::Dropped,
        };
        self.report_end(reason);
    }
}

/// The handle of a file that the server says it has opened is always there.
const NO_HANDLE: Error = Error::Internal(crate::InternalFault::MissingHandle);

fn timed_out(limit: Timeout, session: u64) -> Error {
    Error::TimedOut {
        limit,
        duration: None,
        failure: Failure::of(session),
    }
}

fn invalidates<R>(result: &Res<R>) -> bool {
    matches!(result, Err(fault) if fault.error.invalidates_checkpoint())
}

fn advance(offset: u64, by: u64) -> Result<u64> {
    offset
        .checked_add(by)
        .ok_or(Error::LimitExceeded(Limit::Offset))
}

fn refused(operation: Op, status: &Status, path: &RemotePath) -> Fault {
    Error::Status {
        code: status.code,
        message: ForeignText::new(status.message.clone()),
        operation,
        path: path.clone(),
    }
    .into()
}

#[cfg(test)]
mod end_tests {
    use super::*;
    use crate::login::Login;
    use crate::process::told;
    use std::collections::VecDeque;
    use std::pin::pin;
    use std::task::Waker;

    const VERSION: &[u8] = &[0, 0, 0, 5, 2, 0, 0, 0, 3];

    /// Gives one of `input` with each step, and then waits, or ends if it is `broken`.
    #[derive(Default)]
    struct Script {
        input: VecDeque<&'static [u8]>,
        broken: bool,
        /// The process takes its time to end.
        lingers: bool,
    }

    impl Transport for Script {
        fn session(&self) -> u64 {
            5
        }

        fn now(&self) -> Instant {
            Instant::now()
        }

        fn disarm(&mut self) {}

        fn poll_step(
            &mut self,
            _: &mut Context<'_>,
            session: &mut Session,
            _: Deadline,
        ) -> Poll<std::result::Result<(), StepError>> {
            session.take_output();
            match self.input.pop_front() {
                Some(bytes) => Poll::Ready(session.receive_input(bytes).map_err(Into::into)),
                None if self.broken => Poll::Ready(Err(StepError::End(TransportEnd::Ended))),
                None => Poll::Pending,
            }
        }

        fn pump(
            &mut self,
            _: &mut Context<'_>,
            _: &mut Session,
        ) -> std::result::Result<(), TransportEnd> {
            unreachable!()
        }

        fn poll_deadline(&mut self, _: &mut Context<'_>, _: Deadline) -> Poll<()> {
            unreachable!()
        }

        fn stop_output(&mut self, _: &mut Session) {}

        fn is_broken(&self) -> bool {
            self.broken
        }

        fn take_end(&mut self, session: &mut Session) -> Option<TransportEnd> {
            if !self.broken || session.awaits_reply() {
                return None;
            }
            let rest = std::mem::take(&mut self.input);
            let result = rest
                .into_iter()
                .try_for_each(|bytes| session.receive_input(bytes));
            Some(result.map_or_else(Into::into, |()| TransportEnd::Ended))
        }

        fn bytes_written(&self) -> u64 {
            0
        }

        fn known_failure(&mut self) -> Failure {
            Failure::default()
        }

        fn poll_failure(&mut self, _: &mut Context<'_>, _: Deadline) -> Poll<Failure> {
            if self.lingers {
                Poll::Pending
            } else {
                Poll::Ready(Failure::default())
            }
        }

        fn poll_close(
            &mut self,
            _: &mut Context<'_>,
            _: &mut Session,
            _: Deadline,
        ) -> Poll<std::result::Result<bool, TransportEnd>> {
            unreachable!()
        }

        fn abort(&mut self) {}
    }

    /// Poll an opening once, and drop it if that was not enough.
    fn open(script: Script, ssh: Option<&'static [u8]>) -> Option<Result<Client<Script>>> {
        told::listen(|| {});
        let ssh = ssh.map(|said| {
            let mut login = Login::new(true, true, false);
            login.started(Some(7));
            let state = Lock::new(ProcessFailure::new(5, true, Some(login)));
            crate::process::record(&state, said, Ok(said.len()));
            Arc::new(state)
        });
        let start = Client::start(script, SessionOptions::default(), Deadline::NEVER, ssh);
        match pin!(start).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(result) => Some(result),
            Poll::Pending => None,
        }
    }

    /// Whether the session was told to begin, and each end that was told.
    fn told() -> (bool, Vec<SftpEnd>) {
        let mut began = false;
        let mut ends = Vec::new();
        for event in told::events() {
            match event {
                Event::SftpStarted { .. } => began = true,
                Event::SftpEnded { reason, .. } => ends.push(reason),
                _ => {}
            }
        }
        (began, ends)
    }

    #[test]
    fn a_drop_after_a_known_end_does_not_replace_it() {
        for (broken, end) in [(false, SftpEnd::Dropped), (true, SftpEnd::Transport)] {
            let script = Script {
                input: [VERSION].into(),
                ..Script::default()
            };
            let mut client = open(script, None).unwrap().unwrap();
            client.transport.broken = broken;
            drop(client);
            assert_eq!(told(), (true, vec![end]));
        }
    }

    /// A reader that runs ahead has seen the end, with bytes before it that nobody has
    /// looked at.
    #[test]
    fn a_session_that_is_over_as_it_opens_does_not_begin() {
        for (rest, end) in [(VERSION, SftpEnd::Protocol), (&[0], SftpEnd::Connect)] {
            let script = Script {
                input: [VERSION, rest].into(),
                broken: true,
                lingers: false,
            };
            assert!(open(script, None).unwrap().is_err());
            assert_eq!(told(), (false, vec![end]));
        }
    }

    #[test]
    fn an_opening_that_is_given_up_has_an_end() {
        const REFUSAL: &[u8] = b"sshconnect2.c:verify_host_key_callback():1 (pid=7): no\r\n";
        for (broken, ssh, end) in [
            (false, None, SftpEnd::Dropped),
            (true, None, SftpEnd::Connect),
            (true, Some(REFUSAL), SftpEnd::HostKey),
        ] {
            let script = Script {
                broken,
                lingers: true,
                ..Script::default()
            };
            assert!(open(script, ssh).is_none());
            assert_eq!(told(), (false, vec![end]));
        }
    }
}
