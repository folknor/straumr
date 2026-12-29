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
mod paths;
mod prepared;
use prepared::Prepared;
mod transfer;
use atomic::Atomic;
use std::future::poll_fn;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use straumr_diagnostics::{Event, SftpEnd, report};

use straumr_time::Deadline;

use crate::change::{
    Changes, CreationCell, DroppedChanges, DroppedFile, DroppedFiles, Fate, Mutation, Purpose,
    State, Step as AtomicStep,
};
use crate::error::{
    Capability, Change, Error, Expired, Failure, Fault, Limit, LocalOp, Op, Res, Result, Violation,
};
use crate::limits::{MAX_OUTSTANDING, OVERHEAD, UNSTATED_LIMIT};
use crate::login::Verdict;
use crate::model::{AttrPatch, Attrs, Handle, Limits, Mode, OpenOptions, StatVfs};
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
        Error::TimedOut { limit, .. } => SftpEnd::TimedOut(limit.kind()),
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

enum LocalWait {
    BeforeSettlement,
    Source,
    Sink,
}

enum LocalResult<R> {
    Ready(R),
    WriteRefused,
}

struct Bound {
    until: Deadline,
    winner: Expired,
}

/// A probe is a separate request. This keeps a valid final prefix deliverable
/// even if the server returns a byte where only EOF can fit.
struct ReadRange {
    len: u32,
    deliverable: u32,
}

impl ReadRange {
    fn new(offset: u64, wanted: u32, limit: u64) -> Self {
        let room = u32::try_from(limit.saturating_sub(offset)).unwrap_or(u32::MAX);
        let deliverable = wanted.min(room);
        Self {
            len: deliverable.max(1),
            deliverable,
        }
    }
}

enum Reason {
    Transport(TransportEnd),
    Timeout(Expired),
    Local(Error),
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Progress {
    replies: u64,
    written: u64,
}

/// Evidence from the most recent optional FSTAT in a transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEvidence {
    /// The server supplied attributes, possibly omitting either field.
    Reported {
        /// File size in bytes.
        size: Option<u64>,
        /// Last modification time in whole Unix seconds.
        mtime: Option<u32>,
    },
    /// The server explicitly declined FSTAT.
    Unsupported(Status),
    /// The server returned a generic failure for FSTAT.
    Failed(Status),
}

enum Phase {
    Opening,
    Running { idle_left: Duration },
}

pub(crate) struct Client<T: Transport> {
    evidence: Option<FileEvidence>,
    session: Session,
    pub(crate) transport: T,
    options: SessionOptions,
    limits: crate::LimitNegotiation,
    dropped_files: Arc<DroppedFiles>,
    issued: usize,
    /// Handles opened by an operation for its own use.
    transient: Vec<DroppedFile>,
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
    /// On the driver's clock, as every time here.
    deadline: Deadline,
    /// What is left of the idle timeout since the last progress. Only
    /// [`Client::account`] changes it once the session has started. During
    /// startup only the connect deadline applies.
    phase: Phase,
    /// Replies completed and bytes written when progress was last looked for.
    counted: Progress,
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
    ) -> Result<Self> {
        let mut client = Self {
            session: Session::numbered(transport.session()),
            transport,
            limits: crate::LimitNegotiation::Absent,
            evidence: None,
            dropped_files: Arc::default(),
            issued: 0,
            transient: Vec::new(),
            changes: Changes::default(),
            atomic: None,
            interrupted: None,
            end: None,
            told: false,
            reported: false,
            deadline,
            phase: Phase::Opening,
            counted: Progress::default(),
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
                client.phase = Phase::Running {
                    idle_left: client.options.idle_timeout.get(),
                };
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
                limit: Expired::Connect(self.options.connect_timeout),
                failure,
            },
            // After the server has spoken SFTP, its messages can no longer be
            // those of ssh about the login.
            Error::Closed(failure) if self.session.is_ready() => Error::Connect(failure),
            Error::Closed(failure) => {
                let verdict = failure.verdict;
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
        Ok(())
    }

    pub(crate) fn id(&self) -> u64 {
        self.session.id()
    }

    pub(crate) fn extensions(&self) -> &Extensions {
        self.session.extensions()
    }

    pub(crate) fn limits(&self) -> Limits {
        self.limits.effective()
    }

    pub(crate) fn limit_negotiation(&self) -> &crate::LimitNegotiation {
        &self.limits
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
    pub(crate) fn file_evidence(&self) -> Option<&FileEvidence> {
        self.evidence.as_ref()
    }

    pub(crate) fn begin(&mut self) {
        self.evidence = None;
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
            self.told |= fault.delivers_end();
            fault.error
        })
    }

    pub(crate) fn take_dropped_changes(&mut self) -> DroppedChanges {
        self.apply();
        self.adopt_dropped_files();
        let mut dropped = self.changes.take();
        if dropped.forgotten != 0 {
            report!(Event::SftpChangesForgotten {
                session: self.session.id(),
                count: dropped.forgotten
            });
        }
        if let Some(atomic) = &self.atomic {
            dropped.uploads.push(atomic.record());
        }
        dropped
    }

    // Moving bytes.

    /// Return the phase deadline and whether the hard deadline expires first.
    /// If both end at once it is the phase that ends.
    fn bounded_deadline(&self, start: Instant, timeout: Duration) -> Bound {
        let phase = Deadline::after(start, timeout);
        if self.deadline < phase {
            Bound {
                until: self.deadline,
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
    fn account(&mut self, spent: Duration) {
        let now = Progress {
            replies: self.session.completed(),
            written: self.transport.bytes_written(),
        };
        let progress = std::mem::replace(&mut self.counted, now) != now;
        if let Phase::Running { idle_left: left } = &mut self.phase {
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
        let Bound {
            until: deadline,
            winner,
        } = match self.phase {
            Phase::Running { idle_left: left } => self.bounded_deadline(started, left),
            Phase::Opening => Bound {
                until: self.deadline,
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
                let Bound { until, .. } = self.bounded_deadline(self.transport.now(), patience);
                End::Waiting(until)
            }
            Reason::Timeout(limit) => End::Finished(Error::TimedOut {
                limit,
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
        if matches!(self.phase, Phase::Running { .. })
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
            Some(End::Finished(error)) if !self.told => Fault::pending_end(error.clone()),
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
                        let entry = self.changes.get(id).expect("the waiting open");
                        let Mutation::Open { path, options, .. } = &entry.change else {
                            unreachable!("only opens return handles")
                        };
                        self.transient.push(DroppedFile {
                            path: path.clone(),
                            writes: options.writes(),
                            handle,
                        });
                    }
                    Fate::Done
                }
            };
            self.conclude(id, fate);
        }
    }

    /// A change that waited has ended.
    fn conclude(&mut self, id: u64, fate: Fate) {
        let step = self.changes.get(id).and_then(|entry| entry.step());
        if let Some(step) = step {
            self.move_on(step, &fate);
        }
        self.changes.conclude(id, fate);
    }

    /// Enter the closes of files that were dropped since this was last done.
    fn adopt_dropped_files(&mut self) {
        let dropped = std::mem::take(&mut *self.dropped_files.lock());
        let usable = self.is_usable();
        self.issued -= dropped.len();
        for file in dropped {
            self.changes.file_dropped(file, usable);
        }
    }

    /// Ask for a change. Its entry is there once the request is queued, with
    /// nothing in between that waits.
    async fn ask(&mut self, prepared: Prepared<'_>, cell: Option<CreationCell>) -> Res<u64> {
        let ticket = self.admit(prepared.call()).await?;
        let change = prepared.receipt();
        // An atomic upload accounts for all it does by itself.
        let listed = self.atomic.is_none();
        let state = State::Waiting(ticket);
        Ok(self.changes.push(
            change,
            cell.map_or(
                if listed {
                    Purpose::Report
                } else {
                    Purpose::Internal
                },
                Purpose::Creation,
            ),
            state,
        ))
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
    async fn change(&mut self, prepared: Prepared<'_>) -> Res<()> {
        let id = self.ask(prepared, None).await?;
        self.accepted(id).await
    }

    async fn accepted(&mut self, id: u64) -> Res<()> {
        match self.answer(id).await? {
            Ok(()) => Ok(()),
            Err(fate) => Err(self.refusal(id, fate, None)),
        }
    }

    fn refusal(&self, id: u64, fate: Fate, subject: Option<&RemotePath>) -> Fault {
        match (self.changes.get(id), fate) {
            (Some(entry), Fate::Refused(code, message)) => Error::Status {
                code,
                message,
                operands: matches!(
                    entry.change,
                    Mutation::Rename { .. }
                        | Mutation::PosixRename { .. }
                        | Mutation::HardLink { .. }
                        | Mutation::Symlink { .. }
                )
                .then(|| Box::new(entry.change.clone())),
                operation: entry.change.operation(),
                path: subject.unwrap_or_else(|| entry.change.path()).clone(),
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
        let mode = match operation {
            LocalOp::ReadSource => LocalWait::Source,
            LocalOp::WriteSink | LocalOp::FlushSink => LocalWait::Sink,
            LocalOp::OpenTarget | LocalOp::Resize | LocalOp::Seek | LocalOp::OpenSource => {
                LocalWait::BeforeSettlement
            }
        };
        let LocalResult::Ready(result) = self.guarded(mode, watch, poll).await? else {
            return Ok(None);
        };
        result.map(Some).map_err(|source| {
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
        match self
            .guarded(LocalWait::BeforeSettlement, |_| false, poll)
            .await?
        {
            LocalResult::Ready(Ok(value)) => Ok(value),
            LocalResult::Ready(Err(source)) => Err(Error::Local {
                operation,
                source: source.into(),
            }
            .into()),
            LocalResult::WriteRefused => {
                Err(Error::Internal(crate::InternalFault::UnexpectedStop).into())
            }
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
        mode: LocalWait,
        mut watch: impl FnMut(&mut Session) -> bool,
        mut poll: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<R>>,
    ) -> Res<LocalResult<std::io::Result<R>>> {
        enum Over {
            Late,
            Ended,
            /// More data could not be sent.
            Mute,
        }
        let hard = self.deadline;
        let limited = hard != Deadline::NEVER;
        let result =
            {
                let mut wait = Wait {
                    client: self,
                    since: None,
                    over: false,
                };
                let result = poll_fn(|cx| loop {
                let client = &mut *wait.client;
                if limited && hard.passed(client.transport.now()) {
                    return Poll::Ready(Err(Over::Late));
                }
                if !matches!(mode, LocalWait::BeforeSettlement) && client.is_usable() {
                    let result = client.transport.pump(cx, &mut client.session);
                    let stop = watch(&mut client.session);
                    if let Err(error) = result {
                        client.end_with(Reason::Transport(error));
                        if matches!(mode, LocalWait::Source) {
                            return Poll::Ready(Err(Over::Ended));
                        }
                    }
                    if stop {
                        return Poll::Ready(Ok(LocalResult::WriteRefused));
                    }
                    if matches!(mode, LocalWait::Source) && client.transport.is_broken() {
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
            })
            .await;
                wait.over = true;
                result
            };
        match result {
            Ok(local) => Ok(local),
            Err(Over::Late) if self.is_usable() => {
                Err(self.fail(Reason::Timeout(Expired::Deadline)).await)
            }
            // The session ended over something else, which is still to be told.
            Err(Over::Late) => Err(timed_out(Expired::Deadline, self.session.id()).into()),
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
        self.settle_before(None).await?;
        self.check_deadline().await
    }

    /// An operation that begins too late leaves no trace.
    async fn check_deadline(&mut self) -> Res<()> {
        if self.deadline != Deadline::NEVER && self.deadline.passed(self.transport.now()) {
            return Err(self.fail(Reason::Timeout(Expired::Deadline)).await);
        }
        Ok(())
    }

    /// As [`Client::settle`], without the closes that calls from `end` on asked
    /// for.
    ///
    /// This can itself be dropped and started again: the state is updated in
    /// the same poll that takes a reply.
    async fn settle_before(&mut self, end: Option<u64>) -> Res<()> {
        if !self.is_usable() {
            return Err(self.ended().await);
        }
        // Before `release`, which gives up on every request without an answer.
        self.settle_changes().await?;
        if let Err(error) = self.release() {
            return Err(self.fail(Reason::Local(error)).await);
        }
        self.remove_temporary().await?;
        self.settle_changes().await?;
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
        while let Some(file) = self.transient.pop() {
            if file.writes {
                let prepared = Prepared::close(&file.path, &file.handle);
                let ticket = self.session.request(prepared.call())?;
                self.changes.push(
                    prepared.receipt(),
                    Purpose::DroppedFile { writes: true },
                    State::Waiting(ticket),
                );
            } else {
                self.session.close_abandoned(&file.handle)?;
            }
        }
        Ok(())
    }

    /// Clean up after an operation that opened something. How that goes does
    /// not change how the operation went: if it ends the session, the next call
    /// is told.
    async fn finish<R>(&mut self, result: Res<R>) -> Res<R> {
        if self.is_usable() {
            drop(self.settle_before(None).await);
        } else {
            // Collects the last words, if nobody has yet.
            drop(self.ended().await);
        }
        result
    }

    // Even an OPEN without CREATE or TRUNCATE can return a writable
    // handle after its caller is gone. Its CLOSE still needs a receipt.
    async fn open_existing(
        &mut self,
        path: &RemotePath,
        options: OpenOptions,
        attrs: &AttrPatch,
    ) -> Res<()> {
        let prepared = Prepared::open(path, options, attrs);
        let ticket = self.admit(prepared.call()).await?;
        let id = self.changes.push(
            prepared.receipt(),
            Purpose::Internal,
            State::Waiting(ticket),
        );
        self.accepted(id).await
    }

    // Open files.

    pub(crate) async fn open(
        &mut self,
        path: &RemotePath,
        options: OpenOptions,
        attrs: &AttrPatch,
    ) -> Res<RemoteFile> {
        self.settle().await?;
        // Settlement above drains previously surrendered permits before
        // another open can use one. A concurrent drop stays charged until adoption.
        if self.issued >= crate::session::MAX_OPEN_FILES {
            return Err(Error::LimitExceeded(Limit::OpenFiles).into());
        }
        let handle = if options.changes() {
            self.open_changing(path, options, attrs, None).await?;
            // From here on it is the caller's, in the poll that returns it.
            self.transient.pop().ok_or(NO_HANDLE)?.handle
        } else if options.writes() {
            self.open_existing(path, options, attrs).await?;
            self.transient.pop().ok_or(NO_HANDLE)?.handle
        } else {
            match self.call(calls::open(path, options, attrs)).await? {
                (_, Ok(handle)) => handle,
                (op, Err(status)) => return Err(refused(op, status, path)),
            }
        };
        self.issued += 1;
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
        attrs: &AttrPatch,
        creates_for: Option<&mut UploadCheckpoint>,
    ) -> Res<()> {
        let cell = creates_for.as_deref().map(UploadCheckpoint::witness);
        let id = self
            .ask(Prepared::open(path, options, attrs), cell.clone())
            .await?;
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
            (op, Err(status)) => Err(refused(op, status, &file.path)),
        }
    }

    async fn simple_file(&mut self, file: &RemoteFile, prepared: Prepared<'_>) -> Res<()> {
        self.settle().await?;
        self.check_file(file)?;
        self.change(prepared).await
    }

    pub(crate) async fn set_file_attrs(&mut self, file: &RemoteFile, attrs: &AttrPatch) -> Res<()> {
        self.simple_file(file, Prepared::fset_stat(&file.path, &file.handle, attrs))
            .await
    }

    pub(crate) async fn sync_file(&mut self, file: &RemoteFile) -> Res<()> {
        self.simple_file(file, Prepared::fsync(&file.path, &file.handle))
            .await
    }

    /// Take over the close of a file, before there is a future that could be
    /// dropped. The next operation makes up for one that is. This begins the
    /// public call.
    pub(crate) fn begin_close(&mut self, mut file: RemoteFile) -> Result<u64> {
        self.begin();
        self.check_file(&file)?;
        file.dropped_files = None;
        self.issued -= 1;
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
        Ok(self.changes.push(
            change,
            if listed {
                Purpose::Report
            } else {
                Purpose::Internal
            },
            state,
        ))
    }

    pub(crate) async fn finish_close(&mut self, id: Result<u64>) -> Res<()> {
        self.settle_before(id.as_ref().ok().copied()).await?;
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
        let mut next = offset;
        let result: Res<()> = async {
            while filled < buf.len() {
                // At the largest file size we can still ask for EOF, but no
                // returned byte could fit. Check even the reply that fills buf.
                let wanted = u32::try_from(buf.len() - filled)
                    .unwrap_or(u32::MAX)
                    .min(self.read_chunk());
                let range = ReadRange::new(next, wanted, u64::MAX);
                let request = calls::read(&file.handle, next, range.len);
                match self.call(request).await? {
                    (_, Ok(Some(data))) => {
                        next = advance(next, data.len() as u64)?;
                        buf[filled..filled + data.len()].copy_from_slice(&data);
                        filled += data.len();
                        self.session.recycle(data);
                    }
                    (_, Ok(None)) => break,
                    (op, Err(status)) => return Err(refused(op, status, &file.path)),
                }
            }
            Ok(())
        }
        .await;
        result.map_err(|fault| {
            if filled == 0 {
                fault
            } else {
                fault.within(|source| Error::PartialRead {
                    delivered: filled,
                    source,
                })
            }
        })?;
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
        for chunk in data.chunks(self.write_chunk()) {
            let confirmed = match entry {
                None => 0,
                Some(id) => match self.changes.get(id).map(|entry| &entry.change) {
                    Some(Mutation::Write { progress, .. }) => progress.confirmed(),
                    _ => return Err(Error::Internal(crate::InternalFault::MissingEntry).into()),
                },
            };
            let result = self
                .write_part(file, offset, data.len(), confirmed, chunk, &mut entry)
                .await;
            match result {
                Ok(()) => {}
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
        let id = if let Some(id) = *entry {
            let request = calls::write(&file.handle, offset + confirmed, chunk);
            let ticket = self.admit(request.erase()).await?;
            self.changes
                .write_on(id, confirmed + chunk.len() as u64, ticket);
            id
        } else {
            *entry.insert(
                self.ask(Prepared::write(file, offset, length, chunk), None)
                    .await?,
            )
        };
        self.accepted(id).await
    }

    // Transfers.

    pub(crate) fn window(&self) -> usize {
        self.options.window.get()
    }

    pub(crate) fn read_chunk(&self) -> u32 {
        let most = u64::from(crate::limits::MAX_CHUNK);
        let limit = self
            .limits()
            .read
            .map(|value| value.0.get())
            .unwrap_or(u64::from(UNSTATED_LIMIT))
            .min(most);
        // At most MAX_PACKET, so it fits.
        u32::try_from(u64::from(self.options.chunk_size.get()).min(limit)).unwrap_or(u32::MAX)
    }

    pub(crate) fn write_chunk(&self) -> usize {
        let packet = self
            .limits()
            .packet
            .map(|value| value.0.get())
            .unwrap_or(MAX_PACKET as u64);
        let packet = packet
            .saturating_sub(OVERHEAD)
            .min(u64::from(crate::limits::MAX_CHUNK));
        let limit = self
            .limits()
            .write
            .map(|value| value.0.get())
            .unwrap_or(u64::from(UNSTATED_LIMIT))
            .min(packet);
        usize::try_from(u64::from(self.options.chunk_size.get()).min(limit.max(1)))
            .unwrap_or(usize::MAX)
    }

    /// Attributes of an open file, or none if the server cannot tell.
    async fn fstat_if_possible(&mut self, handle: &Handle, path: &RemotePath) -> Res<Attrs> {
        let evidence = match self.call(calls::fstat(handle)).await? {
            (_, Ok(attrs)) => {
                self.evidence = Some(FileEvidence::Reported {
                    size: attrs.size,
                    mtime: attrs.mtime(),
                });
                return Ok(attrs);
            }
            (_, Err(s)) if s.code == StatusCode::Failure => FileEvidence::Failed(s),
            (_, Err(s)) if s.code.means_unsupported() => FileEvidence::Unsupported(s),
            (op, Err(status)) => return Err(refused(op, status, path)),
        };
        self.evidence = Some(evidence);
        Ok(Attrs::default())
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
                .expect("a sink write never requests a watch stop");
            let count = crate::transport::checked_write(count, data.len()).map_err(|source| {
                Error::Local {
                    operation,
                    source: source.into(),
                }
            })?;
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

    fn check_sync(&self, options: &UploadOptions) -> Result<()> {
        if options.fsync {
            self.session.require_extension(Extension::FSYNC)?;
        }
        Ok(())
    }

    pub(crate) async fn upload<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Res<u64> {
        self.settle().await?;
        let start = checkpoint.bind(path, options.exclusive)?;
        self.check_sync(options)?;
        let result = self
            .upload_inner(path, source, options, checkpoint, start)
            .await;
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
        if self.is_usable() {
            checkpoint.check_binding(path, options.exclusive)?;
            self.check_sync(options)?;
        }
        let file = self.before_settling(open).await?;
        self.upload(path, &mut source(file), options, checkpoint)
            .await
    }

    // Ending.

    /// Nobody can ask after this, so what nobody has asked about is told here.
    pub(crate) async fn close(&mut self) -> Res<()> {
        let mut result = self.settle_before(None).await;
        if self.is_usable() {
            let start = self.transport.now();
            let Bound { until, .. } =
                self.bounded_deadline(start, self.options.shutdown_timeout.get());
            let (transport, session) = (&mut self.transport, &mut self.session);
            let closed = poll_fn(|cx| transport.poll_close(cx, session, until)).await;
            let late = matches!(closed, Ok(crate::transport::Close::Expired));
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
        Err(match result {
            Ok(()) => Error::Unsettled {
                dropped,
                source: None,
            }
            .into(),
            Err(fault) => fault.within(|source| Error::Unsettled {
                dropped,
                source: Some(source),
            }),
        })
    }

    /// Nobody uses this any more. It can have ended before, with nobody told yet.
    fn abort(&mut self) {
        self.notice_end();
        self.cut_words_short();
        self.die();
        self.transport.abort();
        let reason = match &self.end {
            Some(End::Finished(error)) if matches!(self.phase, Phase::Opening) => {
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

fn timed_out(limit: Expired, session: u64) -> Error {
    Error::TimedOut {
        limit,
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

fn refused(operation: Op, status: Status, path: &RemotePath) -> Fault {
    Error::Status {
        operands: None,
        code: status.code,
        message: ForeignText::new(status.message),
        operation,
        path: path.clone(),
    }
    .into()
}

#[cfg(test)]
mod end_tests;
