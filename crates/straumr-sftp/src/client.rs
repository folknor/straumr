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
//! [`Client::begin`] and [`Operation::deliver`], which is where a call hands over
//! what it knows. One that is dropped never gets there.

mod file;
pub use file::RemoteFile;
mod connection;
use connection::Connection;
mod atomic;
mod paths;
mod prepared;
use prepared::Prepared;
pub(crate) mod transfer;
use atomic::Atomic;
use std::future::poll_fn;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use straumr_diagnostics::{Event, SftpEnd, report};

use straumr_time::Deadline;

use crate::change::{
    Changes, CloseDuty, CloseQueue, CreationCell, DroppedChanges, DroppedFile, DroppedFiles, Fate,
    Mutation, Purpose, State, Step as AtomicStep,
};
use crate::error::{
    Capability, Change, Error, Expired, Failure, Fault, Limit, LocalOp, Op, Res, Result,
};
use crate::limits::{MAX_OUTSTANDING, UNSTATED_LIMIT};
use crate::login::Verdict;
use crate::model::{AttrPatch, Attrs, Handle, Limits, Mode, OpenOptions, StatVfs};
use crate::proto::{Extension, Extensions, Status, StatusCode};
use crate::session::{Answer, Call, Session, Ticket, calls};
use crate::transport::{Sink, Source, StepError, Transport, TransportEnd};
use crate::{
    DirEntry, DownloadCheckpoint, DownloadOptions, InterruptedUpload, Leftover, Length,
    Publication, SessionOptions, UploadCheckpoint, UploadOptions,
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

enum LocalWait<'a, 'b> {
    BeforeSettlement,
    Source(&'a mut transfer::upload::Writes<'b>),
    FlushSink,
    WriteSink,
}

impl LocalWait<'_, '_> {
    fn absorb(&mut self, session: &mut Session) {
        if let Self::Source(writes) = self {
            writes.absorb(session);
        }
    }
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
#[derive(Clone, Copy)]
enum ReadRange {
    Data(crate::ReadLength),
    Probe,
}

impl ReadRange {
    fn new(offset: crate::Offset, wanted: crate::ReadLength, limit: crate::ByteCount) -> Self {
        let room = u32::try_from(limit.get().saturating_sub(offset.get())).unwrap_or(u32::MAX);
        match wanted.get().min(room) {
            0 => Self::Probe,
            len => Self::Data(crate::ReadLength::new(len)),
        }
    }

    fn length(self) -> crate::ReadLength {
        match self {
            Self::Data(len) => len,
            Self::Probe => crate::ReadLength::new(1),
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
    replies: crate::ReplyCount,
    written: crate::session::OutputPosition,
}

/// Evidence from the most recent optional FSTAT in a transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileEvidence {
    /// The server supplied attributes, possibly omitting either field.
    Reported {
        /// File size in bytes.
        size: Option<crate::ByteCount>,
        /// Last modification time in whole Unix seconds.
        mtime: Option<crate::UnixSeconds>,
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
    pub(crate) connection: Connection<T>,
    options: SessionOptions,
    limits: crate::LimitNegotiation,
    dropped_files: Arc<DroppedFiles>,
    // Each public file owns one weak reference until explicit close or adoption.
    file_permits: Arc<()>,
    /// Handles opened by an operation for its own use.
    transient: Vec<DroppedFile>,
    /// The changes asked for, those of dropped calls and files included.
    changes: Changes,
    atomic: Option<Atomic>,
    interrupted: Option<InterruptedUpload>,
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
        self.client.connection.transport.disarm();
        if let Some(since) = self.since {
            let transport = &self.client.connection.transport;
            let spent = transport.now().saturating_duration_since(since);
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
    pub(crate) fn id(&self) -> straumr_diagnostics::SessionId {
        self.connection.session.id()
    }

    pub(crate) fn extensions(&self) -> &Extensions {
        self.connection.session.extensions()
    }

    pub(crate) fn limits(&self) -> Limits {
        self.limits.effective()
    }

    pub(crate) fn limit_negotiation(&self) -> &crate::LimitNegotiation {
        &self.limits
    }

    pub(crate) fn set_deadline(&mut self, timeout: Duration) {
        self.connection.deadline = Deadline::after(self.connection.transport.now(), timeout);
    }

    fn is_usable(&self) -> bool {
        self.connection.session.is_usable()
    }

    pub(crate) fn interrupted_upload(&self) -> Option<InterruptedUpload> {
        match &self.atomic {
            Some(atomic) => Some(atomic.record()),
            None => self.interrupted.clone(),
        }
    }

    // The edge to the caller.

    pub(crate) fn file_evidence(&self) -> Option<&FileEvidence> {
        self.evidence.as_ref()
    }

    /// A public call begins.
    pub(crate) fn begin(&mut self) -> Operation<'_, T> {
        // It can have ended since the last call.
        self.begin_after(Self::notice_end_ahead)
    }

    /// The close of the session begins. A server that has closed its output already is no failure
    /// then: ours is still to be closed, and that says whether all of it was taken.
    #[cfg(feature = "tokio")]
    pub(crate) fn begin_last(&mut self) -> Operation<'_, T> {
        self.begin_after(Self::notice_end)
    }

    fn begin_after(&mut self, notice: impl FnOnce(&mut Self)) -> Operation<'_, T> {
        self.evidence = None;
        // First, so that they are closed before what this call asks for.
        self.adopt_dropped_files();
        let receipts = self.changes.begin();
        notice(self);
        Operation {
            client: self,
            receipts,
        }
    }

    /// Whether another call can be of use, asked between two.
    pub(crate) fn looks_usable(&self) -> bool {
        self.is_usable() && !self.connection.transport.is_broken()
    }

    pub(crate) fn take_dropped_changes(&mut self) -> DroppedChanges {
        self.apply();
        self.adopt_dropped_files();
        let mut dropped = self.changes.take();
        if dropped.forgotten.get() != 0 {
            report!(Event::SftpChangesForgotten {
                session: self.connection.session.id(),
                count: dropped.forgotten.get()
            });
        }
        if let Some(atomic) = &self.atomic {
            dropped.uploads.push(atomic.record());
        }
        dropped
    }

    async fn wait<R>(&mut self, id: Ticket<R>) -> Res<(Op, std::result::Result<R, Status>)> {
        loop {
            if let Some(reply) = self.connection.session.take_reply(id)? {
                return Ok((id.operation, reply));
            }
            if let Err(fault) = self.step().await {
                // What came before the end counts, and the end is kept.
                return match self.connection.session.take_reply(id)? {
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
        Ok(self.connection.session.request(request)?)
    }

    async fn call<R>(&mut self, request: Call<'_, R>) -> Res<(Op, std::result::Result<R, Status>)> {
        let id = self.admit(request).await?;
        self.wait(id).await
    }

    // Changes.

    /// Take in the replies to changes that wait, as far as they are here, in
    /// whatever order they came. Nothing else takes those replies.
    fn apply(&mut self) {
        while self.connection.session.has_replies() {
            let session = &mut self.connection.session;
            let Some((step, fate)) = self.changes.resolve(|ticket, change| {
                Some(match session.take_answer(ticket)? {
                    Err(status) => status.into(),
                    Ok(answer) => {
                        if let Answer::Handle(handle) = answer {
                            let Mutation::Open { path, options, .. } = change else {
                                unreachable!("only opens return handles")
                            };
                            self.transient.push(DroppedFile {
                                path: path.clone(),
                                duty: CloseDuty::for_file(*options),
                                handle,
                            });
                        }
                        Fate::Done
                    }
                })
            }) else {
                return;
            };
            if let Some(step) = step {
                self.move_on(step, &fate);
            }
        }
    }

    /// Enter the closes of files that were dropped since this was last done.
    fn adopt_dropped_files(&mut self) {
        let dropped = std::mem::take(&mut *self.dropped_files.lock());
        for (file, _permit) in dropped {
            self.changes.file_dropped(
                file,
                if self.is_usable() {
                    CloseQueue::Available
                } else {
                    CloseQueue::Ended
                },
            );
        }
    }

    /// Ask for a change. Its entry is there once the request is queued, with
    /// nothing in between that waits.
    async fn ask(
        &mut self,
        prepared: Prepared<'_>,
        cell: Option<CreationCell>,
    ) -> Res<crate::ChangeId> {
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
    async fn answer(&mut self, id: crate::ChangeId) -> Res<std::result::Result<(), Fate>> {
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

    async fn accepted(&mut self, id: crate::ChangeId) -> Res<()> {
        match self.answer(id).await? {
            Ok(()) => Ok(()),
            Err(fate) => Err(self.refusal(id, fate, None)),
        }
    }

    fn refusal(&self, id: crate::ChangeId, fate: Fate, subject: Option<&RemotePath>) -> Fault {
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
    /// arrive, and the server for its replies to be read. A refused write ends the
    /// wait for source data in the same poll and gives `None`.
    async fn local<R>(
        &mut self,
        mode: LocalWait<'_, '_>,
        poll: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<R>>,
    ) -> Res<Option<R>> {
        let operation = match mode {
            LocalWait::Source(_) => LocalOp::ReadSource,
            LocalWait::FlushSink => LocalOp::FlushSink,
            LocalWait::WriteSink => LocalOp::WriteSink,
            LocalWait::BeforeSettlement => LocalOp::OpenSource,
        };
        let LocalResult::Ready(result) = self.guarded(mode, poll).await? else {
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
        self.local(LocalWait::BeforeSettlement, poll)
            .await?
            .ok_or_else(|| Error::Internal(crate::InternalFault::UnexpectedStop).into())
    }

    /// Poll something local until it is ready or the hard deadline has passed.
    /// As with a reply, what is ready counts even if the time ran out while it
    /// was asked.
    ///
    /// Data that has arrived is delivered even if the session has ended or ends
    /// meanwhile. Nothing more is read for a session that has.
    async fn guarded<R>(
        &mut self,
        mut mode: LocalWait<'_, '_>,
        mut poll: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<R>>,
    ) -> Res<LocalResult<std::io::Result<R>>> {
        enum Over {
            Late,
            Ended,
            /// More data could not be sent.
            Mute,
        }
        let hard = self.connection.deadline;
        let limited = hard != Deadline::NEVER;
        let result = {
            let mut wait = Wait {
                client: self,
                since: None,
                over: false,
            };
            let result = poll_fn(|cx| {
                loop {
                    let client = &mut *wait.client;
                    if limited && hard.passed(client.connection.transport.now()) {
                        return Poll::Ready(Err(Over::Late));
                    }
                    if !matches!(mode, LocalWait::BeforeSettlement) && client.is_usable() {
                        let result = client
                            .connection
                            .transport
                            .pump(cx, &mut client.connection.session);
                        mode.absorb(&mut client.connection.session);
                        if let Err(error) = result {
                            client.end_with(Reason::Transport(error));
                            if matches!(mode, LocalWait::Source(_)) {
                                return Poll::Ready(Err(Over::Ended));
                            }
                        }
                        if matches!(&mode, LocalWait::Source(writes) if writes.stopped()) {
                            return Poll::Ready(Ok(LocalResult::WriteRefused));
                        }
                        if matches!(mode, LocalWait::Source(_))
                            && client.connection.transport.is_broken()
                        {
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
                        && client
                            .connection
                            .transport
                            .poll_deadline(cx, hard)
                            .is_ready()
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
            Err(Over::Late) if self.is_usable() => {
                Err(self.fail(Reason::Timeout(Expired::Deadline)).await)
            }
            // The session ended over something else, which is still to be told.
            Err(Over::Late) => {
                Err(timed_out(Expired::Deadline, self.connection.session.id()).into())
            }
            Err(Over::Ended) => Err(self.ended().await),
            // Take the replies that still come. The end follows them, or the
            // idle timeout.
            Err(Over::Mute) => loop {
                self.step_watched(|session| {
                    mode.absorb(session);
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
        if self.connection.deadline != Deadline::NEVER
            && self
                .connection
                .deadline
                .passed(self.connection.transport.now())
        {
            return Err(self.fail(Reason::Timeout(Expired::Deadline)).await);
        }
        Ok(())
    }

    /// As [`Client::settle`], without the closes that calls from `end` on asked
    /// for.
    ///
    /// This can itself be dropped and started again: the state is updated in
    /// the same poll that takes a reply.
    async fn settle_before(&mut self, end: Option<crate::ChangeId>) -> Res<()> {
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
        while self.connection.session.outstanding().get() > 0 {
            self.step().await?;
        }
        // Together, or each file would cost a round trip. A round starts with no
        // request open, so as many fit as a session takes.
        loop {
            self.adopt_dropped_files();
            let session = &mut self.connection.session;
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
        self.connection.session.abandon_all()?;
        while let Some(file) = self.transient.pop() {
            if file.duty == CloseDuty::Report {
                let prepared = Prepared::close(&file.path, &file.handle);
                let ticket = self.connection.session.request(prepared.call())?;
                self.changes.push(
                    prepared.receipt(),
                    Purpose::DroppedFile { duty: file.duty },
                    State::Waiting(ticket),
                );
            } else {
                self.connection.session.close_abandoned(&file.handle)?;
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

    // Transfers.

    pub(crate) fn transfer_window(&self) -> crate::TransferWindow {
        self.options.window
    }

    pub(crate) fn read_chunk(&self) -> crate::ReadLength {
        let most = u64::from(crate::limits::MAX_CHUNK);
        let limit = self
            .limits()
            .read
            .map(|value| value.get().get())
            .unwrap_or(u64::from(UNSTATED_LIMIT))
            .min(most);
        // At most MAX_PACKET, so it fits.
        crate::ReadLength::new(
            u32::try_from(u64::from(self.options.chunk_size.get()).min(limit)).unwrap_or(u32::MAX),
        )
    }

    pub(crate) fn write_ceiling(&self, handle_len: usize) -> crate::WriteLength {
        let limit = self
            .limits()
            .write
            .map(|n| n.get().get())
            .unwrap_or(u64::from(UNSTATED_LIMIT));
        let chunk = limit.min(u64::from(self.options.chunk_size.get()));
        crate::WriteLength::new(
            self.connection
                .session
                .write_room(handle_len)
                .min(usize::try_from(chunk).unwrap_or(usize::MAX)),
        )
    }

    fn write_chunk(&self, handle: &Handle) -> Result<crate::WriteLength> {
        let length = self.write_ceiling(handle.as_bytes().len());
        match length.get() {
            0 => Err(Error::LimitExceeded(Limit::RequestTooLong)),
            _ => Ok(length),
        }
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
        path: &RemotePath,
        sink: &mut S,
        mut data: &[u8],
        offset: &mut crate::Offset,
    ) -> Res<()> {
        let operation = LocalOp::WriteSink;
        while !data.is_empty() {
            let LocalResult::Ready(result) = self
                .guarded(LocalWait::WriteSink, |cx| sink.poll_write(cx, data))
                .await?
            else {
                unreachable!("sink writes have no watch")
            };
            let count = result.map_err(|source| S::write_error(path, source))?;
            let count = crate::transport::checked_write(count, data.len()).map_err(|source| {
                Error::Local {
                    operation,
                    source: source.into(),
                }
            })?;
            *offset = offset.advance(crate::ByteCount::new(count as u64))?;
            data = &data[count..];
        }
        Ok(())
    }

    pub(crate) async fn read(
        &mut self,
        path: &RemotePath,
        max_size: crate::ByteCount,
    ) -> Res<Vec<u8>> {
        let mut sink = crate::transport::Collection::default();
        let options = DownloadOptions {
            max_size: Some(max_size),
            ..DownloadOptions::default()
        };
        self.download(
            path,
            &mut sink,
            &options,
            &mut DownloadCheckpoint::default(),
        )
        .await?;
        Ok(sink.0)
    }

    pub(crate) async fn download<S: Sink>(
        &mut self,
        path: &RemotePath,
        sink: &mut S,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Res<crate::ByteCount> {
        self.settle().await?;
        let state = checkpoint.bind(path)?;
        let result = self.download_inner(path, sink, options, state).await;
        if invalidates(&result) {
            *checkpoint = DownloadCheckpoint::default();
        }
        self.finish(result).await
    }

    fn check_sync(&self, options: &UploadOptions) -> Result<()> {
        if options.durability == crate::Durability::Fsync {
            self.connection
                .session
                .require_extension(Extension::FSYNC)?;
        }
        Ok(())
    }

    pub(crate) async fn upload<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Res<crate::ByteCount> {
        self.settle().await?;
        self.check_upload(path, options, checkpoint)?;
        self.upload_ready(path, source, options, checkpoint).await
    }

    /// Everything that can refuse an upload before it begins. The checkpoint stays as it is.
    fn check_upload(
        &self,
        path: &RemotePath,
        options: &UploadOptions,
        checkpoint: &UploadCheckpoint,
    ) -> Result<()> {
        checkpoint.check_binding(path, options.overwrite)?;
        self.check_sync(options)
    }

    /// After [`Client::check_upload`] and [`Client::settle`]. The latter can bring the answer
    /// to an open that was dropped, which decides whether the upload goes on in that file. So
    /// the checkpoint is not bound before.
    async fn upload_ready<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Res<crate::ByteCount> {
        let state = checkpoint.bind(path, options.overwrite)?;
        let result = self.upload_inner(path, source, options, state).await;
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
    ) -> Res<crate::ByteCount> {
        if !self.is_usable() {
            return Err(self.ended().await);
        }
        self.check_upload(path, options, checkpoint)?;
        let file = self.before_settling(open).await?;
        self.settle().await?;
        self.upload_ready(path, &mut source(file), options, checkpoint)
            .await
    }

    // Ending.

    /// Nobody can ask after this, so what nobody has asked about is told here.
    pub(crate) async fn close(&mut self) -> Res<Option<Failure>> {
        let mut report = None;
        let mut result = self.settle_before(None).await;
        if self.is_usable() {
            let start = self.connection.transport.now();
            let Bound { until, .. } =
                self.bounded_deadline(start, self.options.shutdown_timeout.get());
            let (transport, session) =
                (&mut self.connection.transport, &mut self.connection.session);
            let closed = poll_fn(|cx| transport.poll_close(cx, session, until)).await;
            let late = matches!(closed, Ok(crate::transport::Close::Expired));
            if let Err(error) = closed {
                result = Err(self.fail(Reason::Transport(error)).await);
            } else {
                // Exit and EOF are independent. A descendant can hold stderr open
                // past both deadlines. Never extend the shutdown budget for it.
                let words = Deadline::after(transport.now(), self.options.last_words_timeout.get())
                    .min(until);
                let snapshot = poll_fn(|cx| transport.poll_failure(cx, words)).await;
                if snapshot.exit().is_some_and(|status| !status.success()) {
                    report!(Event::SftpUnsuccessfulExit {
                        session: session.id(),
                        code: snapshot.exit_code().map(crate::model::ExitCode::get),
                        signal: snapshot.signal().map(crate::model::SignalNumber::get)
                    });
                }
                if snapshot.capture != crate::Capture::None {
                    report = Some(snapshot);
                }
            }
            self.die();
            self.connection.transport.abort();
            let session = self.connection.session.id();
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
            return result.map(|()| report);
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
        self.connection.transport.abort();
        let reason = match &self.connection.end {
            Some(End::Finished(error)) if matches!(self.connection.phase, Phase::Opening) => {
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

fn timed_out(limit: Expired, session: straumr_diagnostics::SessionId) -> Error {
    Error::TimedOut {
        limit,
        failure: Failure::of(session),
    }
}

fn invalidates<R>(result: &Res<R>) -> bool {
    matches!(result, Err(fault) if fault.error.invalidates_checkpoint())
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

/// The mutable borrow excludes settlement by another caller. Dropping it
/// without delivery leaves the receipts in the ledger.
pub(crate) struct Operation<'a, T: Transport> {
    pub(crate) client: &'a mut Client<T>,
    receipts: crate::change::Receipts,
}
impl<T: Transport> Operation<'_, T> {
    /// A public call returns, in this very poll. The caller has its result, so
    /// nothing more has to be kept for it.
    pub(crate) fn deliver<R>(self, result: Res<R>) -> Result<R> {
        self.client.notice_end();
        self.client.changes.delivered(self.receipts);
        self.client.cut_words_short();
        result.map_err(|fault| {
            self.client.connection.told |= fault.delivers_end();
            fault.error
        })
    }
}
