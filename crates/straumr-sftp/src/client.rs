//! The operations, written once for every driver.
//!
//! An operation can end at any await point: by an error, or because its future
//! was dropped. Nothing that needs cleaning up is therefore held in a local
//! variable. The ledger owns transient handles and any atomic upload,
//! and the session knows every request. The next operation starts with
//! [`Client::settle`], which closes, removes and waits until the server has
//! answered everything, so no old request can overlap a new one.
//!
//! The same goes for what is known. What became of a change stays in `changes`
//! until the call that asked for it returns, and what ended the session stays
//! in the connection until some call has told it. The drivers wrap every public call in
//! [`Client::begin`] and [`Operation::deliver`], which is where a call hands over
//! what it knows. One that is dropped never gets there.

mod error;
pub use error::{
    Capability, Change, Error, ErrorKind, ErrorMetadata, Expired, InternalFault, Limit, Result,
};
pub(crate) use error::{Fault, Frame, Res};
mod file;
pub use file::RemoteFile;
mod ledger;
pub use ledger::{DroppedChange, DroppedChanges, Mutation, Outcome, Placement, WriteProgress};
mod life;
use life::Attempt;
pub(crate) use life::Opening;
#[doc(hidden)]
pub use life::read_login;
mod connection;
use connection::{Connection, Entered};
mod atomic;
mod managed;
use managed::Managed;
mod paths;
pub use paths::DirEntry;
mod prepared;
use prepared::Prepared;
mod transfer;
pub use transfer::{
    ChangePolicy, DownloadCheckpoint, DownloadOptions, Durability, FileEvidence, InterruptedUpload,
    Leftover, Length, Overwrite, Provenance, Publication, Snapshot, Transferred, UploadCheckpoint,
    UploadMode, UploadOptions,
};

use crate::local::{LocalOp, LocalResult, Sink, Source, Step};
use crate::model::{AttrPatch, Attrs, Mode, Offset, OpenOptions, StatVfs};
use crate::model::{ByteCount, SessionEnd, StatusCode};
use crate::model::{Limits, PathFault, PathPair, RemoteName, RemotePath, SymlinkTarget};
use crate::process::{Failure, Wait};
use crate::proto::{Extension, Extensions, Op, Status};
use crate::session::{
    Answer, Call, FileHandle, LimitNegotiation, Link, MAX_OUTSTANDING, Ticket, calls,
};
use crate::settings::{SessionOptions, TransferLimits};
use crate::ssh::login::Verdict;
use crate::telemetry::Event;
use crate::text::ForeignText;
use crate::transport::{StepError, Transport, TransportEnd};
use ledger::{Changes, CreationCell, Decision, DroppedFile, DroppedFiles};
use std::convert::Infallible;
use std::future::poll_fn;
use std::task::{Context, Poll};
use std::time::Duration;
use straumr_base::time::Deadline;
use straumr_diagnostics::report;

struct Bound {
    until: Deadline,
    winner: Expired,
}

/// A probe is a separate request. This keeps a valid final prefix deliverable
/// even if the server returns a byte where only EOF can fit.
#[derive(Clone, Copy)]
enum ReadRange {
    Data(crate::model::ReadLength),
    Probe,
}

impl ReadRange {
    fn new(
        offset: crate::model::Offset,
        wanted: crate::model::ReadLength,
        limit: crate::model::ByteCount,
    ) -> Self {
        let room = u32::try_from(limit.get().saturating_sub(offset.get())).unwrap_or(u32::MAX);
        match wanted.get().min(room) {
            0 => Self::Probe,
            len => Self::Data(crate::model::ReadLength::new(len)),
        }
    }

    fn length(self) -> crate::model::ReadLength {
        match self {
            Self::Data(len) => len,
            Self::Probe => crate::model::ReadLength::new(1),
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
    replies: crate::model::ReplyCount,
    written: crate::session::OutputPosition,
}

pub(crate) struct Client<T: Transport> {
    connection: Connection<T>,
    options: SessionOptions,
    pub(crate) transfer: crate::settings::TransferLimits,
    changes: Changes,
}

/// However it goes: an opened session, or an opening that failed or was given up.
impl<T: Transport> Drop for Client<T> {
    fn drop(&mut self) {
        self.connection.abort(&mut self.changes);
    }
}

impl<T: Transport> Client<T> {
    pub(crate) fn messages(&self) -> ForeignText {
        self.connection.messages()
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn transport(&self) -> &T {
        self.connection.transport()
    }

    async fn step(&mut self) -> Res<()> {
        self.connection
            .step_watched(&mut self.changes, |_| {})
            .await
    }

    pub(crate) fn id(&self) -> straumr_base::ids::SessionId {
        self.connection.session.id()
    }

    pub(crate) fn extensions(&self) -> &Extensions {
        self.connection.session.extensions()
    }

    pub(crate) fn limits(&self) -> Limits {
        self.limit_negotiation().reported()
    }

    pub(crate) fn limit_negotiation(&self) -> &crate::session::LimitNegotiation {
        self.connection
            .session
            .limit_negotiation()
            .expect("a client is given out once its session is ready")
    }

    pub(crate) fn set_deadline(&mut self, timeout: impl Into<straumr_base::time::Timeout>) {
        self.connection.set_deadline(timeout);
    }

    fn is_usable(&self) -> bool {
        self.connection.live()
    }

    pub(crate) fn interrupted_upload(&self) -> Option<InterruptedUpload> {
        self.changes.interrupted()
    }

    // The edge to the caller.

    /// A public call begins.
    pub(crate) fn begin(&mut self) -> Operation<'_, T> {
        // It can have ended since the last call.
        self.begin_after(T::look_ahead)
    }

    /// The close of the session begins. A server that has closed its output already is no failure
    /// then: ours is still to be closed, and that says whether all of it was taken.
    #[cfg(feature = "tokio")]
    pub(crate) fn begin_last(&mut self) -> Operation<'_, T> {
        self.begin_after(T::take_end)
    }

    fn begin_after(
        &mut self,
        notice: impl FnOnce(&mut T, &mut Link<'_>) -> Option<TransportEnd>,
    ) -> Operation<'_, T> {
        // First, so that they are closed before what this call asks for.
        self.changes.adopt(self.is_usable());
        let receipts = self.changes.begin();
        self.connection.notice(&mut self.changes, notice);
        Operation {
            client: self,
            receipts,
        }
    }

    /// Whether another call can be of use, asked between two.
    pub(crate) fn looks_usable(&self) -> bool {
        self.connection.looks_usable()
    }

    pub(crate) fn take_dropped_changes(&mut self) -> DroppedChanges {
        self.changes.apply(&mut self.connection.session);
        self.changes.adopt(self.is_usable());
        let dropped = self.changes.take();
        if dropped.forgotten.get() != 0 {
            report!(Event::SftpChangesForgotten {
                session: self.connection.session.id(),
                count: dropped.forgotten.get()
            });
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

    /// Queue an ordinary request. Only a failure can make this wait.
    async fn admit<R>(&mut self, request: Call<'_, R>) -> Res<Ticket<R>> {
        Ok(self.connection.active().await?.request(request)?)
    }

    async fn call<R>(&mut self, request: Call<'_, R>) -> Res<(Op, std::result::Result<R, Status>)> {
        let id = self.admit(request).await?;
        self.wait(id).await
    }

    // Changes.

    /// Ask for a change. Its entry is there once the request is queued, with
    /// nothing in between that waits.
    async fn ask(
        &mut self,
        prepared: Prepared<'_>,
        cell: Option<CreationCell>,
    ) -> Res<crate::model::ChangeId> {
        Ok(self
            .changes
            .ask(self.connection.active().await?, prepared, cell)?)
    }

    /// Ask for a change and wait for the answer.
    async fn change(&mut self, prepared: Prepared<'_>) -> Res<()> {
        let id = self.ask(prepared, None).await?;
        self.accepted(id).await
    }

    async fn accepted(&mut self, id: crate::model::ChangeId) -> Res<()> {
        loop {
            self.changes.apply(&mut self.connection.session);
            match self.changes.decision(id)? {
                Decision::Accepted => return Ok(()),
                Decision::Ended(change) => {
                    let fault = self.connection.ended().await;
                    return Err(match change {
                        Some(change) => fault.within(Frame::Unconfirmed(change)),
                        None => fault,
                    });
                }
                // A reply read in the same poll as a failure takes priority.
                // The connection retains the end until a call delivers it.
                Decision::Waiting => drop(self.step().await),
            }
        }
    }

    // Waiting for something local.

    /// Finish with whatever dropped operations left behind, before a new one
    /// begins or is found to be a mistake. A failure here is no fault of the new one, which has asked for
    /// nothing yet.
    async fn settle(&mut self) -> Res<()> {
        self.settle_before(None).await?;
        self.check_deadline().await
    }

    /// An operation that begins too late leaves no trace.
    async fn check_deadline(&mut self) -> Res<()> {
        if self.connection.late() {
            return Err(self
                .connection
                .fail(&mut self.changes, Reason::Timeout(Expired::Deadline))
                .await);
        }
        Ok(())
    }

    /// As [`Client::settle`], without the closes that calls from `end` on asked
    /// for.
    ///
    /// This can itself be dropped and started again: the state is updated in
    /// the same poll that takes a reply.
    async fn settle_before(&mut self, end: Option<crate::model::ChangeId>) -> Res<()> {
        if !self.is_usable() {
            return Err(self.connection.ended().await);
        }
        // Before `release`, which gives up on every request without an answer.
        self.settle_changes().await?;
        if let Err(error) = self.changes.release(&mut self.connection.session) {
            return Err(self
                .connection
                .fail(&mut self.changes, Reason::Local(error))
                .await);
        }
        self.changes
            .remove_temporary(&mut self.connection.session)?;
        self.settle_changes().await?;
        while self.connection.session.outstanding().get() > 0 {
            self.step().await?;
        }
        // Together, or each file would cost a round trip. A round starts with no
        // request open, so as many fit as a session takes.
        loop {
            self.changes.adopt(self.is_usable());
            let session = &mut self.connection.session;
            let sent = self.changes.send_queued(end, MAX_OUTSTANDING, session)?;
            if sent == 0 {
                break;
            }
            self.settle_changes().await?;
        }
        // All is answered, but nothing can be asked any more.
        self.connection.notice(&mut self.changes, T::take_end);
        if !self.is_usable() {
            return Err(self.connection.ended().await);
        }
        Ok(())
    }

    /// Wait until every change that was asked for has its answer.
    async fn settle_changes(&mut self) -> Res<()> {
        loop {
            self.changes.apply(&mut self.connection.session);
            if self.changes.waiting().next().is_none() {
                return Ok(());
            }
            self.step().await?;
        }
    }

    /// Clean up after an operation that opened something. How that goes does
    /// not change how the operation went: if it ends the session, the next call
    /// is told.
    async fn finish<R>(&mut self, result: Res<R>) -> Res<R> {
        if self.is_usable() {
            drop(self.settle_before(None).await);
        } else {
            // Collects the last words, if nobody has yet.
            drop(self.connection.ended().await);
        }
        result
    }

    // Transfers.

    fn write_chunk(&self, handle: &FileHandle) -> Result<crate::model::WriteLength> {
        let length = crate::model::WriteLength::new(
            self.transfer
                .write_bytes
                .get()
                .min(self.connection.session.write_room(handle)?.get()),
        );
        match length.get() {
            0 => Err(Error::LimitExceeded(Limit::NoWriteRoom {
                handle_bytes: handle.as_bytes().len(),
                limit: self.connection.session.packet_limit(),
            })),
            _ => Ok(length),
        }
    }

    /// What the server says of an open file, which can be that it cannot tell.
    async fn observe(
        &mut self,
        handle: &FileHandle,
        path: &RemotePath,
    ) -> Res<(Attrs, FileEvidence)> {
        match self.call(calls::fstat(handle)).await? {
            (_, Ok(attrs)) => {
                let reported = Snapshot::reported(&attrs);
                Ok((attrs, FileEvidence::Reported(reported)))
            }
            (_, Err(s)) if s.code == StatusCode::Failure => {
                Ok((Attrs::default(), FileEvidence::Failed(s)))
            }
            (_, Err(s)) if s.code.means_unsupported() => {
                Ok((Attrs::default(), FileEvidence::Unsupported(s)))
            }
            (op, Err(status)) => Err(refused(op, status, path)),
        }
    }

    /// Write `data`, moving `offset` along in the same poll as the sink
    /// accepts.
    async fn deliver_to<S: Sink>(
        &mut self,
        path: &RemotePath,
        sink: &mut S,
        mut data: &[u8],
        offset: &mut Offset,
    ) -> Res<()> {
        let operation = LocalOp::WriteSink;
        while !data.is_empty() {
            let count = self
                .connection
                .deliver_locally(&mut self.changes, |cx| sink.poll_write(cx, data))
                .await?
                .map_err(|step| {
                    if S::exhausted(&step) {
                        Error::LimitExceeded(Limit::Collection(path.clone()))
                    } else {
                        local(step)
                    }
                })?;
            let count = crate::local::checked_write(count, data.len())
                .map_err(|source| Error::Local { operation, source })?;
            *offset = advanced(*offset, count)?;
            data = &data[count..];
        }
        Ok(())
    }

    pub(crate) async fn read(
        &mut self,
        path: &RemotePath,
        max_size: crate::model::ByteCount,
    ) -> Res<Vec<u8>> {
        let mut sink = crate::local::Collection::default();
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
    ) -> Res<Transferred> {
        self.settle().await?;
        let state = checkpoint.bind(path)?;
        let result = self.download_inner(path, sink, options, state).await;
        if invalidates(&result) {
            *checkpoint = DownloadCheckpoint::default();
        }
        self.finish(result).await
    }

    fn check_sync(&self, options: &UploadOptions) -> Result<()> {
        if options.durability == crate::client::Durability::Fsync {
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
    ) -> Res<Transferred> {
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
    ) -> Res<Transferred> {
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
        open: impl FnMut(&mut Context<'_>) -> Poll<crate::local::LocalResult<F>>,
        source: impl FnOnce(F) -> S,
        path: &RemotePath,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Res<Transferred> {
        if !self.is_usable() {
            return Err(self.connection.ended().await);
        }
        self.check_upload(path, options, checkpoint)?;
        let file = self
            .connection
            .before_settling(&mut self.changes, open)
            .await?
            .map_err(local)?;
        self.settle().await?;
        self.upload_ready(path, &mut source(file), options, checkpoint)
            .await
    }

    // Ending.

    /// Nobody can ask after this, so what nobody has asked about is told here.
    pub(crate) async fn close(&mut self) -> Res<Option<Failure>> {
        let mut result = self.settle_before(None).await;
        let mut report = None;
        if self.is_usable() {
            match self
                .connection
                .shutdown(&mut self.changes, self.options.shutdown_timeout.get())
                .await
            {
                Ok(snapshot) => report = snapshot,
                Err(fault) => result = Err(fault),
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
            Err(fault) => fault.within(Frame::Unsettled(dropped)),
        })
    }
}

fn invalidates<R>(result: &Res<R>) -> bool {
    matches!(result, Err(Fault::Call(error)) if error.invalidates_checkpoint())
}

fn local(step: Step) -> Error {
    Error::Local {
        operation: step.operation,
        source: step.source,
    }
}

fn advanced(offset: Offset, count: usize) -> Result<Offset> {
    offset
        .advance(ByteCount::new(count as u64))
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

/// The mutable borrow excludes settlement by another caller. Dropping it
/// without delivery leaves the receipts in the ledger.
pub(crate) struct Operation<'a, T: Transport> {
    pub(crate) client: &'a mut Client<T>,
    receipts: crate::client::ledger::Receipts,
}
impl<T: Transport> Operation<'_, T> {
    /// A public call returns, in this very poll. The caller has its result, so
    /// nothing more has to be kept for it.
    pub(crate) fn deliver<R>(self, result: Res<R>) -> Result<R> {
        self.client
            .connection
            .notice(&mut self.client.changes, T::take_end);
        self.client.changes.delivered(self.receipts);
        self.client.connection.cut_words_short();
        result.map_err(|fault| self.client.connection.deliver(fault))
    }
}
