//! Write window and in-order checkpoint accounting.
use super::super::connection::Watch;
use super::super::ledger::{UploadStep, UploadTarget};
use super::super::*;
use super::StartUpload;
use std::collections::VecDeque;

#[derive(Clone, Copy)]
struct PendingWrite {
    ticket: Ticket<()>,
    end: crate::model::Offset,
}

enum Stop {
    Running,
    LaterRefusal,
    Refused(Op, Status),
    Projection(Error),
}

impl Stop {
    fn final_failure(&self) -> bool {
        matches!(self, Self::Refused(..) | Self::Projection(_))
    }
}

/// The writes on their way. Their replies are taken in the poll that brought
/// them, so that a dropped upload has them in its checkpoint too.
pub(in crate::client) struct Writes<'a> {
    window: crate::settings::TransferWindow,
    pending: VecDeque<PendingWrite>,
    next: crate::model::Offset,
    /// The source has no more.
    ended: bool,
    acknowledged: &'a mut crate::model::Offset,
    stop: Stop,
    /// Replies the session had completed at the last look.
    seen: crate::model::ReplyCount,
}

/// Only this module can submit a write against a live upload window.
pub(crate) struct CheckpointWrite(());
impl Writes<'_> {
    fn submit(&mut self, session: &mut Managed, handle: &FileHandle, data: &[u8]) -> Result<()> {
        let end = advanced(self.next, data.len())?;
        let ticket =
            session.checkpoint(CheckpointWrite(()), calls::write(handle, self.next, data))?;
        self.pending.push_back(PendingWrite { ticket, end });
        self.next = end;
        Ok(())
    }

    fn can_queue(&self) -> bool {
        !self.ended && matches!(self.stop, Stop::Running) && self.pending.len() < self.window.get()
    }

    /// Take in what has arrived, in order.
    fn absorb(&mut self, session: &mut Managed) {
        let completed = session.completed();
        if self.stop.final_failure() || self.seen == completed {
            return;
        }
        self.seen = completed;
        while let Some(&PendingWrite { ticket: id, end }) = self.pending.front() {
            let reply = match session.take_reply(id) {
                Ok(None) => break,
                Ok(Some(reply)) => reply,
                Err(error) => {
                    self.stop = Stop::Projection(error);
                    return;
                }
            };
            self.pending.pop_front();
            match reply {
                Ok(()) => *self.acknowledged = end,
                Err(status) => {
                    self.stop = Stop::Refused(id.operation, status);
                    break;
                }
            }
        }
        if !self.stop.final_failure()
            && self
                .pending
                .iter()
                .any(|write| session.was_refused(write.ticket))
        {
            self.stop = Stop::LaterRefusal;
        }
    }

    /// The first refusal there is, even with writes in front of it that will
    /// never be answered.
    fn refusal(&mut self, session: &mut Managed) -> Result<Option<(Op, Status)>> {
        self.absorb(session);
        match std::mem::replace(&mut self.stop, Stop::Running) {
            Stop::Projection(error) => return Err(error),
            Stop::Refused(operation, status) => return Ok(Some((operation, status))),
            Stop::Running => return Ok(None),
            Stop::LaterRefusal => {}
        }
        let Some(write) = self
            .pending
            .iter()
            .find(|write| session.was_refused(write.ticket))
        else {
            return Ok(None);
        };
        Ok(session
            .take_reply(write.ticket)?
            .and_then(std::result::Result::err)
            .map(|status| (write.ticket.operation, status)))
    }
}

/// A write was refused, so nobody needs more of the source.
pub(crate) struct WriteRefused;

/// While the source of an upload is read.
impl Watch for Writes<'_> {
    type Stop = WriteRefused;
    const PUMPS: bool = true;
    const NEEDS_SERVER: bool = true;

    fn look(&mut self, session: &mut Managed) -> Option<WriteRefused> {
        self.absorb(session);
        (!matches!(self.stop, Stop::Running)).then_some(WriteRefused)
    }
}

impl<T: Transport> Client<T> {
    pub(in crate::client) async fn upload_inner<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
        checkpoint: &mut super::UploadState,
    ) -> Res<Transferred> {
        // Nothing may be acknowledged yet, but an exclusive open cannot be
        // repeated. This is asked after settling, which can bring the answer to
        // an open whose call was dropped. One without an answer counts for
        // nothing: the file may be somebody else's.
        let attrs = options.mode.creation_attrs();
        let access = OpenOptions::write();
        match checkpoint.start() {
            StartUpload::Resume => {
                self.open_existing(path, access, &AttrPatch::default())
                    .await?;
                let handle = self.changes.last_handle()?;
                self.cut_back(path, &handle, checkpoint.offset).await?;
            }
            StartUpload::Exclusive(witness) => {
                self.open_changing(path, access.create_new(), &attrs, Some(witness))
                    .await?;
            }
            StartUpload::Truncate => {
                self.open_changing(path, access.truncate(), &attrs, None)
                    .await?;
            }
        }
        let handle = self.changes.last_handle()?;
        let evidence = self
            .send_file(
                UploadTarget::Direct(path),
                &handle,
                source,
                options,
                &mut checkpoint.offset,
            )
            .await?;
        Ok(Transferred {
            end: checkpoint.offset,
            evidence,
        })
    }

    /// Writes past the checkpoint may have left gaps. Drop them.
    async fn cut_back(
        &mut self,
        path: &RemotePath,
        handle: &FileHandle,
        offset: crate::model::Offset,
    ) -> Res<()> {
        let (attrs, evidence) = self.observe(handle, path).await?;
        let Some(size) = attrs.size else {
            return Err(Error::SizeUnknown {
                path: path.clone(),
                evidence,
            }
            .into());
        };
        if size < offset.prefix() {
            return Err(Error::Changed(path.clone(), Change::ShorterThanCheckpoint).into());
        }
        self.change(Prepared::fset_stat(
            path,
            handle,
            &AttrPatch::with_size(offset.prefix()),
        ))
        .await
    }

    async fn upload_step(
        &mut self,
        target: UploadTarget<'_>,
        handle: &FileHandle,
        step: UploadStep<'_>,
    ) -> Res<()> {
        let id = self
            .changes
            .upload_step(self.connection.active().await?, target, handle, step)?;
        self.accepted(id).await
    }

    /// Write the source to an open file and close it.
    pub(in crate::client) async fn send_file<S: Source>(
        &mut self,
        target: UploadTarget<'_>,
        handle: &FileHandle,
        source: &mut S,
        options: &UploadOptions,
        acknowledged: &mut crate::model::Offset,
    ) -> Res<FileEvidence> {
        let path = target.path();
        let mut writes = Writes {
            window: self.transfer.requests,
            pending: VecDeque::new(),
            next: *acknowledged,
            ended: false,
            acknowledged,
            stop: Stop::Running,
            seen: self.connection.session.completed(),
        };
        let result = self.send_data(handle, source, &mut writes).await;
        match writes.refusal(&mut self.connection.session)? {
            // What ended the session is told by the next call.
            Some((operation, status)) if result.is_ok() || ended(&result) => {
                return Err(refused(operation, status, path));
            }
            _ => result?,
        }
        let next = writes.next;

        let (after, evidence) = self.observe(handle, path).await?;
        if let Some(actual) = after.size
            && actual != next.prefix()
        {
            return Err(Error::SizeMismatch {
                path: path.clone(),
                expected: next,
                actual,
            }
            .into());
        }
        // Only now, since the final mode can allow others to read the file, and
        // forbid its owner to open it again. Before the flush, which covers it.
        if let Some(attrs) = options.mode.final_attrs() {
            self.upload_step(target, handle, UploadStep::Attributes(&attrs))
                .await?;
        }
        if options.durability == crate::client::Durability::Fsync {
            self.upload_step(target, handle, UploadStep::Sync).await?;
        }
        // Some servers report a full disk or quota only here.
        self.upload_step(target, handle, UploadStep::Close).await?;
        Ok(evidence)
    }

    /// Send all of the source and wait for the answers, or up to a refusal and
    /// the answers to what was sent before it.
    async fn send_data<S: Source>(
        &mut self,
        handle: &FileHandle,
        source: &mut S,
        writes: &mut Writes<'_>,
    ) -> Res<()> {
        let mut buf = vec![0; self.write_chunk(handle)?.get()];
        loop {
            writes.absorb(&mut self.connection.session);
            if writes.can_queue() {
                let Some(filled) = self.fill(source, &mut buf, writes).await? else {
                    continue;
                };
                writes.ended = filled < buf.len();
                if filled != 0 {
                    writes.submit(self.connection.active().await?, handle, &buf[..filled])?;
                }
            } else if writes.stop.final_failure() || writes.pending.is_empty() {
                return Ok(());
            } else {
                self.connection
                    .step_watched(&mut self.changes, |session| {
                        writes.absorb(session);
                    })
                    .await?;
            }
        }
    }

    /// Read until `buf` is full or the source ends. `None` if a write was
    /// refused meanwhile.
    async fn fill<S: Source>(
        &mut self,
        source: &mut S,
        buf: &mut [u8],
        writes: &mut Writes<'_>,
    ) -> Res<Option<usize>> {
        let operation = LocalOp::ReadSource;
        let mut filled = 0;
        while filled < buf.len() {
            if !self.is_usable() {
                return Err(self.connection.ended().await);
            }
            let rest = &mut buf[filled..];
            let room = rest.len();
            let read = self
                .connection
                .guarded(&mut self.changes, writes, |cx| source.poll_read(cx, rest))
                .await?;
            let count = match read {
                Entered::Ready(count) => count.map_err(local)?,
                Entered::Stopped(WriteRefused) => return Ok(None),
            };
            let count = crate::local::checked_read(count, room)
                .map_err(|source| Error::Local { operation, source })?;
            if count == 0 {
                break;
            }
            filled += count;
        }
        Ok(Some(filled))
    }
}

fn ended(result: &Res<()>) -> bool {
    matches!(result, Err(Fault::End(_)))
}
