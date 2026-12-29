//! Write window and in-order checkpoint accounting.
use super::super::*;
use crate::types::StartUpload;
use std::collections::VecDeque;

#[derive(Clone, Copy)]
struct PendingWrite {
    ticket: Ticket<()>,
    bytes: u64,
}

enum Stop {
    Running,
    LaterRefusal,
    Refused(Status),
    Projection(Error),
}

impl Stop {
    fn final_failure(&self) -> bool {
        matches!(self, Self::Refused(_) | Self::Projection(_))
    }
}

/// The writes on their way. Their replies are taken in the poll that brought
/// them, so that a dropped upload has them in its checkpoint too.
struct Writes<'a> {
    window: usize,
    pending: VecDeque<PendingWrite>,
    next: u64,
    /// The source has no more.
    ended: bool,
    acknowledged: &'a mut u64,
    stop: Stop,
    /// Replies the session had completed at the last look.
    seen: u64,
}

impl Writes<'_> {
    fn can_queue(&self) -> bool {
        !self.ended && matches!(self.stop, Stop::Running) && self.pending.len() < self.window
    }

    /// Take in what has arrived, in order. Returns whether to stop sending.
    fn absorb(&mut self, session: &mut Session) -> bool {
        let completed = session.completed();
        if self.stop.final_failure() || self.seen == completed {
            return !matches!(self.stop, Stop::Running);
        }
        self.seen = completed;
        while let Some(&PendingWrite {
            ticket: id,
            bytes: len,
        }) = self.pending.front()
        {
            let reply = match session.take_reply(id) {
                Ok(None) => break,
                Ok(Some(reply)) => reply,
                Err(error) => {
                    self.stop = Stop::Projection(error);
                    return true;
                }
            };
            self.pending.pop_front();
            match reply {
                Ok(()) => *self.acknowledged += len,
                Err(status) => {
                    self.stop = Stop::Refused(status);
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
        !matches!(self.stop, Stop::Running)
    }

    /// The first refusal there is, even with writes in front of it that will
    /// never be answered.
    fn refusal(&mut self, session: &mut Session) -> Result<Option<Status>> {
        self.absorb(session);
        match std::mem::replace(&mut self.stop, Stop::Running) {
            Stop::Projection(error) => return Err(error),
            Stop::Refused(status) => return Ok(Some(status)),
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
            .and_then(std::result::Result::err))
    }
}

impl<T: Transport> Client<T> {
    pub(in crate::client) async fn upload_inner<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
        start: StartUpload,
    ) -> Res<u64> {
        // Nothing may be acknowledged yet, but an exclusive open cannot be
        // repeated. This is asked after settling, which can bring the answer to
        // an open whose call was dropped. One without an answer counts for
        // nothing: the file may be somebody else's.
        let resumed = start == StartUpload::Resume;
        let attrs = options.mode.creation_attrs();
        let access = OpenOptions::write();
        if resumed {
            // It creates nothing that attributes could be for.
            let none = AttrPatch::default();
            match self.call(calls::open(path, access, &none)).await? {
                (_, Ok(handle)) => self.transient.push(handle),
                (op, Err(status)) => return Err(refused(op, status, path)),
            }
        } else if start == StartUpload::Exclusive {
            self.open_changing(path, access.create_new(), &attrs, Some(checkpoint))
                .await?;
        } else {
            self.open_changing(path, access.truncate(), &attrs, None)
                .await?;
        }
        let handle = self.transient.last().cloned().ok_or(NO_HANDLE)?;
        if resumed {
            self.cut_back(path, &handle, checkpoint.offset()).await?;
        }
        self.send_file(path, &handle, source, options, checkpoint.offset_mut())
            .await?;
        Ok(checkpoint.offset())
    }

    /// Writes past the checkpoint may have left gaps. Drop them.
    async fn cut_back(&mut self, path: &RemotePath, handle: &Handle, offset: u64) -> Res<()> {
        let unsupported = Error::Unsupported(Capability::OpenFileSize);
        let size = self
            .fstat_if_possible(handle, path)
            .await?
            .size
            .ok_or(unsupported)?;
        if size < offset {
            return Err(Error::Changed(Change::ShorterThanCheckpoint).into());
        }
        self.set_handle_attrs(path, handle, AttrPatch::with_size(offset))
            .await
    }

    async fn set_handle_attrs(
        &mut self,
        path: &RemotePath,
        handle: &Handle,
        attrs: AttrPatch,
    ) -> Res<()> {
        self.change(Prepared::fset_stat(path, handle, &attrs)).await
    }

    /// Write the source to an open file and close it.
    pub(in crate::client) async fn send_file<S: Source>(
        &mut self,
        path: &RemotePath,
        handle: &Handle,
        source: &mut S,
        options: &UploadOptions,
        acknowledged: &mut u64,
    ) -> Res<()> {
        let mut writes = Writes {
            window: self.window(),
            pending: VecDeque::new(),
            next: *acknowledged,
            ended: false,
            acknowledged,
            stop: Stop::Running,
            seen: self.session.completed(),
        };
        let result = self.send_data(handle, source, &mut writes).await;
        match writes.refusal(&mut self.session)? {
            // What ended the session is told by the next call.
            Some(status) if result.is_ok() || ended(&result) => {
                return Err(refused(Op::Write, status, path));
            }
            _ => result?,
        }
        let next = writes.next;

        let after = self.fstat_if_possible(handle, path).await?;
        if let Some(actual) = after.size
            && actual != next
        {
            return Err(Error::SizeMismatch {
                expected: next,
                actual,
            }
            .into());
        }
        // Only now, since the final mode can allow others to read the file, and
        // forbid its owner to open it again. Before the flush, which covers it.
        if let Some(attrs) = options.mode.final_attrs() {
            self.set_handle_attrs(path, handle, attrs).await?;
        }
        if options.fsync {
            self.change(Prepared::fsync(path, handle)).await?;
        }
        // Some servers report a full disk or quota only here.
        let id = self.ask(Prepared::close(path, handle), None).await?;
        self.transient.retain(|other| other != handle);
        self.accepted(id).await
    }

    /// Send all of the source and wait for the answers, or up to a refusal and
    /// the answers to what was sent before it.
    async fn send_data<S: Source>(
        &mut self,
        handle: &Handle,
        source: &mut S,
        writes: &mut Writes<'_>,
    ) -> Res<()> {
        let mut buf = vec![0; self.write_chunk()];
        loop {
            writes.absorb(&mut self.session);
            if writes.can_queue() {
                let Some(filled) = self.fill(source, &mut buf, writes).await? else {
                    continue;
                };
                writes.ended = filled < buf.len();
                if filled != 0 {
                    let end = advance(writes.next, filled as u64)?;
                    let request = calls::write(handle, writes.next, &buf[..filled]);
                    let id = self.admit(request).await?;
                    writes.pending.push_back(PendingWrite {
                        ticket: id,
                        bytes: filled as u64,
                    });
                    writes.next = end;
                }
            } else if writes.stop.final_failure() || writes.pending.is_empty() {
                return Ok(());
            } else {
                self.step_watched(|session| {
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
                return Err(self.ended().await);
            }
            let rest = &mut buf[filled..];
            let room = rest.len();
            let read = self.local(
                operation,
                |session| writes.absorb(session),
                |cx| source.poll_read(cx, rest),
            );
            let Some(count) = read.await? else {
                return Ok(None);
            };
            if count > room {
                let text = "the source claims to have read more than it was asked for";
                return Err(Error::Local {
                    operation,
                    source: std::io::Error::other(text).into(),
                }
                .into());
            }
            if count == 0 {
                break;
            }
            filled += count;
        }
        Ok(Some(filled))
    }
}

fn ended(result: &Res<()>) -> bool {
    matches!(result, Err(fault) if fault.delivers_end())
}
