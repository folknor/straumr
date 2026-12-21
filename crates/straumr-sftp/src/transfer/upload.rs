//! Write window and in-order checkpoint accounting.
use super::super::*;
use std::collections::VecDeque;

struct Writes {
    window: usize,
    pending: VecDeque<(Ticket<()>, u64)>,
    next: u64,
    ended: bool,
}

impl Writes {
    fn can_queue(&self) -> bool {
        !self.ended && self.pending.len() < self.window
    }

    fn queue(&mut self, session: &mut Session, handle: &Handle, data: &[u8]) -> Result<()> {
        let len = data.len() as u64;
        let end = advance(self.next, len)?;
        let id = session.request(calls::write(handle, self.next, data))?;
        self.pending.push_back((id, len));
        self.next = end;
        Ok(())
    }
}

impl<T: Transport> Client<T> {
    pub(in crate::client) async fn upload_inner<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<u64> {
        // Nothing may be acknowledged yet, but an exclusive open cannot be
        // repeated.
        let resumed = checkpoint.offset > 0 || (options.exclusive && checkpoint.created);
        let access = OpenOptions::write();
        let open = if resumed {
            access
        } else if options.exclusive {
            access.create_new()
        } else {
            access.truncate()
        };
        let attrs = options
            .mode
            .map(Attrs::with_permissions)
            .unwrap_or_default();
        let request = calls::open(path, open, &attrs);
        let handle = match self.call(request).await? {
            (_, Ok(handle)) => handle,
            (op, Err(status)) => return Err(refused(op, &status, path)),
        };
        self.transient.push(handle.clone());
        checkpoint.created = true;
        if resumed {
            let size = self
                .fstat_if_possible(&handle, path)
                .await?
                .size
                .ok_or(Error::Unsupported(Capability::OpenFileSize))?;
            if size < checkpoint.offset {
                return Err(Error::Changed(Change::ShorterThanCheckpoint));
            }
            // Writes past the checkpoint may have left gaps. Drop them.
            let attrs = Attrs::with_size(checkpoint.offset);
            let request = calls::fset_stat(&handle, &attrs);
            let reply = self.call(request).await?;
            ok(reply, path)?;
        }
        self.send_file(path, &handle, source, options, &mut checkpoint.offset)
            .await?;
        Ok(checkpoint.offset)
    }

    /// Write the source to an open file and close it.
    pub(in crate::client) async fn send_file<S: Source>(
        &mut self,
        path: &RemotePath,
        handle: &Handle,
        source: &mut S,
        options: &UploadOptions,
        acknowledged: &mut u64,
    ) -> Result<()> {
        let mut writes = Writes {
            window: self.window(),
            pending: VecDeque::new(),
            next: *acknowledged,
            ended: false,
        };
        let mut buf = vec![0; self.write_chunk()];
        loop {
            while writes.can_queue() {
                let filled = self.fill(source, &mut buf).await?;
                writes.ended = filled < buf.len();
                if filled != 0 {
                    writes.queue(&mut self.session, handle, &buf[..filled])?;
                }
            }
            let Some((id, len)) = writes.pending.pop_front() else {
                break;
            };
            ok(self.wait(id).await?, path)?;
            *acknowledged += len;
        }
        let next = writes.next;

        if let Some(mode) = options.mode {
            // The mode given with the open is subject to the server's umask,
            // and ignored for a file that existed.
            let attrs = Attrs::with_permissions(mode);
            let request = calls::fset_stat(handle, &attrs);
            let reply = self.call(request).await?;
            ok(reply, path)?;
        }
        if options.fsync {
            let reply = self.call(calls::fsync(handle)).await?;
            ok(reply, path)?;
        }
        let after = self.fstat_if_possible(handle, path).await?;
        if let Some(actual) = after.size
            && actual != next
        {
            return Err(Error::SizeMismatch {
                expected: next,
                actual,
            });
        }
        // Some servers report a full disk or quota only here.
        let close = self.session.request(calls::close(handle))?;
        self.transient.retain(|other| other != handle);
        let reply = self.wait(close).await?;
        ok(reply, path)
    }
}
