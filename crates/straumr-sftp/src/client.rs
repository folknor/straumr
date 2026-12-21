//! The operations, written once for every driver.
//!
//! An operation can end at any await point: by an error, or because its future
//! was dropped. Nothing that needs cleaning up is therefore held in a local
//! variable. Open handles are in `transient`, an atomic upload is in `atomic`,
//! and the session knows every request. The next operation starts with
//! [`Client::settle`], which closes, removes and waits until the server has
//! answered everything, so no old request can overlap a new one.

use crate::types::{DEFAULT_CHUNK, checked_deadline};

use std::collections::VecDeque;
use std::future::poll_fn;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use crate::error::{Capability, Change, Error, Failure, Limit, Op, Result, Timeout, sanitize_line};
use crate::session::{CLOSE_RESERVE, MAX_OUTSTANDING, RequestId, Session};
use crate::transport::{Sink, Source, StepError, Transport};
use crate::types::{
    DirEntry, DownloadCheckpoint, DownloadOptions, InterruptedUpload, Leftover, Length,
    Publication, RemoteFile, RemoteName, SessionOptions, UploadCheckpoint, UploadOptions,
};
use crate::wire::{
    Attrs, Extension, Extensions, Handle, Limits, MAX_PACKET, Mode, OpenOptions, Reply, Request,
    StatVfs, StatusCode,
};
use crate::{PathPair, RemotePath, SymlinkTarget};

#[derive(Debug)]
struct Atomic {
    path: RemotePath,
    temporary: RemotePath,
    phase: Phase,
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// The exclusive open was queued.
    Opening(RequestId),
    /// The temporary file is ours and the rename was not queued, or refused.
    Owned,
    /// The rename was queued.
    Committing(RequestId),
    /// The removal was queued.
    Removing(RequestId),
}

impl Atomic {
    /// What is known if nothing more is heard from the server.
    fn record(&self) -> InterruptedUpload {
        let (publication, leftover) = match self.phase {
            Phase::Opening(_) | Phase::Removing(_) => {
                (Publication::NotPublished, Leftover::Unknown)
            }
            Phase::Owned => (Publication::NotPublished, Leftover::Present),
            Phase::Committing(_) => (Publication::Unknown, Leftover::Unknown),
        };
        self.outcome(publication, leftover)
    }

    fn outcome(&self, publication: Publication, leftover: Leftover) -> InterruptedUpload {
        InterruptedUpload {
            path: self.path.clone(),
            temporary: self.temporary.clone(),
            publication,
            leftover,
        }
    }
}

/// Room for everything in a write request besides its data.
const OVERHEAD: u64 = 1024;

/// Memory one listing may take.
const MAX_LISTING: usize = 256 * 1024 * 1024;

type Entropy = dyn Fn(&mut [u8]) -> Result<()> + Send + Sync;

pub(crate) struct Client<T> {
    pub(crate) entropy: Box<Entropy>,
    session: Session,
    transport: T,
    options: SessionOptions,
    limits: Limits,
    dropped_files: Arc<Mutex<Vec<Handle>>>,
    /// Handles opened by an operation for its own use.
    transient: Vec<Handle>,
    /// The handle of a file being closed, until the close is queued.
    closing: Option<Handle>,
    atomic: Option<Atomic>,
    interrupted: Option<InterruptedUpload>,
    deadline: Option<Instant>,
    /// What is left of the idle timeout since the last progress.
    idle_left: Duration,
}

impl<T: Transport> Client<T> {
    pub(crate) async fn start(
        transport: T,
        options: SessionOptions,
        deadline: Instant,
        startup: Option<&crate::ssh::Startup>,
    ) -> Result<Self> {
        let mut client = Self {
            session: Session::new(),
            transport,
            entropy: Box::new(|dest| {
                getrandom::fill(dest)
                    .inspect_err(|_| {
                        straumr_diagnostics::report!(
                            straumr_diagnostics::Event::EntropyUnavailable
                        );
                    })
                    .map_err(|_| Error::RandomUnavailable)
            }),
            limits: Limits::default(),
            dropped_files: Arc::default(),
            transient: Vec::new(),
            closing: None,
            atomic: None,
            interrupted: None,
            deadline: Some(deadline),
            idle_left: options.connect_timeout.get(),
            options,
        };
        let result = client.handshake().await;
        let log = startup.and_then(crate::ssh::Startup::finish);
        match result {
            Ok(()) => {
                client.deadline = None;
                client.idle_left = client.options.idle_timeout.get();
                Ok(client)
            }
            Err(Error::TimedOut(_)) => Err(Error::TimedOut(Timeout::Connect)),
            // After the server has spoken SFTP, its messages can no longer be
            // those of ssh about the login.
            Err(Error::Closed(failure)) if client.session.is_ready() => {
                Err(Error::Connect(failure))
            }
            Err(Error::Closed(failure)) => Err(if startup.is_some() {
                crate::ssh::Startup::classify(failure, log)
            } else {
                Error::Connect(failure)
            }),
            Err(error) => Err(error),
        }
    }

    async fn handshake(&mut self) -> Result<()> {
        while !self.session.is_ready() {
            self.step().await?;
        }
        if self.session.require_extension(Extension::LIMITS).is_ok() {
            // A server may list the extension and still refuse the request.
            if let (_, Reply::Extended(payload)) = self.call(&Request::Limits).await? {
                self.limits = Limits::decode(&payload)?;
            }
        }
        Ok(())
    }

    pub(crate) fn extensions(&self) -> &Extensions {
        self.session.extensions()
    }

    pub(crate) fn limits(&self) -> Limits {
        self.limits
    }

    pub(crate) fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    pub(crate) fn is_usable(&self) -> bool {
        self.session.is_usable()
    }

    pub(crate) fn interrupted_upload(&self) -> Option<InterruptedUpload> {
        match &self.atomic {
            Some(atomic) => Some(atomic.record()),
            None => self.interrupted.clone(),
        }
    }

    // Moving bytes.

    /// Return the phase deadline and whether the hard deadline expires first.
    fn bounded_deadline(&self, start: Instant, timeout: Duration) -> (Instant, bool) {
        // Configuration rejects overflow at startup. If the clock advances
        // beyond that range during a session, expire the phase immediately
        // so that I/O and cleanup still have a finite bound.
        let phase = checked_deadline(start, timeout).unwrap_or(start);
        match self.deadline {
            Some(hard) if hard < phase => (hard, true),
            _ => (phase, false),
        }
    }

    /// One round of I/O. Any failure ends the session.
    async fn step(&mut self) -> Result<()> {
        if !self.is_usable() {
            return Err(Error::Disconnected);
        }
        let started = (self.options.clock)();
        let (deadline, hard_expires_first) = self.bounded_deadline(started, self.idle_left);
        let before = (self.session.completed(), self.transport.bytes_written());
        let result = {
            let (transport, session) = (&mut self.transport, &mut self.session);
            poll_fn(|cx| transport.poll_step(cx, session, deadline)).await
        };
        let error = match result {
            Ok(()) => {
                let now = (self.session.completed(), self.transport.bytes_written());
                self.idle_left = if now == before {
                    self.idle_left
                        .saturating_sub((self.options.clock)().saturating_duration_since(started))
                } else {
                    self.options.idle_timeout.get()
                };
                return Ok(());
            }
            Err(StepError::Deadline) if hard_expires_first => Error::TimedOut(Timeout::Deadline),
            Err(StepError::Deadline) => Error::TimedOut(Timeout::Idle),
            Err(StepError::Transport(error)) => error,
        };
        Err(self.fail(error).await)
    }

    /// End the session over an error of the transport, and find out more about
    /// it if the process has ended.
    async fn fail(&mut self, error: Error) -> Error {
        self.die();
        if let Error::Closed(_) = error {
            return Error::Closed(self.last_words().await);
        }
        self.transport.abort();
        error
    }

    /// Collect what the process says as it ends, then make sure it is gone,
    /// even if this future is dropped.
    async fn last_words(&mut self) -> Failure {
        struct Abort<'a, T: Transport>(&'a mut T);
        impl<T: Transport> Drop for Abort<'_, T> {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        let (until, _) = self.bounded_deadline(
            (self.options.clock)(),
            self.options.last_words_timeout.get(),
        );
        let transport = Abort(&mut self.transport);
        poll_fn(|cx| transport.0.poll_failure(cx, until)).await
    }

    fn die(&mut self) {
        self.session.end();
        if let Some(atomic) = self.atomic.take() {
            let record = atomic.record();
            straumr_diagnostics::report!(straumr_diagnostics::Event::SftpUploadTemporaryRetained {
                confirmed: record.leftover == Leftover::Present
            });
            self.interrupted = Some(record);
        }
    }

    /// End the session over something that cannot be undone.
    fn give_up(&mut self, error: Error) -> Error {
        self.die();
        self.transport.abort();
        error
    }

    async fn wait(&mut self, id: RequestId) -> Result<(Op, Reply)> {
        loop {
            if let Some(reply) = self.session.take_reply(id) {
                return Ok((id.operation, reply));
            }
            self.step().await?;
        }
    }

    async fn call(&mut self, request: &Request<'_>) -> Result<(Op, Reply)> {
        let id = self.session.request(request)?;
        self.wait(id).await
    }

    /// Wait for a local reader or writer, and keep the connection moving
    /// meanwhile: the other end of it may be waiting for what was sent to
    /// arrive, and the server for its replies to be read.
    async fn local<R>(
        &mut self,
        operation: &'static str,
        mut poll: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<R>>,
    ) -> Result<R> {
        let (transport, session) = (&mut self.transport, &mut self.session);
        let deadline = self.deadline;
        let result = poll_fn(|cx| {
            if deadline.is_some_and(|hard| transport.poll_deadline(cx, hard).is_ready()) {
                return Poll::Ready(Err(Error::TimedOut(Timeout::Deadline)));
            }
            if let Err(error) = transport.pump(cx, session) {
                return Poll::Ready(Err(error));
            }
            poll(cx).map(Ok)
        })
        .await;
        match result {
            Ok(local) => local.map_err(|error| {
                Error::Local(std::io::Error::new(
                    error.kind(),
                    format!("{operation}: {error}"),
                ))
            }),
            Err(error) => Err(self.fail(error).await),
        }
    }

    /// Finish with whatever the last operation left behind.
    async fn settle(&mut self) -> Result<()> {
        self.transient.extend(self.closing.take());
        self.settle_requests().await
    }

    /// As [`Client::settle`], except for the file in `closing`.
    ///
    /// This can itself be dropped and started again: the state is updated in
    /// the same poll that takes a reply.
    async fn settle_requests(&mut self) -> Result<()> {
        if !self.is_usable() {
            return Err(Error::Disconnected);
        }
        self.settle_atomic().await?;
        if let Err(error) = self.release() {
            return Err(self.give_up(error));
        }
        // Queued after the close of the temporary file.
        if let Some(atomic) = &mut self.atomic {
            let request = Request::Remove {
                path: &atomic.temporary,
            };
            match self.session.request(&request) {
                Ok(id) => atomic.phase = Phase::Removing(id),
                Err(error) => return Err(self.give_up(error)),
            }
            self.settle_atomic().await?;
        }
        loop {
            while self.session.outstanding() > 0 {
                self.step().await?;
            }
            {
                let mut dropped = self
                    .dropped_files
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for _ in 0..CLOSE_RESERVE {
                    let Some(handle) = dropped.pop() else { break };
                    self.session.close_abandoned(&handle)?;
                }
            }
            if self.session.outstanding() == 0 {
                return Ok(());
            }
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

    /// Learn how the open request of an atomic upload ended. Afterwards either
    /// there is none, or it is in [`Phase::Owned`].
    async fn settle_atomic(&mut self) -> Result<()> {
        let id = match &self.atomic {
            None => return Ok(()),
            Some(atomic) => match atomic.phase {
                Phase::Owned => return Ok(()),
                Phase::Opening(id) | Phase::Committing(id) | Phase::Removing(id) => id,
            },
        };
        let (_, reply) = self.wait(id).await?;
        let Some(mut atomic) = self.atomic.take() else {
            return Ok(());
        };
        let code = match &reply {
            Reply::Status(status) => Some(status.code),
            _ => None,
        };
        let outcome = match (atomic.phase, reply) {
            (Phase::Opening(_), Reply::Handle(handle)) => {
                self.transient.push(handle);
                atomic.phase = Phase::Owned;
                self.atomic = Some(atomic);
                return Ok(());
            }
            // The open failed, so a file of that name is someone else's.
            (Phase::Opening(_), _) => (Publication::NotPublished, Leftover::None),
            (Phase::Committing(_), _) if code == Some(StatusCode::Ok) => {
                (Publication::Published, Leftover::None)
            }
            (Phase::Committing(_), _) => {
                atomic.phase = Phase::Owned;
                self.atomic = Some(atomic);
                return Ok(());
            }
            (Phase::Removing(_) | Phase::Owned, _) => {
                let gone = code.is_some_and(|code| code == StatusCode::Ok || code.means_absent());
                let leftover = if gone {
                    Leftover::None
                } else {
                    straumr_diagnostics::report!(
                        straumr_diagnostics::Event::SftpUploadTemporaryRetained { confirmed: true }
                    );
                    Leftover::Present
                };
                (Publication::NotPublished, leftover)
            }
        };
        self.interrupted = Some(atomic.outcome(outcome.0, outcome.1));
        Ok(())
    }

    /// Clean up after an operation that opened something.
    async fn finish<R>(&mut self, result: Result<R>) -> Result<R> {
        if !self.is_usable() {
            return result;
        }
        let settled = self.settle().await;
        let value = result?;
        settled.map(|()| value)
    }

    // Requests on paths.

    async fn simple(&mut self, path: &RemotePath, request: Request<'_>) -> Result<()> {
        self.settle().await?;
        ok(self.call(&request).await?, path)
    }

    async fn attrs(&mut self, path: &RemotePath, request: Request<'_>) -> Result<Attrs> {
        self.settle().await?;
        match self.call(&request).await? {
            (_, Reply::Attrs(attrs)) => Ok(attrs),
            other => Err(refused(other, path)),
        }
    }

    async fn name(&mut self, path: &RemotePath, request: Request<'_>) -> Result<RemotePath> {
        self.settle().await?;
        match self.call(&request).await? {
            // The session lets only a single name through.
            (_, Reply::Name(mut names)) if !names.is_empty() => {
                RemotePath::new(names.remove(0).filename)
                    .map_err(|_| Error::Protocol("invalid path in server reply".into()))
            }
            other => Err(refused(other, path)),
        }
    }

    pub(crate) async fn stat(&mut self, path: &RemotePath) -> Result<Attrs> {
        self.attrs(path, Request::Stat { path }).await
    }

    pub(crate) async fn lstat(&mut self, path: &RemotePath) -> Result<Attrs> {
        self.attrs(path, Request::Lstat { path }).await
    }

    pub(crate) async fn exists(&mut self, path: &RemotePath) -> Result<bool> {
        match self.stat(path).await {
            Ok(_) => Ok(true),
            Err(error) if error.is_not_found() => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn real_path(&mut self, path: &RemotePath) -> Result<RemotePath> {
        self.name(path, Request::RealPath { path }).await
    }

    pub(crate) async fn read_link(&mut self, path: &RemotePath) -> Result<SymlinkTarget> {
        self.name(path, Request::ReadLink { path })
            .await
            .map(SymlinkTarget::from_path)
    }

    pub(crate) async fn set_attrs(&mut self, path: &RemotePath, attrs: &Attrs) -> Result<()> {
        self.simple(path, Request::SetStat { path, attrs }).await
    }

    pub(crate) async fn remove_file(&mut self, path: &RemotePath) -> Result<()> {
        self.simple(path, Request::Remove { path }).await
    }

    pub(crate) async fn remove_dir(&mut self, path: &RemotePath) -> Result<()> {
        self.simple(path, Request::Rmdir { path }).await
    }

    pub(crate) async fn create_dir(&mut self, path: &RemotePath, mode: Option<Mode>) -> Result<()> {
        let attrs = mode.map(Attrs::with_permissions).unwrap_or_default();
        let request = Request::Mkdir {
            path,
            attrs: &attrs,
        };
        self.simple(path, request).await
    }

    pub(crate) async fn create_dir_all(&mut self, path: &RemotePath) -> Result<()> {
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
                    return Err(Error::NotADirectory { path: dir });
                }
            }
        }
        for dir in missing.into_iter().rev() {
            if let Err(error) = self.create_dir(&dir, None).await {
                // Somebody else may have made it in the meantime.
                let made = error.status().is_some()
                    && matches!(self.is_directory(&dir).await, Ok(Some(true)));
                if !made {
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn rename(&mut self, paths: PathPair<'_>) -> Result<()> {
        self.simple(paths.from, Request::Rename(paths)).await
    }

    pub(crate) async fn posix_rename(&mut self, paths: PathPair<'_>) -> Result<()> {
        self.simple(paths.from, Request::PosixRename(paths)).await
    }

    pub(crate) async fn hard_link(&mut self, paths: PathPair<'_>) -> Result<()> {
        self.simple(paths.from, Request::HardLink(paths)).await
    }

    pub(crate) async fn symlink(
        &mut self,
        target: &SymlinkTarget,
        link: &RemotePath,
    ) -> Result<()> {
        self.simple(link, Request::Symlink { target, link }).await
    }

    pub(crate) async fn stat_vfs(&mut self, path: &RemotePath) -> Result<StatVfs> {
        self.settle().await?;
        match self.call(&Request::StatVfs { path }).await? {
            (_, Reply::Extended(payload)) => StatVfs::decode(&payload),
            other => Err(refused(other, path)),
        }
    }

    // Directories.

    pub(crate) async fn read_dir(&mut self, path: &RemotePath) -> Result<Vec<DirEntry>> {
        self.settle().await?;
        let result = self.read_dir_inner(path).await;
        self.finish(result).await
    }

    async fn is_directory(&mut self, path: &RemotePath) -> Result<Option<bool>> {
        let result = match self.stat(path).await {
            Ok(attrs) if attrs.file_type.is_some() => return Ok(Some(attrs.is_dir())),
            Ok(_) => self.probe_directory(path).await,
            Err(error) => Err(error),
        };
        match result {
            Ok(()) => Ok(Some(true)),
            Err(error) if error.is_not_found() => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn probe_directory(&mut self, path: &RemotePath) -> Result<()> {
        self.settle().await?;
        self.open_directory(path).await?;
        self.finish(Ok(())).await
    }

    async fn open_directory(&mut self, path: &RemotePath) -> Result<Handle> {
        let handle = match self.call(&Request::OpenDir { path }).await? {
            (_, Reply::Handle(handle)) => handle,
            other => return Err(refused(other, path)),
        };
        self.transient.push(handle.clone());
        Ok(handle)
    }

    async fn read_dir_inner(&mut self, path: &RemotePath) -> Result<Vec<DirEntry>> {
        let handle = self.open_directory(path).await?;
        let mut entries = Vec::new();
        // Counted with `.` and `..`, or a server could send those for ever.
        let mut seen = 0_usize;
        let mut bytes = 0_usize;
        loop {
            let names = match self.call(&Request::ReadDir { handle: &handle }).await? {
                // OpenSSH's own client takes an empty answer as the end too.
                (_, Reply::Name(names)) if names.is_empty() => return Ok(entries),
                (_, Reply::Name(names)) => names,
                (_, Reply::Status(s)) if s.code == StatusCode::Eof => return Ok(entries),
                other => return Err(refused(other, path)),
            };
            seen = seen.saturating_add(names.len());
            if seen > self.options.max_entries.saturating_add(2) {
                return Err(Error::LimitExceeded(Limit::MaxEntries {
                    limit: self.options.max_entries,
                }));
            }
            for name in names {
                if name.filename == b"." || name.filename == b".." {
                    continue;
                }
                bytes += size_of::<DirEntry>() + name.filename.len();
                for record in name.attrs.extended.iter() {
                    bytes += size_of_val(record) + record.name.len() + record.data.len();
                }
                if bytes > MAX_LISTING {
                    return Err(Error::LimitExceeded(Limit::ListingBytes));
                }
                if entries.len() >= self.options.max_entries {
                    return Err(Error::LimitExceeded(Limit::MaxEntries {
                        limit: self.options.max_entries,
                    }));
                }
                entries.push(DirEntry {
                    name: RemoteName::new(name.filename)?,
                    attrs: name.attrs,
                });
            }
        }
    }

    // Open files.

    pub(crate) async fn open(
        &mut self,
        path: &RemotePath,
        options: OpenOptions,
        attrs: &Attrs,
    ) -> Result<RemoteFile> {
        self.settle().await?;
        match self
            .call(&Request::Open {
                path,
                options,
                attrs,
            })
            .await?
        {
            (_, Reply::Handle(handle)) => Ok(RemoteFile {
                handle,
                dropped_files: Some(Arc::downgrade(&self.dropped_files)),
                path: path.clone(),
            }),
            other => Err(refused(other, path)),
        }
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

    pub(crate) async fn file_attrs(&mut self, file: &RemoteFile) -> Result<Attrs> {
        self.check_file(file)?;
        self.settle().await?;
        let handle = &file.handle;
        match self.call(&Request::Fstat { handle }).await? {
            (_, Reply::Attrs(attrs)) => Ok(attrs),
            other => Err(refused(other, &file.path)),
        }
    }

    async fn simple_file(&mut self, file: &RemoteFile, request: Request<'_>) -> Result<()> {
        self.check_file(file)?;
        self.settle().await?;
        let reply = self.call(&request).await?;
        ok(reply, &file.path)
    }

    pub(crate) async fn set_file_attrs(&mut self, file: &RemoteFile, attrs: &Attrs) -> Result<()> {
        let handle = &file.handle;
        self.simple_file(file, Request::FsetStat { handle, attrs })
            .await
    }

    pub(crate) async fn sync_file(&mut self, file: &RemoteFile) -> Result<()> {
        let handle = &file.handle;
        self.simple_file(file, Request::Fsync { handle }).await
    }

    pub(crate) async fn close_file(&mut self, mut file: RemoteFile) -> Result<()> {
        self.check_file(&file)?;
        // Let go of a file whose own close was dropped, then keep this one
        // where the next operation finds it.
        self.transient
            .extend(self.closing.replace(file.handle.clone()));
        file.dropped_files = None;
        self.settle_requests().await?;
        self.closing = None;
        let handle = &file.handle;
        // If this future is dropped from here on, the handle is closed all the
        // same.
        let reply = self.call(&Request::Close { handle }).await?;
        ok(reply, &file.path)
    }

    pub(crate) async fn read_at(
        &mut self,
        file: &RemoteFile,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        self.check_file(file)?;
        self.settle().await?;
        let mut filled = 0;
        while filled < buf.len() {
            let request = Request::Read {
                handle: &file.handle,
                offset: advance(offset, filled as u64)?,
                len: u32::try_from(buf.len() - filled)
                    .unwrap_or(u32::MAX)
                    .min(self.read_chunk()),
            };
            match self.call(&request).await? {
                (_, Reply::Data(data)) => {
                    buf[filled..filled + data.len()].copy_from_slice(&data);
                    filled += data.len();
                    self.session.recycle(data);
                }
                (_, Reply::Status(s)) if s.code == StatusCode::Eof => break,
                other => return Err(refused(other, &file.path)),
            }
        }
        Ok(filled)
    }

    pub(crate) async fn write_at(
        &mut self,
        file: &RemoteFile,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.check_file(file)?;
        advance(offset, data.len() as u64)?;
        self.settle().await?;
        let mut offset = offset;
        for data in data.chunks(self.write_chunk()) {
            let request = Request::Write {
                handle: &file.handle,
                offset,
                data,
            };
            let reply = self.call(&request).await?;
            ok(reply, &file.path)?;
            offset += data.len() as u64;
        }
        Ok(())
    }

    // Transfers.

    fn window(&self) -> usize {
        self.options.window.get().min(MAX_OUTSTANDING / 2)
    }

    fn read_chunk(&self) -> u32 {
        let most = MAX_PACKET as u64 - OVERHEAD;
        let limit = self
            .limits
            .read
            .unwrap_or(u64::from(DEFAULT_CHUNK))
            .min(most);
        // At most MAX_PACKET, so it fits.
        u32::try_from(u64::from(self.options.chunk_size.get()).min(limit)).unwrap_or(u32::MAX)
    }

    fn write_chunk(&self) -> usize {
        let packet = self.limits.packet.unwrap_or(MAX_PACKET as u64);
        let packet = packet.min(MAX_PACKET as u64).saturating_sub(OVERHEAD);
        let limit = self
            .limits
            .write
            .unwrap_or(u64::from(DEFAULT_CHUNK))
            .min(packet);
        usize::try_from(u64::from(self.options.chunk_size.get()).min(limit.max(1)))
            .unwrap_or(usize::MAX)
    }

    /// Attributes of an open file, or none if the server cannot tell.
    async fn fstat_if_possible(&mut self, handle: &Handle, path: &RemotePath) -> Result<Attrs> {
        match self.call(&Request::Fstat { handle }).await? {
            (_, Reply::Attrs(attrs)) => Ok(attrs),
            // Servers without this request answer with either code.
            (_, Reply::Status(s))
                if s.code == StatusCode::Failure || s.code.means_unsupported() =>
            {
                Ok(Attrs::default())
            }
            other => Err(refused(other, path)),
        }
    }

    /// Read until `buf` is full or the source ends.
    async fn fill<S: Source>(&mut self, source: &mut S, buf: &mut [u8]) -> Result<usize> {
        let mut filled = 0;
        while filled < buf.len() {
            let rest = &mut buf[filled..];
            let room = rest.len();
            let count = self
                .local("reading the upload source", |cx| source.poll_read(cx, rest))
                .await?;
            if count > room {
                return Err(Error::Local(std::io::Error::other(
                    "the source claims to have read more than it was asked for",
                )));
            }
            if count == 0 {
                break;
            }
            filled += count;
        }
        Ok(filled)
    }

    /// Write `data`, moving `offset` along in the same poll as the sink
    /// accepts.
    async fn deliver<S: Sink>(
        &mut self,
        sink: &mut S,
        mut data: &[u8],
        offset: &mut u64,
    ) -> Result<()> {
        while !data.is_empty() {
            let count = self
                .local("writing the download sink", |cx| sink.poll_write(cx, data))
                .await?;
            if count == 0 || count > data.len() {
                return Err(Error::Local(std::io::ErrorKind::WriteZero.into()));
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
    ) -> Result<u64> {
        bind_checkpoint(&mut checkpoint.path, checkpoint.offset, path)?;
        self.settle().await?;
        let result = self.download_inner(path, sink, options, checkpoint).await;
        if result.as_ref().is_err_and(Error::invalidates_checkpoint) {
            *checkpoint = DownloadCheckpoint::default();
        }
        self.finish(result).await
    }

    async fn download_inner<S: Sink>(
        &mut self,
        path: &RemotePath,
        sink: &mut S,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<u64> {
        let attrs = Attrs::default();
        let request = Request::Open {
            path,
            options: OpenOptions::read(),
            attrs: &attrs,
        };
        let handle = match self.call(&request).await? {
            (_, Reply::Handle(handle)) => handle,
            other => return Err(refused(other, path)),
        };
        self.transient.push(handle.clone());

        let attrs = self.fstat_if_possible(&handle, path).await?;
        let now = (attrs.size, attrs.mtime());
        if checkpoint.offset > 0 {
            if (checkpoint.size, checkpoint.mtime) != now && !options.allow_changes {
                return Err(Error::Changed(Change::CheckpointMismatch));
            }
        } else {
            (checkpoint.size, checkpoint.mtime) = now;
        }
        let end = match options.length {
            Length::Stat => attrs.size,
            Length::UntilEof => None,
        };
        let limit = options.max_size.unwrap_or(u64::MAX);
        if end.unwrap_or(checkpoint.offset) > limit {
            return Err(Error::LimitExceeded(Limit::MaxSize { limit }));
        }
        if end.is_some_and(|end| checkpoint.offset > end) {
            return Err(Error::Changed(Change::ShorterThanCheckpoint));
        }

        // The slots cover the file from the checkpoint without a gap, in
        // order. A slot is freed only when its bytes are delivered, so early
        // replies to later slots cannot pile up beyond the window.
        struct Slot {
            offset: u64,
            len: u32,
            id: RequestId,
        }
        let chunk = self.read_chunk();
        let mut slots: VecDeque<Slot> = VecDeque::new();
        let mut next = checkpoint.offset;
        // With no size to go by, requests past the end are wasted: start slow.
        let mut window = if end.is_some() { self.window() } else { 1 };
        // One byte is asked for at the limit, to see that the file ends there.
        let last = end.unwrap_or_else(|| limit.saturating_add(1));
        loop {
            while slots.len() < window && next < last {
                let len = chunk.min(u32::try_from(last - next).unwrap_or(u32::MAX));
                let id = self.session.request(&Request::Read {
                    handle: &handle,
                    offset: next,
                    len,
                })?;
                slots.push_back(Slot {
                    offset: next,
                    len,
                    id,
                });
                next += u64::from(len);
            }
            let Some(slot) = slots.pop_front() else {
                break;
            };
            let data = match self.wait(slot.id).await? {
                (_, Reply::Data(data)) => data,
                (_, Reply::Status(s)) if s.code == StatusCode::Eof => {
                    if end.is_some() && !options.allow_changes {
                        return Err(Error::Changed(Change::EarlyEof));
                    }
                    break;
                }
                other => return Err(refused(other, path)),
            };
            // The session has checked that this is not more than was asked.
            let got = u32::try_from(data.len()).unwrap_or(u32::MAX);
            if got < slot.len {
                let (offset, len) = (slot.offset + u64::from(got), slot.len - got);
                let id = self.session.request(&Request::Read {
                    handle: &handle,
                    offset,
                    len,
                })?;
                slots.push_front(Slot { offset, len, id });
            }
            let room = limit.saturating_sub(slot.offset);
            let deliver = data.len().min(usize::try_from(room).unwrap_or(usize::MAX));
            self.deliver(sink, &data[..deliver], &mut checkpoint.offset)
                .await?;
            if deliver < data.len() {
                return Err(Error::LimitExceeded(Limit::MaxSize { limit }));
            }
            self.session.recycle(data);
            window = (window * 2).min(self.window());
        }
        if end.is_some() && !options.allow_changes {
            let after = self.fstat_if_possible(&handle, path).await?;
            if (after.size, after.mtime()) != now {
                return Err(Error::Changed(Change::DuringTransfer));
            }
        }
        // Last, because for an empty file this is what creates the local one.
        self.local("flushing the download sink", |cx| sink.poll_flush(cx))
            .await?;
        Ok(checkpoint.offset)
    }

    pub(crate) async fn upload<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<u64> {
        bind_checkpoint(&mut checkpoint.path, checkpoint.offset, path)?;
        if options.fsync {
            self.session.require_extension(Extension::FSYNC)?;
        }
        self.settle().await?;
        let result = self.upload_inner(path, source, options, checkpoint).await;
        if result.as_ref().is_err_and(Error::invalidates_checkpoint) {
            *checkpoint = UploadCheckpoint::default();
        }
        self.finish(result).await
    }

    async fn upload_inner<S: Source>(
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
        let request = Request::Open {
            path,
            options: open,
            attrs: &attrs,
        };
        let handle = match self.call(&request).await? {
            (_, Reply::Handle(handle)) => handle,
            other => return Err(refused(other, path)),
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
            let request = Request::FsetStat {
                handle: &handle,
                attrs: &attrs,
            };
            let reply = self.call(&request).await?;
            ok(reply, path)?;
        }
        self.send_file(path, &handle, source, options, &mut checkpoint.offset)
            .await?;
        Ok(checkpoint.offset)
    }

    /// Write the source to an open file and close it.
    async fn send_file<S: Source>(
        &mut self,
        path: &RemotePath,
        handle: &Handle,
        source: &mut S,
        options: &UploadOptions,
        acknowledged: &mut u64,
    ) -> Result<()> {
        let window = self.window();
        let mut buf = vec![0; self.write_chunk()];
        let mut writes: VecDeque<(RequestId, u64)> = VecDeque::new();
        let mut next = *acknowledged;
        let mut ended = false;
        loop {
            while !ended && writes.len() < window {
                let filled = self.fill(source, &mut buf).await?;
                ended = filled < buf.len();
                if filled == 0 {
                    break;
                }
                let end = advance(next, filled as u64)?;
                let id = self.session.request(&Request::Write {
                    handle,
                    offset: next,
                    data: &buf[..filled],
                })?;
                writes.push_back((id, filled as u64));
                next = end;
            }
            let Some((id, len)) = writes.pop_front() else {
                break;
            };
            let reply = self.wait(id).await?;
            ok(reply, path)?;
            *acknowledged += len;
        }

        if let Some(mode) = options.mode {
            // The mode given with the open is subject to the server's umask,
            // and ignored for a file that existed.
            let attrs = Attrs::with_permissions(mode);
            let request = Request::FsetStat {
                handle,
                attrs: &attrs,
            };
            let reply = self.call(&request).await?;
            ok(reply, path)?;
        }
        if options.fsync {
            let reply = self.call(&Request::Fsync { handle }).await?;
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
        let close = self.session.request(&Request::Close { handle })?;
        self.transient.retain(|other| other != handle);
        let reply = self.wait(close).await?;
        ok(reply, path)
    }

    pub(crate) async fn upload_atomic<S: Source>(
        &mut self,
        path: &RemotePath,
        source: &mut S,
        options: &UploadOptions,
    ) -> Result<u64> {
        if !options.exclusive {
            self.session.require_extension(Extension::POSIX_RENAME)?;
        }
        if options.fsync {
            self.session.require_extension(Extension::FSYNC)?;
        }
        let temporary = path.temporary(self.entropy.as_ref())?;
        self.settle().await?;
        self.interrupted = None;
        let result = self
            .upload_atomic_inner(path, temporary.clone(), source, options)
            .await;
        match self.finish(result).await {
            Err(source) if self.commit_unknown() => Err(Error::CommitUnknown {
                temporary,
                source: Box::new(source),
            }),
            result => result,
        }
    }

    fn commit_unknown(&self) -> bool {
        self.interrupted
            .as_ref()
            .is_some_and(|record| record.publication == Publication::Unknown)
    }

    async fn upload_atomic_inner<S: Source>(
        &mut self,
        path: &RemotePath,
        temporary: RemotePath,
        source: &mut S,
        options: &UploadOptions,
    ) -> Result<u64> {
        // With a mode to set at the end, nobody else may read it until then.
        let attrs = match options.mode {
            Some(_) => Attrs::with_permissions(Mode::new(0o600)),
            None => Attrs::default(),
        };
        let id = self.session.request(&Request::Open {
            path: &temporary,
            options: OpenOptions::write().create_new(),
            attrs: &attrs,
        })?;
        self.atomic = Some(Atomic {
            path: path.clone(),
            temporary: temporary.clone(),
            phase: Phase::Opening(id),
        });
        let handle = match self.wait(id).await? {
            (_, Reply::Handle(handle)) => handle,
            other => {
                self.atomic = None;
                return Err(refused(other, &temporary));
            }
        };
        self.transient.push(handle.clone());
        self.set_phase(Phase::Owned);

        let mut sent = 0;
        self.send_file(&temporary, &handle, source, options, &mut sent)
            .await?;

        // The protocol's own rename refuses to replace an existing target.
        let paths = PathPair {
            from: &temporary,
            to: path,
        };
        let id = self.session.request(&if options.exclusive {
            Request::Rename(paths)
        } else {
            Request::PosixRename(paths)
        })?;
        self.set_phase(Phase::Committing(id));
        let reply = self.wait(id).await?;
        match ok(reply, path) {
            Ok(()) => {
                self.atomic = None;
                Ok(sent)
            }
            Err(error) => {
                self.set_phase(Phase::Owned);
                Err(error)
            }
        }
    }

    fn set_phase(&mut self, phase: Phase) {
        if let Some(atomic) = &mut self.atomic {
            atomic.phase = phase;
        }
    }

    // Ending.

    pub(crate) async fn close(&mut self) -> Result<()> {
        let result = self.settle().await;
        if !self.is_usable() {
            return result;
        }
        let (until, _) =
            self.bounded_deadline((self.options.clock)(), self.options.shutdown_timeout.get());
        let (transport, session) = (&mut self.transport, &mut self.session);
        poll_fn(|cx| transport.poll_close(cx, session, until)).await;
        self.die();
        self.transport.abort();
        result
    }

    pub(crate) fn abort(&mut self) {
        self.die();
        self.transport.abort();
    }
}

fn advance(offset: u64, by: u64) -> Result<u64> {
    offset
        .checked_add(by)
        .ok_or(Error::LimitExceeded(Limit::Offset))
}

fn bind_checkpoint(bound: &mut Option<RemotePath>, offset: u64, path: &RemotePath) -> Result<()> {
    if bound.is_none() && offset == 0 {
        *bound = Some(path.clone());
    } else if bound.as_ref() != Some(path) {
        return Err(Error::CheckpointMismatch);
    }
    Ok(())
}

fn ok(answer: (Op, Reply), path: &RemotePath) -> Result<()> {
    match answer {
        (_, Reply::Status(s)) if s.code == StatusCode::Ok => Ok(()),
        other => Err(refused(other, path)),
    }
}

/// The session lets through only fitting replies, so this is a status.
fn refused((operation, reply): (Op, Reply), path: &RemotePath) -> Error {
    match reply {
        Reply::Status(s) => Error::Status {
            code: s.code,
            message: sanitize_line(&s.message),
            operation,
            path: path.clone(),
        },
        _ => Error::Protocol(format!("an unfit reply to {operation}")),
    }
}
