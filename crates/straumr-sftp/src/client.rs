//! The operations, written once for every driver.
//!
//! An operation can end at any await point: by an error, or because its future
//! was dropped. Nothing that needs cleaning up is therefore held in a local
//! variable. Open handles are in `transient`, an atomic upload is in `atomic`,
//! and the session knows every request. The next operation starts with
//! [`Client::settle`], which closes, removes and waits until the server has
//! answered everything, so no old request can overlap a new one.

use crate::limits::{MAX_LISTING, OVERHEAD, checked_deadline};

use std::collections::VecDeque;
use std::future::poll_fn;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use crate::error::{Error, Failure, Result, sanitize_line};
use crate::session::{MAX_OUTSTANDING, RequestId, Session};
use crate::transport::{Sink, Source, StepError, Transport};
use crate::types::{
    DirEntry, DownloadCheckpoint, DownloadOptions, InterruptedUpload, Leftover, Length,
    Publication, RemoteFile, RemoteName, SessionOptions, UploadCheckpoint, UploadOptions,
};
use crate::wire::{
    Attrs, Extension, Limits, MAX_PACKET, Reply, Request, StatVfs, check_path, open, status,
};

const DEADLINE: &str = "the deadline for the session has passed";

#[derive(Debug)]
struct Atomic {
    path: Vec<u8>,
    temporary: Vec<u8>,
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

type Entropy = dyn Fn(&mut [u8]) -> Result<()> + Send + Sync;

pub(crate) struct Client<T> {
    pub(crate) entropy: Box<Entropy>,
    session: Session,
    transport: T,
    options: SessionOptions,
    limits: Limits,
    id: u64,
    dead: bool,
    /// Handles opened by an operation for its own use.
    transient: Vec<Vec<u8>>,
    /// The handle of a file being closed, until the close is queued.
    closing: Option<Vec<u8>>,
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
        is_ssh: bool,
    ) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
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
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            dead: false,
            transient: Vec::new(),
            closing: None,
            atomic: None,
            interrupted: None,
            deadline: Some(deadline),
            idle_left: options.connect_timeout,
            options,
        };
        match client.handshake().await {
            Ok(()) => {
                client.deadline = None;
                client.idle_left = client.options.idle_timeout;
                Ok(client)
            }
            Err(Error::TimedOut(_)) => Err(Error::TimedOut("connecting to the server")),
            // After the server has spoken SFTP, its messages can no longer be
            // those of ssh about the login.
            Err(Error::Closed(failure)) if client.session.is_ready() => {
                Err(Error::Connect(failure))
            }
            Err(Error::Closed(failure)) => Err(crate::ssh::startup_error(is_ssh, failure)),
            Err(error) => Err(error),
        }
    }

    async fn handshake(&mut self) -> Result<()> {
        while !self.session.is_ready() {
            self.step().await?;
        }
        if self.supports(Extension::LIMITS) {
            // A server may list the extension and still refuse the request.
            if let Reply::Extended(payload) = self.call(&Request::Limits).await? {
                self.limits = Limits::decode(&payload)?;
            }
        }
        Ok(())
    }

    pub(crate) fn extensions(&self) -> &[(Vec<u8>, Vec<u8>)] {
        self.session.extensions()
    }

    pub(crate) fn limits(&self) -> Limits {
        self.limits
    }

    pub(crate) fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.deadline = deadline;
    }

    pub(crate) fn is_usable(&self) -> bool {
        !self.dead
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
        if self.dead {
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
                    self.options.idle_timeout
                };
                return Ok(());
            }
            Err(StepError::Deadline) if hard_expires_first => Error::TimedOut(DEADLINE),
            Err(StepError::Deadline) => Error::TimedOut("no progress from the server"),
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
        let (until, _) =
            self.bounded_deadline((self.options.clock)(), self.options.last_words_timeout);
        let transport = Abort(&mut self.transport);
        poll_fn(|cx| transport.0.poll_failure(cx, until)).await
    }

    fn die(&mut self) {
        self.dead = true;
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

    async fn wait(&mut self, id: RequestId) -> Result<Reply> {
        loop {
            if let Some(reply) = self.session.take_reply(id) {
                return Ok(reply);
            }
            self.step().await?;
        }
    }

    async fn call(&mut self, request: &Request<'_>) -> Result<Reply> {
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
                return Poll::Ready(Err(Error::TimedOut(DEADLINE)));
            }
            if let Err(error) = transport.pump(cx, session) {
                return Poll::Ready(Err(error));
            }
            poll(cx).map_err(|error| {
                Error::Local(std::io::Error::new(
                    error.kind(),
                    format!("{operation}: {error}"),
                ))
            })
        })
        .await;
        match result {
            Err(error) if error.is_fatal() => Err(self.fail(error).await),
            result => result,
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
        if self.dead {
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
        while self.session.outstanding() > 0 {
            self.step().await?;
        }
        Ok(())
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
        let reply = self.wait(id).await?;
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
            (Phase::Committing(_), _) if code == Some(status::OK) => {
                (Publication::Published, Leftover::None)
            }
            (Phase::Committing(_), _) => {
                atomic.phase = Phase::Owned;
                self.atomic = Some(atomic);
                return Ok(());
            }
            (Phase::Removing(_) | Phase::Owned, _) => {
                let gone = matches!(code, Some(status::OK | status::NO_SUCH_FILE));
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
        if self.dead {
            return result;
        }
        let settled = self.settle().await;
        let value = result?;
        settled.map(|()| value)
    }

    // Requests on paths.

    /// A request that succeeds or fails.
    async fn simple(
        &mut self,
        name: &'static str,
        path: &[u8],
        request: Request<'_>,
    ) -> Result<()> {
        self.settle().await?;
        let reply = self.call(&request).await?;
        ok(reply, name, &show(path))
    }

    // The public wire encoder must check paths from independent callers.
    // Validate here too so an invalid high-level call never settles requests
    // left behind by another operation.
    async fn path_reply(&mut self, path: &[u8], request: Request<'_>) -> Result<Reply> {
        check_path(path)?;
        self.settle().await?;
        self.call(&request).await
    }

    async fn attrs(
        &mut self,
        name: &'static str,
        path: &[u8],
        request: Request<'_>,
    ) -> Result<Attrs> {
        match self.path_reply(path, request).await? {
            Reply::Attrs(attrs) => Ok(attrs),
            other => Err(refused(other, name, &show(path))),
        }
    }

    async fn name(
        &mut self,
        name: &'static str,
        path: &[u8],
        request: Request<'_>,
    ) -> Result<Vec<u8>> {
        match self.path_reply(path, request).await? {
            // The session lets only a single name through.
            Reply::Name(mut names) if !names.is_empty() => Ok(names.remove(0).filename),
            other => Err(refused(other, name, &show(path))),
        }
    }

    pub(crate) async fn stat(&mut self, path: &[u8]) -> Result<Attrs> {
        self.attrs("stat", path, Request::Stat { path }).await
    }

    pub(crate) async fn lstat(&mut self, path: &[u8]) -> Result<Attrs> {
        self.attrs("lstat", path, Request::Lstat { path }).await
    }

    pub(crate) async fn exists(&mut self, path: &[u8]) -> Result<bool> {
        match self.stat(path).await {
            Ok(_) => Ok(true),
            Err(error) if error.is_not_found() => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn real_path(&mut self, path: &[u8]) -> Result<Vec<u8>> {
        self.name("realpath", path, Request::RealPath { path })
            .await
    }

    pub(crate) async fn read_link(&mut self, path: &[u8]) -> Result<Vec<u8>> {
        self.name("readlink", path, Request::ReadLink { path })
            .await
    }

    pub(crate) async fn set_attrs(&mut self, path: &[u8], attrs: &Attrs) -> Result<()> {
        check_path(path)?;
        self.simple("setstat", path, Request::SetStat { path, attrs })
            .await
    }

    pub(crate) async fn remove_file(&mut self, path: &[u8]) -> Result<()> {
        check_path(path)?;
        self.simple("remove", path, Request::Remove { path }).await
    }

    pub(crate) async fn remove_dir(&mut self, path: &[u8]) -> Result<()> {
        check_path(path)?;
        self.simple("rmdir", path, Request::Rmdir { path }).await
    }

    pub(crate) async fn create_dir(&mut self, path: &[u8], mode: Option<u32>) -> Result<()> {
        check_path(path)?;
        let attrs = mode.map(Attrs::with_permissions).unwrap_or_default();
        let request = Request::Mkdir {
            path,
            attrs: &attrs,
        };
        self.simple("mkdir", path, request).await
    }

    pub(crate) async fn create_dir_all(&mut self, path: &[u8]) -> Result<()> {
        check_path(path)?;
        // Every prefix that ends before a slash, and the path itself.
        let ends = (1..path.len())
            .filter(|&at| path[at] == b'/' && path[at - 1] != b'/')
            .chain([path.len()]);
        // Look for the deepest directory that exists before making any: a
        // server may hide the upper levels or refuse to make them.
        let mut missing = Vec::new();
        for end in ends.collect::<Vec<_>>().into_iter().rev() {
            match self.stat(&path[..end]).await {
                Ok(attrs) if attrs.is_dir() => break,
                Ok(attrs) if attrs.permissions.is_none() => {
                    match self.probe_directory(&path[..end]).await {
                        Ok(()) => break,
                        Err(error) if error.is_not_found() => missing.push(end),
                        Err(error) => return Err(error),
                    }
                }
                Ok(_) => {
                    return Err(Error::Status {
                        code: status::FAILURE,
                        message: "exists and is not a directory".to_owned(),
                        operation: "mkdir",
                        path: show(&path[..end]),
                    });
                }
                Err(error) if error.is_not_found() => missing.push(end),
                Err(error) => return Err(error),
            }
        }
        for end in missing.into_iter().rev() {
            if let Err(error) = self.create_dir(&path[..end], None).await {
                // Somebody else may have made it in the meantime.
                let made = error.status().is_some()
                    && match self.stat(&path[..end]).await {
                        Ok(attrs) if attrs.is_dir() => true,
                        Ok(attrs) if attrs.permissions.is_none() => {
                            self.probe_directory(&path[..end]).await.is_ok()
                        }
                        _ => false,
                    };
                if !made {
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn rename(&mut self, from: &[u8], to: &[u8]) -> Result<()> {
        check_path(from)?;
        check_path(to)?;
        self.simple("rename", from, Request::Rename { from, to })
            .await
    }

    pub(crate) async fn posix_rename(&mut self, from: &[u8], to: &[u8]) -> Result<()> {
        check_path(from)?;
        check_path(to)?;
        self.need(Extension::POSIX_RENAME)?;
        self.simple("posix-rename", from, Request::PosixRename { from, to })
            .await
    }

    pub(crate) async fn hard_link(&mut self, from: &[u8], to: &[u8]) -> Result<()> {
        check_path(from)?;
        check_path(to)?;
        self.need(Extension::HARDLINK)?;
        self.simple("hardlink", from, Request::HardLink { from, to })
            .await
    }

    pub(crate) async fn symlink(&mut self, target: &[u8], link: &[u8]) -> Result<()> {
        check_path(target)?;
        check_path(link)?;
        self.simple("symlink", link, Request::Symlink { target, link })
            .await
    }

    pub(crate) async fn stat_vfs(&mut self, path: &[u8]) -> Result<StatVfs> {
        check_path(path)?;
        self.need(Extension::STATVFS)?;
        self.settle().await?;
        match self.call(&Request::StatVfs { path }).await? {
            Reply::Extended(payload) => StatVfs::decode(&payload),
            other => Err(refused(other, "statvfs", &show(path))),
        }
    }

    fn supports(&self, extension: Extension) -> bool {
        self.session
            .supports(extension.name.as_bytes(), extension.version)
    }

    fn need(&self, extension: Extension) -> Result<()> {
        let name = extension.name;
        if self.supports(extension) {
            Ok(())
        } else {
            Err(Error::Unsupported(name))
        }
    }

    // Directories.

    pub(crate) async fn read_dir(&mut self, path: &[u8]) -> Result<Vec<DirEntry>> {
        check_path(path)?;
        self.settle().await?;
        let result = self.read_dir_inner(path).await;
        self.finish(result).await
    }

    async fn probe_directory(&mut self, path: &[u8]) -> Result<()> {
        self.settle().await?;
        self.open_directory(path).await?;
        self.finish(Ok(())).await
    }

    async fn open_directory(&mut self, path: &[u8]) -> Result<Vec<u8>> {
        let handle = match self.call(&Request::OpenDir { path }).await? {
            Reply::Handle(handle) => handle,
            other => return Err(refused(other, "opendir", &show(path))),
        };
        self.transient.push(handle.clone());
        Ok(handle)
    }

    async fn read_dir_inner(&mut self, path: &[u8]) -> Result<Vec<DirEntry>> {
        let handle = self.open_directory(path).await?;
        let mut entries = Vec::new();
        // Counted with `.` and `..`, or a server could send those for ever.
        let mut seen = 0_usize;
        let mut bytes = 0_usize;
        loop {
            let names = match self.call(&Request::ReadDir { handle: &handle }).await? {
                // OpenSSH's own client takes an empty answer as the end too.
                Reply::Name(names) if names.is_empty() => return Ok(entries),
                Reply::Name(names) => names,
                Reply::Status(s) if s.code == status::EOF => return Ok(entries),
                other => return Err(refused(other, "readdir", &show(path))),
            };
            seen = seen.saturating_add(names.len());
            if seen > self.options.max_entries.saturating_add(2) {
                return Err(Error::LimitExceeded("too many entries in a directory"));
            }
            for name in names {
                if name.filename == b"." || name.filename == b".." {
                    continue;
                }
                bytes += size_of::<DirEntry>() + name.filename.len();
                for (key, value) in &name.attrs.extended {
                    bytes += size_of_val(key) + key.len() + size_of_val(value) + value.len();
                }
                if bytes > MAX_LISTING {
                    return Err(Error::LimitExceeded(
                        "directory listing exceeds its byte budget",
                    ));
                }
                if entries.len() >= self.options.max_entries {
                    return Err(Error::LimitExceeded("too many entries in a directory"));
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
        path: &[u8],
        flags: u32,
        attrs: &Attrs,
    ) -> Result<RemoteFile> {
        check_path(path)?;
        self.settle().await?;
        match self.call(&Request::Open { path, flags, attrs }).await? {
            Reply::Handle(handle) => Ok(RemoteFile {
                handle,
                session: self.id,
                path: show(path),
            }),
            other => Err(refused(other, "open", &show(path))),
        }
    }

    fn check_file(&self, file: &RemoteFile) -> Result<()> {
        if file.session == self.id {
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
            Reply::Attrs(attrs) => Ok(attrs),
            other => Err(refused(other, "fstat", &file.path)),
        }
    }

    async fn simple_file(
        &mut self,
        name: &'static str,
        file: &RemoteFile,
        request: Request<'_>,
    ) -> Result<()> {
        self.check_file(file)?;
        self.settle().await?;
        let reply = self.call(&request).await?;
        ok(reply, name, &file.path)
    }

    pub(crate) async fn set_file_attrs(&mut self, file: &RemoteFile, attrs: &Attrs) -> Result<()> {
        let handle = &file.handle;
        self.simple_file("fsetstat", file, Request::FsetStat { handle, attrs })
            .await
    }

    pub(crate) async fn sync_file(&mut self, file: &RemoteFile) -> Result<()> {
        self.need(Extension::FSYNC)?;
        let handle = &file.handle;
        self.simple_file("fsync", file, Request::Fsync { handle })
            .await
    }

    pub(crate) async fn close_file(&mut self, file: RemoteFile) -> Result<()> {
        self.check_file(&file)?;
        // Let go of a file whose own close was dropped, then keep this one
        // where the next operation finds it.
        self.transient
            .extend(self.closing.replace(file.handle.clone()));
        self.settle_requests().await?;
        self.closing = None;
        let handle = &file.handle;
        // If this future is dropped from here on, the handle is closed all the
        // same.
        let reply = self.call(&Request::Close { handle }).await?;
        ok(reply, "close", &file.path)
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
                Reply::Data(data) => {
                    buf[filled..filled + data.len()].copy_from_slice(&data);
                    filled += data.len();
                    self.session.recycle(data);
                }
                Reply::Status(s) if s.code == status::EOF => break,
                other => return Err(refused(other, "read", &file.path)),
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
        self.settle().await?;
        let mut offset = offset;
        for data in data.chunks(self.write_chunk()) {
            let request = Request::Write {
                handle: &file.handle,
                offset,
                data,
            };
            let reply = self.call(&request).await?;
            ok(reply, "write", &file.path)?;
            offset = advance(offset, data.len() as u64)?;
        }
        Ok(())
    }

    // Transfers.

    fn window(&self) -> usize {
        self.options.window.clamp(1, MAX_OUTSTANDING / 2)
    }

    fn read_chunk(&self) -> u32 {
        let most = MAX_PACKET as u64 - OVERHEAD;
        let limit = self
            .limits
            .read
            .unwrap_or(u64::from(crate::limits::DEFAULT_CHUNK))
            .min(most);
        // At most MAX_PACKET, so it fits.
        u32::try_from(u64::from(self.options.chunk_size).clamp(1, limit)).unwrap_or(u32::MAX)
    }

    fn write_chunk(&self) -> usize {
        let packet = self.limits.packet.unwrap_or(MAX_PACKET as u64);
        let packet = packet.min(MAX_PACKET as u64).saturating_sub(OVERHEAD);
        let limit = self
            .limits
            .write
            .unwrap_or(u64::from(crate::limits::DEFAULT_CHUNK))
            .min(packet);
        usize::try_from(u64::from(self.options.chunk_size).clamp(1, limit.max(1)))
            .unwrap_or(usize::MAX)
    }

    /// Attributes of an open file, or none if the server cannot tell.
    async fn fstat_if_possible(&mut self, handle: &[u8], path: &[u8]) -> Result<Attrs> {
        match self.call(&Request::Fstat { handle }).await? {
            Reply::Attrs(attrs) => Ok(attrs),
            // Servers without this request answer with either code.
            Reply::Status(s) if matches!(s.code, status::FAILURE | status::OP_UNSUPPORTED) => {
                Ok(Attrs::default())
            }
            other => Err(refused(other, "fstat", &show(path))),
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
        path: &[u8],
        sink: &mut S,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<u64> {
        check_path(path)?;
        if checkpoint.path.is_empty() && checkpoint.offset == 0 {
            checkpoint.path = path.to_vec();
        } else if checkpoint.path != path {
            return Err(Error::CheckpointMismatch);
        }
        self.settle().await?;
        let result = self.download_inner(path, sink, options, checkpoint).await;
        if let Err(Error::Changed(_)) = result {
            *checkpoint = DownloadCheckpoint::default();
        }
        self.finish(result).await
    }

    async fn download_inner<S: Sink>(
        &mut self,
        path: &[u8],
        sink: &mut S,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<u64> {
        const TOO_LARGE: Error = Error::LimitExceeded("the file is larger than the caller allows");
        let attrs = Attrs::default();
        let request = Request::Open {
            path,
            flags: open::READ,
            attrs: &attrs,
        };
        let handle = match self.call(&request).await? {
            Reply::Handle(handle) => handle,
            other => return Err(refused(other, "open", &show(path))),
        };
        self.transient.push(handle.clone());

        let attrs = self.fstat_if_possible(&handle, path).await?;
        let now = (attrs.size, attrs.mtime());
        if checkpoint.offset > 0 {
            if (checkpoint.size, checkpoint.mtime) != now && !options.allow_changes {
                return Err(Error::Changed(
                    "its size or time differs from the checkpoint".to_owned(),
                ));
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
            return Err(TOO_LARGE);
        }
        if end.is_some_and(|end| checkpoint.offset > end) {
            return Err(Error::Changed(
                "it is shorter than the checkpoint".to_owned(),
            ));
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
                Reply::Data(data) => data,
                Reply::Status(s) if s.code == status::EOF => {
                    if end.is_some() && !options.allow_changes {
                        return Err(Error::Changed("it ended before its size".to_owned()));
                    }
                    break;
                }
                other => return Err(refused(other, "read", &show(path))),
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
                return Err(TOO_LARGE);
            }
            self.session.recycle(data);
            window = (window * 2).min(self.window());
        }
        if end.is_some() && !options.allow_changes {
            let after = self.fstat_if_possible(&handle, path).await?;
            if (after.size, after.mtime()) != now {
                return Err(Error::Changed("during the transfer".to_owned()));
            }
        }
        // Last, because for an empty file this is what creates the local one.
        self.local("flushing the download sink", |cx| sink.poll_flush(cx))
            .await?;
        Ok(checkpoint.offset)
    }

    pub(crate) async fn upload<S: Source>(
        &mut self,
        path: &[u8],
        source: &mut S,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<u64> {
        check_path(path)?;
        if checkpoint.path.is_empty() && checkpoint.offset == 0 {
            checkpoint.path = path.to_vec();
        } else if checkpoint.path != path {
            return Err(Error::CheckpointMismatch);
        }
        if options.fsync {
            self.need(Extension::FSYNC)?;
        }
        self.settle().await?;
        let result = self.upload_inner(path, source, options, checkpoint).await;
        // After a wrong size, what was acknowledged cannot be relied on.
        if let Err(Error::Changed(_) | Error::SizeMismatch { .. }) = result {
            *checkpoint = UploadCheckpoint::default();
        }
        self.finish(result).await
    }

    async fn upload_inner<S: Source>(
        &mut self,
        path: &[u8],
        source: &mut S,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<u64> {
        // Nothing may be acknowledged yet, but an exclusive open cannot be
        // repeated.
        let resumed = checkpoint.offset > 0 || (options.exclusive && checkpoint.created);
        let mut flags = open::WRITE;
        if !resumed {
            flags |= open::CREATE | open::TRUNCATE;
            if options.exclusive {
                flags |= open::EXCLUSIVE;
            }
        }
        let attrs = options
            .mode
            .map(Attrs::with_permissions)
            .unwrap_or_default();
        let request = Request::Open {
            path,
            flags,
            attrs: &attrs,
        };
        let handle = match self.call(&request).await? {
            Reply::Handle(handle) => handle,
            other => return Err(refused(other, "open", &show(path))),
        };
        self.transient.push(handle.clone());
        checkpoint.created = true;
        if resumed {
            let size = self
                .fstat_if_possible(&handle, path)
                .await?
                .size
                .ok_or(Error::Unsupported("stating the size of an open file"))?;
            if size < checkpoint.offset {
                return Err(Error::Changed(
                    "it is shorter than the checkpoint".to_owned(),
                ));
            }
            // Writes past the checkpoint may have left gaps. Drop them.
            let attrs = Attrs::with_size(checkpoint.offset);
            let request = Request::FsetStat {
                handle: &handle,
                attrs: &attrs,
            };
            let reply = self.call(&request).await?;
            ok(reply, "truncate", &show(path))?;
        }
        self.send_file(path, &handle, source, options, &mut checkpoint.offset)
            .await?;
        Ok(checkpoint.offset)
    }

    /// Write the source to an open file and close it.
    async fn send_file<S: Source>(
        &mut self,
        path: &[u8],
        handle: &[u8],
        source: &mut S,
        options: &UploadOptions,
        acknowledged: &mut u64,
    ) -> Result<()> {
        let shown = show(path);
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
                let id = self.session.request(&Request::Write {
                    handle,
                    offset: next,
                    data: &buf[..filled],
                })?;
                writes.push_back((id, filled as u64));
                next = advance(next, filled as u64)?;
            }
            let Some((id, len)) = writes.pop_front() else {
                break;
            };
            let reply = self.wait(id).await?;
            ok(reply, "write", &shown)?;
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
            ok(reply, "chmod", &shown)?;
        }
        if options.fsync {
            let reply = self.call(&Request::Fsync { handle }).await?;
            ok(reply, "fsync", &shown)?;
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
        ok(reply, "close", &shown)
    }

    pub(crate) async fn upload_atomic<S: Source>(
        &mut self,
        path: &[u8],
        source: &mut S,
        options: &UploadOptions,
    ) -> Result<u64> {
        check_path(path)?;
        if !options.exclusive {
            self.need(Extension::POSIX_RENAME)?;
        }
        if options.fsync {
            self.need(Extension::FSYNC)?;
        }
        let temporary = temporary_name(path, self.entropy.as_ref())?;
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
        path: &[u8],
        temporary: Vec<u8>,
        source: &mut S,
        options: &UploadOptions,
    ) -> Result<u64> {
        // With a mode to set at the end, nobody else may read it until then.
        let attrs = match options.mode {
            Some(_) => Attrs::with_permissions(0o600),
            None => Attrs::default(),
        };
        let id = self.session.request(&Request::Open {
            path: &temporary,
            flags: open::WRITE | open::CREATE | open::EXCLUSIVE,
            attrs: &attrs,
        })?;
        self.atomic = Some(Atomic {
            path: path.to_vec(),
            temporary: temporary.clone(),
            phase: Phase::Opening(id),
        });
        let handle = match self.wait(id).await? {
            Reply::Handle(handle) => handle,
            other => {
                self.atomic = None;
                return Err(refused(other, "open", &show(&temporary)));
            }
        };
        self.transient.push(handle.clone());
        self.set_phase(Phase::Owned);

        let mut sent = 0;
        self.send_file(&temporary, &handle, source, options, &mut sent)
            .await?;

        // The protocol's own rename refuses to replace an existing target.
        let (from, to) = (temporary.as_slice(), path);
        let id = self.session.request(&if options.exclusive {
            Request::Rename { from, to }
        } else {
            Request::PosixRename { from, to }
        })?;
        self.set_phase(Phase::Committing(id));
        let reply = self.wait(id).await?;
        match ok(reply, "rename to", &show(path)) {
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
        if self.dead {
            return result;
        }
        let (until, _) =
            self.bounded_deadline((self.options.clock)(), self.options.shutdown_timeout);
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
        .ok_or(Error::LimitExceeded("a file offset beyond 64 bits"))
}

fn show(path: &[u8]) -> String {
    sanitize_line(path)
}

fn ok(reply: Reply, operation: &'static str, path: &str) -> Result<()> {
    match reply {
        Reply::Status(s) if s.code == status::OK => Ok(()),
        other => Err(refused(other, operation, path)),
    }
}

/// The session lets through only fitting replies, so this is a status.
fn refused(reply: Reply, operation: &'static str, path: &str) -> Error {
    match reply {
        Reply::Status(s) => Error::Status {
            code: s.code,
            message: sanitize_line(&s.message),
            operation,
            path: path.to_owned(),
        },
        _ => Error::Protocol(format!("an unfit reply to {operation}")),
    }
}

/// A name in the directory of `path` that nobody can guess.
fn temporary_name(path: &[u8], entropy: &Entropy) -> Result<Vec<u8>> {
    let cut = path.iter().rposition(|&b| b == b'/').map_or(0, |at| at + 1);
    if matches!(&path[cut..], b"" | b"." | b"..") {
        return Err(Error::InvalidPath("it does not name a file"));
    }
    let mut name = path[..cut].to_vec();
    let mut bytes = [0; 16];
    entropy(&mut bytes)?;
    let tag = format!(".straumr-{:032x}.part", u128::from_be_bytes(bytes));
    name.extend_from_slice(tag.as_bytes());
    Ok(name)
}
