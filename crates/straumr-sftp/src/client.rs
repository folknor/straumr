//! The operations, written once for every driver.
//!
//! An operation can end at any await point: by an error, or because its future
//! was dropped. Nothing that needs cleaning up is therefore held in a local
//! variable. Open handles are in `transient`, an atomic upload is in `atomic`,
//! and the session knows every request. The next operation starts with
//! [`Client::settle`], which closes, removes and waits until the server has
//! answered everything, so no old request can overlap a new one.

use crate::types::DEFAULT_CHUNK;

#[path = "atomic.rs"]
mod atomic;
#[path = "transfer/mod.rs"]
mod transfer;
use atomic::Atomic;
use std::future::poll_fn;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use straumr_time::Deadline;

use crate::error::{Capability, Change, Error, Failure, Limit, Op, Result, Timeout, sanitize_line};
use crate::model::{Attrs, Handle, Limits, Mode, OpenOptions, StatVfs};
use crate::proto::{Extension, Extensions, MAX_PACKET, Status, StatusCode};
use crate::session::{CLOSE_RESERVE, Call, MAX_OUTSTANDING, Session, Ticket, calls};
use crate::transport::{Sink, Source, StepError, Transport};
use crate::types::{
    DirEntry, DownloadCheckpoint, DownloadOptions, InterruptedUpload, Leftover, Length,
    Publication, RemoteFile, SessionOptions, UploadCheckpoint, UploadOptions,
};
use crate::{PathPair, RemoteName, RemotePath, SymlinkTarget};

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
    /// On the driver's clock, as every time here.
    deadline: Deadline,
    /// What is left of the idle timeout since the last progress. Only
    /// [`Client::account`] changes it once the session has started.
    idle_left: Duration,
    /// Replies completed and bytes written when progress was last looked for.
    counted: (u64, u64),
}

/// A wait of the driver. However it ends, dropped futures included, no timer
/// outlives it, and with `since` the time spent counts as idle.
struct Wait<'a, T: Transport> {
    client: &'a mut Client<T>,
    since: Option<Instant>,
}

impl<T: Transport> Drop for Wait<'_, T> {
    fn drop(&mut self) {
        self.client.transport.disarm();
        if let Some(since) = self.since {
            let spent = self.client.transport.now().saturating_duration_since(since);
            self.client.account(spent);
        }
    }
}

impl<T: Transport> Client<T> {
    pub(crate) async fn start(
        transport: T,
        options: SessionOptions,
        deadline: Deadline,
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
            deadline,
            idle_left: options.connect_timeout.get(),
            counted: (0, 0),
            options,
        };
        let result = client.handshake().await;
        let log = startup.and_then(crate::ssh::Startup::finish);
        match result {
            Ok(()) => {
                client.deadline = Deadline::NEVER;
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
            if let (_, Ok(limits)) = self.call(calls::limits()).await? {
                self.limits = limits;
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

    pub(crate) fn set_deadline(&mut self, timeout: Duration) {
        self.deadline = Deadline::after(self.transport.now(), timeout);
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
        self.idle_left = if std::mem::replace(&mut self.counted, now) == now {
            self.idle_left.saturating_sub(spent)
        } else {
            self.options.idle_timeout.get()
        };
    }

    /// One round of I/O. Any failure ends the session.
    async fn step(&mut self) -> Result<()> {
        if !self.is_usable() {
            return Err(Error::Disconnected);
        }
        // What arrived while a local reader or writer was waited for.
        self.account(Duration::ZERO);
        let started = self.transport.now();
        let (deadline, hard_expires_first) = self.bounded_deadline(started, self.idle_left);
        let result = {
            let wait = Wait {
                client: self,
                since: Some(started),
            };
            poll_fn(|cx| {
                let client = &mut *wait.client;
                client
                    .transport
                    .poll_step(cx, &mut client.session, deadline)
            })
            .await
        };
        let error = match result {
            Ok(()) => return Ok(()),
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
        let (until, _) =
            self.bounded_deadline(self.transport.now(), self.options.last_words_timeout.get());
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

    async fn wait<R>(&mut self, id: Ticket<R>) -> Result<(Op, std::result::Result<R, Status>)> {
        loop {
            if let Some(reply) = self.session.take_reply(id) {
                return Ok((id.operation, reply));
            }
            self.step().await?;
        }
    }

    async fn call<R>(
        &mut self,
        request: Call<'_, R>,
    ) -> Result<(Op, std::result::Result<R, Status>)> {
        let id = self.session.request(request)?;
        self.wait(id).await
    }

    /// Wait for a local reader or writer, and keep the connection moving
    /// meanwhile: the other end of it may be waiting for what was sent to
    /// arrive, and the server for its replies to be read.
    async fn local<R>(
        &mut self,
        operation: &'static str,
        poll: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<R>>,
    ) -> Result<R> {
        self.guarded(true, poll).await?.map_err(|error| {
            Error::Local(std::io::Error::new(
                error.kind(),
                format!("{operation}: {error}"),
            ))
        })
    }

    /// Wait for something local that comes before [`Client::settle`]. Nothing
    /// is sent or received meanwhile: what a dropped operation left behind is
    /// for `settle` to judge.
    pub(crate) async fn before_settling<R>(
        &mut self,
        poll: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<R>>,
    ) -> Result<std::io::Result<R>> {
        if !self.is_usable() {
            return Err(Error::Disconnected);
        }
        self.guarded(false, poll).await
    }

    /// Poll something local until it is ready or the hard deadline has passed.
    /// As with a reply, what is ready counts even if the time ran out while it
    /// was asked.
    async fn guarded<R>(
        &mut self,
        pump: bool,
        mut poll: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<R>>,
    ) -> Result<std::io::Result<R>> {
        let hard = self.deadline;
        let limited = hard != Deadline::NEVER;
        let result = {
            let wait = Wait {
                client: self,
                since: None,
            };
            poll_fn(|cx| {
                let client = &mut *wait.client;
                if limited && hard.passed(client.transport.now()) {
                    return Poll::Ready(Err(Error::TimedOut(Timeout::Deadline)));
                }
                if pump && let Err(error) = client.transport.pump(cx, &mut client.session) {
                    return Poll::Ready(Err(error));
                }
                if let Poll::Ready(local) = poll(cx) {
                    return Poll::Ready(Ok(local));
                }
                // Last, so that what is ready at once needs no timer.
                if limited && client.transport.poll_deadline(cx, hard).is_ready() {
                    return Poll::Ready(Err(Error::TimedOut(Timeout::Deadline)));
                }
                Poll::Pending
            })
            .await
        };
        match result {
            Ok(local) => Ok(local),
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
        self.remove_temporary().await?;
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

    async fn simple(&mut self, path: &RemotePath, request: Call<'_, ()>) -> Result<()> {
        self.settle().await?;
        ok(self.call(request).await?, path)
    }

    async fn attrs(&mut self, path: &RemotePath, request: Call<'_, Attrs>) -> Result<Attrs> {
        self.settle().await?;
        match self.call(request).await? {
            (_, Ok(attrs)) => Ok(attrs),
            (op, Err(status)) => Err(refused(op, &status, path)),
        }
    }

    async fn name(&mut self, path: &RemotePath, request: Call<'_, Vec<u8>>) -> Result<RemotePath> {
        self.settle().await?;
        match self.call(request).await? {
            (_, Ok(name)) => RemotePath::new(name)
                .map_err(|_| Error::Protocol("invalid path in server reply".into())),
            (op, Err(status)) => Err(refused(op, &status, path)),
        }
    }

    pub(crate) async fn stat(&mut self, path: &RemotePath) -> Result<Attrs> {
        self.attrs(path, calls::stat(path)).await
    }

    pub(crate) async fn lstat(&mut self, path: &RemotePath) -> Result<Attrs> {
        self.attrs(path, calls::lstat(path)).await
    }

    pub(crate) async fn exists(&mut self, path: &RemotePath) -> Result<bool> {
        match self.stat(path).await {
            Ok(_) => Ok(true),
            Err(error) if error.is_not_found() => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn real_path(&mut self, path: &RemotePath) -> Result<RemotePath> {
        self.name(path, calls::real_path(path)).await
    }

    pub(crate) async fn read_link(&mut self, path: &RemotePath) -> Result<SymlinkTarget> {
        self.name(path, calls::read_link(path))
            .await
            .map(SymlinkTarget::from_path)
    }

    pub(crate) async fn set_attrs(&mut self, path: &RemotePath, attrs: &Attrs) -> Result<()> {
        self.simple(path, calls::set_stat(path, attrs)).await
    }

    pub(crate) async fn remove_file(&mut self, path: &RemotePath) -> Result<()> {
        self.simple(path, calls::remove(path)).await
    }

    pub(crate) async fn remove_dir(&mut self, path: &RemotePath) -> Result<()> {
        self.simple(path, calls::rmdir(path)).await
    }

    pub(crate) async fn create_dir(&mut self, path: &RemotePath, mode: Option<Mode>) -> Result<()> {
        let attrs = mode.map(Attrs::with_permissions).unwrap_or_default();
        let request = calls::mkdir(path, &attrs);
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
        self.simple(paths.from, calls::rename(paths)).await
    }

    pub(crate) async fn posix_rename(&mut self, paths: PathPair<'_>) -> Result<()> {
        self.simple(paths.from, calls::posix_rename(paths)).await
    }

    pub(crate) async fn hard_link(&mut self, paths: PathPair<'_>) -> Result<()> {
        self.simple(paths.from, calls::hard_link(paths)).await
    }

    pub(crate) async fn symlink(
        &mut self,
        target: &SymlinkTarget,
        link: &RemotePath,
    ) -> Result<()> {
        self.simple(link, calls::symlink(target, link)).await
    }

    pub(crate) async fn stat_vfs(&mut self, path: &RemotePath) -> Result<StatVfs> {
        self.settle().await?;
        match self.call(calls::stat_vfs(path)).await? {
            (_, Ok(stats)) => Ok(stats),
            (op, Err(status)) => Err(refused(op, &status, path)),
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
        let handle = match self.call(calls::open_dir(path)).await? {
            (_, Ok(handle)) => handle,
            (op, Err(status)) => return Err(refused(op, &status, path)),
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
            let names = match self.call(calls::read_dir(&handle)).await? {
                // OpenSSH's own client takes an empty answer as the end too.
                (_, Ok(names)) if names.is_empty() => return Ok(entries),
                (_, Ok(names)) => names,
                (_, Err(s)) if s.code == StatusCode::Eof => return Ok(entries),
                (op, Err(status)) => return Err(refused(op, &status, path)),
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
        match self.call(calls::open(path, options, attrs)).await? {
            (_, Ok(handle)) => Ok(RemoteFile {
                handle,
                dropped_files: Some(Arc::downgrade(&self.dropped_files)),
                path: path.clone(),
            }),
            (op, Err(status)) => Err(refused(op, &status, path)),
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
        match self.call(calls::fstat(handle)).await? {
            (_, Ok(attrs)) => Ok(attrs),
            (op, Err(status)) => Err(refused(op, &status, &file.path)),
        }
    }

    async fn simple_file(&mut self, file: &RemoteFile, request: Call<'_, ()>) -> Result<()> {
        self.check_file(file)?;
        self.settle().await?;
        let reply = self.call(request).await?;
        ok(reply, &file.path)
    }

    pub(crate) async fn set_file_attrs(&mut self, file: &RemoteFile, attrs: &Attrs) -> Result<()> {
        let handle = &file.handle;
        self.simple_file(file, calls::fset_stat(handle, attrs))
            .await
    }

    pub(crate) async fn sync_file(&mut self, file: &RemoteFile) -> Result<()> {
        let handle = &file.handle;
        self.simple_file(file, calls::fsync(handle)).await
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
        let reply = self.call(calls::close(handle)).await?;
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
    ) -> Result<()> {
        self.check_file(file)?;
        advance(offset, data.len() as u64)?;
        self.settle().await?;
        let mut offset = offset;
        for data in data.chunks(self.write_chunk()) {
            let request = calls::write(&file.handle, offset, data);
            let reply = self.call(request).await?;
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
        match self.call(calls::fstat(handle)).await? {
            (_, Ok(attrs)) => Ok(attrs),
            // Servers without this request answer with either code.
            (_, Err(s)) if s.code == StatusCode::Failure || s.code.means_unsupported() => {
                Ok(Attrs::default())
            }
            (op, Err(status)) => Err(refused(op, &status, path)),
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

    // Ending.

    pub(crate) async fn close(&mut self) -> Result<()> {
        let result = self.settle().await;
        if !self.is_usable() {
            return result;
        }
        let (until, _) =
            self.bounded_deadline(self.transport.now(), self.options.shutdown_timeout.get());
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

fn ok(answer: (Op, std::result::Result<(), Status>), path: &RemotePath) -> Result<()> {
    answer.1.map_err(|status| refused(answer.0, &status, path))
}

fn refused(operation: Op, status: &Status, path: &RemotePath) -> Error {
    Error::Status {
        code: status.code,
        message: sanitize_line(&status.message),
        operation,
        path: path.clone(),
    }
}
