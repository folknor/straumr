//! The methods both drivers have, written down once.

/// What a driver gives to this: `run` waits for an operation in its way, between
/// `Client::begin` and `Client::deliver`, and a public method runs exactly one. `adapter` makes
/// a local stream of a reader or a writer, and `file` of a path. `async` and `await` are those
/// words, or nothing. The documentation in braces is what holds for this driver only. It has
/// the functions `begin`, `Self::resolve`, `Self::from_process` and `Self::open_upload` beside
/// these methods.
// The supplied dispatch macro is the boundary between awaiting in Tokio and polling once in the
// blocking API.
macro_rules! shared_methods {
    (
        run: $run:ident,
        adapter: $adapter:ident,
        file: $file:ident,
        read: [$($read:tt)+],
        write: [$($write:tt)+],
        async: [$($async:tt)?],
        await: [$($await:tt)*],
        from_command: { $(#[$from_command:meta])* },
        download_file: { $(#[$download_file:meta])* },
    ) => {
        /// Connect with `ssh` and the default options.
        pub $($async)? fn connect(config: &$crate::SshConfig) -> Result<Self> {
            Self::connect_with(config, SessionOptions::default()) $($await)*
        }

        /// Connect with `ssh`.
        pub $($async)? fn connect_with(
            config: &$crate::SshConfig,
            options: SessionOptions,
        ) -> Result<Self> {
            let (mut clock, deadline) = begin(&options)?;
            let timeout = options.connect_timeout;
            let launch = Self::resolve(config, timeout, &mut clock, deadline) $($await)*?;
            Self::from_process(launch, options, clock, deadline) $($await)*
        }

        /// Connect using settings resolved by [`SshConfig::validate`]($crate::SshConfig::validate).
        pub $($async)? fn connect_validated(
            config: &$crate::ValidatedSshConfig,
            options: SessionOptions,
        ) -> Result<Self> {
            let (clock, deadline) = begin(&options)?;
            let launch = Launch::Ssh(config.command(options.connect_timeout).launch());
            Self::from_process(launch, options, clock, deadline) $($await)*
        }

        /// Run `command` and speak SFTP over its standard input and output, as
        /// with a local `sftp-server`.
        ///
        /// When the session ends or does not come about, the process is killed, but not
        /// what it has started.
        $(#[$from_command])*
        pub $($async)? fn from_command(
            command: std::process::Command,
            options: SessionOptions,
        ) -> Result<Self> {
            let (clock, deadline) = begin(&options)?;
            Self::from_process(Launch::Custom(command, None), options, clock, deadline) $($await)*
        }

        /// As [`Sftp::from_command`], with the standard error of the process going to
        /// `stderr`, such as a log of your own, and not to this session.
        ///
        /// For bounded collection, use [`Sftp::from_command`] and copy the retained
        /// tail with [`Failure::write_diagnostics`]($crate::Failure::write_diagnostics) after a
        /// failure or [`Sftp::close_with_report`]. Redirection instead transfers the handle
        /// directly to the child. The process writes to the file itself. Nothing of that is held
        /// back, cut off or kept here, so [`Failure::message`]($crate::Failure::message) is empty,
        /// and nobody reports a write that fails. What the process has started can go on writing
        /// after the session has ended. To read the file afterwards, open it again, or keep a
        /// handle of your own, which shares its position with that of the process.
        ///
        /// If `stderr` is really a pipe, somebody has to read from it: a process that
        /// blocks on it answers no more.
        pub $($async)? fn from_command_with_stderr(
            command: std::process::Command,
            stderr: std::fs::File,
            options: SessionOptions,
        ) -> Result<Self> {
            let (clock, deadline) = begin(&options)?;
            let launch = Launch::Custom(command, Some(stderr));
            Self::from_process(launch, options, clock, deadline) $($await)*
        }

        /// Snapshot the bounded tail of subsystem or process stderr collected so far. It may
        /// contain server-controlled text. An external stderr file yields empty text.
        pub fn messages(&self) -> $crate::ForeignText {
            self.client.messages()
        }

        /// The number of this session, which no other in the process has. The diagnostic
        /// events about it have the same, and so has [`Error::session`](crate::Error::session)
        /// of the error that ends it.
        pub fn session(&self) -> straumr_base::ids::SessionId {
            self.client.id()
        }

        /// The extensions the server listed, as name and data.
        pub fn extensions(&self) -> &$crate::Extensions {
            self.client.extensions()
        }

        /// The advertisement and query outcome behind the effective limits.
        /// Every valid refusal permits fallback to the unstated limits.
        pub fn limit_negotiation(&self) -> &$crate::LimitNegotiation {
            self.client.limit_negotiation()
        }

        /// The server's limits, if it states any.
        pub fn limits(&self) -> $crate::Limits {
            self.client.limits()
        }

        /// What holds for each transfer, after applying the server's limits.
        pub fn transfer_limits(&self) -> crate::TransferLimits {
self.client.transfer
}
        /// End the session if it still has something to send, or to wait for,
        /// when `timeout` from now has passed on its clock. This replaces the
        /// deadline set before, and `straumr_base::time::Timeout::Off` removes it. It holds on top
        /// of the idle timeout. It cannot interrupt a local reader or writer
        /// that blocks, and a session that nobody uses does not notice it.
        ///
        /// A deadline kept elsewhere cannot be passed on exactly: the time
        /// between reading what is left of it and this call is added to it.
        pub fn set_deadline(&mut self, timeout: impl Into<straumr_base::time::Timeout>) {
            self.client.set_deadline(timeout);
        }

        /// Whether the session can still be used, as far as is known.
        pub fn is_usable(&self) -> bool {
            self.client.looks_usable()
        }

        /// What became of the last atomic upload, if it did not succeed. After a
        /// dropped future that can still change until another call has asked the
        /// server something: see [`InterruptedUpload`](crate::InterruptedUpload).
        /// It is still there after the connection is lost.
        pub fn interrupted_upload(&self) -> Option<$crate::InterruptedUpload> {
            self.client.interrupted_upload()
        }

        /// What became of the changes whose calls were dropped after the
        /// server was asked for them. A change that is not here was never asked
        /// for, or the caller has been told before, or it is one of those counted
        /// as [`forgotten`](crate::DroppedChanges::forgotten).
        ///
        /// One that the server has not answered yet is [`Outcome::Unknown`]. It
        /// comes again, under the same number and with its answer, after the next
        /// operation on the server: each first waits for what dropped ones have
        /// asked for, and never fails because of what they are told. All others
        /// are handed out once. An atomic upload that is not cleaned up yet comes
        /// again as well, and says until then only what is known so far: see
        /// [`InterruptedUpload`](crate::InterruptedUpload).
        ///
        /// Dropping a [`RemoteFile`](crate::RemoteFile) that was open for writing
        /// asks for its close, which is here as
        /// [`Mutation::CloseFile`](crate::Mutation::CloseFile) until the server has
        /// accepted it. It is then gone rather than [`Outcome::Done`]: a number that
        /// was here before and is not any more, with nothing forgotten, was closed.
        ///
        /// The data of a dropped `upload_with` is not here, but in its
        /// checkpoint. An exclusive file that a dropped upload made is known to
        /// the checkpoint as well.
        ///
        /// [`Outcome::Unknown`]: $crate::Outcome::Unknown
        /// [`Outcome::Done`]: $crate::Outcome::Done
        pub fn take_dropped_changes(&mut self) -> $crate::DroppedChanges {
            self.client.take_dropped_changes()
        }

        /// Attributes of a file, following symbolic links.
        pub $($async)? fn stat(&mut self, path: impl std::borrow::Borrow<$crate::RemotePath>) -> $crate::Result<$crate::Attrs> {
            $run!(self.client, stat(path.borrow()))
        }

        /// Attributes of a file, or of the symbolic link itself.
        pub $($async)? fn lstat(&mut self, path: impl std::borrow::Borrow<$crate::RemotePath>) -> $crate::Result<$crate::Attrs> {
            $run!(self.client, lstat(path.borrow()))
        }

        /// Whether a file exists. A link that leads nowhere does not.
        pub $($async)? fn exists(&mut self, path: impl std::borrow::Borrow<$crate::RemotePath>) -> $crate::Result<bool> {
            $run!(self.client, exists(path.borrow()))
        }

        /// The server's canonical spelling, which may be relative. `.` gives the starting directory.
        pub $($async)? fn real_path(&mut self, path: impl std::borrow::Borrow<$crate::RemotePath>) -> $crate::Result<$crate::RemotePath> {
            $run!(self.client, real_path(path.borrow()))
        }

        /// Where a symbolic link points. The server chooses the answer.
        pub $($async)? fn read_link(&mut self, path: impl std::borrow::Borrow<$crate::RemotePath>) -> $crate::Result<$crate::SymlinkTarget> {
            $run!(self.client, read_link(path.borrow()))
        }

        /// Set the attributes that `attrs` holds: size, owner, permissions or
        /// times.
        pub $($async)? fn set_attrs(
            &mut self,
            path: impl std::borrow::Borrow<$crate::RemotePath>,
            attrs: &$crate::AttrPatch,
        ) -> $crate::Result<()> {
            $run!(self.client, set_attrs(path.borrow(), attrs))
        }

        /// Set the permission bits.
        pub $($async)? fn set_permissions(
            &mut self,
            path: impl std::borrow::Borrow<$crate::RemotePath>,
            mode: $crate::Mode,
        ) -> $crate::Result<()> {
            let attrs = $crate::AttrPatch::with_permissions(mode);
            $run!(self.client, set_attrs(path.borrow(), &attrs))
        }

        /// Remove a file.
        pub $($async)? fn remove_file(&mut self, path: impl std::borrow::Borrow<$crate::RemotePath>) -> $crate::Result<()> {
            $run!(self.client, remove_file(path.borrow()))
        }

        /// Remove an empty directory.
        pub $($async)? fn remove_dir(&mut self, path: impl std::borrow::Borrow<$crate::RemotePath>) -> $crate::Result<()> {
            $run!(self.client, remove_dir(path.borrow()))
        }

        /// Make a directory. The server's umask applies to `mode`.
        pub $($async)? fn create_dir(
            &mut self,
            path: impl std::borrow::Borrow<$crate::RemotePath>,
            mode: Option<$crate::Mode>,
        ) -> $crate::Result<()> {
            $run!(self.client, create_dir(path.borrow(), mode))
        }

        /// Make a directory and those above it, as far as they are missing. If it
        /// fails, some of them may have been made.
        pub $($async)? fn create_dir_all(&mut self, path: impl std::borrow::Borrow<$crate::RemotePath>) -> $crate::Result<()> {
            $run!(self.client, create_dir_all(path.borrow()))
        }

        /// Rename a file. The protocol says this fails if `to` exists. Other
        /// servers than OpenSSH may replace it.
        ///
        /// OpenSSH gives a regular file its new name as a hard link and removes the
        /// old one, which cannot replace anything. For anything else, and where the
        /// file system has no hard links, it looks for `to` and then renames. That
        /// can replace a file made in between, and a symbolic link that leads nowhere.
        pub $($async)? fn rename(
            &mut self,
            paths: $crate::PathPair<'_>,
        ) -> $crate::Result<()> {
            $run!(self.client, rename(paths))
        }

        /// Rename a file and replace `to` in one step, as rename(2) does.
        pub $($async)? fn posix_rename(
            &mut self,
            paths: $crate::PathPair<'_>,
        ) -> $crate::Result<()> {
            $run!(self.client, posix_rename(paths))
        }

        /// Make `to` a second name of the file `from`.
        pub $($async)? fn hard_link(
            &mut self,
            paths: $crate::PathPair<'_>,
        ) -> $crate::Result<()> {
            $run!(self.client, hard_link(paths))
        }

        /// Make a symbolic link at `link` that points to `target`. The order
        /// on the wire is that of OpenSSH; a server that follows the draft
        /// instead takes the two the other way round.
        pub $($async)? fn symlink(
            &mut self,
            target: &$crate::SymlinkTarget,
            link: &$crate::RemotePath,
        ) -> $crate::Result<()> {
            $run!(self.client, symlink(target, link))
        }

        /// The state of the file system that holds `path`.
        pub $($async)? fn stat_vfs(&mut self, path: impl std::borrow::Borrow<$crate::RemotePath>) -> $crate::Result<$crate::StatVfs> {
            $run!(self.client, stat_vfs(path.borrow()))
        }

        /// List a directory, in the server's order and without `.` and `..`.
        pub $($async)? fn read_dir(
            &mut self,
            path: impl std::borrow::Borrow<$crate::RemotePath>,
        ) -> $crate::Result<Vec<$crate::DirEntry>> {
            $run!(self.client, read_dir(path.borrow()))
        }

        /// Open a file with the requested access and creation policy.
        /// `attrs` apply to a file this creates.
        pub $($async)? fn open(
            &mut self,
            path: impl std::borrow::Borrow<$crate::RemotePath>,
            options: $crate::OpenOptions,
            attrs: &$crate::AttrPatch,
        ) -> $crate::Result<$crate::RemoteFile> {
            $run!(self.client, open(path.borrow(), options, attrs))
        }

        /// Attributes of an open file.
        pub $($async)? fn file_attrs(&mut self, file: &$crate::RemoteFile) -> $crate::Result<$crate::Attrs> {
            $run!(self.client, file_attrs(file))
        }

        /// Set attributes of an open file.
        pub $($async)? fn set_file_attrs(
            &mut self,
            file: &$crate::RemoteFile,
            attrs: &$crate::AttrPatch,
        ) -> $crate::Result<()> {
            $run!(self.client, set_file_attrs(file, attrs))
        }

        /// Read from an open file until `buf` is full or the file ends.
        /// Returns the number of bytes read. If a later request fails,
        /// [`Error::PartialRead`](crate::Error::PartialRead) reports the prefix copied.
        pub $($async)? fn read_at(
            &mut self,
            file: &$crate::RemoteFile,
            offset: crate::Offset,
            buf: &mut [u8],
        ) -> $crate::Result<$crate::Delivered> {
            $run!(self.client, read_at(file, offset, buf))
        }

        /// Write all of `data` to an open file.
        ///
        /// It is sent in chunks, one after the other. If a later one fails the
        /// error is [`PartialWrite`](crate::Error::PartialWrite) with the number of
        /// bytes confirmed, or [`Unconfirmed`](crate::Error::Unconfirmed), which has it too. A server can refuse a chunk
        /// after writing the beginning of it.
        pub $($async)? fn write_at(
            &mut self,
            file: &$crate::RemoteFile,
            offset: crate::Offset,
            data: &[u8],
        ) -> $crate::Result<()> {
            $run!(self.client, write_at(file, offset, data))
        }

        /// Have the server flush an open file to storage.
        pub $($async)? fn sync_file(&mut self, file: &$crate::RemoteFile) -> $crate::Result<()> {
            $run!(self.client, sync_file(file))
        }

        /// Copy a remote file to `sink`, flush that, and return the
        /// [size of the file](crate::Transferred::end). A server that does not tell the size is
        /// asked for more until the file ends.
        ///
        /// On an error the sink has received part of the file. After that, and
        /// after a dropped Tokio future, it can still be writing: see
        /// [`Sftp::download_with`].
        pub $($async)? fn download(
            &mut self,
            path: impl std::borrow::Borrow<$crate::RemotePath>,
            sink: impl $($write)+,
        ) -> Result<$crate::Transferred> {
            let mut sink = $adapter(sink);
            let options = DownloadOptions::default();
            let mut checkpoint = DownloadCheckpoint::default();
            $run!(self.client, download(path.borrow(), &mut sink, &options, &mut checkpoint))
        }

        /// As [`Sftp::download`], with options, starting at `checkpoint` and
        /// keeping it up to date, including when a Tokio future is dropped. See
        /// [`DownloadCheckpoint`] for how to resume. The size that it returns
        /// includes what came before the resume.
        ///
        /// What the sink still has under way when a Tokio future is dropped, or
        /// its time runs out, is between you and the sink. A `tokio::fs::File`
        /// accepts bytes before it writes them, and goes on writing even after it
        /// is dropped itself. Either resume with the same one, or flush it before
        /// anybody opens the file again. If one of its writes failed, the checkpoint
        /// counts bytes that are not there, and must not be used as it is. For a file with a name
        /// [`Sftp::download_file`] sees to all this.
        pub $($async)? fn download_with(
            &mut self,
            path: impl std::borrow::Borrow<$crate::RemotePath>,
            sink: impl $($write)+,
            options: &DownloadOptions,
            checkpoint: &mut DownloadCheckpoint,
        ) -> Result<$crate::Transferred> {
            let mut sink = $adapter(sink);
            $run!(self.client, download(path.borrow(), &mut sink, options, checkpoint))
        }

        /// Read a whole remote file of at most `max_size` bytes.
        ///
        /// Whether the server told the size beforehand is not said here. [`Sftp::download`] has
        /// that in [`Transferred::evidence`](crate::Transferred::evidence).
        pub $($async)? fn read(&mut self, path: impl std::borrow::Borrow<$crate::RemotePath>, max_size: crate::ByteCount) -> Result<Vec<u8>> {
            $run!(self.client, read(path.borrow(), max_size))
        }

        /// Copy `source` to a remote file, created or replaced, and return its
        /// [size](crate::Transferred::end), and whether the server
        /// [confirmed that](crate::Transferred::evidence). Readers can see the file grow; see
        /// [`Sftp::upload_atomic`].
        pub $($async)? fn upload(
            &mut self,
            path: impl std::borrow::Borrow<$crate::RemotePath>,
            source: impl $($read)+,
        ) -> Result<$crate::Transferred> {
            let mut source = $adapter(source);
            let options = UploadOptions::default();
            let mut checkpoint = UploadCheckpoint::default();
            $run!(self.client, upload(path.borrow(), &mut source, &options, &mut checkpoint))
        }

        /// As [`Sftp::upload`], with options, starting at `checkpoint` and keeping
        /// it up to date, including when a Tokio future is dropped. See
        /// [`UploadCheckpoint`] for how to resume; the source will have been read
        /// further than the checkpoint. The size that it returns includes
        /// what came before the resume, for which the server has to tell the size
        /// of the file: [`SizeUnknown`](crate::Error::SizeUnknown) if it does not.
        pub $($async)? fn upload_with(
            &mut self,
            path: impl std::borrow::Borrow<$crate::RemotePath>,
            source: impl $($read)+,
            options: &UploadOptions,
            checkpoint: &mut UploadCheckpoint,
        ) -> Result<$crate::Transferred> {
            let mut source = $adapter(source);
            $run!(self.client, upload(path.borrow(), &mut source, options, checkpoint))
        }

        /// Upload to a temporary name in the same directory and then rename it to
        /// `path`, so that nobody who opens `path` sees part of the file, if the
        /// server renames in one step.
        ///
        /// Replaces `path`. With [`crate::Overwrite::Exclusive`] it relies on the
        /// protocol's plain rename to refuse a `path` that exists, and promises no
        /// more than [`Sftp::rename`] does: some servers replace it, and OpenSSH, on
        /// a file system without hard links, can replace a file that was made at the
        /// last moment, or a symbolic link that leads nowhere. If that must not happen, use [`Sftp::upload_with`] with
        /// `Overwrite::Exclusive`. It creates `path` itself, and readers can see it grow.
        ///
        /// Nobody else may write to, rename or replace the temporary file, whose
        /// name begins with `.straumr-` and ends in `.part`. The protocol renames
        /// and removes by name, so it cannot notice.
        ///
        /// This always makes a new file, so `path` does not keep the permissions it
        /// had. With [`UploadMode::Exact`](crate::UploadMode::Exact) the temporary
        /// file is private until its data is complete. With any other
        /// [`UploadOptions::mode`] its permissions hold from the start, and others
        /// may be able to read it during the transfer.
        ///
        /// Publication assumes the server treats the generated name and target
        /// as distinct. Only equal byte strings are rejected locally. Case folding
        /// or other aliases can expose the target during upload. The server must
        /// also accept the temporary component length.
        ///
        /// On failure the temporary file is removed if possible. In the Tokio
        /// driver, the next call that asks the server something cleans up after a
        /// dropped future.
        /// [`Sftp::interrupted_upload`]
        /// tells what is left. If the connection is lost during the rename, or
        /// the server refuses it and then has no temporary file to remove, the
        /// error is [`CommitUnknown`](crate::Error::CommitUnknown). With any other error the rename was
        /// not sent, or the server reported that it failed.
        pub $($async)? fn upload_atomic(
            &mut self,
            path: impl std::borrow::Borrow<$crate::RemotePath>,
            source: impl $($read)+,
            options: &UploadOptions,
        ) -> Result<$crate::Transferred> {
            let mut source = $adapter(source);
            $run!(self.client, upload_atomic(path.borrow(), &mut source, options))
        }

        /// Download into a regular local file, from the start or from `checkpoint`.
        ///
        /// A fresh checkpoint creates or empties the file. Otherwise the file is
        /// cut back to the checkpoint and continued; it must be the one written
        /// before. It is not touched until the remote file is open and has passed
        /// the checks. The data is not synced to disk.
        $(#[$download_file])*
        pub $($async)? fn download_file(
            &mut self,
            path: impl std::borrow::Borrow<$crate::RemotePath>,
            local: &$crate::LocalPath,
            options: &DownloadOptions,
            checkpoint: &mut DownloadCheckpoint,
        ) -> Result<$crate::Transferred> {
            let mut sink = $file::new(local, checkpoint.offset());
            $run!(self.client, download(path.borrow(), &mut sink, options, checkpoint))
                .map_err(|error| error.with_local_path(local))
        }

        /// Upload a regular local file, from the start or from `checkpoint`.
        pub $($async)? fn upload_file(
            &mut self,
            local: &$crate::LocalPath,
            path: impl std::borrow::Borrow<$crate::RemotePath>,
            options: &UploadOptions,
            checkpoint: &mut UploadCheckpoint,
        ) -> Result<$crate::Transferred> {
            let open = Self::open_upload(local, checkpoint.offset());
            $run!(self.client, upload_file(open, $adapter, path.borrow(), options, checkpoint))
                .map_err(|error| error.with_local_path(local))
        }

        /// Wait until the server has answered everything, then close the
        /// connection and let the process end. If it does not within
        /// `SessionOptions::shutdown_timeout` it is killed. Expiry alone counts as success
        /// because all requests have already been answered. The event
        /// [`SftpShutdownTimedOut`](crate::telemetry::Event::SftpShutdownTimedOut) tells of it.
        ///
        /// Nobody can ask for dropped changes after this. If any of those that
        /// [`Sftp::take_dropped_changes`] would give was not made, or may not
        /// have been, the error is [`Unsettled`](crate::Error::Unsettled) and has them all. A
        /// dropped atomic upload counts only if its outcome is not known or its
        /// temporary file is still there. Success means that each was published
        /// or undone, not which: ask before closing, after a call that asks the
        /// server something, such as [`Sftp::stat`].
        pub $($async)? fn close(mut self) -> Result<()> {
            $run!(self.client, close()).map(drop)
        }

        /// Close with the same settlement rules as [`Sftp::close`], retaining
        /// the final subsystem or process observations even on success. Returns None for a
        /// custom transport or an already ended session. An unsuccessful child
        /// exit does not invalidate confirmed replies. Stderr collection waits
        /// at most the last words timeout within the remaining shutdown budget.
        pub $($async)? fn close_with_report(mut self) -> Result<Option<$crate::Failure>> {
            $run!(self.client, close())
        }
    };
}

/// What a session shows of itself, which is nothing of the server.
macro_rules! shared_debug {
    () => {
        impl std::fmt::Debug for Sftp {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct("Sftp")
                    .field("session", &self.session())
                    .field("usable", &self.is_usable())
                    .finish_non_exhaustive()
            }
        }
    };
}

pub(crate) use shared_debug;
pub(crate) use shared_methods;
