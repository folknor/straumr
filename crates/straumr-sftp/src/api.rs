//! The methods both drivers have, written down once.

/// `$run` waits for an operation in the way of the driver; `$async` is the
/// `async` keyword, or nothing.
// Both drivers expose the same operations. The supplied dispatch macro is
// the boundary between awaiting in Tokio and polling once in the blocking API.
macro_rules! shared_methods {
    ($run:ident, $adapter:ident, [$($read:tt)+], [$($write:tt)+] $(, $async:tt)?) => {
        /// The extensions the server listed, as name and data.
        pub fn extensions(&self) -> &$crate::wire::Extensions {
            self.client.extensions()
        }

        /// The server's limits, if it states any.
        pub fn limits(&self) -> $crate::wire::Limits {
            self.client.limits()
        }

        /// Set a point in time after which every operation fails, or remove
        /// it. It holds on top of the idle timeout, and reaching it ends the
        /// session. It cannot interrupt a local reader or writer that blocks.
        pub fn set_deadline(&mut self, deadline: Option<std::time::Instant>) {
            self.client.set_deadline(deadline);
        }

        /// Whether the session can still be used, as far as is known.
        pub fn is_usable(&self) -> bool {
            self.client.is_usable()
        }

        /// What became of the last atomic upload, if it did not succeed. The
        /// answer gets more definite once another operation has run, and is
        /// still there after the connection is lost.
        pub fn interrupted_upload(&self) -> Option<$crate::InterruptedUpload> {
            self.client.interrupted_upload()
        }

        /// Attributes of a file, following symbolic links.
        pub $($async)? fn stat(&mut self, path: impl AsRef<[u8]>) -> $crate::Result<$crate::Attrs> {
            $run!(self.client.stat(path.as_ref()))
        }

        /// Attributes of a file, or of the symbolic link itself.
        pub $($async)? fn lstat(&mut self, path: impl AsRef<[u8]>) -> $crate::Result<$crate::Attrs> {
            $run!(self.client.lstat(path.as_ref()))
        }

        /// Whether a file exists. A link that leads nowhere does not.
        pub $($async)? fn exists(&mut self, path: impl AsRef<[u8]>) -> $crate::Result<bool> {
            $run!(self.client.exists(path.as_ref()))
        }

        /// The absolute form of a path. `.` gives the starting directory.
        pub $($async)? fn real_path(&mut self, path: impl AsRef<[u8]>) -> $crate::Result<Vec<u8>> {
            $run!(self.client.real_path(path.as_ref()))
        }

        /// Where a symbolic link points. The server chooses the answer.
        pub $($async)? fn read_link(&mut self, path: impl AsRef<[u8]>) -> $crate::Result<Vec<u8>> {
            $run!(self.client.read_link(path.as_ref()))
        }

        /// Set the attributes that `attrs` holds: size, owner, permissions or
        /// times.
        pub $($async)? fn set_attrs(
            &mut self,
            path: impl AsRef<[u8]>,
            attrs: &$crate::Attrs,
        ) -> $crate::Result<()> {
            $run!(self.client.set_attrs(path.as_ref(), attrs))
        }

        /// Set the permission bits.
        pub $($async)? fn set_permissions(
            &mut self,
            path: impl AsRef<[u8]>,
            mode: u32,
        ) -> $crate::Result<()> {
            let attrs = $crate::Attrs::with_permissions(mode);
            $run!(self.client.set_attrs(path.as_ref(), &attrs))
        }

        /// Remove a file.
        pub $($async)? fn remove_file(&mut self, path: impl AsRef<[u8]>) -> $crate::Result<()> {
            $run!(self.client.remove_file(path.as_ref()))
        }

        /// Remove an empty directory.
        pub $($async)? fn remove_dir(&mut self, path: impl AsRef<[u8]>) -> $crate::Result<()> {
            $run!(self.client.remove_dir(path.as_ref()))
        }

        /// Make a directory. The server's umask applies to `mode`.
        pub $($async)? fn create_dir(
            &mut self,
            path: impl AsRef<[u8]>,
            mode: Option<u32>,
        ) -> $crate::Result<()> {
            $run!(self.client.create_dir(path.as_ref(), mode))
        }

        /// Make a directory and those above it, as far as they are missing.
        pub $($async)? fn create_dir_all(&mut self, path: impl AsRef<[u8]>) -> $crate::Result<()> {
            $run!(self.client.create_dir_all(path.as_ref()))
        }

        /// Rename a file. The protocol says this fails if `to` exists, and
        /// OpenSSH does that. Other servers may replace it.
        pub $($async)? fn rename(
            &mut self,
            from: impl AsRef<[u8]>,
            to: impl AsRef<[u8]>,
        ) -> $crate::Result<()> {
            $run!(self.client.rename(from.as_ref(), to.as_ref()))
        }

        /// Rename a file and replace `to` in one step, as rename(2) does.
        pub $($async)? fn posix_rename(
            &mut self,
            from: impl AsRef<[u8]>,
            to: impl AsRef<[u8]>,
        ) -> $crate::Result<()> {
            $run!(self.client.posix_rename(from.as_ref(), to.as_ref()))
        }

        /// Make `to` a second name of the file `from`.
        pub $($async)? fn hard_link(
            &mut self,
            from: impl AsRef<[u8]>,
            to: impl AsRef<[u8]>,
        ) -> $crate::Result<()> {
            $run!(self.client.hard_link(from.as_ref(), to.as_ref()))
        }

        /// Make a symbolic link at `link` that points to `target`. The order
        /// on the wire is that of OpenSSH; a server that follows the draft
        /// instead takes the two the other way round.
        pub $($async)? fn symlink(
            &mut self,
            target: impl AsRef<[u8]>,
            link: impl AsRef<[u8]>,
        ) -> $crate::Result<()> {
            $run!(self.client.symlink(target.as_ref(), link.as_ref()))
        }

        /// The state of the file system that holds `path`.
        pub $($async)? fn stat_vfs(&mut self, path: impl AsRef<[u8]>) -> $crate::Result<$crate::StatVfs> {
            $run!(self.client.stat_vfs(path.as_ref()))
        }

        /// List a directory, in the server's order and without `.` and `..`.
        pub $($async)? fn read_dir(
            &mut self,
            path: impl AsRef<[u8]>,
        ) -> $crate::Result<Vec<$crate::DirEntry>> {
            $run!(self.client.read_dir(path.as_ref()))
        }

        /// Open a file. `flags` are those in [`wire::open`]($crate::wire::open).
        /// `attrs` apply to a file this creates.
        pub $($async)? fn open(
            &mut self,
            path: impl AsRef<[u8]>,
            flags: u32,
            attrs: &$crate::Attrs,
        ) -> $crate::Result<$crate::RemoteFile> {
            $run!(self.client.open(path.as_ref(), flags, attrs))
        }

        /// Attributes of an open file.
        pub $($async)? fn file_attrs(&mut self, file: &$crate::RemoteFile) -> $crate::Result<$crate::Attrs> {
            $run!(self.client.file_attrs(file))
        }

        /// Set attributes of an open file.
        pub $($async)? fn set_file_attrs(
            &mut self,
            file: &$crate::RemoteFile,
            attrs: &$crate::Attrs,
        ) -> $crate::Result<()> {
            $run!(self.client.set_file_attrs(file, attrs))
        }

        /// Read from an open file until `buf` is full or the file ends.
        /// Returns the number of bytes read.
        pub $($async)? fn read_at(
            &mut self,
            file: &$crate::RemoteFile,
            offset: u64,
            buf: &mut [u8],
        ) -> $crate::Result<usize> {
            $run!(self.client.read_at(file, offset, buf))
        }

        /// Write all of `data` to an open file.
        pub $($async)? fn write_at(
            &mut self,
            file: &$crate::RemoteFile,
            offset: u64,
            data: &[u8],
        ) -> $crate::Result<()> {
            $run!(self.client.write_at(file, offset, data))
        }

        /// Have the server flush an open file to storage.
        pub $($async)? fn sync_file(&mut self, file: &$crate::RemoteFile) -> $crate::Result<()> {
            $run!(self.client.sync_file(file))
        }

        /// Close an open file. For a file that was written, an error here can
        /// be the only sign that the data was not stored.
        pub $($async)? fn close_file(&mut self, file: $crate::RemoteFile) -> $crate::Result<()> {
            $run!(self.client.close_file(file))
        }

        /// Copy a remote file to `sink` and return its size. The sink is flushed.
        ///
        /// On an error the sink has received part of the file.
        pub $($async)? fn download(
            &mut self,
            path: impl AsRef<[u8]>,
            sink: impl $($write)+,
        ) -> Result<u64> {
            let mut checkpoint = DownloadCheckpoint::default();
            $run!(method self.download_with(path, sink, &DownloadOptions::default(), &mut checkpoint))
        }

        /// As [`Sftp::download`], with options, starting at `checkpoint` and
        /// keeping it up to date, including when a Tokio future is dropped. See
        /// [`DownloadCheckpoint`] for how to resume. Returns the size of the file,
        /// including what came before the resume.
        pub $($async)? fn download_with(
            &mut self,
            path: impl AsRef<[u8]>,
            sink: impl $($write)+,
            options: &DownloadOptions,
            checkpoint: &mut DownloadCheckpoint,
        ) -> Result<u64> {
            let mut sink = $adapter(sink);
            $run!(self.client
                .download(path.as_ref(), &mut sink, options, checkpoint))
        }

        /// Read a whole remote file of at most `max_size` bytes.
        pub $($async)? fn read(&mut self, path: impl AsRef<[u8]>, max_size: u64) -> Result<Vec<u8>> {
            let mut data = Vec::new();
            let options = DownloadOptions {
                max_size: Some(max_size),
                ..DownloadOptions::default()
            };
            let mut checkpoint = DownloadCheckpoint::default();
            $run!(method self.download_with(path, &mut data, &options, &mut checkpoint))?;
            Ok(data)
        }

        /// Copy `source` to a remote file, created or replaced, and return the
        /// number of bytes. Readers can see the file grow; see
        /// [`Sftp::upload_atomic`].
        pub $($async)? fn upload(
            &mut self,
            path: impl AsRef<[u8]>,
            source: impl $($read)+,
        ) -> Result<u64> {
            let mut checkpoint = UploadCheckpoint::default();
            $run!(method self.upload_with(path, source, &UploadOptions::default(), &mut checkpoint))
        }

        /// As [`Sftp::upload`], with options, starting at `checkpoint` and keeping
        /// it up to date, including when a Tokio future is dropped. See
        /// [`UploadCheckpoint`] for how to resume; the source will have been read
        /// further than the checkpoint. Returns the size of the file, including
        /// what came before the resume.
        pub $($async)? fn upload_with(
            &mut self,
            path: impl AsRef<[u8]>,
            source: impl $($read)+,
            options: &UploadOptions,
            checkpoint: &mut UploadCheckpoint,
        ) -> Result<u64> {
            let mut source = $adapter(source);
            $run!(self.client
                .upload(path.as_ref(), &mut source, options, checkpoint))
        }

        /// Upload to a temporary name in the same directory and then rename it to
        /// `path`, so that nobody sees part of the file.
        ///
        /// Replaces `path`, or with [`UploadOptions::exclusive`] fails if it
        /// exists. The latter uses the protocol's plain rename. OpenSSH checks and
        /// renames in one step; another server may let two uploads race.
        ///
        /// With [`UploadOptions::mode`] the file is private until it is complete.
        /// Without it the server's default permissions hold from the start.
        /// On failure the temporary file is removed if possible. In the Tokio
        /// driver, the next operation cleans up after a dropped future.
        /// [`Sftp::interrupted_upload`]
        /// tells what is left. If the connection is lost during the rename the
        /// error is [`Error::CommitUnknown`].
        pub $($async)? fn upload_atomic(
            &mut self,
            path: impl AsRef<[u8]>,
            source: impl $($read)+,
            options: &UploadOptions,
        ) -> Result<u64> {
            let mut source = $adapter(source);
            $run!(self.client
                .upload_atomic(path.as_ref(), &mut source, options))
        }

        /// Wait until the server has answered everything, then close the
        /// connection and let the process end. If it does not within the idle
        /// timeout it is killed.
        pub $($async)? fn close(mut self) -> Result<()> {
            $run!(self.client.close())
        }
    };
}

pub(crate) use shared_methods;
