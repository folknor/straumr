//! One client for both drivers, so that a scenario is written once.
//!
//! It blocks. With the Tokio driver each call runs on a runtime of its own until it is done, and
//! the local readers and writers of a test are polled as if they were always ready. So one that
//! waits for what the session does meanwhile is for the blocking driver alone, and what depends
//! on a future that is pending or dropped is in the tests of Tokio.

use std::borrow::Borrow;
use std::io::{self, PipeReader, PipeWriter, Read, Write};

use straumr_sftp::{
    AttrPatch, Attrs, ByteCount, Delivered, DirEntry, DownloadCheckpoint, DownloadOptions,
    DroppedChanges, InterruptedUpload, LimitNegotiation, Limits, LocalPath, Offset, OpenOptions,
    RemoteFile, RemotePath, Result, SessionOptions, Sftp, SymlinkTarget, TransferLimits,
    Transferred, UploadCheckpoint, UploadOptions,
};

use super::Peer;

/// Which driver a scenario runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    Blocking,
    #[cfg(feature = "tokio")]
    Tokio,
}

/// Makes two tests of each of these functions, which take a [`Driver`].
macro_rules! on_both {
    ($($scenario:ident),+ $(,)?) => {$(
        mod $scenario {
            use crate::common::Driver;

            #[test]
            fn blocking() {
                super::$scenario(Driver::Blocking);
            }

            #[cfg(feature = "tokio")]
            #[test]
            fn tokio() {
                super::$scenario(Driver::Tokio);
            }
        }
    )+};
}
pub(crate) use on_both;

enum Client {
    Blocking(Sftp),
    // In this order: the session may still need its runtime.
    #[cfg(feature = "tokio")]
    Tokio(straumr_sftp::tokio::Sftp, tokio::runtime::Runtime),
}

/// A session and the server that a test plays for it, which ends with it.
pub struct Served {
    // In this order: the server waits for the client to go.
    client: Client,
    server: Peer,
}

/// Who plays the server at one end of two pipes, and the other ends. Variables are dropped from
/// the last to the first, so the server comes first: it waits for the others to go.
pub(super) fn play(
    server: impl FnOnce(&mut dyn Read, &mut dyn Write) -> io::Result<()> + Send + 'static,
) -> (Peer, PipeReader, PipeWriter) {
    let (mut server_read, client_write) = io::pipe().unwrap();
    let (client_read, mut server_write) = io::pipe().unwrap();
    let peer = Peer::start(move || server(&mut server_read, &mut server_write));
    (peer, client_read, client_write)
}

impl Served {
    pub(super) fn connect(
        driver: Driver,
        options: SessionOptions,
        server: impl FnOnce(&mut dyn Read, &mut dyn Write) -> io::Result<()> + Send + 'static,
    ) -> Result<Self> {
        // If no session comes about, the server is waited for here.
        match driver {
            Driver::Blocking => {
                let (server, read, write) = play(server);
                let client = Client::Blocking(straumr_sftp::test_peer::blocking(
                    read, write, None, options,
                )?);
                Ok(Self { client, server })
            }
            #[cfg(feature = "tokio")]
            Driver::Tokio => {
                let (server, read, write) = on_tokio::play(server);
                let client = on_tokio::connect(read, write, options)?;
                Ok(Self { client, server })
            }
        }
    }

    /// A session with this writer, whose server only speaks, and not before it has the word.
    pub fn with_writer(
        driver: Driver,
        options: SessionOptions,
        write: impl Write + Send + 'static,
        server: impl FnOnce(&mut dyn Write) -> io::Result<()> + Send + 'static,
    ) -> Result<Self> {
        let server = |_: &mut dyn Read, write: &mut dyn Write| server(write);
        match driver {
            Driver::Blocking => {
                let (server, read, _) = play(server);
                let client = Client::Blocking(straumr_sftp::test_peer::blocking(
                    read, write, None, options,
                )?);
                Ok(Self { client, server })
            }
            #[cfg(feature = "tokio")]
            Driver::Tokio => {
                let (server, read, _) = on_tokio::play(server);
                let client = on_tokio::connect(read, on_tokio::Ready(write), options)?;
                Ok(Self { client, server })
            }
        }
    }

    pub fn close(self) -> Result<()> {
        let result = match self.client {
            Client::Blocking(sftp) => sftp.close(),
            #[cfg(feature = "tokio")]
            Client::Tokio(sftp, runtime) => runtime.block_on(sftp.close()),
        };
        drop(self.server);
        result
    }
}

macro_rules! either {
    ($self:ident, $sftp:ident => $call:expr) => {
        match &$self.client {
            Client::Blocking($sftp) => $call,
            #[cfg(feature = "tokio")]
            Client::Tokio($sftp, _) => $call,
        }
    };
    (mut $self:ident, $sftp:ident => $call:expr) => {
        match &mut $self.client {
            Client::Blocking($sftp) => $call,
            #[cfg(feature = "tokio")]
            Client::Tokio($sftp, _) => $call,
        }
    };
    (await $self:ident, $sftp:ident => $call:expr $(, $stream:ident)?) => {
        match &mut $self.client {
            Client::Blocking($sftp) => $call,
            #[cfg(feature = "tokio")]
            Client::Tokio($sftp, runtime) => {
                $(let $stream = on_tokio::Ready($stream);)?
                runtime.block_on($call)
            }
        }
    };
}

/// As the methods of both drivers have it.
impl Served {
    pub fn session(&self) -> straumr_base::ids::SessionId {
        either!(self, sftp => sftp.session())
    }

    pub fn limits(&self) -> Limits {
        either!(self, sftp => sftp.limits())
    }

    pub fn limit_negotiation(&self) -> &LimitNegotiation {
        either!(self, sftp => sftp.limit_negotiation())
    }

    pub fn transfer_limits(&self) -> TransferLimits {
        either!(self, sftp => sftp.transfer_limits())
    }

    pub fn is_usable(&self) -> bool {
        either!(self, sftp => sftp.is_usable())
    }

    pub fn interrupted_upload(&self) -> Option<InterruptedUpload> {
        either!(self, sftp => sftp.interrupted_upload())
    }

    pub fn set_deadline(&mut self, timeout: impl Into<straumr_base::time::Timeout>) {
        either!(mut self, sftp => sftp.set_deadline(timeout));
    }

    pub fn take_dropped_changes(&mut self) -> DroppedChanges {
        either!(mut self, sftp => sftp.take_dropped_changes())
    }

    pub fn stat(&mut self, path: impl Borrow<RemotePath>) -> Result<Attrs> {
        either!(await self, sftp => sftp.stat(path))
    }

    pub fn file_attrs(&mut self, file: &RemoteFile) -> Result<Attrs> {
        either!(await self, sftp => sftp.file_attrs(file))
    }

    pub fn real_path(&mut self, path: impl Borrow<RemotePath>) -> Result<RemotePath> {
        either!(await self, sftp => sftp.real_path(path))
    }

    pub fn read_link(&mut self, path: impl Borrow<RemotePath>) -> Result<SymlinkTarget> {
        either!(await self, sftp => sftp.read_link(path))
    }

    pub fn read_dir(&mut self, path: impl Borrow<RemotePath>) -> Result<Vec<DirEntry>> {
        either!(await self, sftp => sftp.read_dir(path))
    }

    pub fn create_dir_all(&mut self, path: impl Borrow<RemotePath>) -> Result<()> {
        either!(await self, sftp => sftp.create_dir_all(path))
    }

    pub fn remove_file(&mut self, path: impl Borrow<RemotePath>) -> Result<()> {
        either!(await self, sftp => sftp.remove_file(path))
    }

    pub fn open(
        &mut self,
        path: impl Borrow<RemotePath>,
        options: OpenOptions,
        attrs: &AttrPatch,
    ) -> Result<RemoteFile> {
        either!(await self, sftp => sftp.open(path, options, attrs))
    }

    pub fn close_file(&mut self, file: RemoteFile) -> Result<()> {
        either!(await self, sftp => sftp.close_file(file))
    }

    pub fn read_at(
        &mut self,
        file: &RemoteFile,
        offset: Offset,
        buf: &mut [u8],
    ) -> Result<Delivered> {
        either!(await self, sftp => sftp.read_at(file, offset, buf))
    }

    pub fn write_at(&mut self, file: &RemoteFile, offset: Offset, data: &[u8]) -> Result<()> {
        either!(await self, sftp => sftp.write_at(file, offset, data))
    }

    pub fn read(&mut self, path: impl Borrow<RemotePath>, max: ByteCount) -> Result<Vec<u8>> {
        either!(await self, sftp => sftp.read(path, max))
    }

    pub fn download(
        &mut self,
        path: impl Borrow<RemotePath>,
        sink: impl Write,
    ) -> Result<Transferred> {
        either!(await self, sftp => sftp.download(path, sink), sink)
    }

    pub fn download_with(
        &mut self,
        path: impl Borrow<RemotePath>,
        sink: impl Write,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<Transferred> {
        either!(await self, sftp => sftp.download_with(path, sink, options, checkpoint), sink)
    }

    pub fn download_file(
        &mut self,
        path: impl Borrow<RemotePath>,
        local: &LocalPath,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<Transferred> {
        either!(await self, sftp => sftp.download_file(path, local, options, checkpoint))
    }

    pub fn upload(
        &mut self,
        path: impl Borrow<RemotePath>,
        source: impl Read,
    ) -> Result<Transferred> {
        either!(await self, sftp => sftp.upload(path, source), source)
    }

    pub fn upload_with(
        &mut self,
        path: impl Borrow<RemotePath>,
        source: impl Read,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<Transferred> {
        either!(await self, sftp => sftp.upload_with(path, source, options, checkpoint), source)
    }

    pub fn upload_atomic(
        &mut self,
        path: impl Borrow<RemotePath>,
        source: impl Read,
        options: &UploadOptions,
    ) -> Result<Transferred> {
        either!(await self, sftp => sftp.upload_atomic(path, source, options), source)
    }

    pub fn upload_file(
        &mut self,
        local: &LocalPath,
        path: impl Borrow<RemotePath>,
        options: &UploadOptions,
        checkpoint: &mut UploadCheckpoint,
    ) -> Result<Transferred> {
        either!(await self, sftp => sftp.upload_file(local, path, options, checkpoint))
    }
}

impl std::fmt::Debug for Served {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        either!(self, sftp => sftp.fmt(f))
    }
}

#[cfg(feature = "tokio")]
pub(super) mod on_tokio {
    use std::io::{self, Read, Write};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
    use tokio::runtime::{Builder, Runtime};

    use super::{Client, Peer, Result, SessionOptions};

    /// As much as a pipe holds.
    const ROOM: usize = 1 << 16;

    fn runtime() -> Runtime {
        Builder::new_current_thread().enable_all().build().unwrap()
    }

    /// The end of a server, which blocks its thread.
    struct Blocking(DuplexStream, Runtime);

    impl Read for Blocking {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.1.block_on(self.0.read(buf))
        }
    }

    impl Write for Blocking {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.1.block_on(self.0.write(buf))
        }

        fn flush(&mut self) -> io::Result<()> {
            self.1.block_on(self.0.flush())
        }
    }

    /// As [`play`](super::play), in memory.
    pub fn play(
        server: impl FnOnce(&mut dyn Read, &mut dyn Write) -> io::Result<()> + Send + 'static,
    ) -> (Peer, DuplexStream, DuplexStream) {
        let (server_read, client_write) = tokio::io::duplex(ROOM);
        let (client_read, server_write) = tokio::io::duplex(ROOM);
        let peer = Peer::start(move || {
            let mut read = Blocking(server_read, runtime());
            let mut write = Blocking(server_write, runtime());
            server(&mut read, &mut write)
        });
        (peer, client_read, client_write)
    }

    pub(super) fn connect(
        read: impl AsyncRead + Send + 'static,
        write: impl AsyncWrite + Send + 'static,
        options: SessionOptions,
    ) -> Result<Client> {
        let runtime = runtime();
        let sftp = runtime.block_on(straumr_sftp::test_peer::tokio(read, write, options))?;
        Ok(Client::Tokio(sftp, runtime))
    }

    /// A local reader or writer that never has to wait.
    pub struct Ready<T>(pub T);

    // It is only ever used by reference.
    impl<T> Unpin for Ready<T> {}

    impl<T: Read> AsyncRead for Ready<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let count = self.0.read(buf.initialize_unfilled())?;
            buf.advance(count);
            Poll::Ready(Ok(()))
        }
    }

    impl<T: Write> AsyncWrite for Ready<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(self.0.write(buf))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(self.0.flush())
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.poll_flush(cx)
        }
    }
}
