use std::io::{self, SeekFrom};

/// The local file rules shared by the blocking and Tokio drivers.
struct LocalResume {
    offset: u64,
}

impl LocalResume {
    pub(crate) fn create_download(&self) -> bool {
        self.offset == 0
    }

    pub(crate) fn checked_seek(&self, len: u64) -> io::Result<SeekFrom> {
        if len < self.offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the local file is shorter than the checkpoint",
            ));
        }
        Ok(SeekFrom::Start(self.offset))
    }
}

mod blocking {
    use super::LocalResume;
    use std::fs::{File, OpenOptions};
    use std::io::{self, Seek, Write};
    use std::path::Path;
    pub(crate) fn open_upload(path: &Path, offset: u64) -> io::Result<File> {
        let mut file = File::open(path)?;
        let seek = LocalResume { offset }.checked_seek(file.metadata()?.len())?;
        file.seek(seek)?;
        Ok(file)
    }

    /// A local file that is opened by the first write or flush.
    pub(crate) struct BlockingFile<'a> {
        pub(crate) path: &'a Path,
        pub(crate) offset: u64,
        pub(crate) file: Option<File>,
    }

    impl BlockingFile<'_> {
        fn file(&mut self) -> io::Result<&mut File> {
            if self.file.is_none() {
                let resume = LocalResume {
                    offset: self.offset,
                };
                let mut file = OpenOptions::new()
                    .write(true)
                    .create(resume.create_download())
                    .truncate(false)
                    .open(self.path)?;
                let seek = resume.checked_seek(file.metadata()?.len())?;
                file.set_len(resume.offset)?;
                file.seek(seek)?;
                self.file = Some(file);
            }
            self.file.as_mut().ok_or(io::ErrorKind::NotFound.into())
        }
    }

    impl Write for BlockingFile<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.file()?.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            self.file()?.flush()
        }
    }
}

#[cfg(feature = "tokio")]
mod tokio {
    use super::LocalResume;
    use crate::transport::Sink;
    use ::tokio::io::{AsyncSeekExt, AsyncWrite};
    use std::{
        future::Future,
        io,
        path::PathBuf,
        pin::Pin,
        task::{Context, Poll, ready},
    };
    type OpenLocalFile = Pin<Box<dyn Future<Output = io::Result<::tokio::fs::File>> + Send>>;

    pub(crate) struct TokioFile {
        pub(crate) opening: OpenLocalFile,
        pub(crate) file: Option<::tokio::fs::File>,
        pub(crate) pending_write: Option<usize>,
    }

    impl TokioFile {
        fn poll_file(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&mut ::tokio::fs::File>> {
            if self.file.is_none() {
                self.file = Some(ready!(self.opening.as_mut().poll(cx))?);
            }
            Poll::Ready(self.file.as_mut().ok_or(io::ErrorKind::NotFound.into()))
        }
    }

    impl Sink for TokioFile {
        fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
            if self.pending_write.is_none() {
                let file = ready!(self.poll_file(cx))?;
                self.pending_write = Some(ready!(Pin::new(file).poll_write(cx, data))?);
            }
            // Tokio can acknowledge the in-memory copy while its file write is
            // still pending. Advance the checkpoint only after the write completes.
            let file = ready!(self.poll_file(cx))?;
            ready!(Pin::new(file).poll_flush(cx))?;
            Poll::Ready(
                self.pending_write
                    .take()
                    .ok_or(io::ErrorKind::WriteZero.into()),
            )
        }

        fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(ready!(self.poll_file(cx))?).poll_flush(cx)
        }
    }

    pub(crate) async fn open_upload(
        path: &std::path::Path,
        offset: u64,
    ) -> io::Result<::tokio::fs::File> {
        let mut file = ::tokio::fs::File::open(path).await?;
        let seek = LocalResume { offset }.checked_seek(file.metadata().await?.len())?;
        file.seek(seek).await?;
        Ok(file)
    }

    pub(crate) async fn open_download(path: PathBuf, offset: u64) -> io::Result<::tokio::fs::File> {
        let resume = LocalResume { offset };
        let mut file = ::tokio::fs::OpenOptions::new()
            .write(true)
            .create(resume.create_download())
            .truncate(false)
            .open(path)
            .await?;
        let seek = resume.checked_seek(file.metadata().await?.len())?;
        file.set_len(resume.offset).await?;
        file.seek(seek).await?;
        Ok(file)
    }
}

pub(crate) use blocking::{BlockingFile, open_upload as open_blocking_upload};
#[cfg(feature = "tokio")]
pub(crate) use tokio::{TokioFile, open_download, open_upload as open_tokio_upload};
