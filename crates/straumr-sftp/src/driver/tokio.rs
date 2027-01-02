//! The Tokio driver, behind the `tokio` feature.
//!
//! Unless [`SessionOptions::clock`] says otherwise, the limits of a session run on the time
//! of the runtime in which connecting began, paused or not. That runtime must have its time
//! driver enabled, and has to be running for a limit to end a wait.
//!
//! A future can be dropped at any point. The session stays usable unless it was
//! ending already. The next one that has something to ask of the server first
//! waits for what the dropped one had sent, closes its files and removes its
//! temporary file. A request that changes something may have been carried out
//! all the same. [`Sftp::take_dropped_changes`] says whether it was.
//!
//! With a named local file it is the same: see [`local_file_at_rest`].

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use ::tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use straumr_base::time::{Alarm, Deadline};
pub use straumr_host::TokioClock;
use straumr_host::stream::poll_again;

use crate::api::{shared_debug, shared_methods};
use crate::client::Client;
use crate::client::Opening;
use crate::client::Result;
use crate::client::{DownloadCheckpoint, DownloadOptions, UploadCheckpoint, UploadOptions};
use crate::local::{Sink, Source};
use crate::local::{TokioFile, open_tokio_upload};
use crate::settings::SessionOptions;
/// The clock of a new session and the end of its connect timeout, from before
/// anything else is done.
fn begin(options: &SessionOptions) -> Result<(Alarm, Deadline)> {
    let clock = match &options.clock {
        Some(clock) => clock.clone(),
        None => straumr_base::Shared::<dyn straumr_base::time::Clock>::new(Arc::new(
            TokioClock::try_current().map_err(|_| {
                crate::settings::InvalidConfig::new(
                    crate::settings::Setting::Clock,
                    crate::settings::SettingFault::Runtime,
                )
            })?,
        )),
    };
    let timer = Alarm::off(clock);
    let deadline = Deadline::after(timer.reading(), options.connect_timeout.get());
    Ok((timer, deadline))
}

struct Async<T>(T);

impl<T: AsyncRead + Unpin> Source for Async<T> {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<crate::local::LocalResult<usize>> {
        let mut buf = ReadBuf::new(buf);
        ready!(poll_again(
            Pin::new(&mut self.0).poll_read(cx, &mut buf),
            cx
        ))
        .map_err(crate::local::at(crate::local::LocalOp::ReadSource))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
}

impl<T: AsyncWrite + Unpin> Sink for Async<T> {
    fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<crate::local::LocalResult<usize>> {
        poll_again(Pin::new(&mut self.0).poll_write(cx, buf), cx)
            .map_err(crate::local::at(crate::local::LocalOp::WriteSink))
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<crate::local::LocalResult<()>> {
        poll_again(Pin::new(&mut self.0).poll_flush(cx), cx)
            .map_err(crate::local::at(crate::local::LocalOp::FlushSink))
    }
}

macro_rules! wait {
    ($client:expr, close()) => {
        wait!(@ $client.begin_last(), close())
    };
    ($client:expr, $method:ident($($argument:expr),*)) => {
        wait!(@ $client.begin(), $method($($argument),*))
    };
    (@ $operation:expr, $method:ident($($argument:expr),*)) => {{
        let operation = $operation;
        let result = operation.client.$method($($argument),*).await;
        operation.deliver(result)
    }};
}

/// Wait until no [`Sftp::download_file`] that was dropped before this, or returned
/// because its time ran out, can change the file at `path` any more, or make it.
///
/// Such a call leaves at most one step going on, which is opening the file or a
/// write, on a thread where nothing can stop it. `download_file` and `upload_file`,
/// also those of the blocking driver, let it end before they open the same file,
/// whatever session and checkpoint they are given. Before you do something else
/// with the file, such as renaming, reading or removing it, wait for this.
///
/// The same file means the same [`LocalPath`](crate::LocalPath). Another name of the file, by a link or in
/// other letters where case makes no difference, is not recognised. A call whose
/// future still exists goes on after this, even if you have given up on it.
/// Nothing is said about whether the data is on the disk.
///
/// There is no time limit: a step can hang if the file system does.
pub async fn local_file_at_rest(path: &crate::local::LocalPath) {
    crate::local::at_rest(path).await;
}

/// An SFTP session on a Tokio runtime.
///
/// Dropping it ends the connection at once. Use [`Sftp::close`] to let the
/// server finish.
pub struct Sftp {
    client: Client,
}

impl Sftp {
    /// Authenticate the intended server over a connected duplex stream.
    /// The connect budget includes SSH, subsystem acceptance and SFTP negotiation.
    pub async fn over_ssh(
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        settings: straumr_ssh::settings::Settings<
            straumr_ssh::trust::HostTrust,
            straumr_ssh::login::Identity,
        >,
        options: SessionOptions,
    ) -> Result<Self> {
        let (timer, deadline) = begin(&options)?;
        let (attempt, log) = Opening::new(deadline, options.connect_timeout);
        let id = attempt.id();
        let clock = timer.cutoff().clock().clone();
        let setup = async move {
            let mut ssh = straumr_ssh::tokio::Client::tracked(
                stream,
                clock,
                &settings.trust,
                &settings.server,
                deadline,
                straumr_base::entropy::OsRng,
                log,
            )?;
            ssh.handshake().await?;
            ssh.login(settings.login)?;
            while !ssh
                .channel()
                .is_some_and(straumr_ssh::channel::Channel::ready)
            {
                ssh.maintain(Deadline::Never).await?;
            }
            Ok::<_, straumr_ssh::blocking::Error>(ssh)
        };
        let (port, attempt) = attempt.ready(
            setup
                .await
                .map_err(|e| super::subsystem::opening(e, id, options.connect_timeout)),
        )?;
        let transport =
            super::subsystem::Stream::new(port, timer, id, options.last_words_timeout.get());
        let client = Client::start(Box::new(transport), options, attempt).await?;
        Ok(Self { client })
    }

    shared_methods! {
        run: wait,
        adapter: Async,
        file: TokioFile,
        read: [AsyncRead + Unpin],
        write: [AsyncWrite + Unpin],
        async: [async],
        await: [.await],
        download_file: {
            ///
            /// If the future is dropped, or this returns because time ran out, one step can
            /// still be going on that changes the file. Calling this again with the same path is
            /// fine, on any session. For anything else see [`local_file_at_rest`].
        },
    }

    fn open_upload(
        local: &crate::local::LocalPath,
        offset: crate::model::Offset,
    ) -> impl FnMut(&mut Context<'_>) -> Poll<crate::local::LocalResult<::tokio::fs::File>> + Send + use<>
    {
        let mut opening = Box::pin(open_tokio_upload(local.clone(), offset));
        move |cx| opening.as_mut().poll(cx)
    }

    /// Close an open file. For a file that was written, an error here can
    /// be the only sign that the data was not stored.
    ///
    /// The file is closed even if the future is never polled. If it was opened
    /// for writing, [`Sftp::take_dropped_changes`] says how that went.
    pub fn close_file(
        &mut self,
        file: crate::client::RemoteFile,
    ) -> impl Future<Output = Result<()>> + Send + use<'_> {
        let operation = self.client.begin();
        let id = operation.client.begin_close(file);
        async move {
            let result = operation.client.finish_close(id).await;
            operation.deliver(result)
        }
    }
}

shared_debug!();

#[cfg(any(test, straumr_sftp_peer))]
mod peer;
