//! The blocking driver.
use std::future::Future;
use std::io::{Read, Write};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use straumr_base::time::Deadline;
use straumr_host::BlockingClock;

use crate::api::{shared_debug, shared_methods};
use crate::client::Client;
use crate::client::Opening;
use crate::client::{DownloadCheckpoint, DownloadOptions, UploadCheckpoint, UploadOptions};
use crate::client::{Error, Res, Result};
use crate::local::{BlockingFile, open_blocking_upload};
use crate::settings::{InvalidConfig, SessionOptions};
/// The clock of a new session and the end of its connect timeout, from before
/// anything else is done.
fn begin(options: &SessionOptions) -> Result<(BlockingClock, Deadline)> {
    let clock = match options.clock.clone() {
        None => BlockingClock::system(),
        Some(clock) => BlockingClock::new(clock).ok_or_else(|| {
            let fault = crate::settings::SettingFault::BlockingClock;
            InvalidConfig::new(crate::settings::Setting::Clock, fault)
        })?,
    };
    let deadline = Deadline::after(
        straumr_base::time::now(clock.clock().as_ref()),
        options.connect_timeout.get(),
    );
    Ok((clock, deadline))
}

/// Poll once. The blocking driver does its waiting inside the poll.
// Only the shared client futures may reach this dispatcher. Every blocking
// transport and local adapter poll completes synchronously, so no wakeup or
// executor is required to run one operation.
fn run<F: Future>(operation: F) -> Result<F::Output, Error> {
    match pin!(operation).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => Ok(result),
        Poll::Pending => Err(Error::Internal(
            crate::client::InternalFault::BlockingPending,
        )),
    }
}

macro_rules! block {
    ($client:expr, $method:ident($($argument:expr),*)) => {{
        let operation = begin_operation!($client, $method);
        let result: Res<_> = run(operation.client.$method($($argument),*))
            .map_err(Into::into)
            .and_then(|result| result);
        operation.deliver(result)
    }};
}

/// A blocking SFTP session.
///
/// Dropping it ends the connection at once. Use [`Sftp::close`] to let the
/// server finish.
pub struct Sftp {
    pub(super) client: Client,
}

impl Sftp {
    /// Authenticate the intended server over a connected duplex stream.
    /// The connect budget includes SSH, subsystem acceptance and SFTP negotiation.
    pub fn over_ssh(
        stream: impl straumr_host::stream::BoundedIo + Send + 'static,
        settings: straumr_ssh::settings::Settings<
            straumr_ssh::trust::HostTrust,
            straumr_ssh::login::Identity,
        >,
        options: SessionOptions,
    ) -> Result<Self> {
        let (clock, deadline) = begin(&options)?;
        let timer = straumr_base::time::Alarm::off(clock.clock().clone());
        let (attempt, log) = Opening::new(deadline, options.connect_timeout);
        let id = attempt.id();
        let setup = || {
            let mut ssh = straumr_ssh::blocking::Client::tracked(
                straumr_ssh::wait::Blocking::new(stream, clock)?,
                &settings.trust,
                &settings.server,
                deadline,
                straumr_base::entropy::OsRng,
                log,
            )?;
            ssh.handshake()?;
            ssh.login(settings.login)?;
            while !ssh
                .channel()
                .is_some_and(straumr_ssh::channel::Channel::ready)
            {
                ssh.maintain(Deadline::Never)?;
            }
            Ok::<_, straumr_ssh::blocking::Error>(ssh)
        };
        let (port, attempt) = attempt.ready(
            setup().map_err(|e| super::subsystem::opening(e, id, options.connect_timeout)),
        )?;
        let transport =
            super::subsystem::Stream::new(port, timer, id, options.last_words_timeout.get());
        let client = run(Client::start(Box::new(transport), options, attempt))??;
        Ok(Self { client })
    }

    shared_methods! {
        run: block,
        adapter: Blocking,
        file: BlockingFile,
        read: [Read],
        write: [Write],
        async: [],
        await: [],
        download_file: {},
    }

    fn open_upload(
        local: &crate::local::LocalPath,
        offset: crate::model::Offset,
    ) -> impl FnMut(&mut Context<'_>) -> Poll<crate::local::LocalResult<std::fs::File>> {
        move |_| Poll::Ready(open_blocking_upload(local, offset))
    }

    /// Close an open file. For a file that was written, an error here can
    /// be the only sign that the data was not stored.
    pub fn close_file(&mut self, file: crate::client::RemoteFile) -> Result<()> {
        let operation = self.client.begin();
        let id = operation.client.begin_close(file);
        let result: Res<()> = run(operation.client.finish_close(id))
            .map_err(Into::into)
            .and_then(|result| result);
        operation.deliver(result)
    }
}

shared_debug!();

use crate::local::Blocking;
#[cfg(any(test, straumr_sftp_peer))]
mod peer;
#[cfg(any(test, straumr_sftp_peer))]
mod state;
