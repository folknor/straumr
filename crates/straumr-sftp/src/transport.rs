//! What the operations need from a driver.
//!
//! The operations are async functions written once. The blocking driver does
//! its waiting inside these calls and never returns `Pending`, so polling an
//! operation once runs it to its end. The Tokio driver returns `Pending`.

use std::io::{self, Read, Write};
use std::task::{Context, Poll};
use std::time::Instant;

use straumr_time::Deadline;

use crate::error::{Failure, Result};
use crate::session::Session;

pub(crate) enum StepError {
    Deadline,
    Transport(crate::Error),
}

impl From<crate::Error> for StepError {
    fn from(error: crate::Error) -> Self {
        Self::Transport(error)
    }
}

/// Every deadline here is on the driver's own clock, that of `now`.
///
/// A wait is judged by a reading from before the server was asked, again after
/// every wake. What is then there counts, however late that is noticed: a
/// confirmed change reported as a timeout would tell the caller less.
pub(crate) trait Transport {
    /// The time of the session. Nothing else says when a deadline has passed.
    fn now(&self) -> Instant;

    /// Let go of the timer behind the last wait, which is over.
    fn disarm(&mut self);

    /// Move some bytes between the session and the server, waiting until that
    /// is possible. `deadline` is checked before anything else.
    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Session,
        deadline: Deadline,
    ) -> Poll<std::result::Result<(), StepError>>;

    /// Send and receive what is possible without waiting, and have `cx` woken
    /// when more is. The end of the connection is an error, after everything
    /// received before it has been processed.
    fn pump(&mut self, cx: &mut Context<'_>, session: &mut Session) -> Result<()>;

    /// Ready once `deadline` has passed. Otherwise `cx` is woken then, if the
    /// driver can.
    fn poll_deadline(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<()>;

    /// Bytes the server's side has accepted. Any change is progress.
    fn bytes_written(&self) -> u64;

    /// Collect what the process said before it ended, until `deadline`.
    fn poll_failure(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<Failure>;

    /// Send the rest of the output, close it, and let the other side finish.
    /// Returns once that is done or `deadline` passes.
    fn poll_close(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Session,
        deadline: Deadline,
    ) -> Poll<()>;

    /// End the connection at once, without waiting.
    fn abort(&mut self);
}

/// Where the bytes of an upload come from.
pub(crate) trait Source {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
}

/// Where the bytes of a download go.
pub(crate) trait Sink {
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

/// A standard reader or writer, which blocks.
pub(crate) struct Blocking<T>(pub(crate) T);

impl<T: Read> Source for Blocking<T> {
    fn poll_read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(retry(|| self.0.read(buf)))
    }
}

impl<T: Write> Sink for Blocking<T> {
    fn poll_write(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(retry(|| self.0.write(buf)))
    }

    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(retry(|| self.0.flush()))
    }
}

pub(crate) fn retry<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}
