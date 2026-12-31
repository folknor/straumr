//! What the operations need from a driver.
//!
//! The operations are async functions written once. The blocking driver does
//! its waiting inside these calls and never returns `Pending`, so polling an
//! operation once runs it to its end. The Tokio driver returns `Pending`.

use std::io::{self, Read, Write};
use std::task::{Context, Poll};

use straumr_base::time::Deadline;

use crate::error::Failure;
use crate::session::{Managed as Session, ReceiveError};

pub(crate) fn deadline_poll(deadline: Deadline, now: straumr_base::time::Reading) -> Poll<()> {
    if deadline.passed(now).expect("one transport clock") {
        Poll::Ready(())
    } else {
        Poll::Pending
    }
}

/// An observed failure wins even on the deadline wake. A finished writer
/// still gets a last process observation. No new output starts once late.
pub(crate) enum Output {
    Failed,
    Finished,
    Pending,
}
impl Output {
    pub(crate) fn check(
        self,
        deadline: Poll<()>,
    ) -> Result<std::ops::ControlFlow<()>, TransportEnd> {
        use std::ops::ControlFlow;
        match self {
            Self::Failed => Err(TransportEnd::Ended),
            Self::Pending if deadline.is_ready() => Ok(ControlFlow::Break(())),
            Self::Pending | Self::Finished => Ok(ControlFlow::Continue(())),
        }
    }
}

pub(crate) enum Close {
    Finished,
    Expired,
}

pub(crate) enum TransportEnd {
    Ended,
    Session(ReceiveError),
}

pub(crate) enum StepError {
    Deadline,
    End(TransportEnd),
}

impl From<ReceiveError> for TransportEnd {
    fn from(error: ReceiveError) -> Self {
        Self::Session(error)
    }
}

impl From<ReceiveError> for StepError {
    fn from(error: ReceiveError) -> Self {
        Self::End(error.into())
    }
}

/// Every deadline here is on the driver's own clock, that of `now`.
///
/// A wait is judged by a reading from before the server was asked, again after
/// every wake. What is then there counts, however late that is noticed: a
/// confirmed change reported as a timeout would tell the caller less.
pub(crate) trait Transport {
    fn messages(&self) -> crate::ForeignText;

    /// The time of the session. Nothing else says when a deadline has passed.
    fn now(&self) -> straumr_base::time::Reading;

    /// Let go of the timer behind the last wait, which is over.
    fn disarm(&mut self);

    /// Move some bytes between the session and the server, waiting until that
    /// is possible. `deadline` is checked before anything else. If nothing can be
    /// sent any more and no reply is left to come, that is the end of the
    /// connection too.
    fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Session,
        deadline: Deadline,
    ) -> Poll<std::result::Result<(), StepError>>;

    /// Send and receive what is possible without waiting, and have `cx` woken
    /// when more is. The end of the connection, as in [`Transport::poll_step`], is
    /// an error, after everything received before it has been processed.
    fn pump(&mut self, cx: &mut Context<'_>, session: &mut Session) -> Result<(), TransportEnd>;

    /// Ready once `deadline` has passed. Otherwise `cx` is woken then, if the
    /// driver can.
    fn poll_deadline(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<()>;

    /// End output and tell the session how much could have reached the
    /// writer. A write already in progress can still take its whole input.
    fn stop_output(&mut self, session: &mut Session);

    /// Whether one of the two ways is known to have ended, so that no new request
    /// can be answered.
    fn is_broken(&self) -> bool;

    /// The end of the connection, if it is known that nothing more can be done with it:
    /// the server has ended, or nothing can be sent, and nothing sent before is
    /// unanswered. Bytes that are here and answer nothing are looked at first, since
    /// they can say more. Output that [`Transport::poll_close`] has closed is no end.
    fn take_end(&mut self, session: &mut Session) -> Option<TransportEnd>;

    /// As [`Transport::take_end`], after a look at the server that does not wait, before a
    /// call sends anything. A driver that reads all the time knows it already.
    fn look_ahead(&mut self, session: &mut Session) -> Option<TransportEnd> {
        self.take_end(session)
    }

    /// Bytes the server's side has accepted. Any change is progress.
    fn bytes_written(&self) -> crate::session::OutputPosition;

    /// What is known about the end so far. The process is stopped, and nothing
    /// is waited for, except that a driver that blocks lets the observer hear of it first.
    /// With any other, [`Transport::poll_told`] has to be waited for before the caller gets it.
    fn known_failure(&mut self) -> Failure;

    /// Ready once the observer has heard of every failure that is known. That takes as long as
    /// the observer does, and no deadline ends it.
    fn poll_told(&mut self, cx: &mut Context<'_>) -> Poll<()>;

    /// Wait for what the process says before it ends, until `deadline`, and then until the
    /// observer has heard of it. The rest is as [`Transport::known_failure`], which has the
    /// same to give if this is not waited for to its end.
    fn poll_failure(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<Failure>;

    /// Send the rest of the output, close it, and let the other side finish.
    /// Returns once that is done, or `Close::Expired` if `deadline` passes first, or an
    /// error if some of the output could not be sent.
    fn poll_close(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Session,
        deadline: Deadline,
    ) -> Poll<Result<crate::transport::Close, TransportEnd>>;

    /// End the connection at once, without waiting.
    fn abort(&mut self);
}

use crate::LocalOp;
use crate::local::{LocalResult, Step, at};
/// Where the bytes of an upload come from.
pub(crate) trait Source {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<LocalResult<usize>>;
}

/// Where the bytes of a download go.
pub(crate) trait Sink {
    fn write_error(_: &crate::RemotePath, step: Step) -> crate::Error {
        step.error()
    }
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<LocalResult<usize>>;
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<LocalResult<()>>;
}

/// The allocation limit is independent of the remote file offset limit.
#[derive(Default)]
pub(crate) struct Collection(pub(crate) Vec<u8>);

impl Collection {
    fn append(&mut self, data: &[u8], ceiling: usize) -> io::Result<usize> {
        if data.len() > ceiling.saturating_sub(self.0.len()) {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        reserve(&mut self.0, data.len())?;
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
}

pub(crate) fn reserve<T>(items: &mut Vec<T>, additional: usize) -> io::Result<()> {
    items
        .try_reserve(additional)
        .map_err(|_| io::ErrorKind::OutOfMemory.into())
}

impl Sink for Collection {
    fn write_error(path: &crate::RemotePath, _: Step) -> crate::Error {
        crate::Error::LimitExceeded(crate::Limit::Collection(path.clone()))
    }
    fn poll_write(&mut self, _: &mut Context<'_>, data: &[u8]) -> Poll<LocalResult<usize>> {
        Poll::Ready(
            self.append(data, isize::MAX as usize)
                .map_err(at(LocalOp::WriteSink)),
        )
    }

    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<LocalResult<()>> {
        Poll::Ready(Ok(()))
    }
}

#[test]
fn collection_failures_preserve_the_existing_prefix() {
    let mut sink = Collection::default();
    sink.append(b"one", 3).unwrap();
    assert_eq!(
        sink.append(b"x", 3).unwrap_err().kind(),
        io::ErrorKind::OutOfMemory
    );
    assert_eq!(
        reserve(&mut sink.0, usize::MAX).unwrap_err().kind(),
        io::ErrorKind::OutOfMemory
    );
    let path = crate::RemotePath::new("/file").unwrap();
    let error = Collection::write_error(
        &path,
        at(LocalOp::WriteSink)(sink.append(b"x", 3).unwrap_err()),
    );
    assert!(matches!(error, crate::Error::LimitExceeded(crate::Limit::Collection(p)) if p == path));
    assert_eq!(sink.0, b"one");
}

/// A standard reader or writer, which blocks.
pub(crate) struct Blocking<T>(pub(crate) T);

impl<T: Read> Source for Blocking<T> {
    fn poll_read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<LocalResult<usize>> {
        Poll::Ready(self.0.read(buf).map_err(at(LocalOp::ReadSource)))
    }
}

impl<T: Write> Sink for Blocking<T> {
    fn poll_write(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<LocalResult<usize>> {
        Poll::Ready(self.0.write(buf).map_err(at(LocalOp::WriteSink)))
    }

    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<LocalResult<()>> {
        Poll::Ready(self.0.flush().map_err(at(LocalOp::FlushSink)))
    }
}

/// Both drivers offer nonempty slices. Only a valid count is progress.
pub(crate) fn checked_write(count: usize, offered: usize) -> Result<usize, crate::LocalFault> {
    if count == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    checked_read(count, offered)
}

/// A count beyond the buffer says nothing about what is in it, which can be left
/// over from earlier reads.
pub(crate) fn checked_read(count: usize, room: usize) -> Result<usize, crate::LocalFault> {
    if count > room {
        return Err(crate::LocalFault::Count {
            offered: crate::model::Offered::new(room),
            claimed: crate::model::Claimed::new(count),
        });
    }
    Ok(count)
}

#[cfg(feature = "tokio")]
pub(crate) fn retry<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}
