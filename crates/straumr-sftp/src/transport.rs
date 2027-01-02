//! What the operations need from a driver.
//!
//! The operations are async functions written once. The blocking driver does
//! its waiting inside these calls and never returns `Pending`, so polling an
//! operation once runs it to its end. The Tokio driver returns `Pending`.

use std::task::{Context, Poll};

use straumr_base::time::Deadline;

use crate::failure::{Failure, Wait};
use crate::session::{Link, OutputPosition, ReceiveError};
use crate::text::ForeignText;

#[cfg(any(test, straumr_sftp_peer))]
pub(crate) fn deadline_poll(deadline: Deadline, now: straumr_base::time::Reading) -> Poll<()> {
    if deadline.passed(now).expect("one transport clock") {
        Poll::Ready(())
    } else {
        Poll::Pending
    }
}

/// An observed failure wins even on the deadline wake. A finished writer
/// still gets a final observation. No new output starts once late.
#[cfg(any(test, straumr_sftp_peer))]
pub(crate) enum Output {
    Failed,
    Finished,
    Pending,
}
#[cfg(any(test, straumr_sftp_peer))]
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
pub(crate) trait Transport: Send + std::any::Any {
    fn messages(&self) -> ForeignText;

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
        session: &mut Link<'_>,
        deadline: Deadline,
    ) -> Poll<std::result::Result<(), StepError>>;

    /// Send and receive what is possible without waiting, and have `cx` woken
    /// when more is. The end of the connection, as in [`Transport::poll_step`], is
    /// an error, after everything received before it has been processed.
    fn pump(&mut self, cx: &mut Context<'_>, session: &mut Link<'_>) -> Result<(), TransportEnd>;

    /// Ready once `deadline` has passed. Otherwise `cx` is woken then, if the
    /// driver can.
    fn poll_deadline(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<()>;

    /// End output and tell the session how much could have reached the
    /// writer. A write already in progress can still take its whole input.
    fn stop_output(&mut self, session: &mut Link<'_>);

    /// Whether one of the two ways is known to have ended, so that no new request
    /// can be answered.
    fn is_broken(&self) -> bool;

    /// The end of the connection, if it is known that nothing more can be done with it:
    /// the server has ended, or nothing can be sent, and nothing sent before is
    /// unanswered. Bytes that are here and answer nothing are looked at first, since
    /// they can say more. Output that [`Transport::poll_close`] has closed is no end.
    fn take_end(&mut self, session: &mut Link<'_>) -> Option<TransportEnd>;

    /// As [`Transport::take_end`], after a look at the server that does not wait, before a
    /// call sends anything. A driver that reads all the time knows it already.
    fn look_ahead(&mut self, session: &mut Link<'_>) -> Option<TransportEnd> {
        self.take_end(session)
    }

    /// Bytes the server's side has accepted. Any change is progress.
    fn bytes_written(&self) -> OutputPosition;

    /// What is known about the end so far. The transport is stopped, and nothing
    /// is waited for, except that a driver that blocks lets the observer hear of it first.
    /// With any other, [`Transport::poll_told`] has to be waited for before the caller gets it.
    fn known_failure(&mut self) -> Failure;

    /// Ready once the observer has heard of every failure that is known. That takes as long as
    /// the observer does, and no deadline ends it.
    fn poll_told(&mut self, cx: &mut Context<'_>) -> Poll<()>;

    /// Wait for transport evidence before it ends, until `deadline`, and then until the
    /// observer has heard of it. The rest is as [`Transport::known_failure`], which has the
    /// same to give if this is not waited for to its end.
    fn poll_failure(&mut self, cx: &mut Context<'_>, deadline: Deadline) -> Poll<Failure>;

    /// Send the rest of the output, close it, and let the other side finish.
    /// Returns once that is done, or `Wait::Expired` if `deadline` passes first, or an
    /// error if some of the output could not be sent.
    fn poll_close(
        &mut self,
        cx: &mut Context<'_>,
        session: &mut Link<'_>,
        deadline: Deadline,
    ) -> Poll<Result<Wait, TransportEnd>>;

    /// End the connection at once, without waiting.
    fn abort(&mut self);
}
