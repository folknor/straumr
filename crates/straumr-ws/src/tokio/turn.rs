use super::*;

// ---------------------------------------------------------------------------
// Wakers

/// The two sides that can wait on one connection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Side {
    Recv,
    Send,
}

impl Side {
    pub(super) const fn index(self) -> usize {
        match self {
            Self::Recv => 0,
            Self::Send => 1,
        }
    }

    pub(super) const fn other(self) -> Self {
        match self {
            Self::Recv => Self::Send,
            Self::Send => Self::Recv,
        }
    }
}

/// What one poll may use, and what it must tell.
// Only the task that owns the core can make a turn.
pub(super) struct Turn<'a, 'b> {
    pub(super) cx: &'a mut Context<'b>,
    pub(super) wakers: &'a Wakers,
    pub(super) split: bool,
    pub(super) side: Side,
    pub(super) budget: straumr_host::stream::Budget,
    /// This side used its budget or has newly queued output to drive.
    pub(super) again: bool,
    /// The other side may have something to do now.
    pub(super) tell_other: bool,
}

impl Turn<'_, '_> {
    /// A concurrent setter can lose the clock even inside a stream or
    /// sleep callback. Hand the core back for abort before another call.
    pub(super) fn active(&self) -> Poll<()> {
        if self.split && self.wakers.interrupted() {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }

    /// Takes one transport call from the budget. When it is spent the task goes
    /// on in another poll.
    pub(super) fn spend(&mut self) -> Poll<()> {
        ready!(self.active());
        if !self.budget.spend() {
            self.again = true;
            return Poll::Pending;
        }
        Poll::Ready(())
    }

    /// A receiver makes room for the sender. A sender can finish the
    /// receiver's held echo. Ordinary send progress leaves a receiver
    /// waiting for input asleep. Of output that is given up both halves hear
    /// at the end of the poll, however it came to that.
    pub(super) fn wrote(&mut self, driver: &Session) {
        self.tell_other |= self.side == Side::Recv || !driver.phase.conn.is_open();
    }

    pub(super) fn watch_read<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        input: Input,
        buf: &mut [u8],
    ) -> (ReadFeedback, Option<straumr_base::IoCause>) {
        let before = self.wakers.take_fired();
        let heard = PolledPort {
            stream: &mut TokioStream(stream),
            cx: self.cx,
        }
        .read((), input, buf);
        let again = self.wakers.restore_fired(before);
        let read = match heard.read {
            Ok(ReadFeedback::Pending) if again => ReadFeedback::Yielded,
            Ok(read) => read,
            Err(HandBack(e, _)) => ReadFeedback::Failed(e),
        };
        (read, heard.loss)
    }
}
