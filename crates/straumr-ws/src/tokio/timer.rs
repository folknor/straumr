use super::*;

pub(super) struct Timer {
    /// Only reached through `&mut`: the wrapper keeps a [`WebSocket`] `Sync`
    /// without asking that of a clock's sleep, and adds nothing to its size,
    /// which every idle connection pays for.
    // Arm owns the shared early-wake and rearm rules. Core chooses the
    // earlier interest and charges the turn for each additional poll.
    sleep: SyncWrapper<straumr_base::time::Arm>,
}

impl<S> Core<S> {
    pub(super) fn retire_timer(&mut self) {
        if let Some(timer) = self.timer.take() {
            timer.sleep.into_inner().retire();
        }
    }

    // A single Cutoff::wait would hide intermediate wakes. At each step
    // either half can be the one polling and either deadline can be due.
    pub(super) fn poll_sleep(&mut self, at: Option<Moment>, turn: &mut Turn<'_, '_>) -> Poll<()> {
        // The clock and its sleep, which is polled or dropped.
        nothing_locked();
        let (own, other) = (turn.side.index(), turn.side.other().index());
        self.wanted[own] = at.map(|at| self.start.deadline(at).expect("finite delay"));
        while let Some(first) = self
            .wanted
            .into_iter()
            .flatten()
            .reduce(|a, b| if a <= b { a } else { b })
        {
            // Keep an earlier timer through a burst of traffic. Its one
            // extra wake costs less than rearming on every message.
            if self
                .timer
                .as_mut()
                .is_some_and(|timer| timer.sleep.get_mut().target() > first)
            {
                self.retire_timer();
            }
            ready!(turn.active());
            if self.timer.is_none() {
                // Can come before `first`.
                let reading = straumr_base::time::now(self.clock.as_ref());
                ready!(turn.active());
                let sleep =
                    straumr_base::time::Arm::new(self.clock.as_ref(), Deadline::At(first), reading)
                        .expect("finite deadline");
                self.timer = Some(Timer {
                    sleep: SyncWrapper::new(sleep),
                });
            }
            ready!(turn.active());
            let timer = self.timer.as_mut().expect("just armed");
            let pending = timer.sleep.get_mut().poll(turn.cx).is_pending();
            ready!(turn.active());
            let now = straumr_base::time::now(self.clock.as_ref());
            if pending && now < timer.sleep.get_mut().target() {
                return Poll::Pending;
            }
            self.retire_timer();
            // A cancelled operation can leave a deadline behind. Retire
            // both due waits so the other half cannot spin on that timer.
            if self.wanted[other].is_some_and(|at| at <= now) {
                self.wanted[other] = None;
                turn.tell_other = true;
            }
            if self.wanted[own].is_some_and(|at| at <= now) {
                self.wanted[own] = None;
                return Poll::Ready(());
            }
            // The timer was short of what is still wanted. Arm the next one
            // here, since this side may never be polled again. A clock whose
            // sleeps are always ready runs out of budget instead, and then
            // both sides go on.
            if turn.spend().is_pending() {
                turn.tell_other = true;
                return Poll::Pending;
            }
        }
        Poll::Pending
    }
}
