//! Bounded reporter mailbox and delivery outside the reaper.
use super::*;
#[derive(Default)]
pub(super) struct Mail {
    pub(super) refused: Option<io::ErrorKind>,
    pub(super) earlier: usize,
    pub(super) late: usize,
    pub(super) failed: usize,
    pub(super) untold: VecDeque<Event>,
    /// Whether a thread is there that tells them.
    pub(super) telling: bool,
    /// The system had no thread for that, and is not asked again before this.
    pub(super) again: Option<Instant>,
}

impl Mail {
    fn push(&mut self, event: Event, capacity: usize) {
        if self.untold.len() == capacity {
            let lost = match self.untold.pop_front() {
                Some(Event::ProcessOutlivesKill { .. }) => &mut self.late,
                Some(Event::ProcessStopFailed { .. }) => &mut self.failed,
                _ => unreachable!("only process observations enter the mailbox"),
            };
            *lost = lost.saturating_add(1);
        }
        self.untold.push_back(event);
    }
}

impl<P: Process + Send + 'static> Desk<P> {
    /// Have the events told. If there is no thread for it now, they stay, and this returns when
    /// to come again.
    pub(super) fn post(
        &'static self,
        events: Vec<Event>,
        now: Instant,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<()>,
    ) -> Option<Instant> {
        if !crate::REPORTING {
            return None;
        }
        let mut mail = self.mail.lock();
        for event in events {
            mail.push(event, self.policy.capacity);
        }
        let due = mail.again.is_none_or(|again| again <= now);
        if due && !mail.telling && !mail.untold.is_empty() {
            // Reserve before unlocking. The reporter may already have drained
            // the queue and released this reservation when spawn returns.
            mail.telling = true;
            mail.again = None;
            drop(mail);
            let mut result = None;
            contain(|| result = Some(spawn(Box::new(|| self.tell()))));
            let error = match result {
                Some(Ok(())) => return None,
                Some(Err(e)) => e,
                None => io::ErrorKind::Other.into(),
            };
            mail = self.mail.lock();
            mail.telling = false;
            if mail.refused.replace(error.kind()).is_some() {
                mail.earlier = mail.earlier.saturating_add(1);
            }
            mail.again = Some(now + self.policy.reporter_retry);
        }
        mail.again
    }

    fn tell(&self) {
        loop {
            let mut mail = self.mail.lock();
            let Some(event) = mail.untold.pop_front() else {
                // Under the same lock: what comes later gets a new thread.
                mail.telling = false;
                return;
            };
            // Take one observation too, so even continuous overflow cannot
            // keep the reporter busy with its own accounting.
            let refused = mail.refused.take();
            let lost = (mail.earlier, mail.late, mail.failed);
            (mail.earlier, mail.late, mail.failed) = (0, 0, 0);
            drop(mail);
            contain(|| crate::emit(event));
            if let Some(kind) = refused {
                contain(|| crate::emit(REPORTER.refusal(&kind.into())));
            }
            if lost != (0, 0, 0) {
                contain(|| {
                    crate::emit(Event::ProcessReportsDropped {
                        reporter_refusals: lost.0,
                        outlives_kill: lost.1,
                        stop_failed: lost.2,
                    });
                });
            }
        }
    }
}
