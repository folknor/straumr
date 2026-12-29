//! Bounded reporter mailbox and delivery outside the reaper.
use super::*;
#[derive(Default)]
pub(super) struct Mail {
    pub(super) untold: VecDeque<Event>,
    /// Whether a thread is there that tells them.
    pub(super) telling: bool,
    /// The system had no thread for that, and is not asked again before this.
    pub(super) again: Option<Instant>,
}

impl Mail {
    fn push(&mut self, event: Event, capacity: usize) {
        if self.untold.len() == capacity {
            self.untold.pop_front();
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
            mail.push(REPORTER.refusal(&error), self.policy.capacity);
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
            drop(mail);
            contain(|| crate::emit(event));
        }
    }
}
