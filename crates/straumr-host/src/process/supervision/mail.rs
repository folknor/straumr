//! Bounded reporter mailbox and delivery outside the reaper.
use super::*;

pub(super) struct Mail {
    pub(super) refused: Option<straumr_base::IoCode>,
    pub(super) untold: straumr_diagnostics::queue::Queue<Event>,
    /// Whether a thread is there that tells them.
    pub(super) telling: bool,
    /// The system had no thread for that, and is not asked again before this.
    pub(super) again: Option<Instant>,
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
        if !straumr_diagnostics::REPORTING {
            return None;
        }
        let mut mail = self.mail.lock();
        for event in events {
            mail.untold.push(event);
        }
        let due = mail.again.is_none_or(|again| again <= now);
        if due && !mail.telling && !mail.untold.entries().is_empty() {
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
            // It has a place of its own, which the last refusal takes.
            if mail.refused.replace((&error).into()).is_some() {
                mail.untold.omit(straumr_diagnostics::Level::Warn);
            }
            mail.again = Some(now + self.policy.reporter_retry);
        }
        mail.again
    }

    fn tell(&self) {
        loop {
            let mut mail = self.mail.lock();
            let Some(event) = mail.untold.pop() else {
                // Under the same lock: what comes later gets a new thread.
                mail.telling = false;
                return;
            };
            // Take one observation too, so even continuous overflow cannot
            // keep the reporter busy with its own accounting.
            let refused = mail.refused.take();
            let lost = mail.untold.take_loss();
            drop(mail);
            contain(|| straumr_diagnostics::emit(event));
            if let Some(kind) = refused {
                contain(|| straumr_diagnostics::emit(REPORTER.refusal(kind)));
            }
            if let Some(loss) = lost {
                contain(|| straumr_diagnostics::emit(loss));
            }
        }
    }
}
