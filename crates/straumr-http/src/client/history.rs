//! Dispatch evidence belongs to the call, while stream, connection and
//! GOAWAY details always describe its last attempt.
use super::*;
use crate::error::Evidence;

pub(crate) struct History {
    pub(super) origin: Arc<url::Origin>,
    pub(super) progress: Option<Arc<session::Progress>>,
    pub(super) earlier: Redirects,
    pub(super) lost: Option<Arc<Vec<Error>>>,
}

#[derive(Default)]
pub(super) struct Redirects {
    settled: Option<Dispatch>,
    live: Vec<Arc<session::Progress>>,
}

impl History {
    pub(crate) fn new(origin: url::Origin) -> Self {
        Self {
            origin: Arc::new(origin),
            progress: None,
            earlier: Redirects::default(),
            lost: None,
        }
    }

    #[cfg(test)]
    #[cfg(feature = "h2")]
    pub(crate) fn after_redirect(progress: Arc<session::Progress>) -> Error {
        let mut call = Self::new(url::Origin::new_opaque());
        call.progress = Some(progress);
        call.redirect();
        call.failure(Error::from(crate::ConnectError::new(
            crate::ConnectReason::Other,
        )))
    }

    pub fn redirect(&mut self) {
        let Some(progress) = self.progress.take() else {
            return;
        };
        let earlier = &mut self.earlier;
        if let Some(dispatch) = progress.settled() {
            earlier.settled = Some(
                earlier
                    .settled
                    .map_or(dispatch, |prior| prior.max(dispatch)),
            );
        } else {
            // The pump can still complete a write after the reader goes away.
            earlier.live.push(progress);
        }
    }

    pub fn lost_attempts(&self) -> &[Error] {
        self.lost.as_deref().map_or(&[], Vec::as_slice)
    }

    pub fn failure(&self, error: Error) -> Error {
        let mut evidence = self
            .progress
            .as_ref()
            .map_or_else(Evidence::unsent, |p| p.snapshot());
        if let Some(dispatch) = self.earlier.settled {
            evidence.redirect(dispatch);
        }
        for progress in &self.earlier.live {
            evidence.redirect(progress.dispatch());
        }
        for attempt in self.lost_attempts() {
            evidence.loss(attempt);
        }
        error.of(&self.origin, evidence, self.lost.clone())
    }

    /// Freeze only the failed attempt, excluding earlier redirects and losses.
    pub fn lose(&mut self, error: Error) {
        let progress = self
            .progress
            .take()
            .expect("a lost attempt had a reservation");
        let evidence = progress.snapshot();
        let lost = self.lost.get_or_insert_with(Arc::default);
        Arc::make_mut(lost).push(error.of(&self.origin, evidence, None));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn delayed_writes_and_lost_attempts_survive_a_long_chain() {
        let progress = || {
            Arc::new(session::Progress::new(ClientConnection::next(
                ClientPurpose::Application,
            )))
        };
        let delayed = progress();
        let mut history = History {
            origin: Arc::new(url::Origin::new_opaque()),
            progress: Some(std::sync::Arc::clone(&delayed)),
            earlier: Redirects::default(),
            lost: None,
        };
        history.redirect();
        for _ in 0..128 {
            let lost = progress();
            lost.finish(Dispatch::NotSent);
            history.progress = Some(lost);
            history.lose(Error::new(crate::Reason::Transport));
            let answered = progress();
            answered.finish(Dispatch::MaybeSent);
            history.progress = Some(answered);
            history.redirect();
        }
        assert_eq!(history.earlier.live.len(), 1);
        let before = history.failure(Error::new(crate::Reason::Truncated));
        delayed.finish(Dispatch::Sent);
        let after = history.failure(Error::new(crate::Reason::Truncated));
        assert_eq!(before.dispatch(), Some(Dispatch::MaybeSent));
        assert_eq!(after.dispatch(), Some(Dispatch::Sent));
        assert!(after.redirected() && !after.unprocessed());
        assert_eq!(after.lost_attempts().len(), 128);
        assert!(
            after
                .lost_attempts()
                .iter()
                .all(|loss| loss.unprocessed() && !loss.redirected())
        );
        assert!(std::ptr::eq(before.lost_attempts(), after.lost_attempts()));
    }
}
