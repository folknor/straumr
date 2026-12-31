//! One numbered attempt, from setup through delivery of the last error.
use super::*;
use crate::SessionTimeout;
use crate::session::SessionId;

pub(crate) struct Attempt {
    id: SessionId,
    state: Life,
}

enum Life {
    Opening {
        until: Deadline,
        timeout: SessionTimeout,
    },
    Running {
        idle: SessionTimeout,
        left: Duration,
        counted: Progress,
    },
    /// Only an opening can still learn why the connection failed.
    Login {
        until: Deadline,
    },
    /// The details of a timeout are still to be collected.
    Expired {
        until: Deadline,
        limit: Expired,
    },
    Over(End),
}

/// The observer has heard the reason. A caller can still be owed the details.
enum End {
    Waiting(Deadline),
    Pending(Error),
    Delivered,
}

impl Attempt {
    pub(crate) fn new(until: Deadline, timeout: SessionTimeout) -> Self {
        Self {
            id: crate::session::next_id(),
            state: Life::Opening { until, timeout },
        }
    }

    pub(crate) fn id(&self) -> SessionId {
        self.id
    }

    pub(crate) fn ready<T>(mut self, setup: Result<T>) -> Result<(T, Self)> {
        match setup {
            Ok(value) => Ok((value, self)),
            Err(error) => {
                let error = error.in_session(self.id);
                self.finish(end_reason(&error), End::Delivered);
                Err(error)
            }
        }
    }

    pub(super) fn start(&mut self, idle: SessionTimeout, counted: Progress) {
        assert!(matches!(self.state, Life::Opening { .. }));
        self.state = Life::Running {
            idle,
            left: idle.get(),
            counted,
        };
        report!(Event::SftpStarted { session: self.id });
    }

    pub(super) fn live(&self) -> bool {
        matches!(self.state, Life::Opening { .. } | Life::Running { .. })
    }

    pub(super) fn account(&mut self, spent: Duration, now: Progress) {
        if let Life::Running {
            idle,
            left,
            counted,
        } = &mut self.state
        {
            *left = if std::mem::replace(counted, now) != now {
                idle.get()
            } else {
                left.saturating_sub(spent)
            };
        }
    }

    pub(super) fn bound(&self, start: straumr_base::time::Reading, hard: Deadline) -> Bound {
        match self.state {
            Life::Opening { until, timeout } => Bound {
                until,
                winner: Expired::Connect(timeout),
            },
            Life::Running { left, idle, .. } => {
                let until = Deadline::after(start, left);
                if hard < until {
                    Bound {
                        until: hard,
                        winner: Expired::Deadline,
                    }
                } else {
                    Bound {
                        until,
                        winner: Expired::Idle(idle),
                    }
                }
            }
            _ => unreachable!("only live sessions wait for progress"),
        }
    }

    pub(super) fn wait(&mut self, until: Deadline) {
        match self.state {
            Life::Opening { until: connect, .. } => {
                self.state = Life::Login {
                    until: until.earlier(connect).expect("one transport clock"),
                };
            }
            Life::Running { .. } => self.finish(SftpEnd::Transport, End::Waiting(until)),
            _ => {}
        }
    }

    /// The time ran out, `until` which the details can be waited for.
    pub(super) fn expire(&mut self, limit: Expired, until: Deadline) {
        if self.live() {
            self.state = Life::Expired { until, limit };
        }
    }

    pub(super) fn waiting(&self) -> Option<Deadline> {
        match self.state {
            Life::Login { until }
            | Life::Expired { until, .. }
            | Life::Over(End::Waiting(until)) => Some(until),
            _ => None,
        }
    }

    pub(super) fn words(&mut self, failure: Failure, ready: bool) {
        match self.state {
            Life::Login { .. } => {
                let verdict = failure
                    .capture()
                    .and_then(|capture| capture.login.as_ref())
                    .and_then(|login| login.verdict);
                self.fail(match (ready, verdict) {
                    (false, Some(Verdict::HostKey)) => Error::HostKey(failure),
                    (false, Some(Verdict::Denied)) => Error::Authentication(failure),
                    _ => Error::Connect(failure),
                });
            }
            Life::Expired { limit, .. } => self.fail(limit.error(failure)),
            Life::Over(End::Waiting(_)) => {
                self.state = Life::Over(End::Pending(Error::Closed(failure)));
            }
            _ => {}
        }
    }

    pub(super) fn fail(&mut self, error: Error) {
        self.finish(end_reason(&error), End::Pending(error));
    }

    pub(super) fn close(&mut self) {
        self.finish(SftpEnd::Closed, End::Delivered);
    }

    fn finish(&mut self, reason: SftpEnd, end: End) {
        if !matches!(self.state, Life::Over(_)) {
            self.state = Life::Over(end);
            report!(Event::SftpEnded {
                session: self.id,
                reason
            });
        }
    }

    pub(super) fn fault(&self) -> Fault {
        match self.state {
            Life::Over(End::Pending(_)) => Fault::End(Vec::new()),
            Life::Over(End::Delivered) => Error::Disconnected.into(),
            _ => unreachable!("last words collected before delivery"),
        }
    }

    pub(super) fn deliver(&mut self, fault: Fault) -> Error {
        fault.deliver(|| {
            let Life::Over(end) = &mut self.state else {
                unreachable!("session ended")
            };
            let End::Pending(error) = std::mem::replace(end, End::Delivered) else {
                unreachable!("pending end delivered once")
            };
            error
        })
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        self.finish(SftpEnd::Dropped, End::Delivered);
    }
}

fn end_reason(error: &Error) -> SftpEnd {
    match error {
        Error::Connect(_) => SftpEnd::Connect,
        Error::HostKey(_) => SftpEnd::HostKey,
        Error::Authentication(_) => SftpEnd::Authentication,
        Error::TimedOut { limit, .. } => SftpEnd::TimedOut(limit.kind()),
        Error::Closed(_) => SftpEnd::Transport,
        Error::Protocol { .. } => SftpEnd::Protocol,
        _ => SftpEnd::Local,
    }
}

#[test]
fn exhausting_the_cleanup_reserve_is_a_local_end() {
    assert_eq!(
        end_reason(&Error::LimitExceeded(Limit::Cleanup(
            crate::limits::CLOSE_RESERVE
        ))),
        SftpEnd::Local
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_keeps_the_end_until_delivery() {
        let options = SessionOptions::default();
        let ((), events) = straumr_test_support::observed(|| {
            let mut life = Attempt::new(Deadline::Never, options.connect_timeout);
            life.start(options.idle_timeout, Progress::default());
            life.wait(Deadline::Never);
            life.words(Failure::of(life.id()), true);
            drop(
                life.fault()
                    .within(Frame::Unsettled(DroppedChanges::default())),
            );
            life.close();
            assert!(matches!(
                life.deliver(Error::NotReady.into()),
                Error::NotReady
            ));
            assert!(matches!(life.deliver(life.fault()), Error::Closed(_)));
            assert!(matches!(life.deliver(life.fault()), Error::Disconnected));
        });
        let ends: Vec<_> = events
            .into_iter()
            .filter_map(|event| match event.get::<Event>()? {
                Event::SftpEnded { reason, .. } => Some(reason),
                _ => None,
            })
            .collect();
        assert_eq!(ends, [SftpEnd::Transport]);
    }

    #[test]
    fn phase_wins_ties_and_progress_restores_idle_budget() {
        let now = straumr_base::time::Reading::system();
        let options = SessionOptions::default();
        let idle = options.idle_timeout;
        let connect = Deadline::after(now, options.connect_timeout.get());
        let mut life = Attempt::new(connect, options.connect_timeout);
        let opening = life.bound(now, Deadline::Never);
        assert_eq!(opening.until, connect);
        assert_eq!(opening.winner, Expired::Connect(options.connect_timeout));
        life.start(idle, Progress::default());
        let tie = Deadline::after(now, idle.get());
        assert_eq!(life.bound(now, tie).winner, Expired::Idle(idle));
        assert_eq!(
            life.bound(now, Deadline::after(now, Duration::ZERO)).winner,
            Expired::Deadline
        );
        life.account(idle.get(), Progress::default());
        assert!(
            life.bound(now, Deadline::Never)
                .until
                .passed(now)
                .expect("one transport clock")
        );
        life.account(
            Duration::ZERO,
            Progress {
                replies: crate::ReplyCount::new(1),
                ..Progress::default()
            },
        );
        assert_eq!(life.bound(now, Deadline::Never).until, tie);
    }
}
