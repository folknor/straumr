//! Child observations and disposition before and after transfer.
use super::*;
impl Process for Child {
    fn id(&self) -> u32 {
        self.id()
    }
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.try_wait()
    }
    fn kill(&mut self) -> io::Result<()> {
        self.kill()
    }
}

enum Probe {
    /// A wait failure other than interruption or loss of ownership does
    /// not revoke the right to signal, but only Ok(None) confirms liveness.
    Ours(Option<io::Error>),
    Exited,
    Interrupted,
    Gone(io::Error),
}
fn probe(process: &mut impl Process) -> Probe {
    match process.try_wait() {
        Ok(None) => Probe::Ours(None),
        Ok(Some(_)) => Probe::Exited,
        Err(e) if e.kind() == io::ErrorKind::Interrupted => Probe::Interrupted,
        Err(e) if is_gone(&e) => Probe::Gone(e),
        Err(e) => Probe::Ours(Some(e)),
    }
}
/// Allow one immediate retry before transferring the observation to the reaper.
fn look(process: &mut impl Process) -> Probe {
    match probe(process) {
        Probe::Interrupted => probe(process),
        result => result,
    }
}

/// Look at those whose turn it is, and let go of the ones that are over. Returns what is to be
/// told.
pub(super) fn observe_all<const REPORT: bool, P: Process>(
    policy: Policy,
    waiting: &mut Vec<Waiting<P>>,
    mut now: impl FnMut() -> Instant,
) -> Vec<Event> {
    let mut events = Vec::new();
    let mut late = Vec::new();
    waiting.retain_mut(|one| {
        // From before the look, so that nobody is late who had ended in time.
        let at = now();
        if at < one.next {
            return true;
        }
        let result = probe(&mut one.process);
        if let Probe::Gone(error) | Probe::Ours(Some(error)) = &result
            && REPORT
            && one.reported != Some(error.kind())
        {
            one.reported = Some(error.kind());
            events.push(Event::ProcessStopFailed {
                owner: one.owner,
                pid: one.process.id(),
                op: ProcessStopOp::Reap,
                kind: error.kind(),
            });
        }
        match result {
            Probe::Exited | Probe::Gone(_) => return false,
            Probe::Interrupted => {}
            Probe::Ours(error) => {
                if one.pending_kill {
                    one.pending_kill = false;
                    one.refused = one.process.kill().err().map(|e| e.kind());
                    one.mark = at + policy.warn;
                    if REPORT && let Some(kind) = one.refused {
                        events.push(Event::ProcessStopFailed {
                            owner: one.owner,
                            pid: one.process.id(),
                            op: ProcessStopOp::Kill,
                            kind,
                        });
                    }
                }
                // An unobservable exit must not be reported as a live process.
                if error.is_none() {
                    one.reported = None;
                    if REPORT && !one.outlives && at >= one.mark {
                        one.outlives = true;
                        late.push((one.owner, one.process.id(), one.refused));
                    }
                }
            }
        }
        one.next = at + one.pause;
        if one.mark > at {
            one.next = one.next.min(one.mark);
        }
        one.pause = (one.pause * policy.growth).min(policy.ceiling);
        true
    });
    if !REPORT {
        return events;
    }
    // Whoever was looked at later can have ended, so they are counted now.
    let count = waiting.iter().filter(|one| one.outlives).count();
    events.extend(
        late.into_iter()
            .map(|(owner, pid, refused)| Event::ProcessOutlivesKill {
                owner,
                pid,
                count,
                refused,
            }),
    );
    events
}

impl<P: Process + Send + 'static> Desk<P> {
    pub(super) fn stop(&self, mut process: P, kept: Option<Kept>, owner: ProcessOwner) -> Stopped {
        let pid = process.id();
        let mut kept = kept;
        let mut transfer = |process, pending_kill, refused| {
            let asked = (self.now)();
            self.arrivals.lock().new.push(Waiting {
                process,
                _kept: kept.take(),
                owner,
                mark: asked + self.policy.warn,
                outlives: false,
                pending_kill,
                refused,
                reported: None,
                pause: self.policy.first,
                next: asked + self.policy.first,
            });
            self.arrival.notify_one();
        };
        let stopped = match look(&mut process) {
            Probe::Exited => Stopped::AlreadyExited,
            Probe::Gone(e) => Stopped::OwnershipLost(e),
            Probe::Interrupted => {
                transfer(process, true, None);
                Stopped::Deferred
            }
            Probe::Ours(before) => {
                let kill = process.kill();
                let disposition = match look(&mut process) {
                    Probe::Exited => Disposition::Reaped,
                    Probe::Gone(e) => Disposition::Gone(e),
                    other @ (Probe::Interrupted | Probe::Ours(_)) => {
                        transfer(
                            process,
                            false,
                            kill.as_ref().err().map(std::io::Error::kind),
                        );
                        Disposition::HandedOff(match other {
                            Probe::Ours(error) => error,
                            _ => None,
                        })
                    }
                };
                Stopped::Attempted {
                    before,
                    kill,
                    disposition,
                }
            }
        };
        drop(kept);
        let mut errors = [None; 3];
        match &stopped {
            Stopped::AlreadyExited | Stopped::Deferred => {}
            Stopped::OwnershipLost(e) => errors[0] = Some(e.kind()),
            Stopped::Attempted {
                before,
                kill,
                disposition,
            } => {
                errors[0] = before.as_ref().map(io::Error::kind);
                errors[1] = kill.as_ref().err().map(std::io::Error::kind);
                if let Disposition::Gone(e) | Disposition::HandedOff(Some(e)) = disposition {
                    errors[2] = Some(e.kind());
                }
            }
        }
        use ProcessStopOp::{Kill, Reap};
        straumr_base::panics::to_each([Reap, Kill, Reap].into_iter().zip(errors), |(op, kind)| {
            if let Some(kind) = kind {
                crate::report!(Event::ProcessStopFailed {
                    owner,
                    pid,
                    op,
                    kind
                });
            }
        });
        stopped
    }
}
