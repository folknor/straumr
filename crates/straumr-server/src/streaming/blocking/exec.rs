use super::*;
/// Tells a socket that says it has room and then takes nothing, as one does
/// whose system has no memory for it. Without a pause such a connection would
/// run again and again.
pub(super) struct Crowd {
    /// How many waits for room in a row have ended at once and for nothing.
    pub(super) vain: straumr_host::stream::transport::Vain,
    /// When the last one began. None after a pause.
    pub(super) since: Option<Instant>,
}
impl Default for Crowd {
    fn default() -> Self {
        Self {
            vain: straumr_host::stream::transport::Vain::new(endpoint::PACE),
            since: None,
        }
    }
}
impl Crowd {
    /// Whether to wait for room, or else for [`PACE`](endpoint::PACE) at most.
    /// After a pause the socket gets another chance.
    pub(super) fn waits(&mut self, now: Instant, reason: Option<WakeReason>) -> bool {
        if let Some(since) = self.since.take() {
            let woke = match reason {
                Some(WakeReason::Ready) => Woke::MaybeReady,
                _ => Woke::NothingSeen,
            };
            self.vain.waited(woke, now.saturating_duration_since(since));
            if self.vain.failed_after(VAIN_WAITS) {
                return false;
            }
        }
        self.since = Some(now);
        true
    }
}

/// Runs a connection on whatever thread it has. Any wait parks it, and the
/// thread goes: one for the socket says so with an [`Ask`], and anything else is
/// the application's, which wakes it.
pub(super) struct Exec {
    pub(super) future: Pin<Box<dyn Future<Output = ()> + Send>>,
    pub(super) cell: Arc<ParkCell>,
    pub(super) poller: Arc<Poller>,
    pub(super) call: Arc<Call>,
    /// That of its synchronous code to block. The connection has only one thread
    /// at a time, so it is the same on each: what waited in the middle of a
    /// request goes on in place.
    pub(super) leave: crate::streaming::sync::Scope,
    /// When `connection_timeout` ends it, whatever it waits for.
    pub(super) limits: crate::life::Limits,
    pub(super) crowd: Crowd,
    // Dropped last, like the reference of every worker.
    pub(super) slot: Arc<Slot>,
}
/// The waker of a connection. It is the same one all along, and an old one
/// costs a poll at most. It holds nothing of the connection.
pub(super) struct Call {
    pub(super) key: crate::ConnectionId,
    /// Since the last poll began. Whoever makes it rouses the connection. If
    /// that is not parked yet, it sees this once it is.
    pub(super) made: AtomicBool,
    pub(super) poller: Weak<Poller>,
}
impl Wake for Call {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if !self.made.swap(true, Ordering::AcqRel)
            && let Some(poller) = self.poller.upgrade()
        {
            poller.rouse(self.key);
        }
    }
}
impl Exec {
    /// What to wait for, and until when at most, if the socket may be one that
    /// only says it has room.
    fn pace(
        &mut self,
        interest: Interest,
        times: &mut Times,
        reason: Option<WakeReason>,
    ) -> Interest {
        let Interest::Duplex { input, room: true } = interest else {
            self.crowd = Crowd::default();
            return interest;
        };
        // real-time: it is about a system without memory, and a thread that would spin.
        let now = Instant::now();
        if self.crowd.waits(now, reason) {
            return interest;
        }
        times.look_at(SystemWake::at(now + endpoint::PACE));
        Interest::Duplex { input, room: false }
    }
    /// Only a poller wake has a reason. Starting and resuming after output drains have none.
    pub(super) fn run(mut self, reason: Option<WakeReason>) {
        let waker = Waker::from(Arc::clone(&self.call));
        let mut cx = Context::from_waker(&waker);
        loop {
            // What was called for by now is there for this poll to find.
            self.call.made.swap(false, Ordering::AcqRel);
            if self
                .leave
                .enter(|| self.future.as_mut().poll(&mut cx))
                .is_ready()
            {
                return;
            }
            let ask = self.cell.take();
            // That it was called is enough to go on with, whoever it was. Without that, and
            // without an ask, somebody here waits for what nobody knows.
            debug_assert!(
                ask.is_some() || self.call.made.load(Ordering::Acquire),
                "a wait that nobody has asked for"
            );
            #[cfg(feature = "h2")]
            if matches!(ask, Some(Ask::Duplex { moved: true, .. })) {
                self.crowd = Crowd::default();
            }
            let mut times = Times {
                wake: Deadline::Never,
                end: self.limits.total(),
                look: None,
            };
            let (interest, told) = match ask {
                Some(Ask::Sent(times, outbox)) => {
                    let poller = std::sync::Arc::<_>::clone(&self.poller);
                    // It may be out by now. Going on right here would nest one
                    // call in the other.
                    if let Some(job) = outbox.wait(Box::new(move || self.run(None))) {
                        // The poller may have ended, and there may be no thread. The
                        // server has cut the connection off then, so that is all.
                        if let Some(job) = poller.submit(times, job) {
                            job();
                        }
                    }
                    return;
                }
                // The server has cut it off, and that was the time to say so.
                _ if reason == Some(WakeReason::Finished) => {
                    debug_assert!(
                        self.limits.drain().is_err(),
                        "a parked seat outlived the cut"
                    );
                    return;
                }
                Some(Ask::Idle { times, interest }) => {
                    let (id, hall) = (self.slot.seat.key.id, Arc::clone(self.slot.hall()));
                    return self.park(interest, times, reason, || {
                        if hall.woken(id) {
                            Recheck::Notify
                        } else {
                            Recheck::Keep
                        }
                    });
                }
                Some(Ask::Session {
                    interest,
                    times,
                    rung,
                    outbox,
                    told,
                }) => {
                    let (id, hall) = (self.slot.seat.key.id, Arc::clone(self.slot.hall()));
                    return self.park(interest, times, reason, || {
                        if rung.load(Ordering::Acquire)
                            || outbox.check().is_err()
                            || (!told && hall.woken(id))
                        {
                            Recheck::Notify
                        } else {
                            Recheck::Keep
                        }
                    });
                }
                _ if self.call.made.load(Ordering::Acquire) => continue,
                Some(Ask::Application(interest)) => (interest, true),
                #[cfg(feature = "h2")]
                Some(Ask::Duplex {
                    interest,
                    wake,
                    retry,
                    told,
                    ..
                }) => {
                    times.wake = wake;
                    if retry {
                        // real-time: an interrupted call gets no readiness wake.
                        times.look_at(SystemWake::after(endpoint::PACE));
                    }
                    (interest, told)
                }
                None => {
                    times.look_at(self.poller.retry_at());
                    (Interest::Called, true)
                }
            };
            let call = Arc::clone(&self.call);
            let hall = Arc::clone(self.slot.hall());
            self.park(interest, times, reason, || {
                if !told && hall.woken(call.key) {
                    Recheck::Notify
                } else if call.made.load(Ordering::Acquire) {
                    Recheck::Call
                } else {
                    Recheck::Keep
                }
            });
            return;
        }
    }
    /// Give the thread back until there is what the connection waits for, or whatever ends the
    /// wait has come already.
    fn park(
        mut self,
        interest: Interest,
        mut times: Times,
        reason: Option<WakeReason>,
        check: impl FnOnce() -> Recheck,
    ) {
        let interest = self.pace(interest, &mut times, reason);
        let (poller, key) = (Arc::clone(&self.poller), self.slot.seat.key);
        poller.park(
            key,
            self.slot.socket().clone(),
            interest,
            times,
            Box::new(move |reason| self.run(Some(reason))),
            check,
        );
    }
}
