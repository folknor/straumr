//! Shutdown state shared by listeners. Socket shutdown is observed by the
//! blocking adapter and final drain notifications by the fake door.
use super::*;
use crate::admission::Stop;
#[cfg(test)]
use std::time::Duration;
/// Every way of asking before the server serves comes to one end, which is there from the
/// beginning and takes no clock. Of a stop and an abort only the abort is told.
#[test]
fn a_hall_begins_with_what_was_asked_before_it() {
    use crate::admission::Pending;
    let histories: &[&[bool]] = &[
        &[false],
        &[false, false],
        &[true],
        &[true, false],
        &[false, true],
        &[true, true],
    ];
    for history in histories {
        let forced = history.contains(&true);
        let pending = history.iter().fold(Pending::default(), |pending, abort| {
            if *abort {
                pending.abort()
            } else {
                pending.shutdown()
            }
        });
        let before = Before {
            pending,
            ..Before::default()
        };
        assert!(before.stop.mark());
        let clock = AskedClock::new(|| panic!("no time counts"));
        let admission = crate::Admission::default();
        let hall = Arc::new(Hall::new(
            Nobody,
            straumr_base::Shared::new(clock),
            &admission,
            before,
        ));
        assert!(hall.token().stopping() && hall.stopped());
        let (tx, events) = sync_channel(8);
        let term = Term::begin(Arc::clone(&hall), EventSink::new(tx), Vec::new());
        // Nor does one that comes now change anything.
        hall.shutdown();
        hall.abort();
        let Drain::Over(over) = term.drain(HandClock::new().time()) else {
            panic!("nobody is there")
        };
        let report = if forced {
            crate::DrainReport::Forced { survivors: 0 }
        } else {
            crate::DrainReport::Clean
        };
        assert_eq!(over, report, "{history:?}");
        assert_eq!(term.finish(Ok(()), over).unwrap(), report);
        let told: Vec<_> = events.try_iter().collect();
        assert!(
            matches!(
                told[..],
                [
                    ListenerEvent::Listening { .. },
                    ListenerEvent::Stopping { kind: f },
                    ListenerEvent::Drained { report: r },
                ] if (f == crate::StopKind::Forced) == forced && r == report
            ),
            "{history:?}: {told:?}"
        );
    }
}

/// An abort that finds nobody, but comes before the run has seen that the drain is over, is what
/// the report names. So it is told, whether or not the stop before it was told already.
#[test]
fn an_abort_of_an_empty_drain_is_told_before_its_report() {
    for told_before in [false, true] {
        let clock = HandClock::new();
        let (server, door) = server(clock.handle(), 1, (1, 0));
        let term = server.begin();
        if told_before {
            term.close(door).unwrap();
            let told = server.events.try_recv();
            assert!(matches!(
                told,
                Ok(ListenerEvent::Stopping {
                    kind: crate::StopKind::Graceful
                })
            ));
        } else {
            server.hall.shutdown();
        }
        server.hall.abort();
        let Drain::Over(over) = term.drain(clock.time()) else {
            panic!("nobody is there")
        };
        let report = crate::DrainReport::Forced { survivors: 0 };
        assert_eq!(over, report);
        assert_eq!(term.finish(Ok(()), over).unwrap(), report);
        let told: Vec<_> = server.events.try_iter().collect();
        let told = if told_before {
            &told[..]
        } else {
            assert!(matches!(
                told[0],
                ListenerEvent::Stopping {
                    kind: crate::StopKind::Graceful
                }
            ));
            &told[1..]
        };
        assert!(
            matches!(
                told,
                [
                    ListenerEvent::Stopping {
                        kind: crate::StopKind::Forced
                    },
                    ListenerEvent::Drained {
                        report: crate::DrainReport::Forced { survivors: 0 }
                    },
                ]
            ),
            "{told:?}"
        );
    }
}

#[test]
fn a_hall_has_the_settings_of_its_server() {
    let clock = HandClock::at(Instant::now() + Duration::from_secs(3600));
    let admission = crate::Admission {
        drain_timeout: straumr_base::time::Timeout::After(Duration::from_secs(7)),
        head_grace: straumr_base::time::Timeout::After(Duration::from_secs(3)),
        ..Default::default()
    };
    let stop = Hall::new(Nobody, clock.handle(), &admission, Before::default());
    assert_eq!(stop.lock().count(), 0);
    assert!(!stop.token().stopping());
    let before = clock.time();
    stop.shutdown();
    assert!(stop.token().stopping());
    let state = stop.lock();
    assert_eq!(state.grace(), admission.head_grace);
    assert_eq!(state.drain, admission.drain_timeout);
    assert!(matches!(state.stop, Stop::Draining(start) if start >= before));
}

#[test]
fn abort_during_clock_sampling_wins() {
    thread_local! {
        static HANDLE: std::cell::Cell<Option<Arc<Hall<Nobody>>>> = const { std::cell::Cell::new(None) };
    }
    let clock = AskedClock::new(|| {
        if let Some(stop) = HANDLE.with(std::cell::Cell::take) {
            stop.abort();
        }
    });
    let admission = crate::Admission::default();
    let stop = Arc::new(Hall::new(
        Nobody,
        straumr_base::Shared::new(clock),
        &admission,
        Before::default(),
    ));
    HANDLE.with(|handle| handle.set(Some(std::sync::Arc::clone(&stop))));
    stop.shutdown();
    assert_eq!(stop.check(|| stop.now()), Err(Cancelled::Forced));
}

#[test]
fn the_first_reason_survives_a_later_cut() {
    for forced in [true, false] {
        let clock = HandClock::new();
        let (server, mut door) = server(clock.handle(), 1, (1, 0));
        let hall = &server.hall;
        let term = server.begin();
        let _seat = door.accepted(Position(0), Ok(("busy", PEER))).unwrap();
        term.close(door).unwrap();
        let late = clock.time() + STEP * 6;
        let reason = if forced {
            Cancelled::Forced
        } else {
            Cancelled::DrainExpired
        };
        assert_eq!(
            hall.check(|| {
                assert!(!hall.is_locked());
                if forced {
                    hall.abort();
                }
                late
            }),
            Err(reason)
        );
        hall.abort();
        assert_eq!(hall.check(|| clock.time()), Err(reason));
        let Drain::Over(over) = term.drain(late) else {
            panic!("drain remains open")
        };
        assert_eq!(
            over.reason(),
            if forced {
                crate::DrainReason::Forced
            } else {
                crate::DrainReason::Expired
            }
        );
        assert_eq!(term.finish(Ok(()), over).unwrap().survivors(), 1);
    }
}
