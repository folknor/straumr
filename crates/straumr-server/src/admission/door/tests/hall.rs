//! Shutdown state shared by listeners. Socket shutdown is observed by the
//! blocking adapter and final drain notifications by the fake door.
use super::*;
use crate::admission::Stop;
#[cfg(test)]
use std::time::Duration;
#[test]
fn configuration_and_stop_have_a_single_order() {
    let clock = HandClock::at(Instant::now() + Duration::from_secs(3600));
    let ahead = || clock.time();
    let admission = crate::Admission {
        drain_timeout: straumr_base::time::Timeout::After(Duration::from_secs(7)),
        head_grace: straumr_base::time::Timeout::After(Duration::from_secs(3)),
        ..Default::default()
    };
    for forced in [false, true] {
        let stop = Hall::new(Nobody, Arc::default());
        let token = stop.token();
        assert_eq!(stop.lock().count(), 0);
        assert!(!token.stopping());
        if forced {
            stop.abort();
        } else {
            stop.shutdown();
        }
        assert!(token.stopping());
        stop.configure(clock.handle(), admission);
        if forced {
            assert_eq!(stop.check(ahead), Err(Cancelled::Forced));
        } else {
            assert!(matches!(stop.lock().stop, Stop::BeforeStart));
        }
    }
    let stop = Hall::new(Nobody, Arc::default());
    stop.configure(clock.handle(), admission);
    let before = ahead();
    stop.shutdown();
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
    let stop = Arc::new(Hall::new(Nobody, Arc::default()));
    stop.configure(clock.handle(), crate::Admission::default());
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
            over.reason,
            if forced {
                crate::DrainReason::Forced
            } else {
                crate::DrainReason::Expired
            }
        );
        assert_eq!(term.finish(Ok(()), over).unwrap().survivors, 1);
    }
}
