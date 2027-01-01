use super::*;
#[test]
fn unrelated_events_do_not_retry_a_failed_dispatch_early() {
    let clock = HandClock::new();
    let poller = Poller::idle(Threads::default(), Duration::from_secs(10)).unwrap();
    let start = Now::by(&*clock.handle());
    let (tx, rx) = mpsc::channel();
    poller.threads.set_barren(true);
    for (id, times) in [
        (1, Times::default()),
        (2, until(start.clock + Duration::from_secs(4))),
    ] {
        let tx = tx.clone();
        let job: Job = Box::new(move || tx.send(id).unwrap());
        assert!(poller.submit(times, job).is_none());
    }
    poller.plan(false);
    poller.threads.set_barren(false);
    for second in [1, 4, 9, 10] {
        // The first looks at the system's time alone, a little after the start.
        let passed = Duration::from_secs(second);
        let system = if second == 10 { passed * 2 } else { passed };
        poller.run_due(Now {
            clock: start.clock + passed,
            system: SystemWake::at(start.system.instant() + system),
        });
        match second {
            4 => assert_eq!(rx.recv_timeout(patience()).unwrap(), 2),
            10 => assert_eq!(rx.recv_timeout(patience()).unwrap(), 1),
            _ => assert_eq!(
                poller.table().backlog.len(),
                if second == 1 { 2 } else { 1 }
            ),
        }
    }
    poller.finish();
}

#[test]
fn a_failed_dispatch_keeps_the_times_still_ahead() {
    const HOUR: Duration = Duration::from_secs(3600);
    let threads = Threads::default();
    threads.set_barren(true);
    // Without its thread, so that nobody empties the backlog.
    let poller = Poller::idle(threads, HOUR * 2).unwrap();
    let now = Now::by(&*HandClock::new().handle());
    let end = Deadline::At(now.clock + HOUR);
    let times = Times {
        wake: Deadline::At(now.clock),
        end,
        look: Some(now.system),
    };
    poller.attempt(times, Box::new(|| {}), now, None);
    assert_eq!(poller.threads.owed(), 1);
    poller.plan(false);
    let left = |poller: &Poller| {
        let table = poller.table();
        let (_, deferred) = table.backlog.first_key_value().unwrap();
        assert_eq!(table.backlog.len(), 1);
        deferred.times
    };
    // The look is the usual retry by now.
    let times = left(&poller);
    assert_eq!((times.wake, times.end), (Deadline::Never, end));
    assert!(times.look.unwrap() > SystemWake::at(now.system.instant() + HOUR));
    let due = poller.table().due(now.system, None);
    assert_eq!(due.clock, Deadline::At(now.clock + HOUR));
    assert_eq!(due.system, times.look);
    // Tried after its end as well, it gets the usual retry alone.
    let later = Now {
        clock: now.clock + HOUR * 2,
        ..now
    };
    poller.run_due(later);
    // It is the same debt.
    assert_eq!(poller.threads.owed(), 1);
    poller.plan(false);
    let times = left(&poller);
    assert_eq!((times.wake, times.end), (Deadline::Never, Deadline::Never));
    assert!(times.look.unwrap() > SystemWake::at(now.system.instant() + HOUR));
    assert_eq!(poller.table().due(now.system, None).clock, Deadline::Never);
}

#[test]
fn parking_again_and_again_leaves_one_timer() {
    let (poller, watcher) = Poller::start(
        straumr_host::BlockingClock::system(),
        Threads::default(),
        crate::tuning::streaming::DEFAULT_POLL_RETRY,
    )
    .unwrap();
    let (_client, socket) = pair();
    let late = until(straumr_base::time::Reading::system() + Duration::from_secs(3600));
    for _ in 0..100 {
        poller.park(
            crate::test_key(1, 0),
            socket.clone(),
            Interest::Input,
            late,
            Box::new(drop),
            || crate::blocking::park::Recheck::Keep,
        );
        assert_eq!(poller.table().timers.len(), 1);
        assert!(poller.notify(crate::test_id(1)));
        assert!(poller.table().timers.is_empty());
    }
    drop(watcher);
}
