use super::*;
use std::cell::Cell;
use std::sync::atomic::AtomicU64;
#[cfg(test)]
use std::time::Duration;
use straumr_base::time::Timeout;

#[test]
fn guide_default_thread_pools() {
    let shared = Threads::shared();
    assert!(Arc::ptr_eq(&shared.0, &Threads::shared().0));
    for threads in [Threads::default(), shared] {
        assert_eq!(
            threads.0.idle_timeout,
            Timeout::After(crate::tuning::DEFAULT_WORKER_IDLE_TIMEOUT)
        );
    }
    assert_eq!(
        crate::tuning::DEFAULT_TAKEN_OVER_TIMEOUT,
        straumr_base::time::MAX_WAIT
    );
}

/// A job that has its thread report, now and when the thread ends.
fn witness() -> (Job, mpsc::Receiver<&'static str>) {
    struct Last(mpsc::Sender<&'static str>);
    impl Drop for Last {
        fn drop(&mut self) {
            // Nobody listens once the test has failed.
            let _heard = self.0.send("ended");
        }
    }
    thread_local! {
        static LAST: Cell<Option<Last>> = const { Cell::new(None) };
    }
    let (tx, rx) = mpsc::channel();
    let job = Box::new(move || {
        tx.send("ran").unwrap();
        LAST.set(Some(Last(tx)));
    });
    (job, rx)
}

/// However long it may be idle, given its reservation back or not.
#[test]
fn an_idle_thread_ends_with_its_pool() {
    for idle in [
        Timeout::Off,
        Timeout::After(Duration::MAX - Duration::from_nanos(1)),
    ] {
        let threads = Threads::new(idle);
        let (job, seen) = witness();
        assert!(threads.submit(job).is_ok());
        assert_eq!(
            seen.recv_timeout(straumr_test_support::patience()),
            Ok("ran")
        );
        straumr_test_support::eventually("an idle worker", || threads.idle() > 0);
        drop(threads.reserve().unwrap());
        assert_eq!(threads.started(), 1);
        // real-time: a wait for so long that ends too early does so at once, most likely.
        assert!(seen.recv_timeout(Duration::from_millis(20)).is_err());
        drop(threads);
        assert_eq!(
            seen.recv_timeout(straumr_test_support::patience()),
            Ok("ended")
        );
    }
}

/// Time spent reserved is not idle time.
#[test]
fn a_reservation_given_back_starts_the_idle_time_again() {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    static ELAPSED: AtomicU64 = AtomicU64::new(0);
    let mut threads = Threads::new(Timeout::After(Duration::from_secs(3600)));
    let start = *START.get_or_init(Instant::now);
    Arc::get_mut(&mut threads.0).unwrap().host.sample =
        Some(|| *START.get().unwrap() + Duration::from_secs(ELAPSED.load(Ordering::Relaxed)));
    drop(threads.reserve().unwrap());
    let reserved = threads.reserve().unwrap();
    ELAPSED.store(20, Ordering::Relaxed);
    drop(reserved);
    assert_eq!(threads.started(), 1);
    let end = start + Duration::from_secs(3620);
    let mut spare = threads.spare();
    assert_eq!(
        spare.workers[0].until,
        Deadline::At(straumr_base::time::TimeBase::System.reading(end))
    );
    assert!(spare.take(0, end).is_none());
}

#[test]
fn a_reserved_thread_outlives_its_idle_time_and_then_ends() {
    let threads = Threads::new(Timeout::After(Duration::ZERO));
    let reserved = threads.reserve().unwrap();
    // real-time: that is what the pool goes by. Nothing tells that the thread stays.
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(threads.idle(), 0);
    let (job, seen) = witness();
    reserved.run(job);
    for expected in ["ran", "ended"] {
        assert_eq!(
            seen.recv_timeout(straumr_test_support::patience()),
            Ok(expected)
        );
    }
    assert_eq!(threads.idle(), 0);
}

#[test]
fn zero_idle_time_also_applies_to_unused_reservations() {
    let threads = Threads::new(Timeout::After(Duration::ZERO));
    drop(threads.reserve().unwrap());
    threads.set_barren(true);
    assert!(threads.reserve().is_err());
}

#[test]
fn an_expired_spare_cannot_be_reassigned() {
    let threads = Threads::new(Timeout::After(Duration::from_secs(3600)));
    drop(threads.reserve().unwrap());
    // Simulate the worker still waiting to take the pool lock at expiry.
    threads.spare().workers[0].until = Deadline::At(straumr_base::time::Reading::system());
    threads.set_barren(true);
    assert!(threads.reserve().is_err());
}

#[test]
fn a_thread_reserved_in_vain_is_free_again_at_once() {
    let threads = Threads::new(Timeout::After(Duration::from_secs(60)));
    let reserved = threads.reserve().unwrap();
    threads.set_barren(true);
    assert!(threads.reserve().is_err());
    drop(reserved);
    let (tx, rx) = mpsc::channel();
    let again = threads.reserve().expect("the same thread");
    again.run(Box::new(move || tx.send(()).unwrap()));
    rx.recv_timeout(straumr_test_support::patience()).unwrap();
}

/// It takes an idle one only if there are more of them.
#[cfg(feature = "web")]
#[test]
fn a_new_connection_leaves_a_thread_to_each_who_is_owed_one() {
    let threads = Threads::new(Timeout::After(Duration::from_secs(3600)));
    let all = [(); 3].map(|()| threads.reserve().unwrap());
    drop(all);
    threads.set_barren(true);
    let owed = [threads.owe(), threads.owe()];
    let new = threads.reserve_new().unwrap();
    assert!(threads.reserve_new().is_err());
    let [first, second] = owed;
    let again = threads.reserve_spare().unwrap();
    drop(first);
    assert!(threads.reserve_new().is_err());
    drop(second);
    let last = threads.reserve_new().unwrap();
    assert!(threads.reserve_spare().is_none());
    drop((new, again, last));
    // One whose time is over is left to nobody.
    let _owed = threads.owe();
    for spare in &mut threads.spare().workers[..2] {
        spare.until = Deadline::At(straumr_base::time::Reading::system());
    }
    assert!(threads.reserve_new().is_err());
    assert!(threads.reserve_spare().is_some());
}

#[test]
fn waiting_workers_keep_one_notice_and_room_for_work() {
    let threads = Threads::new(Timeout::Off);
    let (tx, rx) = mpsc::sync_channel(2);
    let worker = Worker {
        id: WorkerId(1),
        tx,
        notified: Arc::default(),
    };
    drop(threads.holding(worker));
    for _ in 0..1024 {
        drop(threads.reserve_spare().unwrap());
    }
    let (sent, received) = mpsc::channel();
    threads
        .reserve_spare()
        .unwrap()
        .run(Box::new(move || sent.send(()).unwrap()));
    assert!(matches!(rx.try_recv(), Ok(Message::Idle(_))));
    let Ok(Message::Run(work)) = rx.try_recv() else {
        panic!("missing job")
    };
    (work.job)();
    received.try_recv().unwrap();
    assert!(rx.try_recv().is_err());
}
