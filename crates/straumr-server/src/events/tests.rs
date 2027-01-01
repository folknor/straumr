use super::*;

#[test]
fn dropped_events_counts_each_send_after_receiver_drop() {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let sink = EventSink::new(tx);
    drop(rx);
    assert_eq!(sink.dropped_events(), 0);
    for id in 1..=2 {
        sink.emit(ListenerEvent::AcceptFailed {
            listener: crate::ListenerId::default(),
            error: Reported::new(Arc::new(io::ErrorKind::Other.into())),
        });
        assert_eq!(sink.dropped_events(), id);
    }
}

/// However many find nobody there first, a loss by a full channel is the first of its kind.
#[test]
fn a_full_channel_is_told_at_each_doubling_and_one_without_a_reader_never() {
    let counts = Counts::of_server();
    let (tx, rx) = std::sync::mpsc::sync_channel(0);
    let (gone, _) = std::sync::mpsc::sync_channel(1);
    let event = || ListenerEvent::Stopping {
        kind: crate::StopKind::Graceful,
    };
    let mut told = Vec::new();
    for _ in 0..9 {
        assert!(send(&gone, Some(&counts), event()).loss.is_none());
        if let Some(loss) = send(&tx, Some(&counts), event()).loss {
            assert_eq!(loss.server, counts.server());
            told.push(loss.total);
        }
    }
    drop(rx);
    assert_eq!(told, [1, 2, 4, 8]);
    assert_eq!(counts.dropped.load(Ordering::Relaxed), 18);
}

#[test]
fn the_connections_come_as_a_pair_that_stops_at_its_limit() {
    let counts = Arc::new(Counts::of_server());
    let stats = ServerStats::new(Arc::clone(&counts));
    assert_eq!(stats.connections(), Connections::default());
    for (open, idle) in [(3, 2), (u32::MAX, 0), (u32::MAX, u32::MAX)] {
        counts.publish(open as usize, idle as usize);
        assert_eq!(stats.connections(), Connections { open, idle });
    }
    #[cfg(target_pointer_width = "64")]
    {
        counts.publish(1 << 40, 1);
        let (open, idle) = (u32::MAX, 1);
        assert_eq!(stats.connections(), Connections { open, idle });
    }
}

#[test]
fn only_a_streak_has_an_end() {
    use std::time::Duration;
    let from = Streak::Wait(WaitsFor::Listeners);
    let mut failing = Failing::default();
    for _ in 0..2 {
        assert!(failing.succeeded(from).is_none());
        let start = Instant::now();
        assert!(failing.failed_at(start));
        assert!(!failing.failed_at(start + Duration::from_secs(1)));
        let ended = failing.succeeded_at(from, start + Duration::from_secs(3));
        assert!(
            matches!(ended, Some(ListenerEvent::Recovered { from: told, since_first_failure }) if told == from && since_first_failure==Duration::from_secs(3))
        );
    }
}

#[cfg(feature = "web")]
#[test]
fn a_streak_releases_unsent_and_suppressed_errors_after_unlocking() {
    let (tx, rx) = std::sync::mpsc::sync_channel(0);
    let sink = EventSink::new(tx);
    let (closed, gone) = std::sync::mpsc::sync_channel(1);
    drop(gone);
    let disconnected = EventSink::new(closed);
    let table = crate::locks::TableLock::new(Failing::default());
    for weak in [WeakSink::default(), sink.weak(), disconnected.weak()] {
        let mut streak = table.lock();
        *streak = Failing::default();
        let mut reports = Vec::new();
        for _ in 0..2 {
            let event = ListenerEvent::PollRegistrationFailed {
                key: crate::test_key(1, 0),
                error: Reported::new(io::Error::other("registration")),
            };
            reports.extend(streak.defer(&weak, Err(event)));
        }
        drop(streak);
        for report in reports {
            report();
        }
    }
    assert_eq!(sink.dropped_events(), 1);
    assert_eq!(disconnected.dropped_events(), 1);
    drop(rx);
}
