use super::*;

#[test]
fn each_wait_accepts_only_its_signals() {
    use Interest::*;
    // socket, notification, application waker
    for (interest, ready, notify, called) in [
        (Input, true, true, false),
        (Room, true, false, false),
        (Later, false, false, false),
        (Called, false, false, true),
        (Retry, false, false, true),
        (
            Duplex {
                input: false,
                room: false,
            },
            false,
            true,
            true,
        ),
        (
            Duplex {
                input: true,
                room: false,
            },
            true,
            true,
            true,
        ),
        (
            Duplex {
                input: false,
                room: true,
            },
            true,
            true,
            true,
        ),
        (
            Duplex {
                input: true,
                room: true,
            },
            true,
            true,
            true,
        ),
    ] {
        let poller = Poller::idle(Threads::default(), Duration::from_secs(60)).unwrap();
        let (_peer, socket) = pair();
        for signal in 0..4 {
            let serial = poller.park(
                crate::test_key(1, 0),
                socket.clone(),
                interest,
                Times::default(),
                Box::new(drop),
                || crate::blocking::park::Recheck::Keep,
            );
            poller.recall(serial.unwrap().stale());
            assert_eq!(poller.parked(), 1);
            let token = poller.table().parked[&crate::test_id(1)]
                .token
                .unwrap_or(WatchToken::new(usize::MAX).unwrap());
            match signal {
                0 => {
                    poller.ready(token, Now::by(&*system()));
                    assert_eq!(poller.parked() == 0, ready, "{interest:?}");
                }
                1 => assert_eq!(poller.notify(crate::test_id(1)), notify, "{interest:?}"),
                2 if ready => {
                    // No registration survived the backend watch attempt.
                    let mut table = poller.table();
                    let parked = table.parked.get_mut(&crate::test_id(1)).unwrap();
                    poller.unwatch(crate::test_id(1), parked);
                    parked.unwatched = true;
                    drop(table);
                    poller.ready(token, Now::by(&*system()));
                    assert_eq!(poller.parked(), 1);
                }
                _ => {
                    poller.rouse(crate::test_id(1));
                    let table = poller.table();
                    assert_eq!(
                        table
                            .parked
                            .get(&crate::test_id(1))
                            .is_none_or(|p| p.roused),
                        called,
                        "{interest:?}"
                    );
                }
            }
            poller.forget(crate::test_id(1));
            if !interest.pump() {
                drop(poller.take_if(crate::test_id(1), |_| true));
            }
            assert_eq!(poller.parked(), 0);
        }
        poller.finish();
    }
}

#[test]
fn a_notification_during_registration_sees_the_new_wait() {
    let poller = Poller::idle(Threads::default(), Duration::from_secs(60)).unwrap();
    let (_peer, socket) = pair();
    poller
        .park(
            crate::test_key(1, 0),
            socket,
            Interest::Input,
            Times::default(),
            Box::new(drop),
            || {
                assert_eq!(poller.parked(), 1);
                Recheck::Notify
            },
        )
        .unwrap();
    assert_eq!(poller.parked(), 0);
}
