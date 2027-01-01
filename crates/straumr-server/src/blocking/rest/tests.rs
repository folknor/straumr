use super::*;

#[test]
fn handler_sampling_counts_fallbacks_until_a_sound_wait_recovers() {
    use crate::ListenerEvent;
    let (tx, rx) = std::sync::mpsc::sync_channel(4);
    let hall = crate::admission::Hall::<Blocking>::detached();
    let events = super::super::listener::Events::default().with_channel(tx);
    let home = (&hall.driver, &events.sink);
    let kind = std::io::ErrorKind::OutOfMemory;
    for _ in 0..2 {
        assert!(Borrowed::open(home, || Err(kind.into())).is_none());
    }
    assert!(
        matches!(rx.try_recv(), Ok(ListenerEvent::HandlerSampling { reason: Failure::Open(k), total: 1 }) if k == kind.into())
    );
    assert!(rx.try_recv().is_err());
    drop(Borrowed::open(home, Bell::new).unwrap());
    assert!(matches!(
        rx.try_recv(),
        Ok(ListenerEvent::Recovered {
            from: crate::Streak::HandlerWait,
            ..
        })
    ));
    let mut bell = Borrowed::open(home, Bell::new).unwrap();
    assert_eq!(bell.broken(Failure::Descriptor), Rested::Broken);
    drop(bell);
    assert!(matches!(
        rx.try_recv(),
        Ok(ListenerEvent::HandlerSampling {
            reason: Failure::Descriptor,
            total: 3
        })
    ));
    assert_eq!(events.stop.stats().sampled_waits(), 3);
    assert!(rx.try_recv().is_err());
}
