use super::*;

#[test]
fn gathering_cannot_charge_a_phase_timeout() {
    let expired = || Failed::from(Halt::Budget(Budget::Body(UploadLimit::Total)));
    assert!(matches!(
        UploadPump::failed(ReadOrigin::Gather, expired()),
        ReadFailure::Wire(_)
    ));
    for origin in [
        ReadOrigin::Callback,
        ReadOrigin::Probed,
        ReadOrigin::Waited(straumr_base::time::Reading::system()),
    ] {
        assert!(matches!(
            UploadPump::failed(origin, expired()),
            ReadFailure::Body(ReceiveError::Timeout(UploadLimit::Total))
        ));
    }
}

#[test]
fn probing_and_gathering_leave_the_wait_budget_to_the_peer() {
    use crate::clock::hand;
    use std::time::Duration;
    use straumr_base::time::Timeout;
    let tick = Duration::from_secs(1);
    let mut pump = UploadPump::new(
        UploadTime::new(Deadline::Never, &hand::clock()),
        Timeout::After(3 * tick),
        Timeout::Off,
    )
    .expecting(Some(6));
    let mut conn = ServerConn::new();
    let head = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n\r\nab";
    assert_eq!(conn.feed(head), head.len());
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    assert_eq!(pump.owes(&conn), Some(4));
    assert!(matches!(
        pump.poll(&mut conn, hand::now()),
        Ok(UploadStep::Data(b"ab"))
    ));
    assert_eq!(pump.owes(&conn), Some(4));
    for origin in [ReadOrigin::Probed, ReadOrigin::Gather] {
        hand::pass(tick);
        assert!(pump.received(origin, Ok(())).is_ok());
        assert_eq!(
            pump.pace.from(hand::now()),
            Deadline::At(hand::now() + 3 * tick)
        );
    }
    let start = hand::now();
    hand::pass(tick);
    assert!(pump.received(ReadOrigin::Waited(start), Ok(())).is_ok());
    assert_eq!(
        pump.pace.from(hand::now()),
        Deadline::At(hand::now() + 2 * tick)
    );
    let start = hand::now();
    hand::pass(tick);
    let failure = Failed::from(Halt::Budget(Budget::Body(UploadLimit::Progress)));
    assert!(matches!(
        pump.received(ReadOrigin::Waited(start), Err(failure)),
        Err(ReadFailure::Body(ReceiveError::Timeout(
            UploadLimit::Progress
        )))
    ));
    assert_eq!(
        pump.pace.from(hand::now()),
        Deadline::At(hand::now() + 2 * tick)
    );
    assert_eq!(pump.owes(&conn), Some(0));
}
