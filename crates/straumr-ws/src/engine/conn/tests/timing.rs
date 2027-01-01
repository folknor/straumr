use super::*;

#[test]
fn protocol_contract_complete_buffered_frames_do_not_time_out() {
    #[cfg(feature = "tokio")]
    let reports = crate::reports::Reports::begin();
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_message_timeout(Duration::ZERO))
        .server();
    conn.feed_all(&[masked(1, true, b"a"), masked(1, true, b"b")].concat());
    assert!(matches!(conn.poll(), Ok(Event::Text("a"))));
    assert_eq!(conn.next_deadline(), None);
    assert_eq!(conn.check_progress(Moment::ZERO), Ok(()));
    assert!(matches!(conn.poll(), Ok(Event::Text("b"))));
    conn.feed_all(&masked(9, true, b"ab")[..7]);
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(
        conn.check_progress(Moment::ZERO),
        Err(WsError::MessageTimeout)
    );
    #[cfg(feature = "tokio")]
    {
        use crate::model::WsFailure;
        use crate::reports::Report;
        reports.expect(&[Report::Failed(Role::Server, WsFailure::MessageTimeout)]);
    }
}
