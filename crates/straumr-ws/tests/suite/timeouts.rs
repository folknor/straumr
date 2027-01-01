use straumr_test_ws::frames::client_frame;
use straumr_ws::{CloseCode, ConnectionOptions, Keepalive, Moment, WsError};

// T-15, T-16, T-24: slow message, idle connection, close hang.

#[test]
fn test_attack_slow_message_idle_and_close_hang_time_out() {
    use core::time::Duration;
    let k = Keepalive::new()
        .with_message_timeout(Duration::from_secs(10))
        .with_idle_timeout(Duration::from_secs(60))
        .with_close_timeout(Duration::from_secs(5));
    let mut slow = ConnectionOptions::new().with_keepalive(k).server();
    let _on_time_result = slow.on_time(Moment::ZERO);
    let _feed_result = slow.feed(&client_frame(0x2, false, b"1"));
    drop(slow.poll());
    // A driver ticks after every read: the message's clock starts here.
    let _on_time_result = slow.on_time(Moment::from_millis(1));
    assert_eq!(
        slow.on_time(Moment::from_millis(10_001)),
        Err(WsError::MessageTimeout)
    );
    let mut idle = ConnectionOptions::new().with_keepalive(k).server();
    let _on_time_result = idle.on_time(Moment::ZERO);
    assert_eq!(
        idle.on_time(Moment::from_millis(60_000)),
        Err(WsError::IdleTimeout)
    );
    let mut hang = ConnectionOptions::new().with_keepalive(k).server();
    let _on_time_result = hang.on_time(Moment::ZERO);
    hang.close(CloseCode::NORMAL).unwrap();
    let _on_time_result = hang.on_time(Moment::from_millis(1));
    assert_eq!(
        hang.on_time(Moment::from_millis(5_001)),
        Err(WsError::CloseTimeout)
    );
    assert!(hang.should_close_transport());
}
