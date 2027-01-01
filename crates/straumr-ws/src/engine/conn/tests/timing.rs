use super::*;

#[test]
fn keepalive_change_accounts_for_input_since_the_last_tick() {
    let mut conn = Connection::server();
    conn.feed_all(&masked(1, true, b"ready"));
    assert!(matches!(conn.poll(), Ok(Event::Text("ready"))));
    let rules = Keepalive::new().with_idle_timeout(Duration::from_millis(10));
    conn.set_keepalive(rules, Millis(30));
    assert_eq!(conn.next_deadline(), Some(Millis(40)));
    assert_eq!(conn.on_time(Millis(40)), Err(WsError::IdleTimeout));
}

#[test]
fn keepalive_change_starts_progress_before_the_first_tick() {
    let rules = Keepalive::new().with_message_timeout(Duration::from_millis(10));
    for wire in [masked(2, false, b"part"), vec![0x89]] {
        let mut conn = Connection::server();
        conn.feed_all(&wire);
        assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
        conn.set_keepalive(rules, Millis(30));
        assert_eq!(conn.next_deadline(), Some(Millis(40)));
        assert_eq!(conn.on_time(Millis(40)), Err(WsError::MessageTimeout));
    }
}

#[test]
fn test_ending_starts_once_and_rounds_up() {
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_millis(100)))
        .server();
    assert_eq!(conn.close_deadline(), None);
    assert!(!conn.ending_expired(Duration::MAX));
    conn.at(Duration::from_micros(1_500))
        .close(CloseCode::NORMAL)
        .unwrap();
    conn.at(Duration::from_millis(50));
    conn.set_keepalive(Keepalive::new(), conn.last_sample());
    assert_eq!(conn.close_deadline(), Some(Millis(102)));
    assert_eq!(conn.next_deadline(), Some(Millis(102)));
    assert!(!conn.ending_expired(Duration::from_micros(101_999)));
    assert!(conn.ending_expired(Duration::from_millis(102)));
    // Observation alone must leave the late search possible.
    assert!(conn.watch(Duration::from_millis(102)));
    assert_eq!(conn.state(), State::Closing);
    assert!(!conn.should_close_transport());
    conn.give_up(GiveUp::CloseTimeout);
    assert_eq!(conn.state(), State::Closed);
    assert!(conn.should_close_transport());
    assert_eq!(conn.next_deadline(), None);
    assert!(matches!(conn.poll(), Ok(Event::Closed)));
}

#[test]
fn test_ending_without_a_timeout_never_expires() {
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(straumr_base::time::Timeout::Off))
        .server();
    conn.close(CloseCode::NORMAL).unwrap();

    assert_eq!(conn.close_deadline(), None);
    assert_eq!(conn.next_deadline(), None);
    assert!(!conn.ending_expired(Duration::MAX));
}

#[test]
fn a_close_timeout_set_while_ending_starts_then() {
    let rules = |ms| Keepalive::new().with_close_timeout(Duration::from_millis(ms));
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(straumr_base::time::Timeout::Off))
        .server();
    conn.at(Duration::from_millis(5))
        .close(CloseCode::NORMAL)
        .unwrap();
    assert_eq!(conn.close_deadline(), None);

    conn.set_keepalive(rules(100), Millis(30));
    assert_eq!(conn.close_deadline(), Some(Millis(130)));
    // It runs now, so later rules do not move it.
    conn.set_keepalive(rules(500), Millis(40));
    assert_eq!(conn.close_deadline(), Some(Millis(130)));
    assert!(conn.ending_expired(Duration::from_millis(130)));
}

#[test]
fn test_ending_retains_a_saturated_deadline() {
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_millis(1)))
        .server();
    conn.at(Duration::from_millis(u64::MAX))
        .close(CloseCode::NORMAL)
        .unwrap();
    conn.at(Duration::ZERO);

    assert_eq!(conn.close_deadline(), Some(Millis(u64::MAX)));
    assert!(conn.ending_expired(Duration::from_millis(u64::MAX)));
}

#[test]
fn test_write_failure_deadline_while_parsing_buffered_input() {
    let mut conn = Connection::try_client().unwrap();
    conn.send_text("queued").unwrap();
    assert_eq!(conn.feed(&[0x81, 1, b'x']), 3);
    conn.at(Duration::from_millis(42))
        .abandon(OutputLoss::Stalled);
    assert_eq!(conn.next_deadline(), Some(Millis(5042)));
    assert!(matches!(conn.poll(), Ok(Event::Text("x"))));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    conn.give_up(GiveUp::Transport);
    assert_eq!(conn.state(), State::Closed);
    assert!(conn.should_close_transport());
    assert_eq!(conn.next_deadline(), None);
    assert_eq!(conn.send_text("y"), Err(SendRefusal::ConnectionFailed));
    assert!(matches!(conn.output_loss(), Some(OutputLoss::Stalled)));
}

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
    assert_eq!(conn.check_progress(Duration::ZERO), Ok(()));
    assert!(matches!(conn.poll(), Ok(Event::Text("b"))));
    conn.feed_all(&masked(9, true, b"ab")[..7]);
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(
        conn.check_progress(Duration::ZERO),
        Err(WsError::MessageTimeout)
    );
    #[cfg(feature = "tokio")]
    {
        use crate::model::WsFailure;
        use crate::reports::Report;
        reports.expect(&[Report::Failed(Role::Server, WsFailure::MessageTimeout)]);
    }
}

#[test]
fn protocol_contract_positive_timers_never_truncate_to_zero() {
    let short = Duration::from_nanos(1);
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(
            Keepalive::new()
                .with_ping_interval(straumr_base::time::NonZeroDuration::new(short).unwrap())
                .with_idle_timeout(Duration::from_micros(1001)),
        )
        .server();
    assert_eq!(conn.on_time(Millis(10)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Millis(11)));
    assert_eq!(conn.on_time(Millis(11)), Ok(Tick::PingQueued));
    assert_eq!(conn.on_time(Millis(12)), Err(WsError::IdleTimeout));

    let mut conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_message_timeout(short))
        .server();
    conn.feed_all(&[0x81]);
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(conn.on_time(Millis(0)), Ok(Tick::Nothing));
    assert_eq!(conn.on_time(Millis(1)), Err(WsError::MessageTimeout));

    let mut conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(short))
        .server();
    conn.close(CloseCode::NORMAL).unwrap();
    assert_eq!(conn.on_time(Millis(0)), Ok(Tick::Nothing));
    assert_eq!(conn.on_time(Millis(1)), Err(WsError::CloseTimeout));
    assert!(conn.output().is_empty());
}

#[test]
fn fractional_input_starts_idle_and_ping_at_the_next_millisecond() {
    let rules = Keepalive::new()
        .with_ping_interval(
            straumr_base::time::NonZeroDuration::new(Duration::from_millis(10)).unwrap(),
        )
        .with_idle_timeout(Duration::from_millis(20));
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(rules)
        .server();
    conn.at(Duration::from_micros(1900));
    conn.feed_all(&masked(1, true, b"new"));

    assert_eq!(conn.last_sample(), Duration::from_millis(1));
    assert!(matches!(conn.poll(), Ok(Event::Text("new"))));
    assert_eq!(conn.next_deadline(), Some(Millis(12)));
    assert_eq!(
        conn.on_time(Duration::from_micros(11999)),
        Ok(Tick::Nothing)
    );
    assert_eq!(
        conn.on_time(Duration::from_millis(12)),
        Ok(Tick::PingQueued)
    );
    assert_eq!(conn.next_deadline(), Some(Millis(22)));
    assert_eq!(
        conn.on_time(Duration::from_micros(21999)),
        Ok(Tick::Nothing)
    );
    assert_eq!(
        conn.on_time(Duration::from_millis(22)),
        Err(WsError::IdleTimeout)
    );
}

#[test]
fn fractional_progress_starts_round_up_on_every_path() {
    let rules = Keepalive::new().with_message_timeout(Duration::from_millis(10));
    let start = Duration::from_micros(1900);
    for wire in [masked(2, false, b"part"), vec![0x89]] {
        for path in 0..4 {
            let mut conn = crate::engine::ConnectionOptions::new()
                .with_keepalive(rules)
                .server();
            conn.at(start).feed_all(&wire);
            assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
            match path {
                0 => {
                    conn.at(start);
                }
                1 => conn.check_progress(start).unwrap(),
                2 => assert_eq!(conn.on_time(start), Ok(Tick::Nothing)),
                _ => conn.set_keepalive(rules, start),
            }
            assert_eq!(conn.next_deadline(), Some(Millis(12)));
            assert_eq!(conn.check_progress(Duration::from_micros(11999)), Ok(()));
            assert_eq!(
                conn.check_progress(Duration::from_millis(12)),
                Err(WsError::MessageTimeout)
            );
        }
    }
}

#[test]
fn repeated_appends_behind_controls_preserve_the_message_deadline() {
    let mut conn = Connection::server();
    conn.feed_all(&masked(2, false, b"begin"));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    let first = conn.next_deadline();
    assert_eq!(first, Some(Millis(60_000)));
    for _ in 0..256 {
        conn.feed_all(&masked(10, true, b"pong"));
        assert_eq!(conn.next_deadline(), first);
    }
    for _ in 0..192 {
        assert!(matches!(conn.poll(), Ok(Event::Pong(_))));
    }
    let last = masked(0, true, &[5; 130]);
    for byte in &last[..last.len() - 1] {
        conn.feed_all(core::slice::from_ref(byte));
        assert_eq!(conn.next_deadline(), first);
    }
    conn.feed_all(&last[last.len() - 1..]);
    assert_eq!(conn.next_deadline(), None);
    for _ in 0..64 {
        assert!(matches!(conn.poll(), Ok(Event::Pong(_))));
    }
    assert!(matches!(conn.poll(),Ok(Event::Binary(data)) if data.len()==135));
}
