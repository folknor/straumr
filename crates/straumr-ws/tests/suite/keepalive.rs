//! Keepalive and timeouts driven by the caller's clock (`on_time`,
//! `next_deadline`), the slow-message and close-hang defenses, and
//! `should_close_transport`.

use crate::common;
use straumr_base::time::Timeout;
use straumr_ws::{GiveUp, OutputLoss, SendRefusal};

use core::time::Duration;

use common::{client_frame, decode_frames};
use straumr_ws::{
    CloseCode, Connection, ConnectionOptions, Event, Keepalive, Limits, Moment, State, Tick,
    WsError, frame::Opcode,
};

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn editor_tool() -> Keepalive {
    Keepalive::new()
        .with_ping_interval(straumr_ws::NonZeroDuration::new(secs(30)).unwrap())
        .with_idle_timeout(secs(75))
}

fn drain(conn: &mut Connection) -> Vec<(Opcode, bool, Vec<u8>)> {
    let out = conn.output().to_vec();
    conn.advance_output(out.len()).unwrap();
    conn.output_flushed();
    decode_frames(&out)
}

#[test]
fn test_keepalive_unset_no_deadlines() {
    let mut conn = Connection::server();
    assert_eq!(
        conn.on_time(Moment::from_millis(1_000_000)),
        Ok(Tick::Nothing)
    );
    assert_eq!(conn.next_deadline(), None);
    let conn = ConnectionOptions::new()
        .with_keepalive(editor_tool())
        .server();
    // No tick yet: the timers have no start.
    assert_eq!(conn.next_deadline(), None);
}

#[test]
fn test_keepalive_ping_carries_tick_and_is_sent_once() {
    let mut conn = ConnectionOptions::new()
        .with_keepalive(editor_tool())
        .server();
    assert_eq!(conn.on_time(Moment::from_millis(5)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(30_005)));
    assert_eq!(conn.on_time(Moment::from_millis(30_004)), Ok(Tick::Nothing));
    assert_eq!(
        conn.on_time(Moment::from_millis(30_005)),
        Ok(Tick::PingQueued)
    );
    let frames = drain(&mut conn);
    assert_eq!(
        frames,
        [(Opcode::Ping, true, 30_005u64.to_be_bytes().to_vec())]
    );
    // Outstanding: no second Ping, the next deadline is the idle timeout.
    assert_eq!(conn.on_time(Moment::from_millis(60_010)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(75_005)));
}

#[test]
fn test_keepalive_input_resets_idle_and_ping() {
    let mut conn = ConnectionOptions::new()
        .with_keepalive(editor_tool())
        .server();
    let _on_time_result = conn.on_time(Moment::ZERO);
    let _feed_result = conn
        .at(Moment::since_origin(secs(29)))
        .feed(&client_frame(0xA, true, b""));
    assert!(matches!(conn.poll(), Ok(Event::Pong(_))));
    assert_eq!(conn.on_time(Moment::from_millis(29_000)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(59_000)));
    assert_eq!(
        conn.on_time(Moment::from_millis(74_999)),
        Ok(Tick::PingQueued)
    );
    // Idle counts from the last input, at 29 s: due at 104 s.
    assert_eq!(
        conn.on_time(Moment::from_millis(103_999)),
        Ok(Tick::Nothing)
    );
    assert_eq!(
        conn.on_time(Moment::from_millis(104_000)),
        Err(WsError::IdleTimeout)
    );
}

#[test]
fn test_keepalive_idle_timeout_queues_close_1001_once() {
    let mut conn = ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_idle_timeout(secs(10)))
        .server();
    let _on_time_result = conn.on_time(Moment::ZERO);
    let e = conn.on_time(Moment::from_millis(10_000)).unwrap_err();
    assert_eq!(
        (e, e.close_code()),
        (WsError::IdleTimeout, Some(CloseCode::GOING_AWAY))
    );
    assert_eq!(drain(&mut conn), [(Opcode::Close, true, vec![0x03, 0xE9])]);
    assert_eq!(conn.state(), State::Closed);
    assert_eq!(conn.on_time(Moment::from_millis(20_000)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), None);
    assert!(matches!(conn.poll(), Ok(Event::Closed)));
    assert!(conn.should_close_transport());
}

#[test]
fn test_keepalive_close_timeout_sends_nothing_more() {
    let mut conn = straumr_test_ws::client([1; 32]);
    let _on_time_result = conn.on_time(Moment::from_millis(100));
    conn.at(Moment::from_millis(200))
        .close(CloseCode::NORMAL)
        .unwrap();
    let _ = drain(&mut conn);
    // The Close is first seen at 200 ms: due 5 s later, inclusive.
    assert_eq!(conn.on_time(Moment::from_millis(200)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(5_200)));
    assert!(!conn.should_close_transport());
    assert_eq!(conn.on_time(Moment::from_millis(5_199)), Ok(Tick::Nothing));
    assert_eq!(
        conn.on_time(Moment::from_millis(5_200)),
        Err(WsError::CloseTimeout)
    );
    assert!(conn.output().is_empty());
    // A client may now close the transport itself.
    assert!(conn.should_close_transport());
}

#[test]
fn test_keepalive_slow_message_fails_1008() {
    let k = Keepalive::new().with_message_timeout(secs(10));
    let mut conn = ConnectionOptions::new().with_keepalive(k).server();
    let _on_time_result = conn.on_time(Moment::ZERO);
    let _feed_result = conn
        .at(Moment::since_origin(secs(1)))
        .feed(&client_frame(0x1, false, b"part"));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(conn.on_time(Moment::from_millis(1_000)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(11_000)));
    // Trickling bytes does not extend the message deadline.
    let _feed_result = conn.feed(&client_frame(0x0, false, b"more"));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    let e = conn.on_time(Moment::from_millis(11_000)).unwrap_err();
    assert_eq!(
        (e, e.close_code()),
        (WsError::MessageTimeout, Some(CloseCode::POLICY_VIOLATION))
    );
    assert_eq!(drain(&mut conn), [(Opcode::Close, true, vec![0x03, 0xF0])]);
}

#[test]
fn test_keepalive_completed_message_clears_deadline() {
    let k = Keepalive::new().with_message_timeout(secs(10));
    let mut conn = ConnectionOptions::new().with_keepalive(k).server();
    let _on_time_result = conn.on_time(Moment::ZERO);
    let _feed_result = conn.feed(&client_frame(0x1, false, b"a"));
    drop(conn.poll());
    let _on_time_result = conn.on_time(Moment::from_millis(1));
    let _feed_result = conn.feed(&client_frame(0x0, true, b"b"));
    assert!(matches!(conn.poll(), Ok(Event::Text("ab"))));
    assert_eq!(conn.on_time(Moment::from_millis(20_000)), Ok(Tick::Nothing));
    // A new message gets a fresh deadline.
    let _feed_result = conn
        .at(Moment::since_origin(secs(25)))
        .feed(&client_frame(0x1, false, b"c"));
    drop(conn.poll());
    assert_eq!(conn.on_time(Moment::from_millis(25_000)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(35_000)));
}

#[test]
fn test_keepalive_clock_backwards_and_saturation() {
    let mut conn = ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_idle_timeout(secs(10)))
        .server();
    let _on_time_result = conn.on_time(Moment::from_millis(50_000));
    // Time going backwards is no time passing.
    assert_eq!(conn.on_time(Moment::ZERO), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(60_000)));
    let mut conn = ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_idle_timeout(Timeout::Off))
        .server();
    let _on_time_result = conn.on_time(Moment::from_millis(u64::MAX - 1));
    assert_eq!(
        conn.on_time(Moment::from_millis(u64::MAX - 1)),
        Ok(Tick::Nothing)
    );
}

#[test]
fn test_should_close_transport_server_after_exchange() {
    let mut conn = Connection::server();
    assert!(!conn.should_close_transport());
    let mut close = 1000u16.to_be_bytes().to_vec();
    close.extend_from_slice(b"bye");
    let _feed_result = conn.feed(&client_frame(0x8, true, &close));
    assert!(matches!(conn.poll(), Ok(Event::Close(Some(_)))));
    assert!(!conn.should_close_transport()); // the echo is not written
    let _ = drain(&mut conn);
    assert!(conn.should_close_transport());
}

#[test]
fn test_should_close_transport_client_waits_for_eof() {
    let mut conn = straumr_test_ws::client([2; 32]);
    let _feed_result = conn.feed(&common::server_frame(0x8, true, &1000u16.to_be_bytes()));
    assert!(matches!(conn.poll(), Ok(Event::Close(Some(_)))));
    let _ = drain(&mut conn);
    assert!(!conn.should_close_transport());
    conn.feed_eof();
    assert!(conn.should_close_transport());
}

/// No default timer ended a message that stopped arriving, so the
/// peer held its reassembly buffer for as long as the TCP connection
/// lived. The default `Keepalive` now times a message out after 60 s.
#[test]
fn test_stalled_message_times_out_by_default() {
    assert_eq!(
        Keepalive::new().message_timeout(),
        Timeout::After(Duration::from_secs(60))
    );
    let mut conn = Connection::server();
    let part = client_frame(0x2, false, b"part of a message");
    assert_eq!(
        conn.at(Moment::since_origin(secs(1))).feed(&part),
        part.len()
    );
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert!(conn.on_time(Moment::from_millis(1_000)).is_ok());
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(61_000)));
    assert!(conn.on_time(Moment::from_millis(60_999)).is_ok());
    assert_eq!(
        conn.on_time(Moment::from_millis(61_000)),
        Err(WsError::MessageTimeout)
    );
    // Close 1008 is queued.
    assert_eq!(conn.output(), [0x88, 0x02, 0x03, 0xF0]);

    // `straumr_base::time::Timeout::Off` turns it off.
    let mut conn = ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_message_timeout(Timeout::Off))
        .server();
    assert_eq!(
        conn.at(Moment::since_origin(secs(1))).feed(&part),
        part.len()
    );
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert!(conn.on_time(Moment::ZERO).is_ok());
    assert!(conn.on_time(Moment::from_millis(u64::MAX / 2)).is_ok());
}

#[test]
fn test_close_timeout_bounds_unwritten_output_after_idle_timeout() {
    // After an idle timeout the Close 1001 is queued; a peer that never
    // reads it must not keep the transport open forever.
    let k = Keepalive::new().with_idle_timeout(Duration::from_secs(75));
    let mut conn = ConnectionOptions::new().with_keepalive(k).server();
    assert_eq!(conn.on_time(Moment::ZERO), Ok(Tick::Nothing));
    assert_eq!(
        conn.on_time(Moment::from_millis(75_000)),
        Err(WsError::IdleTimeout)
    );
    assert!(!conn.should_close_transport());
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(80_000)));
    assert_eq!(conn.on_time(Moment::from_millis(79_999)), Ok(Tick::Nothing));
    assert!(!conn.should_close_transport());
    assert_eq!(conn.on_time(Moment::from_millis(80_000)), Ok(Tick::Nothing));
    assert!(conn.should_close_transport());
    assert_eq!(conn.next_deadline(), None);
}

#[test]
fn test_keepalive_ping_refused_by_full_output_moves_deadline_on() {
    // A Ping that does not fit must not leave the deadline in the past,
    // which would make a timer loop spin.
    let k = Keepalive::new()
        .with_ping_interval(straumr_ws::NonZeroDuration::new(Duration::from_secs(30)).unwrap())
        .with_idle_timeout(Duration::from_secs(75));
    let mut conn = ConnectionOptions::new()
        .with_limits(Limits::new().with_max_output(100))
        .with_keepalive(k)
        .server();
    conn.send_binary(&[0; 98]).unwrap();
    assert_eq!(conn.buffered_output(), 100);
    assert_eq!(conn.on_time(Moment::ZERO), Ok(Tick::Nothing));
    assert_eq!(
        conn.on_time(Moment::from_millis(30_000)),
        Ok(Tick::PingFull)
    );
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(75_000)));
}

#[test]
fn test_close_wait_starts_at_failed_read() {
    // A read that fails after a quiet period must still give the peer the
    // whole close timeout to read the Close, not one measured from the
    // last tick before the read.
    let mut conn = ConnectionOptions::new()
        .with_keepalive(Keepalive::new())
        .server();
    assert_eq!(conn.on_time(Moment::ZERO), Ok(Tick::Nothing));
    let _feed_result = conn.at(Moment::since_origin(secs(20))).feed(&[0x81, 0x00]); // unmasked: a protocol error
    assert!(conn.poll().is_err());
    assert!(conn.buffered_output() > 0); // Close 1002 queued
    assert_eq!(conn.on_time(Moment::from_millis(20_000)), Ok(Tick::Nothing));
    assert!(!conn.should_close_transport());
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(25_000)));
    assert_eq!(conn.on_time(Moment::from_millis(25_000)), Ok(Tick::Nothing));
    assert!(conn.should_close_transport());
}

/// A connection with no keepalive set still has the 5 s close
/// timeout, so a peer that never answers the Close releases the transport.
#[test]
fn test_close_timeout_without_keepalive() {
    let mut conn = Connection::server();
    conn.close(CloseCode::NORMAL).unwrap();
    let n = conn.output().len();
    conn.advance_output(n).unwrap();
    assert_eq!(conn.on_time(Moment::ZERO), Ok(straumr_ws::Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(5_000)));
    assert_eq!(
        conn.on_time(Moment::from_millis(5_000)),
        Err(WsError::CloseTimeout)
    );
    assert!(conn.should_close_transport());
    // An open connection with nothing armed costs no wake-ups.
    let idle = Connection::server();
    assert_eq!(idle.next_deadline(), None);
}

/// The largest time does not switch the idle timeout off.
#[test]
fn test_idle_timeout_at_largest_time() {
    let mut conn = ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(1)))
        .server();
    assert!(conn.on_time(Moment::ZERO).is_ok());
    assert_eq!(
        conn.on_time(Moment::from_millis(u64::MAX)),
        Err(WsError::IdleTimeout)
    );
}

#[test]
fn test_set_keepalive_counts_from_its_time() {
    let mut conn = Connection::server();
    conn.on_time(Moment::ZERO).unwrap();
    // Half of a message has taken a while.
    assert_eq!(conn.feed(&[0x01, 0x80, 0, 0, 0, 0]), 6);
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    conn.on_time(Moment::from_millis(1000)).unwrap();
    let k = Keepalive::new()
        .with_idle_timeout(secs(30))
        .with_message_timeout(secs(10));
    conn.set_keepalive(k, Moment::from_millis(50_000));
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(60_000)));
    assert_eq!(conn.on_time(Moment::from_millis(59_999)), Ok(Tick::Nothing));
    assert_eq!(
        conn.on_time(Moment::from_millis(60_000)),
        Err(WsError::MessageTimeout)
    );

    // A Ping is due again for the new silence, and a close deadline that runs stays.
    let mut conn = ConnectionOptions::new()
        .with_keepalive(editor_tool())
        .server();
    conn.on_time(Moment::ZERO).unwrap();
    let first = conn.next_deadline().unwrap();
    assert_eq!(conn.on_time(first), Ok(Tick::PingQueued));
    conn.set_keepalive(editor_tool(), first);
    assert_eq!(
        conn.on_time(first + first.since(Moment::ZERO)),
        Ok(Tick::PingQueued)
    );
    conn.close(straumr_ws::CloseCode::NORMAL).unwrap();
    conn.on_time(first + first.since(Moment::ZERO)).unwrap();
    let end = conn.next_deadline();
    let k = Keepalive::new().with_close_timeout(secs(1));
    conn.set_keepalive(
        k,
        first + first.since(Moment::ZERO) + Duration::from_millis(10),
    );
    assert_eq!(conn.next_deadline(), end);
}

/// Queued output alone is no peer that does not read.
#[test]
fn test_write_timeout_needs_a_failed_attempt() {
    let mut conn = ConnectionOptions::new()
        .with_write_timeout(secs(10))
        .server();
    conn.send_text("x").unwrap();
    assert_eq!(
        conn.on_time(Moment::from_millis(1_000_000)),
        Ok(Tick::Nothing)
    );
    assert_eq!(conn.next_deadline(), None);
    let now = |s: u64| Moment::from_millis(1_000_000 + s * 1000);
    conn.output_blocked(now(0)).unwrap();
    conn.output_blocked(now(9)).unwrap();
    assert_eq!(conn.next_deadline(), Some(now(10)));
    // The time does not end it by itself.
    assert_eq!(conn.on_time(now(20)), Ok(Tick::Nothing));
    assert_eq!(conn.output_blocked(now(20)), Err(WsError::WriteTimeout));
    assert_eq!(conn.state(), State::Closed);
    assert!(conn.output().is_empty());
    // Off is off.
    let mut conn = ConnectionOptions::new()
        .with_write_timeout(Timeout::Off)
        .server();
    conn.send_text("x").unwrap();
    conn.output_blocked(Moment::ZERO).unwrap();
    conn.output_blocked(Moment::from_millis(u64::MAX)).unwrap();
    assert_eq!(conn.next_deadline(), None);
}

#[test]
fn a_change_of_the_keepalive_starts_the_idle_time_over() {
    let mut conn = Connection::server();
    conn.on_time(Moment::from_millis(100)).unwrap();
    conn.on_time(Moment::from_millis(900)).unwrap();
    let keepalive = Keepalive::new().with_idle_timeout(Duration::from_secs(1));
    conn.set_keepalive(keepalive, conn.last_sample());
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(1900)));
}

#[test]
fn buffered_work_suppresses_idle_but_does_not_extend_a_fragment() {
    let rules = Keepalive::new()
        .with_idle_timeout(secs(1))
        .with_message_timeout(secs(2));
    for complete in [true, false] {
        let mut conn = ConnectionOptions::new().with_keepalive(rules).server();
        conn.feed_all(&client_frame(1, false, b"a"));
        conn.feed_all(&client_frame(9, true, b"1"));
        conn.feed_all(&client_frame(9, true, b"2"));
        if complete {
            conn.feed_all(&client_frame(0, true, b"b"));
        }
        assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
        if complete {
            assert_eq!(conn.next_deadline(), None);
            assert_eq!(
                conn.on_time(Moment::since_origin(secs(3))),
                Ok(Tick::Nothing)
            );
            assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
            assert!(matches!(conn.poll(), Ok(Event::Text("ab"))));
        } else {
            assert_eq!(conn.next_deadline(), Some(Moment::from_millis(2000)));
            assert_eq!(
                conn.on_time(Moment::since_origin(secs(2))),
                Err(WsError::MessageTimeout)
            );
        }
    }
}

#[test]
fn a_pump_adopts_the_actual_flush_state() {
    use straumr_ws::driver::{Attempts, OutputOp, Request, Session};
    for flushed in [true, false] {
        let mut conn = Connection::server();
        conn.send_text("hello").unwrap();
        conn.advance_output(conn.buffered_output()).unwrap();
        if flushed {
            conn.output_flushed();
        }
        let mut pump = Session::new(conn, &[]);
        let step = pump.drain(Moment::ZERO, &mut Attempts::polled());
        if flushed {
            step.unwrap().unwrap();
        } else {
            assert!(matches!(step, Err(Request::Output(OutputOp::Flush, _))));
        }
    }
}

#[test]
fn keepalive_change_accounts_for_input_since_the_last_tick() {
    let mut conn = Connection::server();
    conn.feed_all(&client_frame(1, true, b"ready"));
    assert!(matches!(conn.poll(), Ok(Event::Text("ready"))));
    let rules = Keepalive::new().with_idle_timeout(Duration::from_millis(10));
    conn.set_keepalive(rules, Moment::from_millis(30));
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(40)));
    assert_eq!(
        conn.on_time(Moment::from_millis(40)),
        Err(WsError::IdleTimeout)
    );
}

#[test]
fn keepalive_change_starts_progress_before_the_first_tick() {
    let rules = Keepalive::new().with_message_timeout(Duration::from_millis(10));
    for wire in [client_frame(2, false, b"part"), vec![0x89]] {
        let mut conn = Connection::server();
        conn.feed_all(&wire);
        assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
        conn.set_keepalive(rules, Moment::from_millis(30));
        assert_eq!(conn.next_deadline(), Some(Moment::from_millis(40)));
        assert_eq!(
            conn.on_time(Moment::from_millis(40)),
            Err(WsError::MessageTimeout)
        );
    }
}

#[test]
fn test_ending_starts_once_at_the_sample() {
    let mut conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_millis(100)))
        .server();
    assert_eq!(conn.close_deadline(), None);
    assert!(!conn.ending_expired(Moment::since_origin(Duration::MAX)));
    conn.at(Moment::since_origin(Duration::from_micros(1_500)))
        .close(CloseCode::NORMAL)
        .unwrap();
    conn.at(Moment::from_millis(50));
    conn.set_keepalive(Keepalive::new(), conn.last_sample());
    assert_eq!(
        conn.close_deadline(),
        Some(Moment::ZERO + Duration::from_micros(101500))
    );
    assert_eq!(
        conn.next_deadline(),
        Some(Moment::ZERO + Duration::from_micros(101500))
    );
    assert!(!conn.ending_expired(Moment::since_origin(Duration::from_micros(101_499))));
    assert!(conn.ending_expired(Moment::since_origin(Duration::from_micros(101500))));
    // Observation alone must leave the late search possible.
    assert!(conn.watch(Moment::since_origin(Duration::from_micros(101500))));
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
    let mut conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(straumr_base::time::Timeout::Off))
        .server();
    conn.close(CloseCode::NORMAL).unwrap();

    assert_eq!(conn.close_deadline(), None);
    assert_eq!(conn.next_deadline(), None);
    assert!(!conn.ending_expired(Moment::since_origin(Duration::MAX)));
}

#[test]
fn a_close_timeout_set_while_ending_starts_then() {
    let rules = |ms| Keepalive::new().with_close_timeout(Duration::from_millis(ms));
    let mut conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(straumr_base::time::Timeout::Off))
        .server();
    conn.at(Moment::from_millis(5))
        .close(CloseCode::NORMAL)
        .unwrap();
    assert_eq!(conn.close_deadline(), None);

    conn.set_keepalive(rules(100), Moment::from_millis(30));
    assert_eq!(conn.close_deadline(), Some(Moment::from_millis(130)));
    // It runs now, so later rules do not move it.
    conn.set_keepalive(rules(500), Moment::from_millis(40));
    assert_eq!(conn.close_deadline(), Some(Moment::from_millis(130)));
    assert!(conn.ending_expired(Moment::from_millis(130)));
}

#[test]
fn test_ending_retains_a_saturated_deadline() {
    let mut conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(Duration::from_millis(1)))
        .server();
    conn.at(Moment::MAX).close(CloseCode::NORMAL).unwrap();
    conn.at(Moment::ZERO);

    assert_eq!(conn.close_deadline(), Some(Moment::MAX));
    assert!(conn.ending_expired(Moment::MAX));
}

#[test]
fn test_write_failure_deadline_while_parsing_buffered_input() {
    let mut conn = Connection::try_client().unwrap();
    conn.send_text("queued").unwrap();
    assert_eq!(conn.feed(&[0x81, 1, b'x']), 3);
    conn.at(Moment::from_millis(42))
        .abandon(OutputLoss::Stalled);
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(5042)));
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
fn protocol_contract_positive_timers_never_truncate_to_zero() {
    let short = Duration::from_nanos(1);
    let mut conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(
            Keepalive::new()
                .with_ping_interval(straumr_base::time::NonZeroDuration::new(short).unwrap())
                .with_idle_timeout(Duration::from_micros(1001)),
        )
        .server();
    assert_eq!(conn.on_time(Moment::from_millis(10)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Moment::from_millis(10) + short));
    assert_eq!(conn.on_time(Moment::from_millis(11)), Ok(Tick::PingQueued));
    assert_eq!(
        conn.on_time(Moment::from_millis(12)),
        Err(WsError::IdleTimeout)
    );

    let mut conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_message_timeout(short))
        .server();
    conn.feed_all(&[0x81]);
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(conn.on_time(Moment::ZERO), Ok(Tick::Nothing));
    assert_eq!(
        conn.on_time(Moment::from_millis(1)),
        Err(WsError::MessageTimeout)
    );

    let mut conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_close_timeout(short))
        .server();
    conn.close(CloseCode::NORMAL).unwrap();
    assert_eq!(conn.on_time(Moment::ZERO), Ok(Tick::Nothing));
    assert_eq!(
        conn.on_time(Moment::from_millis(1)),
        Err(WsError::CloseTimeout)
    );
    assert!(conn.output().is_empty());
}

#[test]
fn fractional_input_starts_idle_and_ping_at_the_sample() {
    let rules = Keepalive::new()
        .with_ping_interval(
            straumr_base::time::NonZeroDuration::new(Duration::from_millis(10)).unwrap(),
        )
        .with_idle_timeout(Duration::from_millis(20));
    let mut conn = straumr_ws::ConnectionOptions::new()
        .with_keepalive(rules)
        .server();
    conn.at(Moment::since_origin(Duration::from_micros(1900)));
    conn.feed_all(&client_frame(1, true, b"new"));

    assert_eq!(
        conn.last_sample(),
        Moment::ZERO + Duration::from_micros(1900)
    );
    assert!(matches!(conn.poll(), Ok(Event::Text("new"))));
    assert_eq!(
        conn.next_deadline(),
        Some(Moment::ZERO + Duration::from_micros(11900))
    );
    assert_eq!(
        conn.on_time(Moment::since_origin(Duration::from_micros(11899))),
        Ok(Tick::Nothing)
    );
    assert_eq!(
        conn.on_time(Moment::since_origin(Duration::from_micros(11900))),
        Ok(Tick::PingQueued)
    );
    assert_eq!(
        conn.next_deadline(),
        Some(Moment::ZERO + Duration::from_micros(21900))
    );
    assert_eq!(
        conn.on_time(Moment::since_origin(Duration::from_micros(21899))),
        Ok(Tick::Nothing)
    );
    assert_eq!(
        conn.on_time(Moment::since_origin(Duration::from_micros(21900))),
        Err(WsError::IdleTimeout)
    );
}

#[test]
fn fractional_progress_starts_are_exact_on_every_path() {
    let rules = Keepalive::new().with_message_timeout(Duration::from_millis(10));
    let start = Moment::ZERO + Duration::from_micros(1900);
    for wire in [client_frame(2, false, b"part"), vec![0x89]] {
        for path in 0..4 {
            let mut conn = straumr_ws::ConnectionOptions::new()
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
            assert_eq!(
                conn.next_deadline(),
                Some(Moment::ZERO + Duration::from_micros(11900))
            );
            assert_eq!(
                conn.check_progress(Moment::since_origin(Duration::from_micros(11899))),
                Ok(())
            );
            assert_eq!(
                conn.check_progress(Moment::since_origin(Duration::from_micros(11900))),
                Err(WsError::MessageTimeout)
            );
        }
    }
}

#[test]
fn repeated_appends_behind_controls_preserve_the_message_deadline() {
    let mut conn = Connection::server();
    conn.feed_all(&client_frame(2, false, b"begin"));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    let first = conn.next_deadline();
    assert_eq!(first, Some(Moment::from_millis(60_000)));
    for _ in 0..256 {
        conn.feed_all(&client_frame(10, true, b"pong"));
        assert_eq!(conn.next_deadline(), first);
    }
    for _ in 0..192 {
        assert!(matches!(conn.poll(), Ok(Event::Pong(_))));
    }
    let last = client_frame(0, true, &[5; 130]);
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
