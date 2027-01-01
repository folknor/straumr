//! Keepalive and timeouts driven by the caller's clock (`on_time`,
//! `next_deadline`), the slow-message and close-hang defenses, and
//! `should_close_transport`.

use crate::common;
use straumr_base::time::Timeout;

use core::time::Duration;

use common::{client_frame, decode_frames};
use straumr_ws::{
    CloseCode, Connection, ConnectionOptions, Event, Keepalive, Limits, Millis, State, Tick,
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
    assert_eq!(conn.on_time(Millis(1_000_000)), Ok(Tick::Nothing));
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
    assert_eq!(conn.on_time(Millis(5)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Millis(30_005)));
    assert_eq!(conn.on_time(Millis(30_004)), Ok(Tick::Nothing));
    assert_eq!(conn.on_time(Millis(30_005)), Ok(Tick::PingQueued));
    let frames = drain(&mut conn);
    assert_eq!(
        frames,
        [(Opcode::Ping, true, 30_005u64.to_be_bytes().to_vec())]
    );
    // Outstanding: no second Ping, the next deadline is the idle timeout.
    assert_eq!(conn.on_time(Millis(60_010)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Millis(75_005)));
}

#[test]
fn test_keepalive_input_resets_idle_and_ping() {
    let mut conn = ConnectionOptions::new()
        .with_keepalive(editor_tool())
        .server();
    let _on_time_result = conn.on_time(Millis(0));
    let _feed_result = conn.at(secs(29)).feed(&client_frame(0xA, true, b""));
    assert!(matches!(conn.poll(), Ok(Event::Pong(_))));
    assert_eq!(conn.on_time(Millis(29_000)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Millis(59_000)));
    assert_eq!(conn.on_time(Millis(74_999)), Ok(Tick::PingQueued));
    // Idle counts from the last input, at 29 s: due at 104 s.
    assert_eq!(conn.on_time(Millis(103_999)), Ok(Tick::Nothing));
    assert_eq!(conn.on_time(Millis(104_000)), Err(WsError::IdleTimeout));
}

#[test]
fn test_keepalive_idle_timeout_queues_close_1001_once() {
    let mut conn = ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_idle_timeout(secs(10)))
        .server();
    let _on_time_result = conn.on_time(Millis(0));
    let e = conn.on_time(Millis(10_000)).unwrap_err();
    assert_eq!(
        (e, e.close_code()),
        (WsError::IdleTimeout, Some(CloseCode::GOING_AWAY))
    );
    assert_eq!(drain(&mut conn), [(Opcode::Close, true, vec![0x03, 0xE9])]);
    assert_eq!(conn.state(), State::Closed);
    assert_eq!(conn.on_time(Millis(20_000)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), None);
    assert!(matches!(conn.poll(), Ok(Event::Closed)));
    assert!(conn.should_close_transport());
}

#[test]
fn test_keepalive_close_timeout_sends_nothing_more() {
    let mut conn = straumr_test_ws::client([1; 32]);
    let _on_time_result = conn.on_time(Millis(100));
    conn.at(Duration::from_millis(200))
        .close(CloseCode::NORMAL)
        .unwrap();
    let _ = drain(&mut conn);
    // The Close is first seen at 200 ms: due 5 s later, inclusive.
    assert_eq!(conn.on_time(Millis(200)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Millis(5_200)));
    assert!(!conn.should_close_transport());
    assert_eq!(conn.on_time(Millis(5_199)), Ok(Tick::Nothing));
    assert_eq!(conn.on_time(Millis(5_200)), Err(WsError::CloseTimeout));
    assert!(conn.output().is_empty());
    // A client may now close the transport itself.
    assert!(conn.should_close_transport());
}

#[test]
fn test_keepalive_slow_message_fails_1008() {
    let k = Keepalive::new().with_message_timeout(secs(10));
    let mut conn = ConnectionOptions::new().with_keepalive(k).server();
    let _on_time_result = conn.on_time(Millis(0));
    let _feed_result = conn.at(secs(1)).feed(&client_frame(0x1, false, b"part"));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert_eq!(conn.on_time(Millis(1_000)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Millis(11_000)));
    // Trickling bytes does not extend the message deadline.
    let _feed_result = conn.feed(&client_frame(0x0, false, b"more"));
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    let e = conn.on_time(Millis(11_000)).unwrap_err();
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
    let _on_time_result = conn.on_time(Millis(0));
    let _feed_result = conn.feed(&client_frame(0x1, false, b"a"));
    drop(conn.poll());
    let _on_time_result = conn.on_time(Millis(1));
    let _feed_result = conn.feed(&client_frame(0x0, true, b"b"));
    assert!(matches!(conn.poll(), Ok(Event::Text("ab"))));
    assert_eq!(conn.on_time(Millis(20_000)), Ok(Tick::Nothing));
    // A new message gets a fresh deadline.
    let _feed_result = conn.at(secs(25)).feed(&client_frame(0x1, false, b"c"));
    drop(conn.poll());
    assert_eq!(conn.on_time(Millis(25_000)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Millis(35_000)));
}

#[test]
fn test_keepalive_clock_backwards_and_saturation() {
    let mut conn = ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_idle_timeout(secs(10)))
        .server();
    let _on_time_result = conn.on_time(Millis(50_000));
    // Time going backwards is no time passing.
    assert_eq!(conn.on_time(Millis(0)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Millis(60_000)));
    let mut conn = ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_idle_timeout(Timeout::Off))
        .server();
    let _on_time_result = conn.on_time(Millis(u64::MAX - 1));
    assert_eq!(conn.on_time(Millis(u64::MAX - 1)), Ok(Tick::Nothing));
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
    assert_eq!(conn.at(secs(1)).feed(&part), part.len());
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert!(conn.on_time(Millis(1_000)).is_ok());
    assert_eq!(conn.next_deadline(), Some(Millis(61_000)));
    assert!(conn.on_time(Millis(60_999)).is_ok());
    assert_eq!(conn.on_time(Millis(61_000)), Err(WsError::MessageTimeout));
    // Close 1008 is queued.
    assert_eq!(conn.output(), [0x88, 0x02, 0x03, 0xF0]);

    // `straumr_base::time::Timeout::Off` turns it off.
    let mut conn = ConnectionOptions::new()
        .with_keepalive(Keepalive::new().with_message_timeout(Timeout::Off))
        .server();
    assert_eq!(conn.at(secs(1)).feed(&part), part.len());
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    assert!(conn.on_time(Millis(0)).is_ok());
    assert!(conn.on_time(Millis(u64::MAX / 2)).is_ok());
}

#[test]
fn test_close_timeout_bounds_unwritten_output_after_idle_timeout() {
    // After an idle timeout the Close 1001 is queued; a peer that never
    // reads it must not keep the transport open forever.
    let k = Keepalive::new().with_idle_timeout(Duration::from_secs(75));
    let mut conn = ConnectionOptions::new().with_keepalive(k).server();
    assert_eq!(conn.on_time(Millis(0)), Ok(Tick::Nothing));
    assert_eq!(conn.on_time(Millis(75_000)), Err(WsError::IdleTimeout));
    assert!(!conn.should_close_transport());
    assert_eq!(conn.next_deadline(), Some(Millis(80_000)));
    assert_eq!(conn.on_time(Millis(79_999)), Ok(Tick::Nothing));
    assert!(!conn.should_close_transport());
    assert_eq!(conn.on_time(Millis(80_000)), Ok(Tick::Nothing));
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
    assert_eq!(conn.on_time(Millis(0)), Ok(Tick::Nothing));
    assert_eq!(conn.on_time(Millis(30_000)), Ok(Tick::PingFull));
    assert_eq!(conn.next_deadline(), Some(Millis(75_000)));
}

#[test]
fn test_close_wait_starts_at_failed_read() {
    // A read that fails after a quiet period must still give the peer the
    // whole close timeout to read the Close, not one measured from the
    // last tick before the read.
    let mut conn = ConnectionOptions::new()
        .with_keepalive(Keepalive::new())
        .server();
    assert_eq!(conn.on_time(Millis(0)), Ok(Tick::Nothing));
    let _feed_result = conn.at(secs(20)).feed(&[0x81, 0x00]); // unmasked: a protocol error
    assert!(conn.poll().is_err());
    assert!(conn.buffered_output() > 0); // Close 1002 queued
    assert_eq!(conn.on_time(Millis(20_000)), Ok(Tick::Nothing));
    assert!(!conn.should_close_transport());
    assert_eq!(conn.next_deadline(), Some(Millis(25_000)));
    assert_eq!(conn.on_time(Millis(25_000)), Ok(Tick::Nothing));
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
    assert_eq!(conn.on_time(Millis(0)), Ok(straumr_ws::Tick::Nothing));
    assert_eq!(conn.next_deadline(), Some(Millis(5_000)));
    assert_eq!(conn.on_time(Millis(5_000)), Err(WsError::CloseTimeout));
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
    assert!(conn.on_time(Millis(0)).is_ok());
    assert_eq!(conn.on_time(Millis(u64::MAX)), Err(WsError::IdleTimeout));
}

#[test]
fn test_set_keepalive_counts_from_its_time() {
    let mut conn = Connection::server();
    conn.on_time(Millis(0)).unwrap();
    // Half of a message has taken a while.
    assert_eq!(conn.feed(&[0x01, 0x80, 0, 0, 0, 0]), 6);
    assert!(matches!(conn.poll(), Ok(Event::NeedInput)));
    conn.on_time(Millis(1000)).unwrap();
    let k = Keepalive::new()
        .with_idle_timeout(secs(30))
        .with_message_timeout(secs(10));
    conn.set_keepalive(k, Millis(50_000));
    assert_eq!(conn.next_deadline(), Some(Millis(60_000)));
    assert_eq!(conn.on_time(Millis(59_999)), Ok(Tick::Nothing));
    assert_eq!(conn.on_time(Millis(60_000)), Err(WsError::MessageTimeout));

    // A Ping is due again for the new silence, and a close deadline that runs stays.
    let mut conn = ConnectionOptions::new()
        .with_keepalive(editor_tool())
        .server();
    conn.on_time(Millis(0)).unwrap();
    let first = conn.next_deadline().unwrap();
    assert_eq!(conn.on_time(first), Ok(Tick::PingQueued));
    conn.set_keepalive(editor_tool(), first);
    assert_eq!(conn.on_time(Millis(first.0 * 2)), Ok(Tick::PingQueued));
    conn.close(straumr_ws::CloseCode::NORMAL).unwrap();
    conn.on_time(Millis(first.0 * 2)).unwrap();
    let end = conn.next_deadline();
    let k = Keepalive::new().with_close_timeout(secs(1));
    conn.set_keepalive(k, Millis(first.0 * 2 + 10));
    assert_eq!(conn.next_deadline(), end);
}

/// Queued output alone is no peer that does not read.
#[test]
fn test_write_timeout_needs_a_failed_attempt() {
    let mut conn = ConnectionOptions::new()
        .with_write_timeout(secs(10))
        .server();
    conn.send_text("x").unwrap();
    assert_eq!(conn.on_time(Millis(1_000_000)), Ok(Tick::Nothing));
    assert_eq!(conn.next_deadline(), None);
    let now = |s: u64| Millis(1_000_000 + s * 1000);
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
    conn.output_blocked(Millis(0)).unwrap();
    conn.output_blocked(Millis(u64::MAX)).unwrap();
    assert_eq!(conn.next_deadline(), None);
}

#[test]
fn a_change_of_the_keepalive_starts_the_idle_time_over() {
    let mut conn = Connection::server();
    conn.on_time(Millis(100)).unwrap();
    conn.on_time(Millis(900)).unwrap();
    let keepalive = Keepalive::new().with_idle_timeout(Duration::from_secs(1));
    conn.set_keepalive(keepalive, conn.last_sample());
    assert_eq!(conn.next_deadline(), Some(Millis(1900)));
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
            assert_eq!(conn.on_time(secs(3)), Ok(Tick::Nothing));
            assert!(matches!(conn.poll(), Ok(Event::Ping(_))));
            assert!(matches!(conn.poll(), Ok(Event::Text("ab"))));
        } else {
            assert_eq!(conn.next_deadline(), Some(Millis(2000)));
            assert_eq!(conn.on_time(secs(2)), Err(WsError::MessageTimeout));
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
        let step = pump.drain(Duration::ZERO, &mut Attempts::polled());
        if flushed {
            step.unwrap().unwrap();
        } else {
            assert!(matches!(step, Err(Request::Output(OutputOp::Flush, _))));
        }
    }
}
