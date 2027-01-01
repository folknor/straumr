use super::epoch::Epoch;
use super::*;
use crate::engine::{Message, State};

#[test]
fn retained_io_causes_are_released_independently_by_a_turn() {
    use straumr_test_wait::hostile::Payload;
    let (cause, drops) = Payload::counted();
    let mut turn = Attempts::blocking(true);
    turn.blocked(OutputOp::Write, io::Error::other(cause.another()).into());
    turn.read = Some(ReadFeedback::Timeout(
        io::Error::other(cause.another()).into(),
    ));
    turn.ended(Output::Failed(io::Error::other(cause).into()));
    assert_eq!(drops.count(), 0);
    drop(turn);
    assert_eq!(drops.count(), 3);
}

#[test]
fn test_ending_search_is_bounded_in_bytes_and_reads() {
    for (n, reads) in [(0, 1024), (1, 1024), (64 * 1024, 16)] {
        let mut e = Search::new(1024 * 1024);
        for _ in 0..reads {
            assert!(!e.exhausted());
            e.searched(n);
        }
        assert!(e.exhausted());
    }
}

const CLOSE: &[u8] = &[0x88, 0x80, 0, 0, 0, 0];
use core::time::Duration;
const NOW: Moment = Moment::ZERO;
const LATE: Moment = Moment::from_millis(5000);

fn receive<const B: bool>(
    driver: &mut Session,
    now: Moment,
    turn: &mut Attempts<B>,
) -> Suspension<Message> {
    driver.message(now, turn)
}

fn closing(allowance: usize, leftover: &[u8]) -> Session {
    let conn = crate::engine::ConnectionOptions::new()
        .with_close_search(allowance)
        .server();
    let mut driver = Session::new(conn, leftover);
    let turn = &mut Attempts::polled();
    assert!(matches!(
        driver.close(NOW, turn, CloseCode::NORMAL.into()),
        Err(Request::Output(OutputOp::Write, _))
    ));
    driver.wrote(NOW, turn, Ok(4));
    assert!(matches!(
        driver.drain(NOW, turn),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    driver.flushed(NOW, turn, Ok(()));
    driver.drain(NOW, turn).unwrap().unwrap();
    driver
}

#[test]
fn starting_the_driver_does_not_tick_before_the_first_read() {
    let conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(crate::engine::Keepalive::new().with_idle_timeout(Duration::ZERO))
        .server();
    let mut d = Session::new(conn, &[0x81, 0x80, 0, 0, 0, 0]);
    let t = &mut Attempts::blocking(false);
    assert_eq!(receive(&mut d, NOW, t).unwrap().unwrap(), Message::text(""));
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_, _))));
    d.read(
        NOW,
        t,
        ReadPlan::Frame,
        ReadFeedback::Timeout(io::ErrorKind::TimedOut.into()),
    );
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    d.wrote(NOW, t, Err(io::ErrorKind::BrokenPipe.into()));
    assert!(matches!(
        receive(&mut d, NOW, t),
        Ok(Err(Error::Protocol(WsError::IdleTimeout)))
    ));
    assert!(matches!(receive(&mut d, NOW, t), Ok(Err(Error::Closed))));
}

/// After an interruption a look can still find input. Only a quiet look
/// can trigger the overdue Ping or idle timeout.
#[test]
fn an_interrupted_blocking_read_needs_a_conclusive_look() {
    let conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(
            crate::engine::Keepalive::new()
                .with_ping_interval(
                    straumr_base::time::NonZeroDuration::new(Duration::from_millis(10)).unwrap(),
                )
                .with_idle_timeout(Duration::from_millis(30)),
        )
        .server();
    let mut d = Session::new(conn, &[]);
    let interrupted = || ReadFeedback::Interrupted;
    let later = |millis: u64| Moment::from_millis(3_600_000 + millis);

    let t = &mut Attempts::blocking(false);
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_, _))));
    d.read(later(0), t, ReadPlan::Frame, interrupted());
    assert!(matches!(
        receive(&mut d, later(0), t),
        Err(Request::Read(_, _))
    ));
    assert_eq!(d.phase.conn.feed(&[0x81, 0x80, 0, 0, 0, 0]), 6);
    d.read(later(0), t, ReadPlan::Frame, ReadFeedback::Bytes(6));
    assert_eq!(
        receive(&mut d, later(0), t).unwrap().unwrap(),
        Message::text("")
    );

    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        receive(&mut d, later(12), t),
        Err(Request::Read(_, _))
    ));
    d.read(later(13), t, ReadPlan::Frame, interrupted());
    assert!(matches!(
        receive(&mut d, later(13), t),
        Err(Request::Read(_, _))
    ));
    d.read(
        later(13),
        t,
        ReadPlan::Frame,
        ReadFeedback::Due(io::ErrorKind::WouldBlock.into()),
    );
    assert!(matches!(
        receive(&mut d, later(13), t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    assert_eq!(d.phase.conn.output()[0], 0x89, "a Ping");
    let n = d.phase.conn.output().len();
    d.wrote(later(13), t, Ok(n));
    assert!(matches!(
        receive(&mut d, later(13), t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    d.flushed(later(13), t, Ok(()));
    for asked in [14, 30] {
        assert!(matches!(
            receive(&mut d, later(asked), t),
            Err(Request::Read(_, _))
        ));
        d.read(later(30), t, ReadPlan::Frame, interrupted());
    }
    assert!(matches!(
        receive(&mut d, later(30), t),
        Err(Request::Read(_, _))
    ));
    d.read(
        later(30),
        t,
        ReadPlan::Frame,
        ReadFeedback::Due(io::ErrorKind::WouldBlock.into()),
    );
    assert!(matches!(
        receive(&mut d, later(30), t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    d.wrote(later(30), t, Err(io::ErrorKind::BrokenPipe.into()));
    assert!(matches!(
        receive(&mut d, later(30), t),
        Ok(Err(Error::Protocol(WsError::IdleTimeout)))
    ));
}

#[test]
fn search_charges_attempts_and_parses_the_last_byte() {
    let mut d = closing(1024 + CLOSE.len(), &[]);
    for (feedback, left) in [(ReadFeedback::Skipped, 1030), (ReadFeedback::Yielded, 6)] {
        let t = &mut Attempts::polled();
        assert!(matches!(
            receive(&mut d, LATE, t),
            Err(Request::Read(ReadPlan::Search(n),_)) if n.get()==1030
        ));
        d.read(
            LATE,
            t,
            ReadPlan::Search(NonZeroUsize::new(d.phase.search.remaining()).unwrap()),
            feedback,
        );
        assert!(matches!(receive(&mut d, LATE, t), Err(Request::Wait(None))));
        assert_eq!(d.phase.search.remaining(), left);
    }
    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        receive(&mut d, LATE, t),
        Err(Request::Read(ReadPlan::Search(n),_)) if n.get()==6
    ));
    for byte in CLOSE {
        d.phase.conn.read_buf()[0] = *byte;
        d.phase.conn.commit(1).unwrap();
    }
    d.read(
        LATE,
        t,
        ReadPlan::Search(NonZeroUsize::new(d.phase.search.remaining()).unwrap()),
        ReadFeedback::Bytes(CLOSE.len()),
    );
    assert_eq!(d.phase.search.remaining(), 0);
    assert_eq!(
        receive(&mut d, LATE, t).unwrap().unwrap(),
        Message::Close(None)
    );

    let mut d = closing(0, CLOSE);
    assert_eq!(
        receive(&mut d, LATE, t).unwrap().unwrap(),
        Message::Close(None)
    );
}

/// Past the deadline a Ping is not answered, and a Pong still unwritten by
/// then is no output lost. The peer's Close is found either way, and
/// nothing is reported after it.
#[test]
fn a_pong_past_the_deadline_is_neither_written_nor_missed() {
    const PING: &[u8] = &[0x89, 0x80, 0, 0, 0, 0];
    for early in [false, true] {
        let mut d = closing(4096, &[]);
        let t = &mut Attempts::blocking(false);
        let mut now = if early { NOW } else { LATE };
        for piece in [PING, CLOSE] {
            assert!(matches!(receive(&mut d, now, t), Err(Request::Read(_, _))));
            assert_eq!(d.phase.conn.feed(piece), piece.len());
            d.read(
                now,
                t,
                if now == LATE {
                    ReadPlan::Search(NonZeroUsize::new(d.phase.search.remaining()).unwrap())
                } else {
                    ReadPlan::Frame
                },
                ReadFeedback::Bytes(piece.len()),
            );
            if now == NOW {
                assert!(matches!(receive(&mut d, now, t), Ok(Ok(Message::Ping(_)))));
                assert!(matches!(
                    d.drain(now, t),
                    Err(Request::Output(OutputOp::Write, _))
                ));
                now = LATE;
            }
        }
        assert_eq!(
            receive(&mut d, now, t).unwrap().unwrap(),
            Message::Close(None)
        );
        assert!(matches!(receive(&mut d, now, t), Ok(Err(Error::Closed))));
        d.handshake(now, t).unwrap().unwrap();
    }
}

#[test]
fn sender_cannot_take_the_receivers_outcome_or_flush_abandoned_bytes() {
    let mut d = Session::new(Connection::server(), CLOSE);
    let recv = &mut Attempts::polled();
    assert!(matches!(
        receive(&mut d, NOW, recv),
        Err(Request::Output(OutputOp::Write, _))
    ));
    let send = &mut Attempts::polled();
    assert!(matches!(
        d.drain(NOW, send),
        Err(Request::Output(OutputOp::Write, _))
    ));
    d.wrote(NOW, send, Ok(2));
    assert!(matches!(
        d.drain(NOW, send),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    d.output(NOW, send, NOW, OutputOp::Flush, Output::Pending);
    assert!(matches!(d.drain(NOW, send), Err(Request::Wait(Some(LATE)))));
    assert!(matches!(
        d.drain(LATE, send),
        Ok(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
    assert_eq!(
        receive(&mut d, LATE, recv).unwrap().unwrap(),
        Message::Close(None)
    );
    assert!(matches!(
        receive(&mut d, LATE, recv),
        Ok(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
    assert!(matches!(
        receive(&mut d, LATE, recv),
        Ok(Err(Error::Closed))
    ));
    // No Shutdown request, even from finish.
    d.finish(LATE, recv).unwrap().unwrap();
}

/// A driver whose write has failed.
fn broken() -> Session {
    broken_on(Connection::server())
}
fn broken_on(connection: Connection) -> Session {
    let mut d = Session::new(connection, &[]);
    d.phase.conn.send_text("data").unwrap();
    let send = &mut Attempts::polled();
    assert!(matches!(
        d.drain(NOW, send),
        Err(Request::Output(OutputOp::Write, _))
    ));
    d.wrote(NOW, send, Err(io::ErrorKind::BrokenPipe.into()));
    d
}
fn gone(step: &Suspension<Message>) -> bool {
    matches!(step, Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::BrokenPipe)
}
/// The close timeout is five seconds from the failure.
const ANSWER: Moment = Moment::since_origin(LAST_ANSWER_TIME);
const MS: Duration = Duration::from_millis(1);

#[test]
fn only_quiescence_ends_pollable_input_after_a_write_failure() {
    let mut d = broken();
    // The time runs from the first look, and not from the failure.
    let start = NOW + MS * 700;
    let look = |d: &mut Session, now, feedback| {
        let t = &mut Attempts::polled();
        assert!(matches!(receive(d, now, t), Err(Request::Read(_, _))));
        d.read(now, t, ReadPlan::Frame, feedback);
        receive(d, now, t)
    };
    for feedback in [ReadFeedback::Skipped, ReadFeedback::Yielded] {
        assert!(matches!(
            look(&mut d, start, feedback),
            Err(Request::Wait(None))
        ));
    }
    let end = start + LAST_ANSWER_TIME;
    // Nothing that comes puts the end off, nor does another call.
    assert_eq!(d.phase.conn.feed(&[0x81]), 1);
    let bytes = look(&mut d, start + MS * 500, ReadFeedback::Bytes(1));
    assert!(matches!(bytes, Err(Request::Read(_, _))));
    const LAST_LOOK: Moment = Moment::from_millis(1700);
    let wait = look(
        &mut d,
        start + (LAST_ANSWER_TIME - MS),
        ReadFeedback::Pending,
    );
    assert!(matches!(wait, Err(Request::Wait(Some(LAST_LOOK)))));
    // What is there at the end is still read.
    for feedback in [ReadFeedback::Yielded, ReadFeedback::NoRoom] {
        let step = look(&mut d, end, feedback);
        assert!(matches!(
            step,
            Err(Request::Wait(None) | Request::Read(_, _))
        ));
    }
    assert!(gone(&look(&mut d, end, ReadFeedback::Pending)));
    assert_eq!(d.phase.conn.state(), State::Closed);
    let t = &mut Attempts::polled();
    assert!(matches!(receive(&mut d, end, t), Ok(Err(Error::Closed))));
}

/// The time of a message is no time of the last words, which can come in any pieces.
#[test]
fn a_slow_close_is_no_overdue_message_once_the_output_is_lost() {
    let keepalive = crate::engine::Keepalive::new().with_message_timeout(MS * 100);
    for cuts in [&[2, 4, 6][..], &[2, 6], &[1, 2, 3, 4, 5, 6]] {
        let mut d = broken_on(
            crate::engine::ConnectionOptions::new()
                .with_keepalive(keepalive)
                .server(),
        );
        let (mut now, mut from) = (NOW, 0);
        for &to in cuts {
            let t = &mut Attempts::polled();
            assert!(matches!(receive(&mut d, now, t), Err(Request::Read(_, _))));
            assert_eq!(d.phase.conn.feed(&CLOSE[from..to]), to - from);
            d.read(now, t, ReadPlan::Frame, ReadFeedback::Bytes(to - from));
            if to == CLOSE.len() {
                assert_eq!(
                    receive(&mut d, now, t).unwrap().unwrap(),
                    Message::Close(None)
                );
                assert!(gone(&receive(&mut d, now, t)));
            } else {
                assert!(
                    matches!(receive(&mut d, now, t), Err(Request::Read(_, _))),
                    "{cuts:?}"
                );
            }
            (now, from) = (now + MS * 150, to);
        }
    }
}

/// Looks that say nothing are only counted once the time is over.
#[test]
fn a_stream_that_never_says_ends_too() {
    for cut in [false, true] {
        let mut d = broken();
        let mut looks = 0;
        let mut now = NOW;
        loop {
            let t = &mut Attempts::polled();
            let step = receive(&mut d, now, t);
            if gone(&step) {
                break;
            }
            assert!(matches!(step, Err(Request::Read(_, _))));
            let feedback = if cut {
                ReadFeedback::Interrupted
            } else {
                ReadFeedback::Yielded
            };
            d.read(now, t, ReadPlan::Frame, feedback);
            looks += 1;
            if looks == 500 {
                now = ANSWER;
            }
            assert!(looks < 1000);
        }
        assert_eq!(looks, 500 + 64);
    }
}

#[test]
fn a_blocking_read_waits_for_an_answer_only_if_it_ends_in_time() {
    let t = &mut Attempts::blocking(false);
    assert!(gone(&receive(&mut broken(), NOW, t)));

    let mut d = broken();
    t.set_bounded(true);
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_, _))));
    assert_eq!(
        d.limit(NOW, Way::Read, true),
        Some(Limit {
            at: ANSWER,
            write: WritePolicy::FinalAttempt
        })
    );
    let nothing = || io::Error::from(io::ErrorKind::WouldBlock);
    // Too early, by another clock.
    d.read(
        NOW + (LAST_ANSWER_TIME - MS),
        t,
        ReadPlan::Frame,
        ReadFeedback::Due(nothing().into()),
    );
    assert!(matches!(
        receive(&mut d, NOW + (LAST_ANSWER_TIME - MS), t),
        Err(Request::Read(_, _))
    ));
    // The stream's own timeout is the caller's.
    d.read(
        NOW + (LAST_ANSWER_TIME - MS),
        t,
        ReadPlan::Frame,
        ReadFeedback::Timeout(nothing().into()),
    );
    assert!(
        matches!(receive(&mut d, NOW + (LAST_ANSWER_TIME - MS), t), Ok(Err(e)) if e.is_timeout())
    );
    assert!(matches!(
        receive(&mut d, NOW + (LAST_ANSWER_TIME - MS), t),
        Err(Request::Read(_, _))
    ));
    d.read(
        ANSWER,
        t,
        ReadPlan::Frame,
        ReadFeedback::Due(nothing().into()),
    );
    assert!(gone(&receive(&mut d, ANSWER, t)));
}

#[test]
fn whoever_only_ends_the_connection_looks_for_no_answer() {
    fn check<const B: bool>(mut turn: Attempts<B>) {
        let mut driver = broken();
        assert!(matches!(
            driver.finish(NOW, &mut turn),
            Err(Request::Shutdown(Goodbye::Required, _))
        ));
        turn.ended(Output::Done(()));
        assert!(
            matches!(driver.finish(NOW, &mut turn), Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::BrokenPipe)
        );
    }
    check(Attempts::blocking(true));
    check(Attempts::polled());
}

/// The sender still hears of the write.
#[test]
fn an_alert_explains_a_failed_write() {
    let mut d = broken();
    let t = &mut Attempts::polled();
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_, _))));
    #[derive(Debug)]
    struct Alert(&'static straumr_base::SaidByPeer);
    impl std::fmt::Display for Alert {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an alert")
        }
    }
    impl std::error::Error for Alert {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(self.0)
        }
    }
    let alert = io::Error::new(
        io::ErrorKind::InvalidData,
        Alert(straumr_base::SaidByPeer::by::<Alert>()),
    );
    d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Failed(alert.into()));
    let told = receive(&mut d, NOW, t).unwrap().unwrap_err();
    assert!(matches!(told, Error::Io(e) if e.to_string() == "an alert"));
    assert!(matches!(d.sendable(NOW), Err(Error::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe));
}

/// It is a failed write from there on, but what was read with it is told first.
#[test]
fn a_loss_that_a_read_finds_is_a_failed_write() {
    let mut d = Session::new(Connection::server(), &[]);
    let t = &mut Attempts::polled();
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_, _))));
    d.lost(NOW, t, io::ErrorKind::BrokenPipe.into());
    assert_eq!(d.phase.conn.feed(&[0x81, 0x80, 0, 0, 0, 0]), 6);
    d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Bytes(6));
    assert!(d.sendable(NOW).is_err());
    assert_eq!(receive(&mut d, NOW, t).unwrap().unwrap(), Message::text(""));
    d.lost(NOW, t, io::ErrorKind::ConnectionReset.into());
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_, _))));
    d.read(ANSWER, t, ReadPlan::Frame, ReadFeedback::Pending);
    assert!(gone(&receive(&mut d, ANSWER, t)));
}

#[test]
fn echo_write_or_flush_failure_follows_the_peer_close_once() {
    for flush in [false, true] {
        let mut d = Session::new(Connection::server(), CLOSE);
        let t = &mut Attempts::polled();
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Write, _))
        ));
        let error = io::ErrorKind::BrokenPipe.into();
        if flush {
            d.wrote(NOW, t, Ok(2));
            assert!(matches!(
                receive(&mut d, NOW, t),
                Err(Request::Output(OutputOp::Flush, _))
            ));
            d.flushed(NOW, t, Err(error));
        } else {
            d.wrote(NOW, t, Err(error));
        }
        assert_eq!(
            receive(&mut d, NOW, t).unwrap().unwrap(),
            Message::Close(None)
        );
        assert!(matches!(
            receive(&mut d, NOW, t),
            Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::BrokenPipe
        ));
        assert!(matches!(receive(&mut d, NOW, t), Ok(Err(Error::Closed))));
    }
}

#[test]
fn first_write_failure_wins_over_later_input_failure() {
    #[cfg(feature = "tokio")]
    let reports = crate::reports::Reports::begin();
    for eof in [false, true] {
        let mut d = Session::new(Connection::server(), &[]);
        d.phase.conn.send_text("data").unwrap();
        let t = &mut Attempts::polled();
        assert!(matches!(
            d.drain(NOW, t),
            Err(Request::Output(OutputOp::Write, _))
        ));
        d.wrote(NOW, t, Err(io::ErrorKind::BrokenPipe.into()));
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_, _))));
        if eof {
            d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Eof);
        } else {
            assert_eq!(d.phase.conn.feed(&[0x81, 0]), 2);
            d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Bytes(2));
        }
        assert!(matches!(
            receive(&mut d, NOW, t),
            Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::BrokenPipe
        ));
        assert!(matches!(receive(&mut d, NOW, t), Ok(Err(Error::Closed))));
    }
    #[cfg(feature = "tokio")]
    {
        use crate::model::Role;
        use crate::model::WsFailure;
        use crate::reports::Report;
        reports.expect(&[
            Report::Failed(Role::Server, WsFailure::Protocol),
            Report::Failed(Role::Server, WsFailure::UnexpectedEof),
        ]);
    }
}

#[test]
fn protocol_failure_survives_an_expired_flush() {
    let mut d = Session::new(Connection::server(), &[0x81, 0]);
    let t = &mut Attempts::polled();
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    assert_eq!(d.phase.conn.output(), [0x88, 2, 0x03, 0xea]);
    d.wrote(NOW, t, Ok(4));
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    d.output(NOW, t, NOW, OutputOp::Flush, Output::Pending);
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Wait(Some(LATE)))
    ));
    assert!(matches!(
        receive(&mut d, LATE, t),
        Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
    ));
    assert!(matches!(receive(&mut d, LATE, t), Ok(Err(Error::Closed))));
    d.finish(LATE, t).unwrap().unwrap();
}

#[test]
fn late_search_passes_an_overdue_partial_frame() {
    let conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(
            crate::engine::Keepalive::new().with_message_timeout(Duration::from_secs(1)),
        )
        .server();
    // A masked two-byte text frame with its final byte still missing.
    let mut d = Session::new(conn, &[0x81, 0x82, 0, 0, 0, 0, b'a']);
    let t = &mut Attempts::blocking(false);
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_, _))));
    assert!(matches!(
        d.close(NOW, t, CloseCode::NORMAL.into()),
        Err(Request::Output(OutputOp::Write, _))
    ));
    d.wrote(NOW, t, Ok(4));
    assert!(matches!(
        d.drain(NOW, t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    d.flushed(NOW, t, Ok(()));
    for piece in [b"b".as_slice(), CLOSE] {
        assert!(matches!(
            receive(&mut d, LATE, t),
            Err(Request::Read(ReadPlan::Search(_), _))
        ));
        assert_eq!(d.phase.conn.feed(piece), piece.len());
        d.read(
            LATE,
            t,
            ReadPlan::Search(NonZeroUsize::new(d.phase.search.remaining()).unwrap()),
            ReadFeedback::Bytes(piece.len()),
        );
    }
    assert_eq!(
        receive(&mut d, LATE, t).unwrap().unwrap(),
        Message::Close(None)
    );
    assert!(matches!(receive(&mut d, LATE, t), Ok(Err(Error::Closed))));
}

#[test]
fn close_starts_one_deadline_without_ticking_idle_time() {
    let conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(
            crate::engine::Keepalive::new()
                .with_idle_timeout(Duration::from_millis(1))
                .with_close_timeout(Duration::from_millis(100)),
        )
        .server();
    let start = NOW + Duration::from_micros(1500);
    let deadline = start + Duration::from_millis(100);
    let mut d = Session::new(conn, &[]);
    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        d.close(start, t, CloseCode::NORMAL.into()),
        Err(Request::Output(OutputOp::Write, _))
    ));
    assert_eq!(d.phase.conn.close_deadline(), Some(deadline));
    assert_eq!(d.phase.conn.feed(CLOSE), CLOSE.len());
    assert!(matches!(
        receive(&mut d, start + Duration::from_millis(99), t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    assert_eq!(d.phase.conn.close_deadline(), Some(deadline));
    assert_eq!(
        receive(&mut d, deadline, t).unwrap().unwrap(),
        Message::Close(None)
    );
    assert!(matches!(
        receive(&mut d, deadline, t),
        Ok(Err(Error::Protocol(WsError::CloseTimeout)))
    ));

    let mut d = closing(0, &[]);
    assert!(matches!(
        receive(&mut d, LATE, t),
        Ok(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
    assert_eq!(d.phase.conn.state(), State::Closed);
}

#[test]
fn exhausted_search_ends_receive_and_finish() {
    for finish in [false, true] {
        let mut d = closing(1024, &[]);
        let t = &mut Attempts::blocking(false);
        let step = |d: &mut Session, t: &mut Attempts<true>| {
            if finish {
                d.handshake(LATE, t)
            } else {
                receive(d, LATE, t).map(|r| r.map(drop))
            }
        };
        assert!(matches!(
            step(&mut d, t),
            Err(Request::Read(ReadPlan::Search(n),_)) if n.get()==1024
        ));
        assert_eq!(d.phase.conn.feed(&[0x81, 0x80, 0, 0, 0, 0]), 6);
        d.read(
            LATE,
            t,
            ReadPlan::Search(NonZeroUsize::new(d.phase.search.remaining()).unwrap()),
            ReadFeedback::Bytes(6),
        );
        assert!(matches!(
            step(&mut d, t),
            Ok(Err(Error::Protocol(WsError::CloseTimeout)))
        ));
        assert_eq!(d.phase.conn.state(), State::Closed);
        assert!(d.phase.conn.should_close_transport());
        assert_eq!(d.phase.conn.next_deadline(), None);
    }
}

#[test]
fn failed_client_shuts_down_without_waiting_for_eof() {
    let mut d = Session::new(Connection::try_client().unwrap(), CLOSE);
    let t = &mut Attempts::polled();
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    let n = d.phase.conn.output().len();
    d.wrote(NOW, t, Ok(n));
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    d.flushed(NOW, t, Ok(()));
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Shutdown(..))
    ));
    t.ended(Output::Done(()));
    assert!(matches!(
        receive(&mut d, NOW, t),
        Ok(Err(Error::Protocol(WsError::MaskedFrame)))
    ));
    assert!(matches!(receive(&mut d, NOW, t), Ok(Err(Error::Closed))));
}

/// A server that shut down waits for the peer's end until the deadline. What
/// breaks after that cuts nothing short.
#[cfg(feature = "tokio")]
#[test]
fn abort_fails_a_finish_only_while_it_has_work() {
    for late in [false, true] {
        let mut d = Session::new(Connection::server(), &[0x88, 0x80, 0, 0, 0, 0]);
        let t = &mut Attempts::polled();
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Write, _))
        ));
        let n = d.phase.conn.output().len();
        d.wrote(NOW, t, Ok(n));
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Flush, _))
        ));
        d.flushed(NOW, t, Ok(()));
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Shutdown(..))
        ));
        t.ended(Output::Done(()));
        assert!(matches!(receive(&mut d, NOW, t), Ok(Ok(Message::Close(_)))));
        let now = if late { LATE } else { NOW };
        let t = &mut Attempts::polled();
        assert!(matches!(d.drain(now, t), Ok(Ok(()))));
        d.abort(crate::driver::DriverAborted::Poll);
        let told = d.finish(NOW, t).unwrap();
        if late {
            told.unwrap();
        } else {
            assert!(matches!(told, Err(Error::Io(_))));
        }
        assert!(matches!(d.finish(NOW, t), Ok(Ok(()))));
    }
}

/// An unclassified UnexpectedEof remains an error even after both Closes.
#[test]
fn finish_reports_unclassified_eof_after_a_close() {
    check_transport_end(|| io::Error::from(io::ErrorKind::UnexpectedEof), false);
}

#[cfg(feature = "tls")]
#[test]
fn only_a_completed_handshake_allows_missing_close_notify() {
    check_transport_end(
        || {
            io::Error::new(
                io::ErrorKind::UnexpectedEof,
                straumr_tls::tls::Error::Truncated,
            )
        },
        true,
    );
}

fn check_transport_end(cut: fn() -> io::Error, accepted: bool) {
    for client in [false, true] {
        let (conn, close): (_, &[u8]) = if client {
            (Connection::try_client().unwrap(), &[0x88, 0])
        } else {
            (Connection::server(), CLOSE)
        };
        let mut d = Session::new(conn, close);
        let t = &mut Attempts::polled();
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Output(OutputOp::Write, _))
        ));
        let n = d.phase.conn.output().len();
        d.wrote(NOW, t, Ok(n));
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Output(OutputOp::Flush, _))
        ));
        d.flushed(NOW, t, Ok(()));
        if !client {
            assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown(..))));
            t.ended(Output::Done(()));
        }
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Read(ReadPlan::Discard, _))
        ));
        d.read(
            NOW,
            t,
            ReadPlan::Discard,
            ReadFeedback::Failed(cut().into()),
        );
        if client {
            assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown(..))));
            t.ended(Output::Failed(cut().into()));
        }
        let result = d.finish(NOW, t).unwrap();
        if accepted {
            result.unwrap();
        } else {
            assert!(
                matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
            );
        }
        d.finish(NOW, t).unwrap().unwrap();
    }

    // Before the peer's Close the same end is a failure.
    let mut d = closing(1024, &[]);
    let t = &mut Attempts::polled();
    assert!(matches!(d.finish(NOW, t), Err(Request::Read(_, _))));
    d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Failed(cut().into()));
    assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown(..))));
    t.ended(Output::Failed(cut().into()));
    assert!(matches!(
        d.finish(NOW, t),
        Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::UnexpectedEof
    ));
}

#[test]
fn finish_discards_until_eof_or_expiry_then_shuts_down() {
    for eof in [false, true] {
        let mut d = Session::new(Connection::try_client().unwrap(), &[0x88, 0]);
        let t = &mut Attempts::polled();
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Output(OutputOp::Write, _))
        ));
        let n = d.phase.conn.output().len();
        d.wrote(NOW, t, Ok(n));
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Output(OutputOp::Flush, _))
        ));
        d.flushed(NOW, t, Ok(()));
        for _ in 0..2 {
            assert!(matches!(
                d.finish(NOW, t),
                Err(Request::Read(ReadPlan::Discard, _))
            ));
            d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Bytes(16));
        }
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Read(ReadPlan::Discard, _))
        ));
        let now = if eof {
            d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Eof);
            NOW
        } else {
            d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Pending);
            assert!(matches!(d.finish(NOW, t), Err(Request::Wait(Some(LATE)))));
            LATE
        };
        assert!(matches!(d.finish(now, t), Err(Request::Shutdown(..))));
        t.ended(Output::Done(()));
        d.finish(now, t).unwrap().unwrap();
        d.finish(now, t).unwrap().unwrap();
    }
}

fn refused(kind: io::ErrorKind) -> Output<()> {
    Output::blocked(
        Err(kind.into()),
        &mut straumr_host::stream::Operation::default(),
    )
    .unwrap()
}

/// The timeouts of the stream come first, wherever they strike, and the violation is
/// told once: behind them, or by the read before.
#[test]
fn the_end_keeps_the_first_failure_across_timeouts() {
    for read_first in [false, true] {
        end_with_timeouts(read_first);
    }
}

fn end_with_timeouts(read_first: bool) {
    let mut d = Session::new(Connection::server(), &[0x81, 0]);
    if read_first {
        // Its Close finds no room, and is still to be sent.
        let t = &mut Attempts::blocking(false);
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Write, _))
        ));
        blocked(&mut d, NOW, t, false, false);
        assert!(matches!(
            receive(&mut d, NOW, t),
            Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
        ));
    }
    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        d.finish(NOW, t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    blocked(&mut d, NOW, t, false, false);
    assert!(d.finish(NOW, t).unwrap().unwrap_err().is_timeout());

    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        d.finish(NOW, t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    d.wrote(NOW, t, Ok(4));
    assert!(matches!(
        d.finish(NOW, t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    d.flushed(NOW, t, Ok(()));
    assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown(..))));
    t.ended(refused(io::ErrorKind::WouldBlock));
    assert!(d.finish(NOW, t).unwrap().unwrap_err().is_timeout());

    let t = &mut Attempts::blocking(false);
    assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown(..))));
    t.ended(Output::Done(()));
    assert!(matches!(
        d.finish(NOW, t),
        Err(Request::Read(ReadPlan::Discard, _))
    ));
    let silence = || ReadFeedback::Timeout(io::ErrorKind::WouldBlock.into());
    d.read(NOW, t, ReadPlan::Frame, silence());
    assert!(d.finish(NOW, t).unwrap().unwrap_err().is_timeout());

    let t = &mut Attempts::blocking(false);
    for feedback in [ReadFeedback::Bytes(9), ReadFeedback::Eof] {
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Read(ReadPlan::Discard, _))
        ));
        d.read(NOW, t, ReadPlan::Frame, feedback);
    }
    if !read_first {
        assert!(matches!(
            d.finish(NOW, t),
            Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
        ));
    }
    assert!(matches!(d.finish(NOW, t), Ok(Ok(()))));
}

/// `finish` goes on with the Close that a read could not send with its error.
#[test]
fn a_blocking_finish_sends_the_close_a_read_has_left() {
    let mut d = Session::new(Connection::server(), &[0x81, 0]);
    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    blocked(&mut d, NOW, t, false, false);
    assert!(matches!(
        receive(&mut d, NOW, t),
        Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
    ));
    for room in [false, true] {
        let t = &mut Attempts::blocking(false);
        assert!(matches!(
            d.handshake(NOW, t),
            Err(Request::Output(OutputOp::Write, _))
        ));
        if room {
            d.wrote(NOW, t, Ok(4));
            assert!(matches!(
                d.handshake(NOW, t),
                Err(Request::Output(OutputOp::Flush, _))
            ));
            d.flushed(NOW, t, Ok(()));
            d.handshake(NOW, t).unwrap().unwrap();
        } else {
            blocked(&mut d, NOW, t, false, false);
            assert!(d.handshake(NOW, t).unwrap().unwrap_err().is_timeout());
        }
    }
}

/// A Pong is stuck halfway, so it cannot be withdrawn, when a violation comes. The
/// timeout of the stream is told first, and the violation once the Pong is out.
#[test]
fn a_blocking_finish_tells_a_violation_behind_what_was_queued() {
    let mut d = closing(1024, &[0x89, 0x80, 0, 0, 0, 0]);
    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        d.handshake(NOW, t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    d.wrote(NOW, t, Ok(1));
    assert!(matches!(
        d.handshake(NOW, t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    blocked(&mut d, NOW, t, false, false);
    assert!(matches!(d.handshake(NOW, t), Err(Request::Exchange(..))));
    assert_eq!(d.phase.conn.feed(&[0x81, 0]), 2);
    d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Bytes(2));
    for _ in 0..2 {
        assert!(matches!(
            d.handshake(NOW, t),
            Err(Request::Output(OutputOp::Write, _))
        ));
        blocked(&mut d, NOW, t, false, false);
    }
    assert!(d.handshake(NOW, t).unwrap().unwrap_err().is_timeout());
    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        d.handshake(NOW, t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    let n = d.phase.conn.output().len();
    d.wrote(NOW, t, Ok(n));
    assert!(matches!(
        d.handshake(NOW, t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    d.flushed(NOW, t, Ok(()));
    assert!(matches!(
        d.handshake(NOW, t),
        Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
    ));
    d.handshake(NOW, t).unwrap().unwrap();
}

/// A violation that the end has found and not told yet, since the stream timed out, is
/// there for a read, and then the end has nothing to tell.
#[test]
fn a_read_tells_what_an_unfinished_end_holds() {
    let mut d = Session::new(Connection::server(), &[0x81, 0]);
    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        d.finish(NOW, t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    d.wrote(NOW, t, Ok(4));
    assert!(matches!(
        d.finish(NOW, t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    d.flushed(NOW, t, Ok(()));
    assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown(..))));
    t.ended(refused(io::ErrorKind::WouldBlock));
    assert!(d.finish(NOW, t).unwrap().unwrap_err().is_timeout());
    assert!(matches!(
        receive(&mut d, NOW, t),
        Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
    ));
    assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown(..))));
    t.ended(Output::Done(()));
    assert!(matches!(d.finish(NOW, t), Err(Request::Read(_, _))));
    d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Eof);
    d.finish(NOW, t).unwrap().unwrap();
}

/// A client that waits for the server to end the stream.
fn waiting_client() -> (Session, Attempts<true>) {
    let mut d = Session::new(Connection::try_client().unwrap(), &[0x88, 0]);
    let mut t = Attempts::blocking(false);
    assert!(matches!(
        d.finish(NOW, &mut t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    let n = d.phase.conn.output().len();
    d.wrote(NOW, &mut t, Ok(n));
    assert!(matches!(
        d.finish(NOW, &mut t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    d.flushed(NOW, &mut t, Ok(()));
    assert!(matches!(
        d.finish(NOW, &mut t),
        Err(Request::Read(ReadPlan::Discard, _))
    ));
    (d, t)
}

#[test]
fn a_client_says_goodbye_behind_the_server_and_not_into_a_reset() {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, TimedOut, UnexpectedEof};
    // A reset during our goodbye cannot erase an earlier truncation.
    let (mut d, mut t) = waiting_client();
    d.read(NOW, &mut t, ReadPlan::Frame, ReadFeedback::Eof);
    assert!(matches!(d.finish(NOW, &mut t), Err(Request::Shutdown(..))));
    t.ended(Output::Done(()));
    d.finish(NOW, &mut t).unwrap().unwrap();

    let (mut d, mut t) = waiting_client();
    d.read(
        NOW,
        &mut t,
        ReadPlan::Frame,
        ReadFeedback::Failed(UnexpectedEof.into()),
    );
    assert!(matches!(d.finish(NOW, &mut t), Err(Request::Shutdown(..))));
    t.ended(refused(BrokenPipe));
    assert!(
        matches!(d.finish(NOW, &mut t), Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::UnexpectedEof)
    );

    let (mut d, mut t) = waiting_client();
    d.read(
        NOW,
        &mut t,
        ReadPlan::Frame,
        ReadFeedback::Failed(ConnectionReset.into()),
    );
    d.finish(NOW, &mut t).unwrap().unwrap();
    d.finish(NOW, &mut t).unwrap().unwrap();

    // Neither a timeout nor a server that ends the connection is a peer that has left.
    for kind in [ConnectionAborted, TimedOut] {
        let (mut d, mut t) = waiting_client();
        d.read(
            NOW,
            &mut t,
            ReadPlan::Frame,
            ReadFeedback::polled(Err(kind.into())),
        );
        assert!(matches!(
            d.finish(NOW, &mut t),
            Ok(Err(Error::Io(e))) if e.kind() == ConnectionAborted
        ));
        d.finish(NOW, &mut t).unwrap().unwrap();
    }
    let (mut d, mut t) = waiting_client();
    let cut = ReadFeedback::Failed(UnexpectedEof.into());
    d.read(NOW, &mut t, ReadPlan::Frame, cut);
    assert!(matches!(d.finish(NOW, &mut t), Err(Request::Shutdown(..))));
    t.ended(refused(ConnectionAborted));
    assert!(matches!(d.finish(NOW, &mut t), Ok(Err(Error::Io(e))) if e.kind() == UnexpectedEof));
}

/// What the system says if it has aborted a connection. On Windows that can be a reset by the peer.
fn aborted() -> io::Error {
    let code = if cfg!(windows) {
        10053
    } else if cfg!(target_os = "linux") {
        103
    } else {
        53
    };
    let error = io::Error::from_raw_os_error(code);
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    error
}

/// As a reset, in the read behind both Closes, and in the goodbye behind an end without one.
#[test]
fn a_connection_that_the_system_has_aborted_is_a_peer_that_has_left() {
    let (mut d, mut t) = waiting_client();
    d.read(
        NOW,
        &mut t,
        ReadPlan::Frame,
        ReadFeedback::Failed(aborted().into()),
    );
    d.finish(NOW, &mut t).unwrap().unwrap();

    let (mut d, mut t) = waiting_client();
    let cut = ReadFeedback::Failed(io::ErrorKind::UnexpectedEof.into());
    d.read(NOW, &mut t, ReadPlan::Frame, cut);
    assert!(matches!(d.finish(NOW, &mut t), Err(Request::Shutdown(..))));
    t.ended(Output::Failed(aborted().into()));
    assert!(
        matches!(d.finish(NOW, &mut t), Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::UnexpectedEof)
    );
}

/// The peer has broken the protocol, and the reset can have cost it the Close that says so.
#[test]
fn a_reset_is_told_unless_both_closes_are_through() {
    let reset = || io::ErrorKind::ConnectionReset.into();
    for (in_goodbye, says) in [
        (false, reset as fn() -> io::Error),
        (true, reset),
        (false, aborted),
        (true, aborted),
    ] {
        let mut d = Session::new(Connection::server(), &[0x81, 0]);
        let t = &mut Attempts::blocking(false);
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Write, _))
        ));
        d.wrote(NOW, t, Ok(4));
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Flush, _))
        ));
        d.flushed(NOW, t, Ok(()));
        assert!(matches!(
            receive(&mut d, NOW, t),
            Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
        ));
        assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown(..))));
        if in_goodbye {
            t.ended(Output::Failed(says().into()));
        } else {
            t.ended(Output::Done(()));
            assert!(matches!(d.finish(NOW, t), Err(Request::Read(_, _))));
            d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Failed(says().into()));
        }
        assert!(matches!(d.finish(NOW, t), Ok(Err(Error::Io(_)))));
        d.finish(NOW, t).unwrap().unwrap();
    }
}

/// The server never ends the stream, which is no error if ours can still be ended.
#[test]
fn at_the_deadline_the_goodbye_has_one_attempt() {
    use io::ErrorKind::{BrokenPipe, Interrupted, PermissionDenied, WouldBlock};
    for refusal in [None, Some(WouldBlock), Some(Interrupted)] {
        let (mut d, mut t) = waiting_client();
        let due = ReadFeedback::Due(WouldBlock.into());
        d.read(LATE, &mut t, ReadPlan::Frame, due);
        assert!(matches!(d.finish(LATE, &mut t), Err(Request::Shutdown(..))));

        t.ended(refusal.map_or(Output::Done(()), refused));
        let ended = d.finish(LATE, &mut t).unwrap();
        if refusal.is_some() {
            assert!(matches!(ended, Err(Error::Protocol(WsError::CloseTimeout))));
        } else {
            ended.unwrap();
        }
        d.finish(LATE, &mut t).unwrap().unwrap();
    }
    for (last, failure) in [(PermissionDenied, true), (BrokenPipe, false)] {
        // Before it, a wait that only the bound has cut goes on.
        let mut d = Session::new(Connection::server(), CLOSE);
        let t = &mut Attempts::blocking(false);
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Output(OutputOp::Write, _))
        ));
        let n = d.phase.conn.output().len();
        d.wrote(NOW, t, Ok(n));
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Output(OutputOp::Flush, _))
        ));
        d.flushed(NOW, t, Ok(()));
        for refusal in [WouldBlock, Interrupted] {
            assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown(..))));

            t.ended(if refusal == WouldBlock {
                Output::Due(refusal.into())
            } else {
                refused(refusal)
            });
        }
        assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown(..))));
        // One that fails for good is not made again, and nobody is waited for. That the
        // peer has left by then is no failure.
        t.ended(refused(last));
        assert_eq!(d.finish(NOW, t).unwrap().is_err(), failure);
        d.finish(NOW, t).unwrap().unwrap();
    }
}

const WRITE_END: Moment = Moment::since_origin(WRITE_TIME);
const WRITE_TIME: Duration = Duration::from_secs(2);

#[test]
fn a_read_resumes_a_blocked_explicit_flush_with_an_empty_queue() {
    let mut d = Session::new(
        crate::engine::ConnectionOptions::new()
            .with_write_timeout(WRITE_TIME)
            .server(),
        &[],
    );
    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        d.flush(NOW, t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    blocked(&mut d, NOW, t, true, false);
    assert!(d.flush(NOW, t).unwrap().unwrap_err().is_timeout());

    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        receive(&mut d, WRITE_END, t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    d.flushed(WRITE_END, t, Ok(()));
    assert!(matches!(
        receive(&mut d, WRITE_END, t),
        Err(Request::Read(_, _))
    ));
    assert_eq!(d.limit(WRITE_END, Way::Read, true), None);
}

#[test]
fn interrupted_writes_and_flushes_keep_the_write_deadline() {
    check::<true>();
    check::<false>();
    fn check<const B: bool>() {
        for flush in [false, true] {
            let mut d = Session::new(
                crate::engine::ConnectionOptions::new()
                    .with_write_timeout(WRITE_TIME)
                    .server(),
                &[],
            );
            d.phase.conn.send_text("data").unwrap();
            let mut t = Attempts::<B>::new(!B, Call::Ordinary);
            if flush {
                let n = d.phase.conn.output().len();
                d.wrote(NOW, &mut t, Ok(n));
            }
            for now in [NOW, NOW + WRITE_TIME / 2, WRITE_END] {
                let request = d.drain(now, &mut t).unwrap_err();

                let e = io::ErrorKind::Interrupted.into();
                if flush {
                    assert!(matches!(request, Request::Output(OutputOp::Flush, _)));
                    d.flushed(now, &mut t, Err(e));
                } else {
                    assert!(matches!(request, Request::Output(OutputOp::Write, _)));
                    d.wrote(now, &mut t, Err(e));
                }
            }
            assert!(matches!(
                d.drain(WRITE_END, &mut t),
                Ok(Err(Error::Protocol(WsError::WriteTimeout)))
            ));
        }
    }
}

/// An attempt begun at `now` finds no room, by the time of a timer if `cut`.
fn blocked(d: &mut Session, now: Moment, t: &mut Attempts<true>, flush: bool, cut: bool) {
    let op = if flush {
        OutputOp::Flush
    } else {
        OutputOp::Write
    };
    let error = io::ErrorKind::WouldBlock.into();
    d.output(
        now,
        t,
        now,
        op,
        if cut {
            Output::Due(error)
        } else {
            Output::Blocked(error)
        },
    );
}

/// What is told once a write has waited too long: a Close that is held first, and a
/// failure of the peer in place of it.
#[test]
fn a_stalled_echo_follows_the_peer_close_once() {
    for (input, close) in [(CLOSE, true), (&[0x81, 0], false)] {
        let conn = crate::engine::ConnectionOptions::new()
            .with_write_timeout(WRITE_TIME)
            .server();
        let mut d = Session::new(conn, input);
        let t = &mut Attempts::blocking(false);
        for now in [NOW, WRITE_END] {
            assert!(matches!(
                receive(&mut d, now, t),
                Err(Request::Output(OutputOp::Write, _))
            ));
            blocked(&mut d, now, t, false, true);
        }
        let first = receive(&mut d, WRITE_END, t).unwrap();
        if close {
            assert_eq!(first.unwrap(), Message::Close(None));
            assert!(matches!(
                receive(&mut d, WRITE_END, t),
                Ok(Err(Error::Protocol(WsError::WriteTimeout)))
            ));
        } else {
            assert!(matches!(
                first,
                Err(Error::Protocol(WsError::UnmaskedFrame))
            ));
        }
        assert!(matches!(
            receive(&mut d, WRITE_END, t),
            Ok(Err(Error::Closed))
        ));
        assert!(matches!(
            d.drain(WRITE_END, t),
            Ok(Err(Error::Protocol(WsError::WriteTimeout)))
        ));
    }
}

/// A Pong that is taken back behind a Close that still waits to be flushed is no progress.
#[test]
fn a_withdrawn_pong_does_not_start_the_write_timeout_over() {
    let mut d = Session::new(
        crate::engine::ConnectionOptions::new()
            .with_write_timeout(WRITE_TIME)
            .server(),
        &[],
    );
    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        d.close(NOW, t, CloseCode::NORMAL.into()),
        Err(Request::Output(OutputOp::Write, _))
    ));
    d.wrote(NOW, t, Ok(4));
    assert!(matches!(
        d.drain(NOW, t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    blocked(&mut d, NOW, t, true, false);
    assert_eq!(d.phase.conn.output_deadline(), Some(WRITE_END));
    assert_eq!(d.phase.conn.feed(&[0x89, 0x80, 0, 0, 0, 0]), 6);
    assert!(matches!(
        d.phase.conn.poll(),
        Ok(crate::engine::Event::Ping(_))
    ));
    d.phase.conn.feed_all(CLOSE);
    assert!(matches!(
        d.phase.conn.poll(),
        Ok(crate::engine::Event::Close(_))
    ));
    let t = &mut Attempts::blocking(false);
    assert!(matches!(
        d.drain(WRITE_END, t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    blocked(&mut d, WRITE_END, t, true, false);
    assert!(matches!(
        d.drain(WRITE_END, t),
        Ok(Err(Error::Protocol(WsError::WriteTimeout)))
    ));
}

/// The stream's own timeout comes back late, with the write timeout over too. Whoever
/// gets it may not call again, so there is one more attempt before that.
#[test]
fn a_read_timeout_does_not_hide_a_stalled_write() {
    for room in [false, true] {
        let mut d = Session::new(
            crate::engine::ConnectionOptions::new()
                .with_write_timeout(WRITE_TIME)
                .server(),
            &[],
        );
        d.phase.conn.send_text("data").unwrap();
        let t = &mut Attempts::blocking(false);
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Write, _))
        ));
        blocked(&mut d, NOW, t, false, true);
        let Err(Request::Exchange(e, _)) = receive(&mut d, NOW, t) else {
            panic!()
        };
        t.exchanged(e);
        let silence = ReadFeedback::Timeout(io::ErrorKind::WouldBlock.into());
        d.read(LATE, t, ReadPlan::Frame, silence);
        assert!(matches!(
            receive(&mut d, LATE, t),
            Err(Request::Output(OutputOp::Write, _))
        ));
        if room {
            d.wrote(LATE, t, Ok(1));
            assert!(receive(&mut d, LATE, t).unwrap().unwrap_err().is_timeout());
        } else {
            blocked(&mut d, LATE, t, false, true);
            assert!(matches!(
                receive(&mut d, LATE, t),
                Ok(Err(Error::Protocol(WsError::WriteTimeout)))
            ));
        }
    }
}

/// The time of a timer is no timeout to return, unless it is the last of them.
#[test]
fn a_due_timer_goes_on_reading() {
    let interval = straumr_base::time::NonZeroDuration::new(WRITE_TIME).unwrap();
    let conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(crate::engine::Keepalive::new().with_ping_interval(interval))
        .server();
    let mut d = Session::new(conn, &[]);
    let t = &mut Attempts::blocking(false);
    let due = || ReadFeedback::Due(io::ErrorKind::WouldBlock.into());
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_, _))));
    assert_eq!(
        d.limit(NOW, Way::Read, true),
        Some(Limit {
            at: WRITE_END,
            write: WritePolicy::FinalAttempt
        })
    );
    d.read(WRITE_END, t, ReadPlan::Frame, due());
    assert!(matches!(
        receive(&mut d, WRITE_END, t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    let n = d.phase.conn.output().len();
    d.wrote(WRITE_END, t, Ok(n));
    assert!(matches!(
        receive(&mut d, WRITE_END, t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    d.flushed(WRITE_END, t, Ok(()));
    assert!(matches!(
        receive(&mut d, WRITE_END, t),
        Err(Request::Read(_, _))
    ));
    assert_eq!(d.limit(WRITE_END, Way::Read, true), None);

    let mut d = closing(4096, &[]);
    let t = &mut Attempts::blocking(false);
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_, _))));
    assert_eq!(
        d.limit(NOW, Way::Write, true),
        Some(Limit {
            at: LATE,
            write: WritePolicy::HardStop
        })
    );
    d.read(LATE, t, ReadPlan::Frame, due());
    assert!(matches!(
        receive(&mut d, LATE, t),
        Ok(Err(Error::Protocol(WsError::CloseTimeout)))
    ));
}

#[test]
fn test_driver_adopts_time_and_requires_flush_evidence() {
    let mut conn = crate::engine::ConnectionOptions::new()
        .with_keepalive(crate::engine::Keepalive::new().with_idle_timeout(Duration::from_secs(5)))
        .server();
    conn.on_time(Moment::from_millis(60_000)).unwrap();
    conn.send_text("x").unwrap();
    let len = conn.output().len();
    conn.advance_output(len).unwrap();
    let start = straumr_base::time::Reading::system();
    let epoch = Epoch::new(&conn, start);
    let driver = Session::new(conn, &[]);
    assert!(driver.phase.conn.unflushed());
    let due = driver.phase.conn.next_deadline().unwrap();
    assert_eq!(
        epoch.deadline(due),
        straumr_base::time::Deadline::At(start + Duration::from_secs(5))
    );
    assert_eq!(epoch.elapsed(start), NOW + Duration::from_secs(60));
}

#[test]
fn close_timeout_is_reported_once_for_each_stuck_operation() {
    use crate::reports::Report;
    for stuck in ["write", "flush", "shutdown"] {
        let mut d = Session::new(Connection::server(), CLOSE);
        let t = &mut Attempts::polled();
        let ((), events) = straumr_test_events::observed(|| {
            assert!(matches!(
                receive(&mut d, NOW, t),
                Err(Request::Output(OutputOp::Write, _))
            ));
            if stuck != "write" {
                d.wrote(NOW, t, Ok(2));
                assert!(matches!(
                    receive(&mut d, NOW, t),
                    Err(Request::Output(OutputOp::Flush, _))
                ));
            }
            if stuck == "shutdown" {
                d.flushed(NOW, t, Ok(()));
                assert!(matches!(
                    receive(&mut d, NOW, t),
                    Err(Request::Shutdown(..))
                ));
                t.ended(Output::Pending);
            } else {
                d.output(NOW, t, NOW, d.output_request(), Output::Pending);
            }
            assert_eq!(
                receive(&mut d, LATE, t).unwrap().unwrap(),
                Message::Close(None)
            );
            assert!(matches!(
                receive(&mut d, LATE, t),
                Ok(Err(Error::Protocol(WsError::CloseTimeout)))
            ));
            if stuck == "shutdown" {
                assert!(matches!(d.finish(LATE, t), Err(Request::Shutdown(..))));
                t.ended(refused(io::ErrorKind::Interrupted));
                assert!(matches!(
                    d.finish(LATE, t),
                    Ok(Err(Error::Protocol(WsError::CloseTimeout)))
                ));
            }
        });
        assert_eq!(
            events,
            [Report::CloseTimeout.event(d.phase.conn.id())],
            "{stuck}"
        );
    }
}

#[test]
fn close_timeout_distinguishes_shutdown_from_waiting_for_eof() {
    check::<true>();
    check::<false>();
    fn check<const B: bool>() {
        for stuck in [true, false] {
            let (mut d, _) = waiting_client();
            let mut turn = Attempts::<B>::new(!B, Call::Ordinary);
            let finish = Session::finish;
            let ((), events) = straumr_test_events::observed(|| {
                assert!(matches!(
                    finish(&mut d, LATE, &mut turn),
                    Err(Request::Shutdown(..))
                ));
                turn.ended(if !stuck {
                    Output::Done(())
                } else if B {
                    refused(io::ErrorKind::WouldBlock)
                } else {
                    Output::Pending
                });
                let result = finish(&mut d, LATE, &mut turn).unwrap();
                if stuck {
                    assert!(matches!(
                        result,
                        Err(Error::Protocol(WsError::CloseTimeout))
                    ));
                } else {
                    result.unwrap();
                }
            });
            if stuck {
                assert_eq!(
                    events,
                    [crate::reports::Report::CloseTimeout.event(d.phase.conn.id())]
                );
            } else {
                assert!(events.is_empty());
            }
        }
    }
}

#[test]
fn close_after_a_failed_first_write_preserves_the_failure() {
    check::<true>();
    check::<false>();
    fn check<const B: bool>() {
        let mut d = broken();
        let mut turn = Attempts::<B>::new(!B, Call::Ordinary);
        let finish = Session::finish;
        assert!(matches!(
            finish(&mut d, NOW, &mut turn),
            Err(Request::Shutdown(..))
        ));
        turn.ended(refused(io::ErrorKind::PermissionDenied));
        assert!(
            matches!(finish(&mut d, NOW, &mut turn), Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::BrokenPipe)
        );
        finish(&mut d, NOW, &mut turn).unwrap().unwrap();
    }
}

// Scripted completions go through the same classifier as a real port.
impl Session {
    fn wrote<const B: bool>(&mut self, now: Moment, t: &mut Attempts<B>, r: io::Result<usize>) {
        self.output(now, t, now, OutputOp::Write, Output::polled(r));
    }
    fn flushed<const B: bool>(&mut self, now: Moment, t: &mut Attempts<B>, r: io::Result<()>) {
        self.output(now, t, now, OutputOp::Flush, Output::polled(r.map(|()| 0)));
    }
}

#[test]
fn transport_shutdown_keeps_the_deadline_after_the_server_echoes_close() {
    let mut d = Session::new(Connection::server(), CLOSE);
    let t = &mut Attempts::blocking(true);
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Write, _))
    ));
    let end = d.phase.conn.close_deadline().unwrap();
    d.wrote(NOW, t, Ok(d.phase.conn.output().len()));
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Flush, _))
    ));
    d.flushed(NOW, t, Ok(()));
    assert!(matches!(receive(&mut d, NOW, t), Ok(Ok(Message::Close(_)))));
    assert!(matches!(d.finish(NOW, &mut Attempts::blocking(true)),
        Err(Request::Shutdown(Goodbye::Exchanged, Some(Limit {at, write: WritePolicy::FinalAttempt}))) if at == end));
}

/// A stream can drive another socket in the middle of a call. What either says by then is told when the
/// outermost one is done, also of a connection that is given up in the same turn.
#[cfg(feature = "tokio")]
#[test]
fn a_report_before_an_abort_survives_in_the_outer_turn() {
    use crate::model::{Role, WsFailure};
    use crate::reports::{Report, Reports};
    let (ids, events) = straumr_diagnostics::gather(|| {
        let outer = Reports::begin();
        let mut session = Session::new(Connection::server(), &[0x81, 0]);
        let turn = &mut Attempts::polled();
        // The frame has no mask. Its Close is to go out first.
        assert!(matches!(
            receive(&mut session, NOW, turn),
            Err(Request::Output(OutputOp::Write, _))
        ));
        let inner = Reports::begin();
        let mut other = Connection::server();
        other.feed_all(&[0x83, 0x80, 0, 0, 0, 0]);
        assert!(other.poll().is_err());
        inner.finish();
        session.abort(DriverAborted::Poll);
        assert!(session.phase.conn.write_failure().is_some());
        outer.expect(&[Report::Failed(Role::Server, WsFailure::Protocol); 2]);
        outer.finish();
        [session.phase.conn.id(), other.id()]
    });
    assert_eq!(events.len(), 2);
    for (event, connection) in events.iter().zip(ids) {
        let report = Report::Failed(Role::Server, WsFailure::Protocol);
        assert_eq!(*event, report.event(connection));
    }
}
