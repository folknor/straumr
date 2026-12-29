use super::*;
use crate::Message;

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
const NOW: Duration = Duration::ZERO;
const LATE: Duration = Duration::from_secs(5);

fn receive(driver: &mut Driver, now: Duration, turn: &mut Attempts) -> Suspension<Message> {
    driver.receive(now, turn, Connection::poll_message, Message::Close)
}

fn closing(allowance: usize, leftover: &[u8]) -> Driver {
    let conn = Connection::server().with_limits(crate::Limits::new().with_close_search(allowance));
    let mut driver = Driver::new(conn, leftover);
    let turn = &mut Attempts::default();
    assert!(matches!(
        driver.close(NOW, turn, CloseCode::NORMAL, ""),
        Err(Request::Output(OutputOp::Write))
    ));
    driver.wrote(NOW, turn, Ok(4));
    assert!(matches!(
        driver.drain(NOW, turn),
        Err(Request::Output(OutputOp::Flush))
    ));
    driver.flushed(NOW, turn, Ok(()));
    driver.drain(NOW, turn).unwrap().unwrap();
    driver
}

#[test]
fn starting_the_driver_does_not_tick_before_the_first_read() {
    let conn = Connection::server().with_keepalive(crate::Keepalive::new().with_idle_timeout(NOW));
    let mut d = Driver::new(conn, &[0x81, 0x80, 0, 0, 0, 0]);
    let t = &mut Attempts::blocking();
    assert_eq!(receive(&mut d, NOW, t).unwrap().unwrap(), Message::text(""));
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_))));
    d.read(
        NOW,
        t,
        ReadPlan::Frame,
        ReadFeedback::Timeout(io::ErrorKind::TimedOut.into()),
    );
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Write))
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
    let conn = Connection::server().with_keepalive(
        crate::Keepalive::new()
            .with_ping_interval(crate::NonZeroDuration::new(Duration::from_millis(10)).unwrap())
            .with_idle_timeout(Duration::from_millis(30)),
    );
    let mut d = Driver::new(conn, &[]);
    let interrupted = || ReadFeedback::Failed(io::ErrorKind::Interrupted.into());
    let later = |millis: u64| Duration::from_millis(3_600_000 + millis);

    let t = &mut Attempts::blocking();
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_))));
    d.read(later(0), t, ReadPlan::Frame, interrupted());
    assert!(matches!(
        receive(&mut d, later(0), t),
        Err(Request::Read(_))
    ));
    assert_eq!(d.conn.feed(&[0x81, 0x80, 0, 0, 0, 0]), 6);
    d.read(later(0), t, ReadPlan::Frame, ReadFeedback::Bytes(6));
    assert_eq!(
        receive(&mut d, later(0), t).unwrap().unwrap(),
        Message::text("")
    );

    let t = &mut Attempts::blocking();
    assert!(matches!(
        receive(&mut d, later(12), t),
        Err(Request::Read(_))
    ));
    d.read(later(13), t, ReadPlan::Frame, interrupted());
    assert!(matches!(
        receive(&mut d, later(13), t),
        Err(Request::Read(_))
    ));
    d.read(
        later(13),
        t,
        ReadPlan::Frame,
        ReadFeedback::Due(io::ErrorKind::WouldBlock.into()),
    );
    assert!(matches!(
        receive(&mut d, later(13), t),
        Err(Request::Output(OutputOp::Write))
    ));
    assert_eq!(d.conn.output()[0], 0x89, "a Ping");
    let n = d.conn.output().len();
    d.wrote(later(13), t, Ok(n));
    assert!(matches!(
        receive(&mut d, later(13), t),
        Err(Request::Output(OutputOp::Flush))
    ));
    d.flushed(later(13), t, Ok(()));
    for asked in [14, 30] {
        assert!(matches!(
            receive(&mut d, later(asked), t),
            Err(Request::Read(_))
        ));
        d.read(later(30), t, ReadPlan::Frame, interrupted());
    }
    assert!(matches!(
        receive(&mut d, later(30), t),
        Err(Request::Read(_))
    ));
    d.read(
        later(30),
        t,
        ReadPlan::Frame,
        ReadFeedback::Due(io::ErrorKind::WouldBlock.into()),
    );
    assert!(matches!(
        receive(&mut d, later(30), t),
        Err(Request::Output(OutputOp::Write))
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
        let t = &mut Attempts::default();
        assert!(matches!(
            receive(&mut d, LATE, t),
            Err(Request::Read(ReadPlan::Search(n))) if n.get()==1030
        ));
        d.read(
            LATE,
            t,
            ReadPlan::Search(NonZeroUsize::new(d.search.remaining()).unwrap()),
            feedback,
        );
        assert!(matches!(receive(&mut d, LATE, t), Err(Request::Wait(None))));
        assert_eq!(d.search.remaining(), left);
    }
    let t = &mut Attempts::blocking();
    assert!(matches!(
        receive(&mut d, LATE, t),
        Err(Request::Read(ReadPlan::Search(n))) if n.get()==6
    ));
    for byte in CLOSE {
        d.conn.read_buf()[0] = *byte;
        d.conn.commit(1).unwrap();
    }
    d.read(
        LATE,
        t,
        ReadPlan::Search(NonZeroUsize::new(d.search.remaining()).unwrap()),
        ReadFeedback::Bytes(CLOSE.len()),
    );
    assert_eq!(d.search.remaining(), 0);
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
        let t = &mut Attempts::blocking();
        let mut now = if early { NOW } else { LATE };
        for piece in [PING, CLOSE] {
            assert!(matches!(receive(&mut d, now, t), Err(Request::Read(_))));
            assert_eq!(d.conn.feed(piece), piece.len());
            d.read(
                now,
                t,
                if now == LATE {
                    ReadPlan::Search(NonZeroUsize::new(d.search.remaining()).unwrap())
                } else {
                    ReadPlan::Frame
                },
                ReadFeedback::Bytes(piece.len()),
            );
            if now == NOW {
                assert!(matches!(receive(&mut d, now, t), Ok(Ok(Message::Ping(_)))));
                assert!(matches!(
                    d.drain(now, t),
                    Err(Request::Output(OutputOp::Write))
                ));
                now = LATE;
            }
        }
        assert_eq!(
            receive(&mut d, now, t).unwrap().unwrap(),
            Message::Close(None)
        );
        assert!(matches!(receive(&mut d, now, t), Ok(Err(Error::Closed))));
        d.finish(now, t).unwrap().unwrap();
    }
}

#[test]
fn sender_cannot_take_the_receivers_outcome_or_flush_abandoned_bytes() {
    let mut d = Driver::new(Connection::server(), CLOSE);
    let recv = &mut Attempts::default();
    assert!(matches!(
        receive(&mut d, NOW, recv),
        Err(Request::Output(OutputOp::Write))
    ));
    let send = &mut Attempts::default();
    assert!(matches!(
        d.drain(NOW, send),
        Err(Request::Output(OutputOp::Write))
    ));
    d.wrote(NOW, send, Ok(2));
    assert!(matches!(
        d.drain(NOW, send),
        Err(Request::Output(OutputOp::Flush))
    ));
    send.latest = LatestWrite::Pending;
    assert!(matches!(
        d.drain(NOW, send),
        Err(Request::Wait(Some(Millis(5000))))
    ));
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
fn broken() -> Driver {
    broken_on(Connection::server())
}
fn broken_on(connection: Connection) -> Driver {
    let mut d = Driver::new(connection, &[]);
    d.conn.send_text("data").unwrap();
    let send = &mut Attempts::default();
    assert!(matches!(
        d.drain(NOW, send),
        Err(Request::Output(OutputOp::Write))
    ));
    d.wrote(NOW, send, Err(io::ErrorKind::BrokenPipe.into()));
    d
}
fn gone(step: &Suspension<Message>) -> bool {
    matches!(step, Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::BrokenPipe)
}
/// The close timeout is five seconds from the failure.
const ANSWER: Duration = LAST_ANSWER_TIME;
const MS: Duration = Duration::from_millis(1);

#[test]
fn only_quiescence_ends_pollable_input_after_a_write_failure() {
    let mut d = broken();
    // The time runs from the first look, and not from the failure.
    let start = MS * 700;
    let look = |d: &mut Driver, now, feedback| {
        let t = &mut Attempts::default();
        assert!(matches!(receive(d, now, t), Err(Request::Read(_))));
        d.read(now, t, ReadPlan::Frame, feedback);
        receive(d, now, t)
    };
    for feedback in [ReadFeedback::Skipped, ReadFeedback::Yielded] {
        assert!(matches!(
            look(&mut d, start, feedback),
            Err(Request::Wait(None))
        ));
    }
    let end = start + ANSWER;
    // Nothing that comes puts the end off, nor does another call.
    assert_eq!(d.conn.feed(&[0x81]), 1);
    let bytes = look(&mut d, start + MS * 500, ReadFeedback::Bytes(1));
    assert!(matches!(bytes, Err(Request::Read(_))));
    let wait = look(&mut d, end - MS, ReadFeedback::Pending);
    assert!(matches!(wait, Err(Request::Wait(Some(Millis(1700))))));
    // What is there at the end is still read.
    for feedback in [ReadFeedback::Yielded, ReadFeedback::NoRoom] {
        let step = look(&mut d, end, feedback);
        assert!(matches!(step, Err(Request::Wait(None) | Request::Read(_))));
    }
    assert!(gone(&look(&mut d, end, ReadFeedback::Pending)));
    assert_eq!(d.conn.state(), State::Closed);
    let t = &mut Attempts::default();
    assert!(matches!(receive(&mut d, end, t), Ok(Err(Error::Closed))));
}

/// The time of a message is no time of the last words, which can come in any pieces.
#[test]
fn a_slow_close_is_no_overdue_message_once_the_output_is_lost() {
    let keepalive = crate::Keepalive::new().with_message_timeout(MS * 100);
    for cuts in [&[2, 4, 6][..], &[2, 6], &[1, 2, 3, 4, 5, 6]] {
        let mut d = broken_on(Connection::server().with_keepalive(keepalive));
        let (mut now, mut from) = (NOW, 0);
        for &to in cuts {
            let t = &mut Attempts::default();
            assert!(matches!(receive(&mut d, now, t), Err(Request::Read(_))));
            assert_eq!(d.conn.feed(&CLOSE[from..to]), to - from);
            d.read(now, t, ReadPlan::Frame, ReadFeedback::Bytes(to - from));
            if to == CLOSE.len() {
                assert_eq!(
                    receive(&mut d, now, t).unwrap().unwrap(),
                    Message::Close(None)
                );
                assert!(gone(&receive(&mut d, now, t)));
            } else {
                assert!(
                    matches!(receive(&mut d, now, t), Err(Request::Read(_))),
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
            let t = &mut Attempts::default();
            let step = receive(&mut d, now, t);
            if gone(&step) {
                break;
            }
            assert!(matches!(step, Err(Request::Read(_))));
            let feedback = if cut {
                ReadFeedback::Failed(io::ErrorKind::Interrupted.into())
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
    let t = &mut Attempts::blocking();
    assert!(gone(&receive(&mut broken(), NOW, t)));

    let mut d = broken();
    t.set_bounded(true);
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_))));
    assert_eq!(
        d.limit(NOW, t, Way::Read),
        Some(Limit {
            at: Millis(1000),
            write: WritePolicy::FinalAttempt
        })
    );
    let nothing = || io::Error::from(io::ErrorKind::WouldBlock);
    // Too early, by another clock.
    d.read(
        ANSWER - MS,
        t,
        ReadPlan::Frame,
        ReadFeedback::Due(nothing()),
    );
    assert!(matches!(
        receive(&mut d, ANSWER - MS, t),
        Err(Request::Read(_))
    ));
    // The stream's own timeout is the caller's.
    d.read(
        ANSWER - MS,
        t,
        ReadPlan::Frame,
        ReadFeedback::Timeout(nothing()),
    );
    assert!(matches!(receive(&mut d, ANSWER - MS, t), Ok(Err(e)) if e.is_timeout()));
    assert!(matches!(
        receive(&mut d, ANSWER - MS, t),
        Err(Request::Read(_))
    ));
    d.read(ANSWER, t, ReadPlan::Frame, ReadFeedback::Due(nothing()));
    assert!(gone(&receive(&mut d, ANSWER, t)));
}

#[test]
fn whoever_only_ends_the_connection_looks_for_no_answer() {
    for blocking in [false, true] {
        let t = &mut Attempts {
            wait: if blocking {
                Wait::Blocking { bounded: true }
            } else {
                Wait::Poll
            },
            // What a pollable stream says of its end, which is tried all the same.
            shutdown: Some(Poll::Ready(Ok(()))),
            ..Attempts::default()
        };
        let ended = broken().finish(NOW, t).unwrap();
        assert!(matches!(ended, Err(Error::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe));
    }
}

/// The sender still hears of the write.
#[test]
fn an_alert_explains_a_failed_write() {
    let mut d = broken();
    let t = &mut Attempts::default();
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_))));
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
    d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Failed(alert));
    let told = receive(&mut d, NOW, t).unwrap().unwrap_err();
    assert!(matches!(told, Error::Io(e) if e.to_string() == "an alert"));
    assert!(matches!(d.sendable(NOW), Err(Error::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe));
}

/// It is a failed write from there on, but what was read with it is told first.
#[test]
fn a_loss_that_a_read_finds_is_a_failed_write() {
    let mut d = Driver::new(Connection::server(), &[]);
    let t = &mut Attempts::default();
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_))));
    d.lost(NOW, t, io::ErrorKind::BrokenPipe.into());
    assert_eq!(d.conn.feed(&[0x81, 0x80, 0, 0, 0, 0]), 6);
    d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Bytes(6));
    assert!(d.sendable(NOW).is_err());
    assert_eq!(receive(&mut d, NOW, t).unwrap().unwrap(), Message::text(""));
    d.lost(NOW, t, io::ErrorKind::ConnectionReset.into());
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_))));
    d.read(ANSWER, t, ReadPlan::Frame, ReadFeedback::Pending);
    assert!(gone(&receive(&mut d, ANSWER, t)));
}

#[test]
fn echo_write_or_flush_failure_follows_the_peer_close_once() {
    for flush in [false, true] {
        let mut d = Driver::new(Connection::server(), CLOSE);
        let t = &mut Attempts::default();
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Write))
        ));
        let error = io::ErrorKind::BrokenPipe.into();
        if flush {
            d.wrote(NOW, t, Ok(2));
            assert!(matches!(
                receive(&mut d, NOW, t),
                Err(Request::Output(OutputOp::Flush))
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
        let mut d = Driver::new(Connection::server(), &[]);
        d.conn.send_text("data").unwrap();
        let t = &mut Attempts::default();
        assert!(matches!(
            d.drain(NOW, t),
            Err(Request::Output(OutputOp::Write))
        ));
        d.wrote(NOW, t, Err(io::ErrorKind::BrokenPipe.into()));
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_))));
        if eof {
            d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Eof);
        } else {
            assert_eq!(d.conn.feed(&[0x81, 0]), 2);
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
        use crate::{Role, reports::Report};
        use straumr_diagnostics::WsFailure;
        reports.expect(&[
            Report::Failed(Role::Server, WsFailure::Protocol),
            Report::Failed(Role::Server, WsFailure::UnexpectedEof),
        ]);
    }
}

#[test]
fn protocol_failure_survives_an_expired_flush() {
    let mut d = Driver::new(Connection::server(), &[0x81, 0]);
    let t = &mut Attempts::default();
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Write))
    ));
    assert_eq!(d.conn.output(), [0x88, 2, 0x03, 0xea]);
    d.wrote(NOW, t, Ok(4));
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Flush))
    ));
    t.latest = LatestWrite::Pending;
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Wait(Some(Millis(5000))))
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
    let conn = Connection::server()
        .with_keepalive(crate::Keepalive::new().with_message_timeout(Duration::from_secs(1)));
    // A masked two-byte text frame with its final byte still missing.
    let mut d = Driver::new(conn, &[0x81, 0x82, 0, 0, 0, 0, b'a']);
    let t = &mut Attempts::blocking();
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_))));
    assert!(matches!(
        d.close(NOW, t, CloseCode::NORMAL, ""),
        Err(Request::Output(OutputOp::Write))
    ));
    d.wrote(NOW, t, Ok(4));
    assert!(matches!(
        d.drain(NOW, t),
        Err(Request::Output(OutputOp::Flush))
    ));
    d.flushed(NOW, t, Ok(()));
    for piece in [b"b".as_slice(), CLOSE] {
        assert!(matches!(
            receive(&mut d, LATE, t),
            Err(Request::Read(ReadPlan::Search(_)))
        ));
        assert_eq!(d.conn.feed(piece), piece.len());
        d.read(
            LATE,
            t,
            ReadPlan::Search(NonZeroUsize::new(d.search.remaining()).unwrap()),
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
    let conn = Connection::server().with_keepalive(
        crate::Keepalive::new()
            .with_idle_timeout(Duration::from_millis(1))
            .with_close_timeout(Duration::from_millis(100)),
    );
    let start = Duration::from_micros(1500);
    let deadline = Duration::from_millis(102);
    let mut d = Driver::new(conn, &[]);
    let t = &mut Attempts::blocking();
    assert!(matches!(
        d.close(start, t, CloseCode::NORMAL, ""),
        Err(Request::Output(OutputOp::Write))
    ));
    assert_eq!(d.conn.close_deadline(), Some(Millis(102)));
    assert_eq!(d.conn.feed(CLOSE), CLOSE.len());
    assert!(matches!(
        receive(&mut d, deadline - Duration::from_millis(1), t),
        Err(Request::Output(OutputOp::Write))
    ));
    assert_eq!(d.conn.close_deadline(), Some(Millis(102)));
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
    assert_eq!(d.conn.state(), State::Closed);
}

#[test]
fn exhausted_search_ends_receive_and_finish() {
    for finish in [false, true] {
        let mut d = closing(1024, &[]);
        let t = &mut Attempts::blocking();
        let step = |d: &mut Driver, t: &mut Attempts| {
            if finish {
                d.finish(LATE, t)
            } else {
                receive(d, LATE, t).map(|r| r.map(drop))
            }
        };
        assert!(matches!(
            step(&mut d, t),
            Err(Request::Read(ReadPlan::Search(n))) if n.get()==1024
        ));
        assert_eq!(d.conn.feed(&[0x81, 0x80, 0, 0, 0, 0]), 6);
        d.read(
            LATE,
            t,
            ReadPlan::Search(NonZeroUsize::new(d.search.remaining()).unwrap()),
            ReadFeedback::Bytes(6),
        );
        assert!(matches!(
            step(&mut d, t),
            Ok(Err(Error::Protocol(WsError::CloseTimeout)))
        ));
        assert_eq!(d.conn.state(), State::Closed);
        assert!(d.conn.should_close_transport());
        assert_eq!(d.conn.next_deadline(), None);
    }
}

#[test]
fn failed_client_shuts_down_without_waiting_for_eof() {
    let mut d = Driver::new(Connection::try_client().unwrap(), CLOSE);
    let t = &mut Attempts::default();
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Write))
    ));
    let n = d.conn.output().len();
    d.wrote(NOW, t, Ok(n));
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Flush))
    ));
    d.flushed(NOW, t, Ok(()));
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Shutdown)));
    t.shutdown = Some(Poll::Ready(Ok(())));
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
        let mut d = Driver::new(Connection::server(), &[0x88, 0x80, 0, 0, 0, 0]);
        let t = &mut Attempts::default();
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Write))
        ));
        let n = d.conn.output().len();
        d.wrote(NOW, t, Ok(n));
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Flush))
        ));
        d.flushed(NOW, t, Ok(()));
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Shutdown)));
        t.shutdown = Some(Poll::Ready(Ok(())));
        assert!(matches!(receive(&mut d, NOW, t), Ok(Ok(Message::Close(_)))));
        let now = if late { LATE } else { NOW };
        let t = &mut Attempts::default();
        assert!(matches!(d.drain(now, t), Ok(Ok(()))));
        d.abort(crate::DriverAborted::Poll);
        let told = d.finish(NOW, t).unwrap();
        if late {
            told.unwrap();
        } else {
            assert!(matches!(told, Err(Error::Io(_))));
        }
        assert!(matches!(d.finish(NOW, t), Ok(Ok(()))));
    }
}

/// TLS calls it a truncation when the peer leaves without its goodbye. Behind
/// the last delivery there is nothing left to cut off, in either role.
#[test]
fn finish_takes_an_end_without_a_goodbye_for_an_end() {
    let cut = || io::Error::from(io::ErrorKind::UnexpectedEof);
    for client in [false, true] {
        let (conn, close): (_, &[u8]) = if client {
            (Connection::try_client().unwrap(), &[0x88, 0])
        } else {
            (Connection::server(), CLOSE)
        };
        let mut d = Driver::new(conn, close);
        let t = &mut Attempts::default();
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Output(OutputOp::Write))
        ));
        let n = d.conn.output().len();
        d.wrote(NOW, t, Ok(n));
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Output(OutputOp::Flush))
        ));
        d.flushed(NOW, t, Ok(()));
        if !client {
            assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown)));
            t.shutdown = Some(Poll::Ready(Ok(())));
        }
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Read(ReadPlan::Discard))
        ));
        d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Failed(cut()));
        if client {
            assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown)));
            t.shutdown = Some(Poll::Ready(Err(cut())));
        }
        d.finish(NOW, t).unwrap().unwrap();
        d.finish(NOW, t).unwrap().unwrap();
    }

    // Before the peer's Close the same end is a failure.
    let mut d = closing(1024, &[]);
    let t = &mut Attempts::default();
    assert!(matches!(d.finish(NOW, t), Err(Request::Read(_))));
    d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Failed(cut()));
    assert!(matches!(d.finish(NOW, t), Err(Request::Shutdown)));
    t.shutdown = Some(Poll::Ready(Err(cut())));
    assert!(matches!(
        d.finish(NOW, t),
        Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::UnexpectedEof
    ));
}

#[test]
fn finish_discards_until_eof_or_expiry_then_shuts_down() {
    for eof in [false, true] {
        let mut d = Driver::new(Connection::try_client().unwrap(), &[0x88, 0]);
        let t = &mut Attempts::default();
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Output(OutputOp::Write))
        ));
        let n = d.conn.output().len();
        d.wrote(NOW, t, Ok(n));
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Output(OutputOp::Flush))
        ));
        d.flushed(NOW, t, Ok(()));
        for _ in 0..2 {
            assert!(matches!(
                d.finish(NOW, t),
                Err(Request::Read(ReadPlan::Discard))
            ));
            d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Bytes(16));
        }
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Read(ReadPlan::Discard))
        ));
        let now = if eof {
            d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Eof);
            NOW
        } else {
            d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Pending);
            assert!(matches!(
                d.finish(NOW, t),
                Err(Request::Wait(Some(Millis(5000))))
            ));
            LATE
        };
        assert!(matches!(d.finish(now, t), Err(Request::Shutdown)));
        t.shutdown = Some(Poll::Ready(Ok(())));
        d.finish(now, t).unwrap().unwrap();
        d.finish(now, t).unwrap().unwrap();
    }
}

fn refused(kind: io::ErrorKind) -> Option<Poll<io::Result<()>>> {
    Some(Poll::Ready(Err(kind.into())))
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
    let mut d = Driver::new(Connection::server(), &[0x81, 0]);
    if read_first {
        // Its Close finds no room, and is still to be sent.
        let t = &mut Attempts::blocking();
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Write))
        ));
        blocked(&mut d, NOW, t, false, false);
        assert!(matches!(
            receive(&mut d, NOW, t),
            Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
        ));
    }
    let t = &mut Attempts::blocking();
    assert!(matches!(
        d.end(NOW, t),
        Err(Request::Output(OutputOp::Write))
    ));
    blocked(&mut d, NOW, t, false, false);
    assert!(d.end(NOW, t).unwrap().unwrap_err().is_timeout());

    let t = &mut Attempts::blocking();
    assert!(matches!(
        d.end(NOW, t),
        Err(Request::Output(OutputOp::Write))
    ));
    d.wrote(NOW, t, Ok(4));
    assert!(matches!(
        d.end(NOW, t),
        Err(Request::Output(OutputOp::Flush))
    ));
    d.flushed(NOW, t, Ok(()));
    assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
    t.shutdown = refused(io::ErrorKind::WouldBlock);
    assert!(d.end(NOW, t).unwrap().unwrap_err().is_timeout());

    let t = &mut Attempts::blocking();
    assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
    t.shutdown = Some(Poll::Ready(Ok(())));
    assert!(matches!(
        d.end(NOW, t),
        Err(Request::Read(ReadPlan::Discard))
    ));
    let silence = || ReadFeedback::Timeout(io::ErrorKind::WouldBlock.into());
    d.read(NOW, t, ReadPlan::Frame, silence());
    assert!(d.end(NOW, t).unwrap().unwrap_err().is_timeout());

    let t = &mut Attempts::blocking();
    for feedback in [ReadFeedback::Bytes(9), ReadFeedback::Eof] {
        assert!(matches!(
            d.end(NOW, t),
            Err(Request::Read(ReadPlan::Discard))
        ));
        d.read(NOW, t, ReadPlan::Frame, feedback);
    }
    if !read_first {
        assert!(matches!(
            d.end(NOW, t),
            Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
        ));
    }
    assert!(matches!(d.end(NOW, t), Ok(Ok(()))));
}

/// `finish` goes on with the Close that a read could not send with its error.
#[test]
fn a_blocking_finish_sends_the_close_a_read_has_left() {
    let mut d = Driver::new(Connection::server(), &[0x81, 0]);
    let t = &mut Attempts::blocking();
    assert!(matches!(
        receive(&mut d, NOW, t),
        Err(Request::Output(OutputOp::Write))
    ));
    blocked(&mut d, NOW, t, false, false);
    assert!(matches!(
        receive(&mut d, NOW, t),
        Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
    ));
    for room in [false, true] {
        let t = &mut Attempts::blocking();
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Output(OutputOp::Write))
        ));
        if room {
            d.wrote(NOW, t, Ok(4));
            assert!(matches!(
                d.finish(NOW, t),
                Err(Request::Output(OutputOp::Flush))
            ));
            d.flushed(NOW, t, Ok(()));
            d.finish(NOW, t).unwrap().unwrap();
        } else {
            blocked(&mut d, NOW, t, false, false);
            assert!(d.finish(NOW, t).unwrap().unwrap_err().is_timeout());
        }
    }
}

/// A Pong is stuck halfway, so it cannot be withdrawn, when a violation comes. The
/// timeout of the stream is told first, and the violation once the Pong is out.
#[test]
fn a_blocking_finish_tells_a_violation_behind_what_was_queued() {
    let mut d = closing(1024, &[0x89, 0x80, 0, 0, 0, 0]);
    let t = &mut Attempts::blocking();
    assert!(matches!(
        d.finish(NOW, t),
        Err(Request::Output(OutputOp::Write))
    ));
    d.wrote(NOW, t, Ok(1));
    assert!(matches!(
        d.finish(NOW, t),
        Err(Request::Output(OutputOp::Write))
    ));
    blocked(&mut d, NOW, t, false, false);
    assert!(matches!(d.finish(NOW, t), Err(Request::Wait(_))));
    assert_eq!(d.conn.feed(&[0x81, 0]), 2);
    d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Bytes(2));
    for _ in 0..2 {
        assert!(matches!(
            d.finish(NOW, t),
            Err(Request::Output(OutputOp::Write))
        ));
        blocked(&mut d, NOW, t, false, false);
    }
    assert!(d.finish(NOW, t).unwrap().unwrap_err().is_timeout());
    let t = &mut Attempts::blocking();
    assert!(matches!(
        d.finish(NOW, t),
        Err(Request::Output(OutputOp::Write))
    ));
    let n = d.conn.output().len();
    d.wrote(NOW, t, Ok(n));
    assert!(matches!(
        d.finish(NOW, t),
        Err(Request::Output(OutputOp::Flush))
    ));
    d.flushed(NOW, t, Ok(()));
    assert!(matches!(
        d.finish(NOW, t),
        Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
    ));
    d.finish(NOW, t).unwrap().unwrap();
}

/// A violation that the end has found and not told yet, since the stream timed out, is
/// there for a read, and then the end has nothing to tell.
#[test]
fn a_read_tells_what_an_unfinished_end_holds() {
    let mut d = Driver::new(Connection::server(), &[0x81, 0]);
    let t = &mut Attempts::blocking();
    assert!(matches!(
        d.end(NOW, t),
        Err(Request::Output(OutputOp::Write))
    ));
    d.wrote(NOW, t, Ok(4));
    assert!(matches!(
        d.end(NOW, t),
        Err(Request::Output(OutputOp::Flush))
    ));
    d.flushed(NOW, t, Ok(()));
    assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
    t.shutdown = refused(io::ErrorKind::WouldBlock);
    assert!(d.end(NOW, t).unwrap().unwrap_err().is_timeout());
    assert!(matches!(
        receive(&mut d, NOW, t),
        Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
    ));
    assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
    t.shutdown = Some(Poll::Ready(Ok(())));
    assert!(matches!(d.end(NOW, t), Err(Request::Read(_))));
    d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Eof);
    d.end(NOW, t).unwrap().unwrap();
}

/// A client that waits for the server to end the stream.
fn waiting_client() -> (Driver, Attempts) {
    let mut d = Driver::new(Connection::try_client().unwrap(), &[0x88, 0]);
    let mut t = Attempts::blocking();
    assert!(matches!(
        d.end(NOW, &mut t),
        Err(Request::Output(OutputOp::Write))
    ));
    let n = d.conn.output().len();
    d.wrote(NOW, &mut t, Ok(n));
    assert!(matches!(
        d.end(NOW, &mut t),
        Err(Request::Output(OutputOp::Flush))
    ));
    d.flushed(NOW, &mut t, Ok(()));
    assert!(matches!(
        d.end(NOW, &mut t),
        Err(Request::Read(ReadPlan::Discard))
    ));
    (d, t)
}

#[test]
fn a_client_says_goodbye_behind_the_server_and_not_into_a_reset() {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, TimedOut, UnexpectedEof};
    // With and without the goodbye of the server, whose lack excuses that ours fails.
    let (mut d, mut t) = waiting_client();
    d.read(NOW, &mut t, ReadPlan::Frame, ReadFeedback::Eof);
    assert!(matches!(d.end(NOW, &mut t), Err(Request::Shutdown)));
    t.shutdown = Some(Poll::Ready(Ok(())));
    d.end(NOW, &mut t).unwrap().unwrap();

    let (mut d, mut t) = waiting_client();
    d.read(
        NOW,
        &mut t,
        ReadPlan::Frame,
        ReadFeedback::Failed(UnexpectedEof.into()),
    );
    assert!(matches!(d.end(NOW, &mut t), Err(Request::Shutdown)));
    t.shutdown = refused(BrokenPipe);
    d.end(NOW, &mut t).unwrap().unwrap();

    let (mut d, mut t) = waiting_client();
    d.read(
        NOW,
        &mut t,
        ReadPlan::Frame,
        ReadFeedback::Failed(ConnectionReset.into()),
    );
    d.end(NOW, &mut t).unwrap().unwrap();
    d.end(NOW, &mut t).unwrap().unwrap();

    // Neither a timeout nor a server that ends the connection is a peer that has left.
    for kind in [ConnectionAborted, TimedOut] {
        let (mut d, mut t) = waiting_client();
        d.read(
            NOW,
            &mut t,
            ReadPlan::Frame,
            ReadFeedback::Failed(kind.into()),
        );
        assert!(matches!(
            d.end(NOW, &mut t),
            Ok(Err(Error::Io(e))) if e.kind() == ConnectionAborted
        ));
        d.end(NOW, &mut t).unwrap().unwrap();
    }
    let (mut d, mut t) = waiting_client();
    let cut = ReadFeedback::Failed(UnexpectedEof.into());
    d.read(NOW, &mut t, ReadPlan::Frame, cut);
    assert!(matches!(d.end(NOW, &mut t), Err(Request::Shutdown)));
    t.shutdown = refused(ConnectionAborted);
    assert!(matches!(d.end(NOW, &mut t), Ok(Err(Error::Io(_)))));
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
        ReadFeedback::Failed(aborted()),
    );
    d.end(NOW, &mut t).unwrap().unwrap();

    let (mut d, mut t) = waiting_client();
    let cut = ReadFeedback::Failed(io::ErrorKind::UnexpectedEof.into());
    d.read(NOW, &mut t, ReadPlan::Frame, cut);
    assert!(matches!(d.end(NOW, &mut t), Err(Request::Shutdown)));
    t.shutdown = Some(Poll::Ready(Err(aborted())));
    d.end(NOW, &mut t).unwrap().unwrap();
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
        let mut d = Driver::new(Connection::server(), &[0x81, 0]);
        let t = &mut Attempts::blocking();
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Write))
        ));
        d.wrote(NOW, t, Ok(4));
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Flush))
        ));
        d.flushed(NOW, t, Ok(()));
        assert!(matches!(
            receive(&mut d, NOW, t),
            Ok(Err(Error::Protocol(WsError::UnmaskedFrame)))
        ));
        assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
        if in_goodbye {
            t.shutdown = Some(Poll::Ready(Err(says())));
        } else {
            t.shutdown = Some(Poll::Ready(Ok(())));
            assert!(matches!(d.end(NOW, t), Err(Request::Read(_))));
            d.read(NOW, t, ReadPlan::Frame, ReadFeedback::Failed(says()));
        }
        assert!(matches!(d.end(NOW, t), Ok(Err(Error::Io(_)))));
        d.end(NOW, t).unwrap().unwrap();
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
        assert!(matches!(d.end(LATE, &mut t), Err(Request::Shutdown)));
        t.cut = refusal.is_some();
        t.shutdown = refusal.map_or(Some(Poll::Ready(Ok(()))), refused);
        let ended = d.end(LATE, &mut t).unwrap();
        if refusal.is_some() {
            assert!(matches!(ended, Err(Error::Protocol(WsError::CloseTimeout))));
        } else {
            ended.unwrap();
        }
        d.end(LATE, &mut t).unwrap().unwrap();
    }
    for (last, failure) in [(PermissionDenied, true), (BrokenPipe, false)] {
        // Before it, a wait that only the bound has cut goes on.
        let mut d = Driver::new(Connection::server(), CLOSE);
        let t = &mut Attempts::blocking();
        assert!(matches!(
            d.end(NOW, t),
            Err(Request::Output(OutputOp::Write))
        ));
        let n = d.conn.output().len();
        d.wrote(NOW, t, Ok(n));
        assert!(matches!(
            d.end(NOW, t),
            Err(Request::Output(OutputOp::Flush))
        ));
        d.flushed(NOW, t, Ok(()));
        for refusal in [WouldBlock, Interrupted] {
            assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
            t.cut = refusal == WouldBlock;
            t.shutdown = refused(refusal);
        }
        assert!(matches!(d.end(NOW, t), Err(Request::Shutdown)));
        // One that fails for good is not made again, and nobody is waited for. That the
        // peer has left by then is no failure.
        t.shutdown = refused(last);
        assert_eq!(d.end(NOW, t).unwrap().is_err(), failure);
        d.end(NOW, t).unwrap().unwrap();
    }
}

const WRITE_TIME: Duration = Duration::from_secs(2);

#[test]
fn a_read_resumes_a_blocked_explicit_flush_with_an_empty_queue() {
    let mut d = Driver::new(Connection::server().with_write_timeout(WRITE_TIME), &[]);
    let t = &mut Attempts::explicit_flush();
    assert!(matches!(
        d.drain(NOW, t),
        Err(Request::Output(OutputOp::Flush))
    ));
    blocked(&mut d, NOW, t, true, false);
    assert!(d.drain(NOW, t).unwrap().unwrap_err().is_timeout());

    let t = &mut Attempts::blocking();
    assert!(matches!(
        receive(&mut d, WRITE_TIME, t),
        Err(Request::Output(OutputOp::Flush))
    ));
    d.flushed(WRITE_TIME, t, Ok(()));
    assert!(matches!(
        receive(&mut d, WRITE_TIME, t),
        Err(Request::Read(_))
    ));
    assert_eq!(d.limit(WRITE_TIME, t, Way::Read), None);
}

#[test]
fn interrupted_writes_and_flushes_keep_the_write_deadline() {
    for blocking in [true, false] {
        for flush in [false, true] {
            let mut d = Driver::new(Connection::server().with_write_timeout(WRITE_TIME), &[]);
            d.conn.send_text("data").unwrap();
            let mut t = Attempts {
                wait: if blocking {
                    Wait::Blocking { bounded: false }
                } else {
                    Wait::Poll
                },
                ..Attempts::default()
            };
            if flush {
                let n = d.conn.output().len();
                d.wrote(NOW, &mut t, Ok(n));
            }
            for now in [NOW, WRITE_TIME / 2, WRITE_TIME] {
                let request = d.drain(now, &mut t).unwrap_err();
                t.begun = now;
                let e = io::ErrorKind::Interrupted.into();
                if flush {
                    assert!(matches!(request, Request::Output(OutputOp::Flush)));
                    d.flushed(now, &mut t, Err(e));
                } else {
                    assert!(matches!(request, Request::Output(OutputOp::Write)));
                    d.wrote(now, &mut t, Err(e));
                }
            }
            assert!(matches!(
                d.drain(WRITE_TIME, &mut t),
                Ok(Err(Error::Protocol(WsError::WriteTimeout)))
            ));
        }
    }
}

/// An attempt begun at `now` finds no room, by the time of a timer if `cut`.
fn blocked(d: &mut Driver, now: Duration, t: &mut Attempts, flush: bool, cut: bool) {
    (t.begun, t.cut) = (now, cut);
    let error = io::Error::from(io::ErrorKind::WouldBlock);
    if flush {
        d.flushed(now, t, Err(error));
    } else {
        d.wrote(now, t, Err(error));
    }
}

/// What is told once a write has waited too long: a Close that is held first, and a
/// failure of the peer in place of it.
#[test]
fn a_stalled_echo_follows_the_peer_close_once() {
    for (input, close) in [(CLOSE, true), (&[0x81, 0], false)] {
        let conn = Connection::server().with_write_timeout(WRITE_TIME);
        let mut d = Driver::new(conn, input);
        let t = &mut Attempts::blocking();
        for now in [NOW, WRITE_TIME] {
            assert!(matches!(
                receive(&mut d, now, t),
                Err(Request::Output(OutputOp::Write))
            ));
            blocked(&mut d, now, t, false, true);
        }
        let first = receive(&mut d, WRITE_TIME, t).unwrap();
        if close {
            assert_eq!(first.unwrap(), Message::Close(None));
            assert!(matches!(
                receive(&mut d, WRITE_TIME, t),
                Ok(Err(Error::Protocol(WsError::WriteTimeout)))
            ));
        } else {
            assert!(matches!(
                first,
                Err(Error::Protocol(WsError::UnmaskedFrame))
            ));
        }
        assert!(matches!(
            receive(&mut d, WRITE_TIME, t),
            Ok(Err(Error::Closed))
        ));
        assert!(matches!(
            d.drain(WRITE_TIME, t),
            Ok(Err(Error::Protocol(WsError::WriteTimeout)))
        ));
    }
}

/// A Pong that is taken back behind a Close that still waits to be flushed is no progress.
#[test]
fn a_withdrawn_pong_does_not_start_the_write_timeout_over() {
    let mut d = Driver::new(Connection::server().with_write_timeout(WRITE_TIME), &[]);
    let t = &mut Attempts::blocking();
    assert!(matches!(
        d.close(NOW, t, CloseCode::NORMAL, ""),
        Err(Request::Output(OutputOp::Write))
    ));
    d.wrote(NOW, t, Ok(4));
    assert!(matches!(
        d.drain(NOW, t),
        Err(Request::Output(OutputOp::Flush))
    ));
    blocked(&mut d, NOW, t, true, false);
    assert_eq!(d.conn.output_deadline(), Some(Millis(2000)));
    assert_eq!(d.conn.feed(&[0x89, 0x80, 0, 0, 0, 0]), 6);
    assert!(matches!(d.conn.poll(), Ok(crate::Event::Ping(_))));
    d.conn.withdraw_pong();
    let t = &mut Attempts::blocking();
    assert!(matches!(
        d.drain(WRITE_TIME, t),
        Err(Request::Output(OutputOp::Flush))
    ));
    blocked(&mut d, WRITE_TIME, t, true, false);
    assert!(matches!(
        d.drain(WRITE_TIME, t),
        Ok(Err(Error::Protocol(WsError::WriteTimeout)))
    ));
}

/// The stream's own timeout comes back late, with the write timeout over too. Whoever
/// gets it may not call again, so there is one more attempt before that.
#[test]
fn a_read_timeout_does_not_hide_a_stalled_write() {
    for room in [false, true] {
        let mut d = Driver::new(Connection::server().with_write_timeout(WRITE_TIME), &[]);
        d.conn.send_text("data").unwrap();
        let t = &mut Attempts::blocking();
        assert!(matches!(
            receive(&mut d, NOW, t),
            Err(Request::Output(OutputOp::Write))
        ));
        blocked(&mut d, NOW, t, false, true);
        assert!(matches!(receive(&mut d, NOW, t), Err(Request::Wait(_))));
        let silence = ReadFeedback::Timeout(io::ErrorKind::WouldBlock.into());
        d.read(LATE, t, ReadPlan::Frame, silence);
        assert!(matches!(
            receive(&mut d, LATE, t),
            Err(Request::Output(OutputOp::Write))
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
    let interval = crate::NonZeroDuration::new(WRITE_TIME).unwrap();
    let conn =
        Connection::server().with_keepalive(crate::Keepalive::new().with_ping_interval(interval));
    let mut d = Driver::new(conn, &[]);
    let t = &mut Attempts::blocking();
    let due = || ReadFeedback::Due(io::ErrorKind::WouldBlock.into());
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_))));
    assert_eq!(
        d.limit(NOW, t, Way::Read),
        Some(Limit {
            at: Millis(2000),
            write: WritePolicy::FinalAttempt
        })
    );
    d.read(WRITE_TIME, t, ReadPlan::Frame, due());
    assert!(matches!(
        receive(&mut d, WRITE_TIME, t),
        Err(Request::Output(OutputOp::Write))
    ));
    let n = d.conn.output().len();
    d.wrote(WRITE_TIME, t, Ok(n));
    assert!(matches!(
        receive(&mut d, WRITE_TIME, t),
        Err(Request::Output(OutputOp::Flush))
    ));
    d.flushed(WRITE_TIME, t, Ok(()));
    assert!(matches!(
        receive(&mut d, WRITE_TIME, t),
        Err(Request::Read(_))
    ));
    assert_eq!(d.limit(WRITE_TIME, t, Way::Read), None);

    let mut d = closing(4096, &[]);
    let t = &mut Attempts::blocking();
    assert!(matches!(receive(&mut d, NOW, t), Err(Request::Read(_))));
    assert_eq!(
        d.limit(NOW, t, Way::Write),
        Some(Limit {
            at: Millis(5000),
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
    let mut conn = Connection::server()
        .with_keepalive(crate::Keepalive::new().with_idle_timeout(Duration::from_secs(5)));
    conn.on_time(Millis(60_000)).unwrap();
    conn.send_text("x").unwrap();
    let len = conn.output().len();
    conn.advance_output(len).unwrap();
    let start = std::time::Instant::now();
    let epoch = Epoch::new(&conn, start);
    let driver = Driver::new(conn, &[]);
    assert!(driver.output.dirty);
    let due = driver.conn.next_deadline().unwrap();
    assert_eq!(
        epoch
            .deadline(Duration::from_millis(due.as_u64()))
            .instant(),
        Some(start + Duration::from_secs(5))
    );
    assert_eq!(epoch.elapsed(start), Duration::from_secs(60));
}

#[test]
fn close_timeout_is_reported_once_for_each_stuck_operation() {
    use crate::reports::Report;
    for stuck in ["write", "flush", "shutdown"] {
        let mut d = Driver::new(Connection::server(), CLOSE);
        let t = &mut Attempts::default();
        let ((), events) = straumr_test_support::observed(|| {
            assert!(matches!(
                receive(&mut d, NOW, t),
                Err(Request::Output(OutputOp::Write))
            ));
            if stuck != "write" {
                d.wrote(NOW, t, Ok(2));
                assert!(matches!(
                    receive(&mut d, NOW, t),
                    Err(Request::Output(OutputOp::Flush))
                ));
            }
            if stuck == "shutdown" {
                d.flushed(NOW, t, Ok(()));
                assert!(matches!(receive(&mut d, NOW, t), Err(Request::Shutdown)));
                t.shutdown = Some(Poll::Pending);
            } else {
                t.latest = LatestWrite::Pending;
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
                assert!(matches!(d.finish(LATE, t), Err(Request::Shutdown)));
                t.shutdown = refused(io::ErrorKind::Interrupted);
                assert!(matches!(
                    d.finish(LATE, t),
                    Ok(Err(Error::Protocol(WsError::CloseTimeout)))
                ));
            }
        });
        assert_eq!(events, [Report::CloseTimeout.event(d.conn.id())], "{stuck}");
    }
}

#[test]
fn close_timeout_distinguishes_shutdown_from_waiting_for_eof() {
    for blocking in [true, false] {
        for stuck in [true, false] {
            let (mut d, mut turn) = waiting_client();
            if !blocking {
                turn = Attempts::default();
            }
            let finish = if blocking {
                Driver::end
            } else {
                Driver::finish
            };
            let ((), events) = straumr_test_support::observed(|| {
                assert!(matches!(
                    finish(&mut d, LATE, &mut turn),
                    Err(Request::Shutdown)
                ));
                turn.shutdown = if !stuck {
                    Some(Poll::Ready(Ok(())))
                } else if blocking {
                    refused(io::ErrorKind::WouldBlock)
                } else {
                    Some(Poll::Pending)
                };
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
                    [crate::reports::Report::CloseTimeout.event(d.conn.id())]
                );
            } else {
                assert!(events.is_empty());
            }
        }
    }
}

#[test]
fn close_after_a_failed_first_write_preserves_the_failure() {
    for blocking in [true, false] {
        let mut d = broken();
        let mut turn = if blocking {
            Attempts::blocking()
        } else {
            Attempts::default()
        };
        let finish = if blocking {
            Driver::end
        } else {
            Driver::finish
        };
        assert!(matches!(
            finish(&mut d, NOW, &mut turn),
            Err(Request::Shutdown)
        ));
        turn.shutdown = refused(io::ErrorKind::PermissionDenied);
        assert!(
            matches!(finish(&mut d, NOW, &mut turn), Ok(Err(Error::Io(e))) if e.kind() == io::ErrorKind::BrokenPipe)
        );
        finish(&mut d, NOW, &mut turn).unwrap().unwrap();
    }
}
