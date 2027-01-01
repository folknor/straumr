use super::*;
use straumr_test_ws::line::{Blocking, Line};

#[test]
fn blocking_read_returns_after_a_turn_of_interruptions() {
    let line = Line::reply(&[]);
    line.interrupt_reads(straumr_host::stream::Budget::LIMIT);
    let mut ws =
        WebSocket::from_upgraded(Untimed(Blocking(line.clone())), &[], Connection::server());
    let error = ws.read().unwrap_err();
    assert_eq!(
        error.interruption(),
        Some(crate::Interruption {
            resume: crate::driver::Resume::RetryRead,
            cause: crate::driver::InterruptionCause::Deferred
        })
    );
    assert!(matches!(error, Error::Io(e) if matches!(after_write(&e), AfterWrite::Deferred)));
    assert_eq!(line.count(), straumr_host::stream::Budget::LIMIT);
    assert!(line.output().is_empty());
}

/// While its output is stuck too. The deferral needs no mark: it ends the call with its timeouts,
/// and nothing in it makes the read again.
#[test]
fn a_deferral_between_both_directions_ends_the_call() {
    struct Stuck(straumr_host::stream::transport::TransportWaits, usize);
    impl Read for Stuck {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.1 += 1;
            assert!(self.1 <= straumr_host::stream::Budget::LIMIT);
            Err(io::ErrorKind::Interrupted.into())
        }
    }
    impl Write for Stuck {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(self.0.no_room())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl BoundedIo for Stuck {
        fn bounded(&self) -> bool {
            true
        }
    }
    let stream = Stuck(
        straumr_host::stream::transport::TransportWaits::default(),
        0,
    );
    let mut ws = WebSocket::from_upgraded(stream, &[], Connection::server());
    ws.feed(Message::from("x")).unwrap();
    for _ in 0..2 {
        ws.get_mut().1 = 0;
        let error = ws.read().unwrap_err();
        assert_eq!(
            error.interruption().map(|why| why.cause),
            Some(crate::driver::InterruptionCause::Deferred)
        );
        assert_eq!(ws.get_ref().1, straumr_host::stream::Budget::LIMIT);
    }
}

#[test]
fn interrupted_output_yields_without_losing_the_frame() {
    use straumr_host::stream::Budget;
    for flush in [false, true] {
        let line = Line::open(&[]);
        line.interrupt_output(usize::from(flush), Budget::LIMIT);
        let mut ws =
            WebSocket::from_upgraded(Untimed(Blocking(line.clone())), &[], Connection::server());
        let error = ws.send_text("x").unwrap_err();
        assert_eq!(
            error.interruption(),
            Some(crate::Interruption {
                resume: crate::driver::Resume::FlushAccepted,
                cause: crate::driver::InterruptionCause::Deferred
            })
        );
        assert!(matches!(error, Error::Io(e) if matches!(after_write(&e), AfterWrite::Deferred)));
        assert_eq!(line.count(), Budget::LIMIT + usize::from(flush));
        assert_eq!(line.output().len(), if flush { 3 } else { 0 });
        line.interrupt_output(0, Budget::LIMIT);
        assert!(matches!(
            ws.both_ways(
                &mut Attempts::blocking(false),
                straumr_host::stream::Look::BothWays
            ),
            Next::Interrupted
        ));
        line.interrupt_output(0, 0);
        ws.flush().unwrap();
        assert_eq!(line.output(), [0x81, 1, b'x']);
    }
}

#[test]
fn interrupted_end_of_output_can_be_resumed() {
    let close = [0x88, 0x82, 0, 0, 0, 0, 0x03, 0xE8];
    let stream = io::Cursor::new(Vec::new());
    let mut ws = WebSocket::from_upgraded(Untimed(stream), &close, Connection::server());
    let mut calls = 0;
    let error = ws
        .shutdown_with(|_, _| {
            calls += 1;
            assert!(calls <= straumr_host::stream::Budget::LIMIT);
            Err(io::ErrorKind::Interrupted.into())
        })
        .unwrap_err();
    assert_eq!(calls, straumr_host::stream::Budget::LIMIT);
    assert_eq!(
        error.interruption(),
        Some(crate::Interruption {
            resume: crate::driver::Resume::Teardown,
            cause: crate::driver::InterruptionCause::Deferred
        })
    );
    ws.shutdown_with(|_, _| Ok(())).unwrap();
}
