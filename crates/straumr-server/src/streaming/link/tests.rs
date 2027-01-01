use super::*;

/// Each read has its own budget, and both have that of the connection.
#[test]
fn a_standalone_connection_has_one_deadline() {
    use crate::{streaming::drive::Wire as _, time::Budget};
    use futures_lite::future::block_on;
    use std::time::Duration;
    use straumr_base::time::Timeout;
    use straumr_test_support::HandClock;

    const STEP: Duration = Duration::from_millis(6);
    /// Has one byte after each step.
    struct Late(std::sync::Arc<HandClock>);
    impl crate::blocking::Stream for Late {
        fn write_policy(&self) -> crate::blocking::WritePolicy {
            crate::blocking::WritePolicy::Whole
        }
        fn has_left(&self) -> bool {
            true
        }
        fn read_within(
            &mut self,
            buf: &mut [u8],
            _: Duration,
            _: crate::blocking::Bounds<'_>,
        ) -> io::Result<usize> {
            self.0.advance(STEP);
            buf[0] = b'G';
            Ok(1)
        }
        fn write_within(&mut self, _: &[u8], _: crate::blocking::Bounds<'_>) -> io::Result<usize> {
            panic!("it only reads")
        }
        fn flush_within(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
            Ok(())
        }
        fn finish_writing(&mut self, _: crate::blocking::Bounds<'_>) -> io::Result<()> {
            Ok(())
        }
    }
    let clock = HandClock::new();
    let mut cfg = super::super::Config::default();
    cfg.transport.connection_timeout = Timeout::After(STEP * 2);
    cfg.transport.clocks.monotonic = Some(clock.handle());
    let stream = Late(std::sync::Arc::clone(&clock));
    let mut wire = &mut Link::new(
        cfg.transport.clocks.blocking().unwrap(),
        stream,
        &cfg,
        super::super::Whose::default(),
        Default::default(),
    );
    let head = Wait(Deadline::after(clock.time(), STEP * 100), Budget::Head);
    assert_eq!(block_on(wire.read(&mut [0], head)).unwrap(), 1);
    let error = block_on(wire.read(&mut [0], head)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}
