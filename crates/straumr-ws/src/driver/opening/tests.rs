//! The deadlines of an opening on one poll.
use super::*;
use std::task::{Context, Poll};

/// Whoever moves an end later within one poll is held to that one, and not to the timer that is
/// still armed for the one before.
#[test]
fn an_opening_is_judged_by_the_end_it_asked_for() {
    const SECOND: Duration = Duration::from_secs(1);
    struct Moves {
        first: Deadline,
        sent: usize,
    }
    impl OpeningPhase for Moves {
        /// Whether all was sent.
        type Done = bool;
        fn request(&self, whole: Deadline) -> Need {
            send(b"x", if self.sent == 0 { self.first } else { whole })
        }
        fn bytes(&self) -> &[u8] {
            b"x"
        }
        fn complete(&mut self, _: Reading, _: Deadline, done: Completion<'_>) -> Option<bool> {
            match done {
                Completion::Sent(1) => {
                    self.sent += 1;
                    (self.sent == 3).then_some(true)
                }
                Completion::Expired => Some(false),
                _ => panic!("only writes"),
            }
        }
    }
    struct Takes(
        std::sync::Arc<straumr_test_support::HandClock>,
        u32,
        Duration,
    );
    impl crate::driver::port::Stream for Takes {
        fn read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<io::Result<usize>> {
            unreachable!()
        }
        fn write(&mut self, _: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
            self.1 += 1;
            if self.1 == 2 {
                self.0.advance(self.2);
            }
            Poll::Ready(Ok(bytes.len()))
        }
        fn flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
        fn end(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }
    for (passes, sent) in [(SECOND * 2, true), (SECOND * 9, false)] {
        let clock = straumr_test_support::HandClock::new();
        let whole = straumr_base::time::Cutoff::after(clock.handle(), SECOND * 9);
        let first = Deadline::after(clock.time(), SECOND);
        let mut session = Session::opening(Moves { first, sent: 0 }, whole.end());
        let stream = Takes(clock, 0, passes);
        let opening = std::pin::pin!(drive_polled(&mut session, &whole, stream));
        let polled = opening.poll(&mut Context::from_waker(std::task::Waker::noop()));
        assert_eq!(polled, Poll::Ready(sent));
    }
}
