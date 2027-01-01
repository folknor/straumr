//! What a handshake on a thread waits for while a signer works.
use crate::stream::limits::{SIGNER_FIRST_PAUSE, SIGNER_LONGEST_PAUSE, SIGNER_PAUSE_PART};
use crate::tls::Readiness;
use core::time::Duration;
use std::io;

/// How to wait for the signer, for the callback of
/// [`TlsStream::new_awaiting`](crate::TlsStream::new_awaiting).
pub enum SignerWait<'a> {
    /// Until this is ready, as [`Readiness::wait`] does. An error of the descriptor
    /// counts as ready, since the signer finds out what it is.
    Descriptor(&'a Readiness),
    /// For this long. The signer has nothing to wait on and is asked again after it.
    Pause(Duration),
}

/// The signer result, independent of any simultaneous peer input.
#[derive(Default)]
pub enum Awaited {
    /// No news from the signer.
    #[default]
    Waiting,
    /// The signer can be polled again.
    Ready,
    /// Waiting on the signing device failed.
    Failed(straumr_base::IoCause),
}

impl From<io::Result<()>> for Awaited {
    fn from(result: io::Result<()>) -> Self {
        match result {
            Ok(()) => Self::Ready,
            Err(e) => Self::Failed(e.into()),
        }
    }
}

/// One optional read beside a signer. Only offered while listening to the peer, and always with
/// room, so a read of nothing is the end of the input.
pub struct SignerInput<'a> {
    buf: &'a mut [u8],
    // A callback can read and then return Interrupted. The count must
    // survive independently of its return value so no peer input is lost.
    filled: &'a mut Option<usize>,
}
impl<'a> SignerInput<'a> {
    /// `None` without room.
    pub(super) fn new(buf: &'a mut [u8], filled: &'a mut Option<usize>) -> Option<Self> {
        (!buf.is_empty()).then_some(Self { buf, filled })
    }

    /// Store a single read, including EOF. Leaving the slot unused records no input.
    pub fn read_with(self, read: impl FnOnce(&mut [u8]) -> io::Result<usize>) -> io::Result<()> {
        let offered = self.buf.len();
        let count = read(self.buf)
            .and_then(|reported| {
                straumr_base::Transfer::Read
                    .check(offered, reported)
                    .map_err(io::Error::from)
            })
            .map_err(super::failure::opening)?;
        *self.filled = Some(count);
        Ok(())
    }
}

pub(super) enum Schedule<'a> {
    Descriptor(Readiness),
    RetryAt(
        straumr_base::time::Reading,
        &'a dyn straumr_base::time::Clock,
    ),
}
impl<'a> Schedule<'a> {
    pub(super) fn new(
        readiness: Option<Readiness>,
        backoff: &mut SignerPause,
        clock: &'a dyn straumr_base::time::Clock,
    ) -> Self {
        match readiness {
            Some(r) => Self::Descriptor(r),
            None => Self::RetryAt(straumr_base::time::now(clock) + backoff.pause(), clock),
        }
    }
    pub(super) fn remaining(&self) -> io::Result<SignerWait<'_>> {
        Ok(match self {
            Self::Descriptor(r) => SignerWait::Descriptor(r),
            Self::RetryAt(at, clock) => SignerWait::Pause(
                at.saturating_duration_since(straumr_base::time::now(*clock))
                    .ok_or_else(|| io::Error::other("signer clock changed"))?,
            ),
        })
    }
}

/// The pauses for a signer that reports no readiness handle, so that the handshake can
/// only ask again. Backs off from a short first pause so that a fast device
/// is not slowed down and a slow one (a remote HSM) does not cost a core.
///
/// A signature is found late by no more than 50 microseconds and an eighth of the pauses
/// before, and never by more than 10 milliseconds, beside what the system and the questions
/// take. A signer with a descriptor to wait for is noticed at once.
///
/// The drivers here use it themselves. It is for a loop of your own over
/// [`Connection::drive`](crate::tls::Connection::drive), with a new one for each
/// handshake.
#[derive(Clone, Debug)]
pub struct SignerPause(straumr_base::time::Backoff);

impl Default for SignerPause {
    fn default() -> Self {
        Self(straumr_base::time::Backoff::new(
            SIGNER_FIRST_PAUSE,
            SIGNER_LONGEST_PAUSE,
            SIGNER_PAUSE_PART,
        ))
    }
}

impl SignerPause {
    /// The next delay in the [`SignerPause`] schedule. This does not wait itself.
    #[must_use]
    pub fn pause(&mut self) -> Duration {
        self.0.pause()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_overreported_read_never_fills_a_slot() {
        let mut filled = None;
        assert!(SignerInput::new(&mut [], &mut filled).is_none());
        let mut buf = [0; 3];
        let input = SignerInput::new(&mut buf, &mut filled).unwrap();
        let error = input.read_with(|_| Ok(4)).unwrap_err();
        let count = crate::transport_error(&error)
            .unwrap()
            .get_ref()
            .unwrap()
            .downcast_ref::<straumr_base::BadCount>()
            .unwrap();
        assert_eq!((count.offered, count.reported, filled), (3, 4, None));
    }

    #[test]
    fn a_retry_keeps_its_deadline_across_short_waits() {
        let clock = straumr_test_support::HandClock::new();
        let schedule = Schedule::new(None, &mut SignerPause::default(), clock.as_ref());
        for (advance, left) in [(0, 50), (49, 1), (1, 0)] {
            clock.advance(Duration::from_micros(advance));
            assert!(
                matches!(schedule.remaining().unwrap(),SignerWait::Pause(d) if d==Duration::from_micros(left))
            );
        }
    }

    #[test]
    fn a_signature_is_found_an_eighth_late_at_most() {
        let mut signer = SignerPause::default();
        let mut waited = Duration::ZERO;
        let mut pauses = std::vec::Vec::new();
        for _ in 0..60 {
            let pause = signer.pause();
            assert!(pause <= Duration::from_micros(50) + waited / 8, "{pause:?}");
            waited += pause;
            pauses.push(pause);
        }
        let first = [50_000, 56_250, 63_281, 71_191].map(Duration::from_nanos);
        assert_eq!(pauses[..4], first);
        let longest = Duration::from_millis(10);
        assert_eq!(pauses.iter().position(|&pause| pause == longest), Some(45));
        assert!(pauses[45..].iter().all(|&pause| pause == longest));
    }
}
