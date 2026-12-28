//! What a handshake on a thread waits for while a signer works.
use crate::tls::Readiness;
use crate::tls::limits::{SIGNER_FIRST_PAUSE, SIGNER_LONGEST_PAUSE, SIGNER_PAUSE_PART};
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

/// What the callback of [`TlsStream::new_awaiting`](crate::TlsStream::new_awaiting)
/// has found. With neither it is called again.
#[derive(Default)]
pub struct Awaited {
    /// The signer can go on, or cannot be waited for, which is then
    /// [`Error::SignerFailed`](crate::tls::Error::SignerFailed).
    pub signer: Option<io::Result<()>>,
    /// How many bytes were read into the buffer. 0 is the end of the peer's input.
    pub input: Option<usize>,
}

impl Awaited {
    /// The signer can go on.
    pub fn signer() -> Self {
        Self {
            signer: Some(Ok(())),
            input: None,
        }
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
pub struct SignerPause(straumr_time::Backoff);

impl Default for SignerPause {
    fn default() -> Self {
        Self(straumr_time::Backoff::new(
            SIGNER_FIRST_PAUSE,
            SIGNER_LONGEST_PAUSE,
            SIGNER_PAUSE_PART,
        ))
    }
}

impl SignerPause {
    /// How long to wait before the signer is asked again: 50 microseconds at first, and
    /// longer by an eighth each time up to 10 milliseconds. This does not wait itself.
    #[must_use]
    pub fn pause(&mut self) -> Duration {
        self.0.pause()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
