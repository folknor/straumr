//! What a handshake on a thread waits for while a signer works.
use crate::tls::Readiness;
use crate::tls::limits::{SIGNER_FIRST_PAUSE, SIGNER_LONGEST_PAUSE};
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
        ))
    }
}

impl SignerPause {
    /// How long to wait before the signer is asked again: 50 microseconds at first, and
    /// twice as long each time up to 10 milliseconds. This does not wait itself.
    #[must_use]
    pub fn pause(&mut self) -> Duration {
        self.0.pause()
    }
}
