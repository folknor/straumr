//! What of a cause may be printed. An error made by somebody else can quote a
//! URL, a header or a credential, and `Debug` ends up in panic messages of
//! people who never saw them.
use std::{error::Error as StdError, fmt, io};
use straumr_base::{Known, Shown};

/// An [`io::Error`] whose `Debug` quotes nobody. One without a payload is shown
/// as it is, and so is a payload known to do the same, such as a
/// [`tls::Error`](straumr_tls::tls::Error) or another such `io::Error`. Of any other only
/// the [`io::ErrorKind`] is shown.
///
/// For the `Debug` of an error type that keeps an `io::Error`. The error itself
/// is not changed: `get_ref()` still has the payload.
#[derive(Clone, Copy)]
pub struct SafeDebug<'a>(pub &'a io::Error);

impl fmt::Debug for SafeDebug<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Shown::new(self.0, known).fmt(f)
    }
}

/// The errors of this crate and of those below it, for the [`Shown`] of those above it.
///
/// Our own error passes on what a connector has vouched for with `ConnectError::with_plain_source`.
/// That of straumr-proxy, for one, names the proxies that it has tried.
#[doc(hidden)]
pub fn known<'a>(error: &'a (dyn StdError + 'static)) -> Option<Known<'a>> {
    straumr_dial::known(error).or_else(|| {
        straumr_base::plain!(error;
            crate::body::Missed,
            crate::body::Panicked,
            crate::body::ImpossibleCount,
            crate::InvalidSetting,
            crate::BodyMismatch,
            crate::DecodeError,crate::TextError,
            crate::InvalidJson,
            crate::ResumeError,
            crate::error::InvariantSite,
            crate::Error,
            crate::BuildError,crate::AdmissionRule,crate::ContextError,
        )
    })
}
