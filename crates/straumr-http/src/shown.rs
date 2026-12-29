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
/// Our own error passes on what a connector has vouched for with `Error::with_plain_source`.
/// That of straumr-proxy, for one, names the proxies that it has tried.
#[doc(hidden)]
pub fn known<'a>(error: &'a (dyn StdError + 'static)) -> Option<Known<'a>> {
    let known = straumr_base::plain!(error;
        crate::socket::DialError,
        crate::tls::PolicyBesideFactory,
        crate::tls::TlsDisabled,
        crate::tls::UnofferedProtocol,
        crate::tls::WrongServerName,
    )
    .or_else(|| straumr_tls::known(error));
    #[cfg(feature = "high-level-client")]
    let known = known.or_else(|| {
        straumr_base::plain!(error;
            crate::body::Missed,
            crate::body::Panicked,
            crate::body::ImpossibleCount,
            crate::InvalidSetting,
            crate::BodyMismatch,
            crate::DecodeError,
            crate::InvalidJson,
            crate::ResumeError,
            crate::error::InvariantSite,
        )
    });
    #[cfg(feature = "connector")]
    let known = known
        .or_else(|| {
            straumr_base::plain!(error;
                crate::Error,
                crate::InvalidRequest,
                crate::InvalidOrigin,
                crate::TransportFailure,
                http::header::InvalidHeaderName,
                http::header::InvalidHeaderValue,
            )
        })
        .or_else(|| straumr_http_core::known(error));
    known
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use straumr_tls::tls;

    const MARKER: &str = "hunter2";

    #[cfg(feature = "connector")]
    #[test]
    fn socket_setup_uses_the_http_list_for_its_cause() {
        let cause = io::Error::other(crate::InvalidOrigin::Credentials);
        let error = straumr_time::sockets::Stage::Nonblocking
            .check::<()>(Err(cause))
            .unwrap_err();
        let text = format!("{:?}", SafeDebug(&error));
        assert!(text.contains("Nonblocking"), "{text}");
        assert!(text.contains("Credentials"), "{text}");
    }

    #[test]
    fn only_what_is_known_is_shown() {
        let foreign = || io::Error::new(io::ErrorKind::TimedOut, MARKER);
        for error in [
            foreign(),
            io::Error::other(foreign()),
            io::Error::other(Arc::new(foreign())),
            crate::socket::DialError::Local(foreign()).into(),
            io::Error::other(crate::socket::DialError::Local(foreign())),
        ] {
            let shown = format!("{:?}", SafeDebug(&error));
            assert!(!shown.contains(MARKER), "{shown}");
            assert!(shown.contains("TimedOut"), "{shown}");
        }
        // A socket that a timeout has ended has another kind, and still says so.
        for error in [foreign(), io::ErrorKind::TimedOut.into()] {
            let shown = format!("{:?}", SafeDebug(&straumr_time::over(error)));
            assert!(!shown.contains(MARKER), "{shown}");
            assert!(shown.contains("TimedOut"), "{shown}");
        }
        let known = io::Error::new(io::ErrorKind::InvalidData, tls::Error::BadRecordMac);
        assert!(format!("{:?}", SafeDebug(&known)).contains("BadRecordMac"));
        use crate::tls::{PolicyBesideFactory, TlsDisabled, UnofferedProtocol, WrongServerName};
        for (known, name) in [
            (io::Error::other(PolicyBesideFactory), "BesideFactory"),
            (io::Error::other(TlsDisabled), "TlsDisabled"),
            (io::Error::other(UnofferedProtocol), "UnofferedProtocol"),
            (io::Error::other(WrongServerName), "WrongServerName"),
        ] {
            let shown = format!("{:?}", SafeDebug(&known));
            assert!(shown.contains(name), "{shown}");
        }
        let system = io::Error::from_raw_os_error(2);
        assert_eq!(
            format!("{:?}", SafeDebug(&system)),
            format!("{system:?}"),
            "the system's own text"
        );
    }
}
