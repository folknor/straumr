//! What of a cause may be printed. An error made by somebody else can quote a
//! URL, a header or a credential, and `Debug` ends up in panic messages of
//! people who never saw them.
use std::{error::Error as StdError, fmt, io, sync::Arc};
use straumr_tls::tls;

/// An [`io::Error`] whose `Debug` quotes nobody. One without a payload is shown
/// as it is, and so is a payload known to do the same, such as a
/// [`tls::Error`]. Of any other only the [`io::ErrorKind`] is shown.
///
/// For the `Debug` of an error type that keeps an `io::Error`. The error itself
/// is not changed: `get_ref()` still has the payload.
#[derive(Clone, Copy)]
pub struct SafeDebug<'a>(pub &'a io::Error);

impl fmt::Debug for SafeDebug<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(payload) = self.0.get_ref() else {
            return self.0.fmt(f);
        };
        let mut out = f.debug_struct("Custom");
        out.field("kind", &self.0.kind());
        if straumr_tls::transport_error(self.0).is_some()
            || straumr_time::ended_by(self.0).is_some()
        {
            // Their own `Debug` follows this rule.
            return out.field("error", &payload).finish();
        }
        match Known::find(payload) {
            Some(known) => out.field("error", &known).finish(),
            None => out.finish_non_exhaustive(),
        }
    }
}

/// An error whose `Debug` is known to quote nobody, all the way down.
pub(crate) enum Known<'a> {
    Plain(&'a dyn fmt::Debug),
    Io(SafeDebug<'a>),
}

impl fmt::Debug for Known<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(error) => error.fmt(f),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl<'a> Known<'a> {
    pub(crate) fn find(error: &'a (dyn StdError + 'static)) -> Option<Self> {
        macro_rules! plain {
            ($($name:ty),* $(,)?) => {
                $(if let Some(known) = error.downcast_ref::<$name>() {
                    return Some(Self::Plain(known));
                })*
            };
        }
        if let Some(io) = error.downcast_ref::<io::Error>() {
            return Some(Self::Io(SafeDebug(io)));
        }
        if let Some(io) = error.downcast_ref::<Arc<io::Error>>() {
            return Some(Self::Io(SafeDebug(io)));
        }
        plain!(
            tls::Error,
            tls::ConfigError,
            crate::socket::DialError,
            crate::tls::PolicyBesideFactory,
            crate::tls::UnofferedProtocol,
            crate::tls::WrongServerName,
        );
        #[cfg(any(feature = "native-roots", feature = "system-trust"))]
        plain!(straumr_tls::RootsError);
        #[cfg(feature = "high-level-client")]
        plain!(
            crate::Error,
            crate::InvalidSetting,
            crate::InvalidRequest,
            crate::ReservedHeader,
            crate::BodyMismatch,
            crate::DecodeError,
            crate::InvalidJson,
            crate::ResumeError,
            straumr_http_core::PeerError,
            straumr_http_core::UsageError,
            straumr_http_core::h2::conn::ConnError,
            straumr_http_core::h2::conn::Rejection,
            straumr_http_core::h2::conn::ResetCause,
            straumr_http_core::h2::conn::SendError,
            http::header::InvalidHeaderName,
            http::header::InvalidHeaderValue,
            straumr_crypto::rng::RngError,
        );
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MARKER: &str = "hunter2";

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
        use crate::tls::{PolicyBesideFactory, UnofferedProtocol, WrongServerName};
        for (known, name) in [
            (io::Error::other(PolicyBesideFactory), "BesideFactory"),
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
