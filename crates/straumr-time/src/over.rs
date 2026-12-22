use std::{
    fmt,
    io::{self, ErrorKind},
};

/// What is said of a stream that a timeout has ended, in place of the timeout.
struct Over(io::Error);

impl fmt::Display for Over {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the stream is over after a timeout")
    }
}

/// A payload may quote anything, so only the kind of such an error is shown.
impl fmt::Debug for Over {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = f.debug_struct("Over");
        if self.0.get_ref().is_none() {
            shown.field("source", &self.0).finish()
        } else {
            shown.field("kind", &self.0.kind()).finish_non_exhaustive()
        }
    }
}

impl std::error::Error for Over {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// The error of a stream that is over. To whoever reads or writes, `TimedOut`
/// and `WouldBlock` say that the same call can be made again. Here it cannot,
/// so either becomes [`ConnectionAborted`](ErrorKind::ConnectionAborted), with
/// the original as its source. Any other error is returned as it is.
///
/// ```
/// use std::{error::Error, io};
///
/// let over = straumr_time::over(io::ErrorKind::TimedOut.into());
/// assert_eq!(over.kind(), io::ErrorKind::ConnectionAborted);
/// let original = over.source().unwrap().downcast_ref::<io::Error>();
/// assert_eq!(original.unwrap().kind(), io::ErrorKind::TimedOut);
///
/// let reset = straumr_time::over(io::ErrorKind::ConnectionReset.into());
/// assert_eq!(reset.kind(), io::ErrorKind::ConnectionReset);
/// ```
#[must_use]
pub fn over(error: io::Error) -> io::Error {
    match error.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            io::Error::new(ErrorKind::ConnectionAborted, Over(error))
        }
        _ => error,
    }
}
