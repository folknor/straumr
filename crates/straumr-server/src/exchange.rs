//! Per-request decisions shared by the server drivers.
use crate::{BodyFraming, BodyPlan, HttpDate, HttpError, Progress, Response, ServerConn};
use std::io;

/// Maximum decoded request bytes a route may read or a collector may buffer.
/// Zero permits only an empty body. The parser's independent [crate::Limits]
/// still apply before a driver admits the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BodyLimit(pub u64);

pub(crate) struct BodyBudget(u64);

#[derive(Debug)]
pub(crate) struct TooLarge;

impl BodyLimit {
    pub(crate) fn collection(self) -> BodyBudget {
        // Even on a narrow target a single Vec must be addressable.
        BodyBudget(self.0.min(isize::MAX as u64))
    }
    #[cfg(feature = "web")]
    pub(crate) fn streaming(self) -> BodyBudget {
        BodyBudget(self.0)
    }
}

impl BodyBudget {
    /// Admission checks both the wire declaration and any independently
    /// known in-process length. Neither spends bytes before they are read.
    pub(crate) fn admit(&self, framing: BodyFraming, known: Option<u64>) -> Result<(), TooLarge> {
        if matches!(framing, BodyFraming::Length(n) if n > self.0)
            || known.is_some_and(|n| n > self.0)
        {
            Err(TooLarge)
        } else {
            Ok(())
        }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<(), TooLarge> {
        self.0 = self.0.checked_sub(n as u64).ok_or(TooLarge)?;
        Ok(())
    }

    #[cfg(feature = "web")]
    pub(crate) fn restrict_collection(&mut self, cap: BodyLimit) {
        self.0 = self.0.min(cap.collection().0);
    }

    /// Probe one byte past the limit to distinguish exact EOF from overflow.
    #[cfg(feature = "web")]
    pub(crate) fn read_size(&self, available: usize) -> usize {
        available.min(usize::try_from(self.0.saturating_add(1)).unwrap_or(usize::MAX))
    }
}

/// Handling of invalid heads, before the application sees a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadErrors {
    /// Include parser detail and answer partial head timeouts with 408.
    Detailed,
    /// Close on timeout, incomplete EOF or HTTP/2 preface. Empty error
    /// responses, with unsupported versions and transfer codings mapped to 400.
    Empty,
}

pub(crate) enum HeadFailure {
    Parse(HttpError),
    Timeout,
}

impl HeadErrors {
    pub(crate) fn response(self, conn: &mut ServerConn, failure: HeadFailure) -> Option<Response> {
        use HeadFailure::{Parse, Timeout};
        use HttpError::{
            Http2Preface, UnexpectedEof, UnsupportedTransferEncoding, UnsupportedVersion,
        };
        let response = match (self, failure) {
            (_, Timeout) if matches!(conn.progress(), Progress::Idle | Progress::Closed) => {
                return None;
            }
            (Self::Detailed, Parse(e)) => Response::from_error(&e),
            (Self::Detailed, Timeout) => Response::new(408),
            (Self::Empty, Timeout | Parse(UnexpectedEof | Http2Preface)) => return None,
            (Self::Empty, Parse(UnsupportedVersion | UnsupportedTransferEncoding)) => {
                Response::new(400)
            }
            (Self::Empty, Parse(e)) => Response::new(e.status().unwrap_or(400)),
        };
        // A partial head must become a failed request before it can be answered.
        if conn.progress() == Progress::Head {
            conn.feed_eof();
            drop(conn.poll());
        }
        Some(response.close())
    }
}

/// Driver preflight and engine validation share one recovery point. Report the
/// original error once, then propagate any failure of the fallback itself.
pub(crate) fn head_out(
    conn: &mut ServerConn,
    candidate: io::Result<Response>,
    date: &HttpDate,
    out: &mut Vec<u8>,
    report: impl FnOnce(io::Error),
) -> io::Result<(BodyPlan, Response)> {
    let mut write = |response: Response| {
        out.clear();
        conn.respond_head_dated(&response, Some(date), out)
            .map(|plan| (plan, response))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
    };
    candidate.and_then(&mut write).or_else(|error| {
        report(error);
        write(crate::invalid_response())
    })
}
