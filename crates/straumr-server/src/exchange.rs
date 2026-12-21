//! Per-request decisions shared by the server drivers.
use crate::{
    BodyFraming, BodyLimit, BodyPlan, HttpDate, PeerError, Progress, Response, ServerConn,
};
use crate::{
    ExchangeConfig, RequestHead, ServerEvent,
    blocking::{BodyError, FailureCause},
    time::Deadline,
};
use std::{
    io,
    time::{Duration, Instant},
};

/// A connection cancellation must escape the exchange. Only local
/// timeouts are eligible for a retry slice or a 408 response.
pub(crate) fn phase_timeout(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::TimedOut
        && !matches!(error.get_ref(), Some(cause) if cause.is::<crate::blocking::Cancelled>())
}

pub(crate) struct BodyBudget(u64);

#[derive(Debug)]
pub(crate) struct TooLarge;

impl BodyBudget {
    pub(crate) fn collection(limit: BodyLimit) -> BodyBudget {
        // Even on a narrow target a single Vec must be addressable.
        BodyBudget(limit.0.min(isize::MAX as u64))
    }
    #[cfg(feature = "web")]
    pub(crate) fn streaming(limit: BodyLimit) -> BodyBudget {
        BodyBudget(limit.0)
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
        self.0 = self.0.min(BodyBudget::collection(cap).0);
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
    Parse(PeerError),
    Timeout,
}

// This exchange always drives ServerConn. Keep the TLS offer beside the
// decision to refuse an HTTP/2 preface on the same listener.
#[cfg(feature = "tls")]
pub(crate) fn listener_alpn(configured: &[Vec<u8>]) -> io::Result<Vec<Vec<u8>>> {
    use straumr_tls::ALPN_HTTP_11;
    if configured.iter().any(|p| p != ALPN_HTTP_11) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "this server only speaks http/1.1",
        ));
    }
    Ok(vec![ALPN_HTTP_11.to_vec()])
}

impl HeadErrors {
    pub(crate) fn response(self, conn: &mut ServerConn, failure: HeadFailure) -> Option<Response> {
        use HeadFailure::{Parse, Timeout};
        use PeerError::{
            Http2Preface, UnexpectedEof, UnsupportedTransferEncoding, UnsupportedVersion,
        };
        let response = match (self, failure) {
            (_, Timeout) if matches!(conn.progress(), Progress::Idle | Progress::Closed) => {
                return None;
            }
            (Self::Detailed, Parse(e)) => Response::from_error(&e),
            (Self::Detailed, Timeout) => Response::new(crate::FinalStatus::REQUEST_TIMEOUT),
            (Self::Empty, Timeout | Parse(UnexpectedEof | Http2Preface)) => return None,
            (Self::Empty, Parse(UnsupportedVersion | UnsupportedTransferEncoding)) => {
                Response::new(crate::FinalStatus::BAD_REQUEST)
            }
            (Self::Empty, Parse(e)) => Response::new(e.status()),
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

/// Sans-IO policy over ServerConn. The application can borrow a head for
/// synchronous dispatch or own it while streaming through an async handler.
pub(crate) struct Exchange {
    cfg: ExchangeConfig,
    deadline: Deadline,
    idle: bool,
}

pub(crate) enum Head<'a> {
    Read(Deadline),
    Call(RequestHead<'a>),
    Again,
    Close,
    Failed(HeadFailure),
}

impl Exchange {
    pub fn new(cfg: ExchangeConfig, start: Instant) -> (Self, ServerConn) {
        let mut conn = ServerConn::with_limits(cfg.limits);
        conn.set_keep_alive(cfg.keep_alive);
        (
            Self {
                cfg,
                deadline: Deadline::new(start, cfg.head_timeouts.head),
                idle: false,
            },
            conn,
        )
    }

    pub fn poll<'a>(&self, conn: &'a mut ServerConn, now: fn() -> Instant) -> io::Result<Head<'a>> {
        let event = conn.poll();
        if self.deadline.left(now()).is_err() {
            return Ok(Head::Failed(HeadFailure::Timeout));
        }
        Ok(match event {
            Ok(ServerEvent::Request(head)) => Head::Call(head),
            Ok(ServerEvent::NeedInput) => Head::Read(self.deadline),
            Ok(ServerEvent::RequestEnd) => Head::Again,
            Ok(ServerEvent::Closed) => Head::Close,
            Err(e) => Head::Failed(HeadFailure::Parse(e)),
            _ => return Err(io::Error::other("unexpected HTTP head state")),
        })
    }

    pub fn capacity(&self, conn: &ServerConn) -> usize {
        self.cfg
            .limits
            .max_head_bytes()
            .max(straumr_http_core::H2_PREFACE.len())
            .saturating_sub(conn.remaining_input().len())
    }

    pub fn received(&mut self, now: Instant) {
        if std::mem::take(&mut self.idle) {
            self.deadline = Deadline::new(now, self.cfg.head_timeouts.head);
        }
    }

    pub fn before_reply(conn: &mut ServerConn, failed: bool, stopping: bool) -> bool {
        let unread = failed || conn.progress() == Progress::Body;
        if unread || stopping {
            conn.set_keep_alive(false);
        }
        unread
    }

    /// Return the discard decision on close. The transition callback
    /// arbitrates reuse against listener shutdown under its admission lock.
    pub fn finish(
        &mut self,
        conn: &ServerConn,
        unread: bool,
        now: Instant,
        transition: impl FnOnce() -> bool,
    ) -> Option<bool> {
        let buffered = !conn.remaining_input().is_empty();
        if !conn.persistence().is_keep_alive() || conn.is_upgraded() || !transition() {
            return Some(unread || buffered);
        }
        let timeouts = self.cfg.head_timeouts;
        let idle = timeouts.idle.filter(|_| !buffered);
        self.idle = idle.is_some();
        self.deadline = Deadline::new(now, idle.unwrap_or(timeouts.head));
        None
    }
}

pub(crate) fn expectation_refusal(head: &RequestHead<'_>, route_unknown: bool) -> Option<Response> {
    (!route_unknown && head.has_unknown_expectation())
        .then(|| Response::new(crate::FinalStatus::EXPECTATION_FAILED))
}

impl HeadFailure {
    pub fn error(&self) -> io::Error {
        match self {
            Self::Parse(e) => io::Error::new(io::ErrorKind::InvalidData, *e),
            Self::Timeout => io::ErrorKind::TimedOut.into(),
        }
    }
}

impl BodyError {
    pub fn status(&self) -> crate::FinalStatus {
        match self {
            Self::Timeout => crate::FinalStatus::REQUEST_TIMEOUT,
            Self::TooLarge => crate::FinalStatus::CONTENT_TOO_LARGE,
            Self::Malformed(e) => e.status(),
            Self::Io(_) => crate::FinalStatus::BAD_REQUEST,
            Self::Invariant => crate::FinalStatus::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn io_kind(&self) -> io::ErrorKind {
        match self {
            Self::Timeout => io::ErrorKind::TimedOut,
            Self::TooLarge | Self::Malformed(_) => io::ErrorKind::InvalidData,
            Self::Io(e) => e.kind(),
            Self::Invariant => io::ErrorKind::Other,
        }
    }

    pub(crate) fn cause(&self) -> FailureCause {
        match self {
            Self::Timeout => FailureCause::Timeout,
            Self::TooLarge => FailureCause::Limit,
            Self::Malformed(e) => FailureCause::Malformed(*e),
            Self::Io(_) => FailureCause::Transport,
            Self::Invariant => FailureCause::Internal,
        }
    }

    pub(crate) fn error(&self) -> io::Error {
        match self {
            Self::Malformed(e) => io::Error::new(self.io_kind(), *e),
            _ => io::Error::new(self.io_kind(), self.to_string()),
        }
    }

    pub(crate) fn read(e: io::Error) -> Self {
        if phase_timeout(&e) {
            Self::Timeout
        } else {
            Self::Io(e)
        }
    }
}

#[cfg(feature = "web")]
pub(crate) type UploadFailure = std::sync::Arc<std::sync::OnceLock<BodyError>>;

pub(crate) const BLOCK: usize = 16384;

/// The parser and the upload timer advance together. Streaming consumers
/// request Continue only when they need input. Collectors commit at admission.
pub(crate) struct UploadPump {
    progress: usize,
    window: Duration,
    full: Duration,
    total: Deadline,
    write: Duration,
    expect: bool,
    eager: bool,
}
pub(crate) enum UploadStep<'a> {
    Continue(Deadline),
    Read(Deadline),
    Data(&'a [u8]),
    End,
}

impl UploadPump {
    pub fn new(
        total: Deadline,
        window: Duration,
        write: Duration,
        expect: bool,
        eager: bool,
    ) -> Self {
        Self {
            progress: 0,
            window,
            full: window,
            total,
            write,
            expect,
            eager,
        }
    }
    pub fn poll<'a>(
        &mut self,
        conn: &'a mut ServerConn,
        now: Instant,
    ) -> Result<UploadStep<'a>, BodyError> {
        let left = self.total.left(now).map_err(|_| BodyError::Timeout)?;
        let interim = UploadStep::Continue(Deadline::new(now, self.write.min(left)));
        if self.eager && std::mem::take(&mut self.expect) {
            return Ok(interim);
        }
        match conn.poll().map_err(BodyError::Malformed)? {
            ServerEvent::Body(bytes) => {
                self.expect = false;
                self.progress += bytes.len();
                if self.progress >= BLOCK {
                    self.progress %= BLOCK;
                    self.window = self.full;
                }
                Ok(UploadStep::Data(bytes))
            }
            ServerEvent::NeedInput if std::mem::take(&mut self.expect) => Ok(interim),
            ServerEvent::NeedInput => {
                Ok(UploadStep::Read(Deadline::new(now, self.window.min(left))))
            }
            ServerEvent::RequestEnd => Ok(UploadStep::End),
            _ => Err(BodyError::Invariant),
        }
    }
    pub fn interim(conn: &mut ServerConn) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        conn.send_continue(&mut out).map_err(io::Error::other)?;
        Ok(out)
    }
    #[cfg(feature = "web")]
    pub fn waited(&mut self, elapsed: Duration) {
        self.window = self.window.saturating_sub(elapsed);
    }
}
